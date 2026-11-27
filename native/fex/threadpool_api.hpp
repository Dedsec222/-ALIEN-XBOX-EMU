#pragma once

#include "native_import_gateway.hpp"
#include "callback_scheduler.hpp"
#include "windows_abi.hpp"
#include "threadpool_timer.hpp"
#include <map>
#include <memory>
#include <cstdio>

namespace alien {

class ThreadpoolApi {
    struct Work {
        uint64_t function=0;
        uint64_t context=0;
        size_t outstanding=0;
        bool closed=false;
    };

    std::map<uint64_t,std::shared_ptr<Work>> works;
    uint64_t nextHandle=0x760300000000ULL;

    CallbackScheduler& scheduler;
    HLEBridge& bridge;
    ScarlettDispatch& runtime;
    ThreadpoolTimers timers;

public:
    ThreadpoolApi(
        CallbackScheduler& s,
        HLEBridge& b,
        ScarlettDispatch& r
    ):scheduler(s),bridge(b),
      runtime(r),timers(s){}

    size_t pollTimers(){
        return timers.poll();
    }

    uint64_t invoke(
        const std::string& name,
        Frame& frame
    ){
        WindowsAbi abi(frame,bridge);

        if(name=="CreateThreadpoolTimer"){
            const auto function=abi.argument(0);

            if(abi.argument(2))
                throw std::runtime_error(
                    "Custom timer environment unsupported");

            if(!bridge.executableAddress ||
               !bridge.executableAddress(function))
                return 0;

            return timers.create(
                function,abi.argument(1));
        }

        if(name=="SetThreadpoolTimer" ||
           name=="WaitForThreadpoolTimerCallbacks" ||
           name=="CloseThreadpoolTimer"){

            const auto handle=abi.argument(0);

            if(!timers.contains(handle))
                throw std::runtime_error(
                    "Invalid threadpool timer handle");

            if(name=="SetThreadpoolTimer"){
                const auto pointer=abi.argument(1);

                if(!pointer){
                    timers.disarm(handle);
                    return 0;
                }

                std::array<uint8_t,8> bytes{};

                using F=genesis::GuestMemory64::Fault;

                if(runtime.memory.read(
                    pointer,bytes)!=F::none)
                    throw std::runtime_error(
                        "Invalid timer FILETIME pointer");

                int64_t dueTime=0;
                std::memcpy(
                    &dueTime,bytes.data(),8);

                const auto period=
                    uint32_t(abi.argument(2));

                timers.set(handle,dueTime,period);

                fprintf(stderr,
                    "[THREADPOOL TIMER] handle=0x%llx "
                    "due=%lld period=%u ms\n",
                    (unsigned long long)handle,
                    (long long)dueTime,
                    period);

                return 0;
            }

            if(name=="WaitForThreadpoolTimerCallbacks"){
                timers.wait(handle,
                    abi.argument(1)!=0);
                return 0;
            }

            timers.close(handle);
            return 0;
        }

        if(name=="CreateThreadpoolWork"){
            const auto function=abi.argument(0);
            const auto context=abi.argument(1);
            const auto environment=abi.argument(2);

            if(environment)
                throw std::runtime_error(
                    "Custom threadpool environment unsupported");

            if(!bridge.executableAddress ||
               !bridge.executableAddress(function))
                return 0;

            if(works.size()>=4096)
                return 0;

            auto work=std::make_shared<Work>();
            work->function=function;
            work->context=context;

            const auto handle=nextHandle;
            nextHandle+=16;
            works.emplace(handle,work);

            fprintf(stderr,
                "[THREADPOOL] Create work 0x%llx\n",
                (unsigned long long)handle);

            return handle;
        }

        const auto handle=abi.argument(0);
        auto it=works.find(handle);

        if(it==works.end())
            throw std::runtime_error(
                "Invalid threadpool work handle");

        auto work=it->second;

        if(name=="SubmitThreadpoolWork"){
            if(work->closed)
                throw std::runtime_error(
                    "Submission to closed work");

            if(!scheduler.submitWindows(
                work->function,
                {0,work->context,handle,0},
                [work](){
                    if(!work->outstanding)
                        throw std::runtime_error(
                            "Threadpool completion underflow");

                    --work->outstanding;
                },
                handle))
                throw std::runtime_error(
                    "Threadpool submission failed");

            ++work->outstanding;
            return 0;
        }

        if(name=="WaitForThreadpoolWorkCallbacks"){
            if(abi.argument(1)){
                const auto canceled=
                    scheduler.cancelPending(handle);

                if(canceled>work->outstanding)
                    throw std::runtime_error(
                        "Threadpool cancellation underflow");

                work->outstanding-=canceled;
            }

            if(work->outstanding)
                throw std::runtime_error(
                    "Blocking threadpool wait unsupported");

            return 0;
        }

        if(name=="CloseThreadpoolWork"){
            work->closed=true;
            works.erase(it);
            return 0;
        }

        throw std::runtime_error(
            "Unknown threadpool service");
    }

    bool install(NativeImportGateway& gateway){
        constexpr const char* modules[]={
            "kernel32.dll",
            "kernelbase.dll",
            "api-ms-win-core-threadpool-l1-2-0.dll"
        };

        constexpr const char* names[]={
            "CreateThreadpoolWork",
            "SubmitThreadpoolWork",
            "WaitForThreadpoolWorkCallbacks",
            "CloseThreadpoolWork",
            "CreateThreadpoolTimer",
            "SetThreadpoolTimer",
            "WaitForThreadpoolTimerCallbacks",
            "CloseThreadpoolTimer"
        };

        for(const auto* module:modules){
            for(const auto* name:names){
                if(!gateway.registerService(
                    module,name,
                    [this,name](Frame& frame){
                        return invoke(name,frame);
                    }))
                    return false;
            }
        }

        return true;
    }
};

}
