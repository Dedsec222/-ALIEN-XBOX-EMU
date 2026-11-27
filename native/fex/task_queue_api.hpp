#pragma once

#include "xbox_task_queue.hpp"
#include "callback_scheduler.hpp"
#include "windows_abi.hpp"
#include <memory>
#include <map>
#include <cstring>

namespace alien {

class TaskQueueApi {
    using Queue = XboxTaskQueue;
    using Port = Queue::Port;

    std::map<uint64_t,std::unique_ptr<Queue>> queues;

    uint64_t nextHandle = 0x760200000000ULL;

    CallbackScheduler* scheduler = nullptr;

    static constexpr uint32_t INVALID = 0x80070057u;
    static constexpr uint32_t HANDLE = 0x80070006u;
    static constexpr uint32_t POINTER = 0x80004003u;
    static constexpr uint32_t NOTIMPL = 0x80004001u;
    static constexpr uint32_t NOMEM = 0x8007000Eu;

public:
    void attach(CallbackScheduler& value) {
        scheduler = &value;
    }

    bool ready() const noexcept {
        return scheduler != nullptr;
    }

    size_t liveQueues() const noexcept {
        return queues.size();
    }

    bool canShutdown() {
        return queues.empty() &&
               scheduler &&
               scheduler->empty();
    }

    bool handles(const std::string& name) const {
        return name.ends_with("!XTaskQueueCreate") ||
               name.ends_with("!XTaskQueueSubmitCallback") ||
               name.ends_with("!XTaskQueueDispatch") ||
               name.ends_with("!XTaskQueueCloseHandle");
    }

    uint64_t invoke(
        const std::string& name,
        Frame& frame,
        HLEBridge& bridge,
        ScarlettDispatch& runtime
    ) {
        WindowsAbi abi(frame,bridge);
        using F = genesis::GuestMemory64::Fault;

        if(name.ends_with("!XTaskQueueCreate")) {
            const auto work = abi.argument(0);
            const auto completion = abi.argument(1);
            const auto output = abi.argument(2);

            std::array<uint8_t,8> bytes{};

            if(!output ||
               runtime.memory.write(output,bytes)!=F::none)
                return POINTER;

            if(work>3 || completion>3)
                return INVALID;

            // Only manual dispatch is implemented.
            if(work!=0 || completion!=0)
                return NOTIMPL;

            const uint64_t handle = nextHandle;

            try {
                queues.emplace(
                    handle,std::make_unique<Queue>());
            } catch(const std::bad_alloc&) {
                return NOMEM;
            }

            std::memcpy(bytes.data(),&handle,8);

            if(runtime.memory.write(output,bytes)!=F::none){
                queues.erase(handle);
                return POINTER;
            }

            nextHandle += 16;

            fprintf(stderr,
                "[TASKQUEUE] Created 0x%llx\n",
                (unsigned long long)handle);

            return 0;
        }

        auto it = queues.find(abi.argument(0));

        if(name.ends_with("!XTaskQueueCloseHandle")){
            if(it==queues.end())
                return 0;

            if(!it->second->drained())
                throw std::runtime_error(
                    "Closing nonempty task queue unsupported");

            queues.erase(it);
            return 0;
        }

        if(it==queues.end()){
            if(name.ends_with("!XTaskQueueDispatch"))
                return 0;
            return HANDLE;
        }

        auto& queue = *it->second;
        const auto port = abi.argument(1);

        if(port>1){
            if(name.ends_with("!XTaskQueueDispatch"))
                return 0;
            return INVALID;
        }

        if(name.ends_with("!XTaskQueueSubmitCallback")){
            const auto context = abi.argument(2);
            const auto function = abi.argument(3);

            if(!scheduler ||
               !bridge.executableAddress ||
               !bridge.executableAddress(function))
                return INVALID;

            return queue.submit(
                static_cast<Port>(port),
                [this,function,context](bool canceled){
                    if(!scheduler->submit({
                        function,context,canceled}))
                        throw std::runtime_error(
                            "Guest callback submission failed");
                });
        }

        if(name.ends_with("!XTaskQueueDispatch")){
            if(abi.argument(2)!=0)
                throw std::runtime_error(
                    "Blocking task queue dispatch unsupported");

            return queue.dispatch(
                static_cast<Port>(port),0) ? 1 : 0;
        }

        return NOTIMPL;
    }
};

}
