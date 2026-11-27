#pragma once

#include "callback_scheduler.hpp"
#include <chrono>
#include <map>
#include <memory>
#include <limits>
#include <stdexcept>

namespace alien {

class ThreadpoolTimers {
    using Clock=std::chrono::steady_clock;

    struct Timer {
        uint64_t function=0;
        uint64_t context=0;
        Clock::time_point deadline{};
        std::chrono::milliseconds period{0};
        size_t outstanding=0;
        bool armed=false;
    };

    CallbackScheduler& scheduler;
    std::map<uint64_t,std::shared_ptr<Timer>> timers;
    uint64_t nextHandle=0x760400000000ULL;

public:
    explicit ThreadpoolTimers(
        CallbackScheduler& s
    ):scheduler(s){}

    uint64_t create(
        uint64_t function,
        uint64_t context
    ){
        if(!function || timers.size()>=4096)
            return 0;

        auto timer=std::make_shared<Timer>();
        timer->function=function;
        timer->context=context;

        const auto handle=nextHandle;
        nextHandle+=16;

        timers.emplace(handle,timer);
        return handle;
    }

    bool contains(uint64_t handle) const {
        return timers.contains(handle);
    }

    void disarm(uint64_t handle){
        timers.at(handle)->armed=false;
    }

    void set(
        uint64_t handle,
        int64_t dueTime,
        uint32_t period
    ){
        auto timer=timers.at(handle);

        // Relative Windows FILETIME: 100ns units.
        if(dueTime>0)
            throw std::runtime_error(
                "Absolute FILETIME unsupported");

        if(dueTime==INT64_MIN)
            throw std::runtime_error(
                "Timer duration overflow");

        const uint64_t ticks=
            static_cast<uint64_t>(-dueTime);

        constexpr uint64_t maxTicks=
            86400ULL*10000000ULL*365ULL;

        if(ticks>maxTicks)
            throw std::runtime_error(
                "Timer duration exceeds supported range");

        timer->deadline=Clock::now()+
            std::chrono::nanoseconds(ticks*100);

        timer->period=
            std::chrono::milliseconds(period);

        timer->armed=true;
    }

    size_t poll(){
        const auto now=Clock::now();
        size_t submitted=0;

        for(auto& [handle,timer]:timers){
            if(!timer->armed ||
               now<timer->deadline)
                continue;

            if(!scheduler.submitWindows(
                timer->function,
                {0,timer->context,handle,0},
                [timer](){
                    if(!timer->outstanding)
                        throw std::runtime_error(
                            "Timer completion underflow");

                    --timer->outstanding;
                },
                handle))
                throw std::runtime_error(
                    "Timer submission failed");

            ++timer->outstanding;
            ++submitted;

            if(timer->period.count()){
                const auto missed=
                    (now-timer->deadline)/
                    timer->period;

                timer->deadline+=
                    timer->period*(missed+1);
            }else{
                timer->armed=false;
            }
        }

        return submitted;
    }

    void wait(uint64_t handle,bool cancel){
        auto timer=timers.at(handle);

        if(cancel){
            const auto count=
                scheduler.cancelPending(handle);

            if(count>timer->outstanding)
                throw std::runtime_error(
                    "Timer cancellation underflow");

            timer->outstanding-=count;
        }

        if(timer->outstanding)
            throw std::runtime_error(
                "Blocking timer wait unsupported");
    }

    void close(uint64_t handle){
        auto timer=timers.at(handle);

        timer->armed=false;

        const auto count=
            scheduler.cancelPending(handle);

        if(count>timer->outstanding)
            throw std::runtime_error(
                "Timer close underflow");

        timer->outstanding-=count;
        timers.erase(handle);
    }
};

}
