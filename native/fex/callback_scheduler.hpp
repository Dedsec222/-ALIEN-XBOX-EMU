#pragma once

#include "guest_callback.hpp"
#include "callret_bridge.hpp"
#include <deque>
#include <functional>
#include <mutex>
#include <cstdint>

namespace alien {

class CallbackScheduler {
public:
    struct Request {
        uint64_t function;
        uint64_t context;
        bool canceled;
        bool customArguments=false;
        std::array<uint64_t,4> arguments{};
        std::function<void()> completion{};
        uint64_t owner=0;
        std::function<void(uint64_t)>
            resultCompletion{};
    };

private:
    std::mutex mutex;
    std::deque<Request> pending;
    std::function<void()> activeCompletion;
    std::function<void(uint64_t)>
        activeResultCompletion;

public:
    bool empty() {
        std::lock_guard guard(mutex);
        return pending.empty();
    }

    bool submit(Request request) {
        if(!request.function)
            return false;

        std::lock_guard guard(mutex);

        if(pending.size() >= 65536)
            return false;

        pending.push_back(request);
        return true;
    }


    bool submitWindows(
        uint64_t function,
        const std::array<uint64_t,4>& arguments,
        std::function<void()> completion={},
        uint64_t owner=0
    ){
        Request request{};
        request.function=function;
        request.customArguments=true;
        request.arguments=arguments;
        request.completion=std::move(completion);
        request.owner=owner;
        return submit(request);
    }

    bool submitWithResult(
        uint64_t function,
        const std::array<uint64_t,4>& arguments,
        std::function<void(uint64_t)> completion,
        uint64_t owner=0
    ){
        if(!completion)
            return false;

        Request request{};
        request.function=function;
        request.customArguments=true;
        request.arguments=arguments;
        request.owner=owner;
        request.resultCompletion=
            std::move(completion);

        return submit(std::move(request));
    }

    size_t cancelPending(uint64_t owner) {
        if(!owner)return 0;

        std::lock_guard guard(mutex);
        size_t count=0;

        for(auto it=pending.begin();
            it!=pending.end();){
            if(it->owner==owner){
                it=pending.erase(it);
                ++count;
            }else{
                ++it;
            }
        }

        return count;
    }

    void complete(uint64_t result=0) {
        std::function<void()> completion;
        std::function<void(uint64_t)>
            resultCompletion;
        {
            std::lock_guard guard(mutex);
            completion=std::move(activeCompletion);
            activeCompletion={};
            resultCompletion=std::move(
                activeResultCompletion);
            activeResultCompletion={};
        }
        if(completion)
            completion();

        if(resultCompletion)
            resultCompletion(result);
    }

    bool schedule(
        GuestCallback& callback,
        Frame& frame,
        HLEBridge& bridge,
        FEXCore::Context::Context& ctx,
        FEXCore::Core::InternalThreadState* thread,
        const CallRetBridge& callret,
        uint64_t returnTrap
    ) {
        if(callback.active)
            return false;

        std::lock_guard guard(mutex);

        if(pending.empty())
            return false;

        const auto request = pending.front();

        callret.validate(frame.State.callret_sp);

        if(frame.State.callret_sp -
           callret.bottom < 16)
            throw std::runtime_error(
                "Callback CALLRET overflow");

        callback.begin(
            frame,bridge,ctx,thread,
            request.function,
            request.context,
            request.canceled,
            returnTrap,
            request.customArguments?
                &request.arguments:nullptr);

        callret.pushSentinel(
            frame.State.callret_sp);

        activeCompletion=std::move(
            pending.front().completion);
        activeResultCompletion=std::move(
            pending.front().resultCompletion);

        pending.pop_front();

        return true;
    }
};

}
