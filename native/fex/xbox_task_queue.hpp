#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <utility>

namespace alien {

class XboxTaskQueue {
public:
    enum class Port : uint32_t {
        Work = 0,
        Completion = 1
    };

    using Callback = std::function<void(bool)>;

    static constexpr uint32_t OK = 0;
    static constexpr uint32_t INVALID = 0x80070057;
    static constexpr uint32_t ABORT = 0x80004004;
    static constexpr uint32_t NOMEM = 0x8007000E;

private:
    std::array<std::deque<Callback>,2> queues;

    mutable std::mutex lock;
    std::condition_variable changed;

    bool terminating = false;
    size_t active = 0;

public:
    uint32_t submit(Port port, Callback callback) {
        const auto index = uint32_t(port);

        if(index >= 2 || !callback)
            return INVALID;

        {
            std::lock_guard guard(lock);

            if(terminating)
                return ABORT;

            try {
                queues[index].push_back(
                    std::move(callback));
            } catch(const std::bad_alloc&) {
                return NOMEM;
            }
        }

        changed.notify_all();
        return OK;
    }

    bool dispatch(
        Port port,
        uint32_t timeoutMs
    ) {
        const auto index = uint32_t(port);

        if(index >= 2)
            return false;

        Callback callback;
        bool canceled = false;

        {
            std::unique_lock guard(lock);

            auto ready = [&] {
                return terminating ||
                    !queues[index].empty();
            };

            if(timeoutMs == UINT32_MAX) {
                changed.wait(guard,ready);
            } else {
                if(!changed.wait_for(
                    guard,
                    std::chrono::milliseconds(timeoutMs),
                    ready))
                    return false;
            }

            if(queues[index].empty())
                return false;

            callback =
                std::move(queues[index].front());

            queues[index].pop_front();

            canceled = terminating;
            ++active;
        }

        try {
            callback(canceled);
        } catch(...) {
            finishCallback();
            throw;
        }

        finishCallback();
        return true;
    }

    void terminate() {
        {
            std::lock_guard guard(lock);
            terminating = true;
        }

        changed.notify_all();
    }

    bool drained() const {
        std::lock_guard guard(lock);

        return queues[0].empty() &&
               queues[1].empty() &&
               active == 0;
    }

    size_t pending(Port port) const {
        const auto index = uint32_t(port);

        if(index >= 2)
            return 0;

        std::lock_guard guard(lock);
        return queues[index].size();
    }

private:
    void finishCallback() {
        {
            std::lock_guard guard(lock);
            --active;
        }

        changed.notify_all();
    }
};

}
