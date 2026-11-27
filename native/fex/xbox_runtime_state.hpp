#pragma once

#include <cstdint>
#include <cstdio>
#include <functional>
#include <vector>
#include <string>
#include <utility>

namespace alien {

class XboxRuntimeState {
public:
    enum class State {
        Uninitialized,
        Initializing,
        Initialized,
        Failed
    };

    static constexpr uint32_t S_OK = 0;
    static constexpr uint32_t E_INVALIDARG = 0x80070057;
    static constexpr uint32_t E_NOTIMPL = 0x80004001;
    static constexpr uint32_t E_FAIL = 0x80004005;
    static constexpr uint32_t E_UNEXPECTED = 0x8000FFFF;

    struct Service {
        std::string name;
        std::function<uint32_t()> start;
        std::function<void()> stop;
        bool started = false;
    };

    State state = State::Uninitialized;

    uint64_t versionA = 0;
    uint64_t versionB = 0;
    uint64_t flags = 0;
    uint64_t context = 0;

private:
    std::vector<Service> services;

    void rollback() noexcept {
        for(auto it = services.rbegin();
            it != services.rend(); ++it) {

            if(!it->started)
                continue;

            try {
                it->stop();
            } catch(...) {
                fprintf(stderr,
                    "[XRT] Shutdown failure: %s\n",
                    it->name.c_str());
            }

            it->started = false;
        }
    }

public:
    bool registerService(
        std::string name,
        std::function<uint32_t()> start,
        std::function<void()> stop
    ) {
        if(state != State::Uninitialized ||
           name.empty() || !start || !stop)
            return false;

        for(const auto& service : services)
            if(service.name == name)
                return false;

        services.push_back({
            std::move(name),
            std::move(start),
            std::move(stop),
            false
        });

        return true;
    }

    uint32_t initialize(
        uint64_t a,
        uint64_t b,
        uint64_t f,
        uint64_t c
    ) {
        fprintf(stderr,
            "[XRT INIT] A=%llx B=%llx "
            "flags=%llx context=%llx\n",
            (unsigned long long)a,
            (unsigned long long)b,
            (unsigned long long)f,
            (unsigned long long)c);

        if(!a || !b)
            return E_INVALIDARG;

        if(state == State::Initializing)
            return E_UNEXPECTED;

        if(state == State::Initialized) {
            return versionA == a &&
                   versionB == b &&
                   flags == f &&
                   context == c
                   ? S_OK : E_NOTIMPL;
        }

        versionA = a;
        versionB = b;
        flags = f;
        context = c;

        state = State::Initializing;

        if(services.empty()) {
            state = State::Failed;
            return E_NOTIMPL;
        }

        for(auto& service : services) {
            uint32_t result = E_FAIL;

            try {
                result = service.start();
            } catch(...) {
                result = E_FAIL;
            }

            if(result & 0x80000000u) {
                fprintf(stderr,
                    "[XRT] Service failed: %s "
                    "HRESULT=0x%08x\n",
                    service.name.c_str(),result);

                rollback();
                state = State::Failed;
                return result;
            }

            service.started = true;

            fprintf(stderr,
                "[XRT] Service initialized: %s\n",
                service.name.c_str());
        }

        state = State::Initialized;
        return S_OK;
    }

    void uninitialize() noexcept {
        rollback();

        versionA = 0;
        versionB = 0;
        flags = 0;
        context = 0;

        state = State::Uninitialized;
    }

    ~XboxRuntimeState() {
        uninitialize();
    }
};

}
