#pragma once

#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace alien {

class CallRetBridge {
public:
    uint64_t bottom;
    uint64_t top;

    void validate(uint64_t sp) const {
        if(sp<bottom || sp>top ||
           ((sp-bottom)&15))
            throw std::runtime_error(
                "Invalid CALLRET stack pointer");
    }

    void pushSentinel(uint64_t& sp) const {
        validate(sp);

        if(sp-bottom<16)
            throw std::runtime_error(
                "CALLRET stack overflow");

        sp-=16;

        std::memset(
            reinterpret_cast<void*>(sp),0,16);
    }

    void consumeHleReturn(uint64_t& sp) const {
        validate(sp);

        if(top-sp<16)
            throw std::runtime_error(
                "CALLRET stack underflow at HLE return");

        sp+=16;
    }
};

}
