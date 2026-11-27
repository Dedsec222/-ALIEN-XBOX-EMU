#pragma once

#include "hle_bridge.hpp"
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace alien {

class WindowsAbi {
    Frame& frame;
    const HLEBridge& bridge;

public:
    WindowsAbi(Frame& f,const HLEBridge& b)
        :frame(f),bridge(b){}

    uint64_t argument(unsigned index) const {
        const auto& s=frame.State;

        switch(index){
            case 0:return s.gregs[1];
            case 1:return s.gregs[2];
            case 2:return s.gregs[8];
            case 3:return s.gregs[9];
        }

        const uint64_t rsp=s.gregs[4];
        const uint64_t offset=
            0x28+uint64_t(index-4)*8;

        if(rsp>UINT64_MAX-offset)
            throw std::runtime_error(
                "Windows ABI stack overflow");

        const uint64_t address=rsp+offset;

        if(bridge.stackSize<8 ||
           address<bridge.stackBase ||
           address-bridge.stackBase>
               bridge.stackSize-8)
            throw std::runtime_error(
                "Windows ABI argument outside stack");

        uint64_t result=0;

        std::memcpy(
            &result,
            reinterpret_cast<const void*>(address),
            sizeof(result));

        return result;
    }

    uint64_t self() const {
        return argument(0);
    }
};

}
