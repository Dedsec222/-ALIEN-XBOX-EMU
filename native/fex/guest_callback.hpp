#pragma once

#include "hle_bridge.hpp"
#include <FEXCore/Core/Context.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace alien {

class GuestCallback {
public:
    bool active = false;

    uint64_t savedRip = 0;
    uint64_t returnValue = 0;
    uint64_t savedCallret = 0;
    uint64_t callbackRsp = 0;

    std::array<uint64_t,16> savedGprs{};
    std::array<__uint128_t,16> savedXmm{};
    std::array<__uint128_t,16> savedYmm{};

    uint32_t savedFlags = 0;
    uint32_t savedMxcsr = 0;

    void begin(
        Frame& frame,
        HLEBridge& bridge,
        FEXCore::Context::Context& ctx,
        FEXCore::Core::InternalThreadState* thread,
        uint64_t function,
        uint64_t context,
        bool canceled,
        uint64_t returnTrap,
        const std::array<uint64_t,4>* arguments=nullptr
    ) {
        if(active)
            throw std::runtime_error(
                "Nested guest callback unsupported");

        if(!bridge.executableAddress ||
           !bridge.executableAddress(function) ||
           !bridge.executableAddress(returnTrap))
            throw std::runtime_error(
                "Invalid callback address");

        auto& s = frame.State;
        const uint64_t rsp = s.gregs[4];

        if(rsp < bridge.stackBase ||
           rsp - bridge.stackBase < 256 ||
           rsp - bridge.stackBase >= bridge.stackSize)
            throw std::runtime_error(
                "Invalid callback stack");

        callbackRsp = ((rsp-128)&~15ULL)-8;

        returnValue = 0;
        savedRip = s.rip;
        savedCallret = s.callret_sp;
        savedMxcsr = s.mxcsr;

        for(unsigned i=0;i<16;++i)
            savedGprs[i] = s.gregs[i];

        savedFlags =
            ctx.ReconstructCompactedEFLAGS(
                thread,false,nullptr,0);

        ctx.ReconstructXMMRegisters(
            thread,
            savedXmm.data(),
            savedYmm.data());

        std::memset(
            reinterpret_cast<void*>(callbackRsp),
            0,40);

        std::memcpy(
            reinterpret_cast<void*>(callbackRsp),
            &returnTrap,8);

        s.gregs[4] = callbackRsp;
        if(arguments){
            s.gregs[1] = (*arguments)[0];
            s.gregs[2] = (*arguments)[1];
            s.gregs[8] = (*arguments)[2];
            s.gregs[9] = (*arguments)[3];
        }else{
            s.gregs[1] = context;
            s.gregs[2] = canceled ? 1 : 0;
        }
        s.rip = function;

        frame.SynchronousFaultData = {};
        active = true;
    }

    void finish(
        Frame& frame,
        FEXCore::Context::Context& ctx,
        FEXCore::Core::InternalThreadState* thread
    ) {
        if(!active ||
           frame.State.gregs[4] != callbackRsp+8)
            throw std::runtime_error(
                "Guest callback stack mismatch");

        auto& s = frame.State;
        returnValue = s.gregs[0];

        for(unsigned i=0;i<16;++i)
            s.gregs[i] = savedGprs[i];

        s.rip = savedRip;
        s.callret_sp = savedCallret;
        s.mxcsr = savedMxcsr;

        ctx.SetFlagsFromCompactedEFLAGS(
            thread,savedFlags);

        ctx.SetXMMRegistersFromState(
            thread,
            savedXmm.data(),
            savedYmm.data());

        frame.SynchronousFaultData = {};
        active = false;
    }
};

}
