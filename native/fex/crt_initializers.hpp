#pragma once

#include "hle_bridge.hpp"
#include "../core/direct_pe_loader.hpp"
#include <vector>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <cstdio>

namespace alien {

class CrtInitializers {
public:
    bool active=false;
    bool checked=false;

    uint64_t callerRsp=0;
    uint64_t callerRip=0;
    uint64_t callbackRsp=0;

    size_t next=0;
    size_t completed=0;

    std::vector<uint64_t> functions;
    std::array<uint64_t,16> savedGprs{};

    uint32_t savedFlags=0;
    uint32_t savedMxcsr=0;

    std::array<__uint128_t,16> savedXmm{};
    std::array<__uint128_t,16> savedYmm{};

    bool prepare(
        Frame& frame,
        DirectPeLoader& loader,
        HLEBridge& bridge,
        bool checkResult)
    {
        if(active)
            throw std::runtime_error(
                "Nested CRT initializer table unsupported");

        auto& s=frame.State;

        const uint64_t begin=s.gregs[1];
        const uint64_t end=s.gregs[2];

        if(end<begin ||
           (begin&7) ||
           (end&7) ||
           end-begin>65536*8ULL)
            throw std::runtime_error(
                "Invalid CRT initializer range");

        callerRsp=s.gregs[4];

        if(bridge.stackSize<8 ||
           callerRsp<bridge.stackBase ||
           callerRsp-bridge.stackBase>
               bridge.stackSize-8)
            throw std::runtime_error(
                "Invalid CRT caller stack");

        memcpy(&callerRip,
            reinterpret_cast<void*>(callerRsp),8);

        if(!bridge.executableAddress(callerRip))
            throw std::runtime_error(
                "Invalid CRT return address");

        functions.clear();

        for(uint64_t address=begin;
            address<end;address+=8){

            uint64_t fn=0;

            if(!loader.read(address,&fn,8))
                throw std::runtime_error(
                    "CRT initializer table read failed");

            if(!fn)
                continue;

            if(!loader.allowed(
                    fn,1,4))
                throw std::runtime_error(
                    "CRT initializer is not executable");

            functions.push_back(fn);
        }

        for(unsigned i=0;i<16;++i)
            savedGprs[i]=s.gregs[i];

        savedMxcsr=s.mxcsr;

        checked=checkResult;
        completed=0;
        next=0;
        active=true;

        printf("[CRT] %s: %zu callbacks\n",
            checked?"_initterm_e":"_initterm",
            functions.size());

        return true;
    }

    bool schedule(
        Frame& frame,
        HLEBridge& bridge,
        uint64_t returnTrap)
    {
        if(next>=functions.size())
            return false;

        if(callerRsp-bridge.stackBase<256)
            throw std::runtime_error(
                "Insufficient CRT callback stack");

        callbackRsp=
            ((callerRsp-128)&~15ULL)-8;

        memset(reinterpret_cast<void*>(callbackRsp),
            0,40);

        memcpy(reinterpret_cast<void*>(callbackRsp),
            &returnTrap,8);

        auto& s=frame.State;

        s.gregs[4]=callbackRsp;
        s.rip=functions[next++];

        frame.SynchronousFaultData={};

        printf("[CRT] Executing %zu/%zu: 0x%llx\n",
            next,functions.size(),
            (unsigned long long)s.rip);

        return true;
    }

    void finish(
        Frame& frame,
        uint32_t result)
    {
        auto& s=frame.State;

        for(unsigned i=0;i<16;++i)
            s.gregs[i]=savedGprs[i];

        if(checked)
            s.gregs[0]=result;

        s.gregs[4]=callerRsp+8;
        s.rip=callerRip;

        frame.SynchronousFaultData={};

        active=false;

        printf("[CRT] Finished: %zu/%zu "
               "result=0x%x\n",
            completed,functions.size(),result);
    }
};

}
