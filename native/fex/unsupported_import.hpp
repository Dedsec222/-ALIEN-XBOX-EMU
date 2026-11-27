#pragma once

#include <FEXCore/Core/CoreState.h>
#include <stdexcept>
#include <string>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace alien {

class UnsupportedImportExit final
    : public std::runtime_error {
public:
    std::string symbol;
    uint64_t callerRip;
    uint64_t trapRip;

    UnsupportedImportExit(
        const std::string& name,
        const FEXCore::Core::CpuStateFrame& frame,
        uint64_t stackBase,
        uint64_t stackSize)
        : std::runtime_error(
              "Unsupported import: " + name),
          symbol(name),
          callerRip(0),
          trapRip(frame.State.rip) {

        const auto& s = frame.State;
        const uint64_t rsp = s.gregs[4];

        if(stackSize >= 8 &&
           rsp >= stackBase &&
           rsp-stackBase <= stackSize-8) {
            std::memcpy(
                &callerRip,
                reinterpret_cast<const void*>(rsp),
                8);
        }

        std::fprintf(stderr,
            "\n=== ALIEN IMPORT BLOCKER ===\n"
            "Export: %s\n"
            "Return RIP: 0x%llx\n"
            "Trap RIP: 0x%llx\n"
            "RCX: 0x%llx\n"
            "RDX: 0x%llx\n"
            "R8:  0x%llx\n"
            "R9:  0x%llx\n"
            "RSP: 0x%llx\n"
            "============================\n",
            symbol.c_str(),
            (unsigned long long)callerRip,
            (unsigned long long)trapRip,
            (unsigned long long)s.gregs[1],
            (unsigned long long)s.gregs[2],
            (unsigned long long)s.gregs[8],
            (unsigned long long)s.gregs[9],
            (unsigned long long)rsp);

        std::fflush(stderr);
    }
};

}
