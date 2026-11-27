#pragma once

#include <cstdint>
#include <array>
#include <atomic>
#include <limits>

namespace alien {

using InterfaceId = std::array<uint8_t,16>;

struct GuestComObject {
    uint64_t vtable;
    uint64_t objectId;
};

static_assert(sizeof(GuestComObject)==16);

struct ComObjectState {
    InterfaceId iid{};
    uint64_t guestAddress=0;
    uint64_t vtableAddress=0;

    std::atomic<uint32_t> references{1};

    uint32_t addRef() noexcept {
        uint32_t n=references.load();

        while(n && n!=UINT32_MAX) {
            if(references.compare_exchange_weak(n,n+1))
                return n+1;
        }

        return n;
    }

    uint32_t release() noexcept {
        uint32_t n=references.load();

        while(n) {
            if(references.compare_exchange_weak(n,n-1))
                return n-1;
        }

        return 0;
    }
};

inline constexpr InterfaceId RuntimeInterfaceA{
    0xcb,0x7d,0x3b,0x07,0xcf,0x1f,0x30,0x40,
    0x94,0xbe,0xe3,0xc9,0xeb,0x62,0x34,0x28
};

inline constexpr InterfaceId RuntimeInterfaceB{
    0x87,0xfe,0x36,0x88,0xb9,0xed,0xe3,0x4f,
    0x8d,0xad,0x05,0xf0,0xd2,0xcd,0x5b,0x40
};

inline constexpr InterfaceId RuntimeInterfaceC{
    0x77,0xd1,0xac,0x01,0xf9,0x91,0x63,0x47,
    0xa3,0x8e,0xcc,0xbb,0x55,0xce,0x32,0xe0
};

}
