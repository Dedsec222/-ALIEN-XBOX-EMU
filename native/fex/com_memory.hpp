#pragma once

#include "com_object.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <span>
#include <cstring>
#include <stdexcept>

namespace alien {

class ComMemory {
    void* mapping = MAP_FAILED;
    size_t pageSize = 0;

public:
    ComMemory() = default;

    ComMemory(const ComMemory&) = delete;
    ComMemory& operator=(const ComMemory&) = delete;

    ~ComMemory() {
        if(mapping != MAP_FAILED)
            munmap(mapping, pageSize * 2);
    }

    bool initialize(
        uint64_t objectId,
        std::span<const uint64_t> methods
    ) {
        if(mapping != MAP_FAILED ||
           methods.empty() || !objectId)
            return false;

        const long page = sysconf(_SC_PAGESIZE);

        if(page <= 0)
            return false;

        pageSize = static_cast<size_t>(page);

        if(methods.size_bytes() > pageSize)
            return false;

        for(uint64_t method : methods)
            if(!method)
                return false;

        mapping = mmap(
            nullptr, pageSize * 2,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1, 0
        );

        if(mapping == MAP_FAILED)
            return false;

        auto* table =
            static_cast<uint8_t*>(mapping) + pageSize;

        std::memcpy(
            table,
            methods.data(),
            methods.size_bytes()
        );

        GuestComObject object{
            reinterpret_cast<uint64_t>(table),
            objectId
        };

        std::memcpy(mapping, &object, sizeof(object));

        if(mprotect(table, pageSize, PROT_READ) != 0) {
            munmap(mapping, pageSize * 2);
            mapping = MAP_FAILED;
            return false;
        }

        return true;
    }

    uint64_t address() const noexcept {
        return mapping == MAP_FAILED ? 0 :
            reinterpret_cast<uint64_t>(mapping);
    }

    uint64_t vtable() const noexcept {
        return address() ? address() + pageSize : 0;
    }
};

}
