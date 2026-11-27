#pragma once

#include "com_object.hpp"
#include <map>
#include <string>
#include <optional>

namespace alien {

class ComRegistry {
public:
    struct Entry {
        std::string name;
        unsigned observedSlots;
    };

    ComRegistry() {
        entries.emplace(RuntimeInterfaceA,
            Entry{"XboxRuntime.A",4});

        entries.emplace(RuntimeInterfaceB,
            Entry{"XboxRuntime.B",4});

        entries.emplace(RuntimeInterfaceC,
            Entry{"XboxRuntime.C",5});
    }

    const Entry* find(
        const InterfaceId& iid
    ) const noexcept {
        auto it=entries.find(iid);
        return it==entries.end()
            ? nullptr : &it->second;
    }

    size_t size() const noexcept {
        return entries.size();
    }

private:
    std::map<InterfaceId,Entry> entries;
};

}
