#pragma once

#include "com_memory.hpp"
#include "native_import_gateway.hpp"
#include "windows_abi.hpp"

#include <memory>
#include <unordered_map>
#include <vector>
#include <string>

namespace alien {

class ComBridge {
    struct Object {
        ComMemory memory;
        ComObjectState state;
    };

    std::unordered_map<
        uint64_t,std::unique_ptr<Object>
    > objects;

    uint64_t nextId=1;

public:
    uint64_t create(
        const InterfaceId& iid,
        const std::string& name,
        unsigned slots,
        NativeImportGateway& gateway,
        HLEBridge& bridge
    ) {
        if(slots<3 || slots>128)
            throw std::runtime_error(
                "Invalid COM slot count");

        auto object=std::make_unique<Object>();
        object->state.iid=iid;

        std::vector<uint64_t> methods;
        methods.reserve(slots);

        for(unsigned slot=0;slot<slots;++slot) {
            const std::string method=
                name+"::Slot"+std::to_string(slot);

            methods.push_back(
                gateway.bindNativeExport(
                    method,bridge,
                    [this,slot,method,&bridge]
                    (Frame& frame)->uint64_t {
                        WindowsAbi abi(frame,bridge);

                        auto it=objects.find(abi.self());

                        if(it==objects.end())
                            throw std::runtime_error(
                                "Invalid COM object");

                        auto& state=it->second->state;

                        if(slot==1)
                            return state.addRef();

                        if(slot==2) {
                            const uint32_t refs=
                                state.release();

                            if(!refs)
                                objects.erase(it);

                            return refs;
                        }

                        throw UnsupportedImportExit(
                            method,frame,
                            bridge.stackBase,
                            bridge.stackSize);
                    }
                )
            );
        }

        if(!object->memory.initialize(
            nextId++,methods))
            throw std::runtime_error(
                "COM memory initialization failed");

        const uint64_t address=
            object->memory.address();

        object->state.guestAddress=address;
        object->state.vtableAddress=
            object->memory.vtable();

        objects.emplace(address,std::move(object));

        std::fprintf(stderr,
            "[COM CREATE] %s object=0x%llx slots=%u\n",
            name.c_str(),
            (unsigned long long)address,
            slots);

        return address;
    }

    size_t liveObjects() const noexcept {
        return objects.size();
    }
};

}
