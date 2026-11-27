#include "com_bridge.hpp"
#include "task_queue_api.hpp"
#include "xbox_task_queue.hpp"
#include "com_registry.hpp"
#pragma once

#include "native_import_gateway.hpp"
#include "windows_abi.hpp"
#include "xbox_runtime_state.hpp"
#include <map>
#include <string>
#include <array>

namespace alien {

class XboxRuntime {
public:
    static constexpr uint64_t ModuleHandle =
        0x760100000000ULL;

    void attachScheduler(CallbackScheduler& scheduler){
        taskQueues.attach(scheduler);
    }

    bool install(
        NativeImportGateway& gateway,
        HLEBridge& bridge,
        ScarlettDispatch& runtime) {

        if(installed)
            return false;

        constexpr std::array<const char*,10> names{
            "QueryApiImpl",
            "InitializeApiImpl",
            "InitializeApiImplEx",
            "InitializeApiImplEx2",
            "XErrorReport",
            "UninitializeApiImpl",
 "XTaskQueueCreate",
 "XTaskQueueSubmitCallback",
 "XTaskQueueDispatch",
 "XTaskQueueCloseHandle"
        };

        std::map<std::string,uint64_t> symbols;

        for(const char* symbol:names){

            const std::string name =
                std::string("xgameruntime.dll!")+
                symbol;

            const uint64_t thunk =
                gateway.bindNativeExport(
                    name,bridge,
                    [this,name,&bridge,&runtime](Frame& frame)
                        ->uint64_t {

                        

if(taskQueues.handles(name))
        return taskQueues.invoke(
            name,frame,bridge,runtime);

    if(name.ends_with("!QueryApiImpl")){
    WindowsAbi abi(frame,bridge);

    InterfaceId first{}, second{};
    std::array<uint8_t,8> output{};

    auto& memory=runtime.memory;
    using F=genesis::GuestMemory64::Fault;

    if(!abi.argument(2))
        return 0x80004003u;

    if(memory.write(abi.argument(2),output)!=F::none)
        return 0x80004003u;

    if(memory.read(abi.argument(0),first)!=F::none ||
       memory.read(abi.argument(1),second)!=F::none)
        return 0x80004003u;

    const auto* entry=registry.find(second);

    std::fprintf(stderr,"[XRT QUERY] IID=");
    for(auto byte:second)
        std::fprintf(stderr,"%02x",unsigned(byte));

    std::fprintf(stderr," interface=%s same=%d\n",
        entry ? entry->name.c_str() : "unknown",
        int(first==second));

    if(!entry || first!=second)
        return 0x80004002u;

    throw UnsupportedImportExit(
        name+"::"+entry->name,
        frame,bridge.stackBase,bridge.stackSize);
}
if(name.ends_with("!InitializeApiImplEx2")){
    WindowsAbi abi(frame,bridge);
    return lifecycle.initialize(
        abi.argument(0),
        abi.argument(1),
        abi.argument(2),
        abi.argument(3));
}
if(name.ends_with("!UninitializeApiImpl")){
    if(!taskQueues.canShutdown() ||
       comObjects.liveObjects()!=0)
        throw std::runtime_error(
            "Xbox runtime has outstanding resources");

    lifecycle.uninitialize();
    return 0;
}
throw UnsupportedImportExit(
                            name,frame,
                            bridge.stackBase,
                            bridge.stackSize);
                    });

            symbols.emplace(symbol,thunk);
        }

        installed =
            runtime.imports.publishEntrylessModule(
                "xgameruntime.dll",
                ModuleHandle,
                symbols);

        if(installed)
            std::fprintf(stderr,
                "[XBOX RUNTIME] Module published "
                "with %zu tracked exports\n",
                symbols.size());

        return installed;
    }

private:
    ComRegistry registry;
    ComBridge comObjects;
    TaskQueueApi taskQueues;
    XboxRuntimeState lifecycle;
    bool installed=false;
};

}
