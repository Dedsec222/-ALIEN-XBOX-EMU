#pragma once

#include "module_initializer.hpp"
#include "guest_callback.hpp"
#include "callret_bridge.hpp"
#include <cstdio>

namespace alien {

class ModuleExecutor {
    ModuleInitializer initializer;
    GuestCallback callback;

public:
    bool active() const {
        return callback.active;
    }

    bool complete() const {
        return initializer.state() ==
            ModuleInitializer::State::Complete;
    }

    bool failed() const {
        return initializer.state() ==
            ModuleInitializer::State::Failed;
    }

    bool prepare(const DirectModuleLinker& linker){
        return initializer.prepare(linker);
    }

    bool advance(
        Frame& frame,
        HLEBridge& bridge,
        FEXCore::Context::Context& ctx,
        FEXCore::Core::InternalThreadState* thread,
        const CallRetBridge& callret,
        uint64_t returnTrap
    ){
        if(active() || failed() || complete())
            return false;

        const auto* step=initializer.beginNext();

        if(!step)
            return false;

        callret.validate(frame.State.callret_sp);

        if(frame.State.callret_sp-callret.bottom<16){
            initializer.fail();
            return false;
        }

        const auto arguments=step->arguments();

        fprintf(stderr,
            "[DLL INIT ENTER] %s %s address=0x%llx\n",
            step->module.c_str(),
            step->checkResult?"DllMain":"TLS",
            (unsigned long long)step->function);

        try {
            callback.begin(
                frame,bridge,ctx,thread,
                step->function,0,false,
                returnTrap,&arguments);

            callret.pushSentinel(
                frame.State.callret_sp);

        } catch(...) {
            initializer.fail();
            throw;
        }

        return true;
    }

    bool finish(
        Frame& frame,
        FEXCore::Context::Context& ctx,
        FEXCore::Core::InternalThreadState* thread
    ){
        if(!callback.active)
            return false;

        callback.finish(frame,ctx,thread);

        const auto result=callback.returnValue;

        if(!initializer.finish(result)){
            fprintf(stderr,
                "[DLL INIT FAILED] result=0x%llx\n",
                (unsigned long long)result);

            return false;
        }

        fprintf(stderr,
            "[DLL INIT RETURN] result=0x%llx "
            "completed=%zu/%zu\n",
            (unsigned long long)result,
            initializer.completed(),
            initializer.total());

        return true;
    }
};

}
