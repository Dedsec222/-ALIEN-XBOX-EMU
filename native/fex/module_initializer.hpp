#pragma once

#include "module_init_order.hpp"
#include "static_tls.hpp"
#include <array>
#include <cstdint>
#include <vector>
#include <string>
#include <stdexcept>

namespace alien {

class ModuleInitializer {
public:
    enum class State {
        Idle,
        Prepared,
        Running,
        Complete,
        Failed
    };

    struct Step {
        std::string module;
        uint64_t function;
        uint64_t base;
        bool checkResult;

        std::array<uint64_t,4> arguments() const {
            return {base,1,0,0};
        }
    };

private:
    State state_=State::Idle;
    std::vector<Step> steps_;
    size_t next_=0;

public:
    State state() const {
        return state_;
    }

    size_t completed() const {
        return next_;
    }

    size_t total() const {
        return steps_.size();
    }

    bool prepare(const DirectModuleLinker& linker){
        if(state_!=State::Idle)
            return false;

        std::vector<Step> plan;

        for(const auto& name:
            moduleInitializationOrder(linker)){

            const auto& module=
                linker.modules.at(name);

            const auto& image=*module.loader;

            if(image.tls()){
                for(uint64_t callback:
                    image.tls()->callbacks){

                    if(!image.allowed(callback,1,4))
                        return false;

                    plan.push_back({
                        name,callback,
                        image.base(),false
                    });
                }
            }

            if(image.entry()){
                if(!image.allowed(image.entry(),1,4))
                    return false;

                plan.push_back({
                    name,image.entry(),
                    image.base(),true
                });
            }
        }

        steps_=std::move(plan);

        state_=steps_.empty()
            ? State::Complete
            : State::Prepared;

        return true;
    }

    const Step* beginNext(){
        if(state_!=State::Prepared ||
           next_>=steps_.size())
            return nullptr;

        state_=State::Running;

        return &steps_[next_];
    }

    bool finish(uint64_t result){
        if(state_!=State::Running)
            return false;

        const auto& step=steps_[next_];

        // DllMain returns a 32-bit BOOL.
        if(step.checkResult &&
           static_cast<uint32_t>(result)==0){

            state_=State::Failed;
            return false;
        }

        ++next_;

        state_=next_==steps_.size()
            ? State::Complete
            : State::Prepared;

        return true;
    }

    void fail(){
        state_=State::Failed;
    }
};

}
