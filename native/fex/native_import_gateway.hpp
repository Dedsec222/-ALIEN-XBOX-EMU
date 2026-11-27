#pragma once

#include "scarlett_dispatch.hpp"
#include "hle_bridge.hpp"
#include "unsupported_import.hpp"
#include "../core/direct_pe_loader.hpp"

#include <sys/mman.h>
#include <unistd.h>
#include <vector>
#include <optional>
#include <stdexcept>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <functional>
#include <string>
#include <utility>

namespace alien {

class NativeImportGateway {
public:
    struct Binding {
        PeImport import;
        uint64_t thunk;
        uint64_t scarlettAddress;
    };

    std::vector<Binding> bindings;

    using NativeHandler=HLEBridge::Handler;

    void bindGuestAddressQuery(
        std::function<bool(uint64_t)> query
    ){
        guestAddressQuery_=std::move(query);
    }

    bool registerService(
        const std::string& module,
        const std::string& symbol,
        NativeHandler handler
    ){
        if(module.empty() ||
           symbol.empty() ||
           !handler)
            return false;

        return services_.emplace(
            serviceKey(module,symbol),
            std::move(handler)
        ).second;
    }

    bool hasService(
        const std::string& module,
        const std::string& symbol
    ) const {
        return services_.contains(
            serviceKey(module,symbol));
    }

    NativeImportGateway()=default;

    NativeImportGateway(
        const NativeImportGateway&)=delete;

    NativeImportGateway& operator=(
        const NativeImportGateway&)=delete;

    ~NativeImportGateway(){
        if(mapping_)
            munmap(mapping_,size_);
    }

    bool initialize(size_t count){

        if(mapping_ || !count || count>65536)
            return false;

        const long page=sysconf(_SC_PAGESIZE);

        if(page<=0)
            return false;

        
        constexpr size_t dynamicReserve=4096;

        if(count>65536-dynamicReserve)
            return false;

        const size_t bytes=
            (count+dynamicReserve)*16;


        size_=(bytes+page-1)/page*page;

        void* p=mmap(nullptr,size_,
            PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANONYMOUS,-1,0);

        if(p==MAP_FAILED)
            return false;

        mapping_=static_cast<uint8_t*>(p);

        // Every byte traps, including accidental
        // execution between registered thunks.
        memset(mapping_,0xCC,size_);

        
        capacity_=count;
        dynamicNext_=count;
        dynamicCapacity_=count+dynamicReserve;

        bindings.reserve(count);

        return true;
    }

    uint64_t base() const {
        return reinterpret_cast<uint64_t>(mapping_);
    }

    size_t size() const {
        return size_;
    }

    std::optional<uint64_t> bind(
        const PeImport& imp,
        ScarlettDispatch& runtime){

        if(!mapping_ || sealed_ ||
           bindings.size()>=capacity_)
            return std::nullopt;

        const uint64_t address=
            imp.by_ordinal ? 0 :
            runtime.bind(imp.module,imp.symbol);

        const uint64_t thunk=
            base()+bindings.size()*16;

        bindings.push_back({
            imp,thunk,address
        });

        return thunk;
    }

    bool seal(){

        if(!mapping_ || sealed_)
            return false;

        if(mprotect(mapping_,size_,PROT_READ)!=0)
            return false;

        sealed_=true;
        return true;
    }

    size_t registeredCount() const {

        size_t count=0;

        for(const auto& b:bindings)
            if(b.scarlettAddress)
                ++count;

        return count;
    }

    size_t unsupportedCount() const {
        return bindings.size()-registeredCount();
    }



    uint64_t bindNativeExport(
        const std::string& name,
        HLEBridge& bridge,
        HLEBridge::Handler handler) {

        if(!sealed_ || !handler || name.empty())
            throw std::runtime_error(
                "Invalid native export registration");

        if(dynamicNext_ >= dynamicCapacity_)
            throw std::runtime_error(
                "Native export capacity exhausted");

        const uint64_t thunk =
            base()+dynamicNext_*16;

        if(!bridge.bind(thunk,name,std::move(handler)))
            throw std::runtime_error(
                "Native export registration failed: "+name);

        ++dynamicNext_;

        std::fprintf(stderr,
            "[NATIVE EXPORT] %s -> 0x%llx\n",
            name.c_str(),
            (unsigned long long)thunk);

        return thunk;
    }

    bool ownsNativeExport(
        uint64_t address,
        const HLEBridge& bridge) const {

        if(!sealed_ || address < base())
            return false;

        const uint64_t offset = address-base();

        return offset%16 == 0 &&
               offset/16 < dynamicNext_ &&
               bridge.registry.contains(address);
    }


    uint64_t resolveService(
        const std::string& module,
        const std::string& symbol,
        HLEBridge& bridge
    ){
        const auto key=serviceKey(module,symbol);

        auto service=services_.find(key);

        if(service==services_.end())
            return 0;

        if(auto it=serviceThunks_.find(key);
           it!=serviceThunks_.end())
            return it->second;

        const auto thunk=bindNativeExport(
            key,bridge,service->second);

        serviceThunks_.emplace(key,thunk);

        return thunk;
    }

    uint64_t resolveModuleImport(
        const std::string& module,
        const std::string& symbol,
        HLEBridge& bridge,
        ScarlettDispatch& runtime
    ){
        if(auto thunk=resolveService(
            module,symbol,bridge))
            return thunk;

        if(symbol.empty() || symbol[0]=='#')
            return 0;

        const auto legacy=runtime.bind(
            module,symbol);

        if(!legacy)
            return 0;

        return resolveDynamic(
            legacy,bridge,runtime);
    }

    uint64_t resolveDynamic(
        uint64_t target,
        HLEBridge& bridge,
        ScarlettDispatch& runtime){


        if(ownsNativeExport(target,bridge))
            return target;

        if(target && guestAddressQuery_ &&
           guestAddressQuery_(target))
            return target;

        if(!target)
            return 0;

        if(!sealed_)
            throw std::runtime_error(
                "Dynamic gateway not sealed");

        auto existing=dynamicBindings_.find(target);

        if(existing!=dynamicBindings_.end())
            return existing->second;

        // Reuse an existing static import thunk.
        for(const auto& b:bindings){
            if(b.scarlettAddress==target){
                dynamicBindings_.emplace(
                    target,b.thunk);
                return b.thunk;
            }
        }

        if(dynamicNext_>=dynamicCapacity_)
            throw std::runtime_error(
                "Dynamic thunk capacity exhausted");

        const uint64_t thunk=
            base()+dynamicNext_*16;

        const std::string name=
            "dynamic-export@"+
            std::to_string(target);

        if(!bridge.bind(
            thunk,name,
            [&runtime,target](Frame& frame)
                ->uint64_t {
                return runtime.invoke(target,frame);
            }))
            throw std::runtime_error(
                "Dynamic thunk registration failed");

        ++dynamicNext_;

        dynamicBindings_.emplace(target,thunk);

        fprintf(stderr,
            "[DYNAMIC IMPORT] "
            "legacy=0x%llx native=0x%llx\n",
            (unsigned long long)target,
            (unsigned long long)thunk);

        return thunk;
    }

    bool install(
        HLEBridge& bridge,
        ScarlettDispatch& runtime){

        if(!sealed_)
            return false;

        for(const auto& b:bindings){

            const std::string name=
                b.import.module+"!"+
                (b.import.by_ordinal ?
                 "#"+std::to_string(b.import.ordinal):
                 b.import.symbol);

            const uint64_t target=b.scarlettAddress;

            if(!bridge.bind(
                b.thunk,name,
                [this,&bridge,&runtime,target,name,
             key=serviceKey(b.import.module,
                 b.import.by_ordinal ?
                 "#"+std::to_string(b.import.ordinal):
                 b.import.symbol)](Frame& frame)
                    ->uint64_t {

                    if(auto service=services_.find(key);
                       service!=services_.end()){
                        return service->second(frame);
                    }

                    if(!target){

                        fprintf(stderr,
                            "UNSUPPORTED IMPORT: %s\n"
                            "Guest trap RIP: 0x%llx\n",
                            name.c_str(),
                            (unsigned long long)
                            frame.State.rip);

                        throw UnsupportedImportExit(
        name, frame,
        bridge.stackBase,
        bridge.stackSize);
                    }


                    const uint64_t result=
                        runtime.invoke(target,frame);

                    if(name.ends_with("!GetProcAddress"))
                        return resolveDynamic(
                            result,bridge,runtime);

                    return result;

                }))
                return false;
        }

        return true;
    }

private:
    std::unordered_map<std::string,NativeHandler>
        services_;

    static std::string serviceKey(
        std::string module,
        const std::string& symbol
    ){
        for(auto& c:module)
            if(c>='A' && c<='Z')
                c=char(c-'A'+'a');

        return module+"!"+symbol;
    }

    std::unordered_map<std::string,uint64_t>
        serviceThunks_;

    std::function<bool(uint64_t)>
        guestAddressQuery_;

    uint8_t* mapping_=nullptr;
    size_t size_=0;
    size_t capacity_=0;
    bool sealed_=false;
    size_t dynamicNext_=0;
    size_t dynamicCapacity_=0;

    std::unordered_map<uint64_t,uint64_t>
        dynamicBindings_;

};

} // namespace alien
