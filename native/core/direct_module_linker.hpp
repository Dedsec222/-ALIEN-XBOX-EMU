#pragma once

#include "direct_pe_loader.hpp"
#include "direct_exports.hpp"
#include <functional>
#include <memory>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <optional>
#include <cstdio>

namespace alien {

class DirectModuleLinker {
public:
    using Provider = std::function<
        std::vector<std::byte>(const std::string&)>;

    using HostResolver = std::function<
        uint64_t(const std::string&,
                 const std::string&)>;

    struct Module {
        std::unique_ptr<DirectPeLoader> loader;
        DirectExports exports;
        std::vector<PeImport> imports;
        std::vector<PeSection> sections;
        bool linked = false;
    };

    std::map<std::string,Module> modules;
    std::set<std::string> unresolved;

    DirectModuleLinker(
        Provider provider,
        HostResolver host = {})
        : provider_(std::move(provider)),
          host_(std::move(host)) {}

    bool link(const std::string& name) {
        if (!modules.empty())
            return false;

        unresolved.clear();

        try {
            if (!load(normalize(name))) {
                modules.clear();
                next_=0x5000000000ull;
                return false;
            }

            if (!unresolved.empty()) {
                modules.clear();
                next_=0x5000000000ull;
                return false;
            }

            return true;

        } catch (...) {
            modules.clear();
                next_=0x5000000000ull;
            throw;
        }
    }

    bool containsAddress(uint64_t address) const {
        for(const auto& [name,module]:modules){
            if(!module.loader)
                continue;

            const auto base=module.loader->base();

            if(address>=base &&
               address-base<module.loader->size())
                return true;
        }

        return false;
    }

    uint64_t resolve(
        const std::string& module,
        const std::string& symbol) {

        std::set<std::pair<
            std::string,std::string>> seen;

        return resolveInternal(
            normalize(module),symbol,seen);
    }

private:
    Provider provider_;
    HostResolver host_;

    uint64_t next_ = 0x5000000000ull;

    static std::string normalize(std::string s) {
        for(auto& c:s)
            if(c>='A' && c<='Z')
                c+=32;

        if(s.find('.')==std::string::npos)
            s+=".dll";

        return s;
    }

    bool load(const std::string& name) {
        if(modules.contains(name))
            return true;

        if(modules.size()>=128 ||
           name.empty() ||
           name.find_first_of("/\\:")!=
               std::string::npos ||
           name.find("..")!=std::string::npos)
            return false;

        auto bytes=provider_(name);

        if(bytes.empty())
            return false;

        auto pe=Pe64Image::parse(bytes);

        if(!pe.isDll())
            return false;

        Module module;

        module.exports=DirectExports::parse(pe);
        module.imports=pe.imports;
        module.sections=pe.sections;
        module.loader=
            std::make_unique<DirectPeLoader>();

        const uint64_t base=next_;

        const uint64_t length=
            (uint64_t(pe.image_size)+65535)
            & ~65535ull;

        if(length>UINT64_MAX-next_)
            return false;

        module.loader->load(
            std::move(pe),base);

        next_+=length;

        // Publish mapped image before resolving
        // dependencies, allowing circular imports.
        auto [it,inserted]=modules.emplace(
            name,std::move(module));

        auto& current=it->second;

        printf("[MODULE MAP] %s base=0x%llx\n",
            name.c_str(),
            static_cast<unsigned long long>(base));

        bool complete=true;

        for(const auto& imp:current.imports) {
            const std::string symbol=
                imp.by_ordinal
                ? "#"+std::to_string(imp.ordinal)
                : imp.symbol;

            const auto address=
                resolve(imp.module,symbol);

            if(!address) {
                unresolved.insert(
                    imp.module+"!"+symbol);
                complete=false;
                continue;
            }

            if(!current.loader->patchImport(
                imp.iat_rva,address))
                throw std::runtime_error(
                    "Direct IAT patch failed");
        }

        current.linked=complete;

        return true;
    }

    uint64_t resolveInternal(
        const std::string& module,
        const std::string& symbol,
        std::set<std::pair<
            std::string,std::string>>& seen) {

        if(seen.size()>=64 ||
           !seen.emplace(module,symbol).second)
            return 0;

        if(host_)
            if(auto address=host_(module,symbol))
                return address;

        if(!load(module))
            return 0;

        auto& m=modules.at(module);

        if(auto i=m.exports.addresses.find(symbol);
           i!=m.exports.addresses.end())
            return m.loader->base()+i->second;

        if(auto i=m.exports.forwarders.find(symbol);
           i!=m.exports.forwarders.end()) {

            const auto pos=i->second.rfind('.');

            if(pos==std::string::npos)
                return 0;

            return resolveInternal(
                normalize(i->second.substr(0,pos)),
                i->second.substr(pos+1),
                seen);
        }

        return 0;
    }
};

}
