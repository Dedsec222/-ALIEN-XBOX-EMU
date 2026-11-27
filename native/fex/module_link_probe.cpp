#include "../core/direct_module_linker.hpp"
#include "scarlett_dispatch.hpp"
#include <filesystem>
#include <fstream>
#include <cstdio>

namespace fs = std::filesystem;

int main(int argc,char** argv) {
    if(argc!=2) return 1;

    try {
        alien::ScarlettDispatch runtime;

        if(!runtime.initialize())
            return 2;

        std::map<std::string,fs::path> files;

        for(const auto& e:fs::directory_iterator(
                fs::path(argv[1]).parent_path())) {
            if(!e.is_regular_file()) continue;

            auto name=e.path().filename().string();

            for(auto& c:name)
                if(c>='A' && c<='Z') c+=32;

            if(name.ends_with(".dll"))
                files.emplace(name,e.path());
        }

        alien::DirectModuleLinker linker(
            [&](const std::string& name)
                -> std::vector<std::byte> {

                auto it=files.find(name);
                if(it==files.end()) return {};

                std::ifstream f(it->second,
                    std::ios::binary|std::ios::ate);

                if(!f) return {};

                auto size=f.tellg();

                if(size<=0 || size>536870912)
                    return {};

                std::vector<std::byte> bytes(
                    static_cast<size_t>(size));

                f.seekg(0);

                if(!f.read(
                    reinterpret_cast<char*>(bytes.data()),
                    bytes.size()))
                    return {};

                return bytes;
            },
            [&](const std::string& dll,
                const std::string& symbol)->uint64_t {
                return runtime.imports.registerImport(
                    dll,symbol);
            });

        bool ok=linker.link("libhttpclient.gdk.dll");

        printf("\n=== MODULE LINK REPORT ===\n");
        printf("Result: %s\n",ok?"LINKED":"FAILED");
        printf("Available DLLs: %zu\n",files.size());
        printf("Retained modules: %zu\n",
            linker.modules.size());
        printf("Unresolved symbols: %zu\n",
            linker.unresolved.size());

        for(const auto& s:linker.unresolved)
            printf("[UNRESOLVED] %s\n",s.c_str());

        return ok?0:3;

    } catch(const std::exception& e) {
        fprintf(stderr,"[ERROR] %s\n",e.what());
        return 4;
    }
}
