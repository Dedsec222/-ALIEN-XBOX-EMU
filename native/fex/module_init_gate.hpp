#pragma once

#include "../core/direct_module_linker.hpp"
#include <cstdio>

namespace alien {

inline bool canPublishWithoutInitialization(
    const DirectModuleLinker& linker
){
    for(const auto& [name,module]:linker.modules){
        if(!module.linked || !module.loader)
            return false;

        const auto& image=*module.loader;

        if(image.entry()!=0){
            fprintf(stderr,
                "[DLL INIT REQUIRED] %s entry=0x%llx\n",
                name.c_str(),
                (unsigned long long)image.entry());

            return false;
        }

        if(image.tls()){
            fprintf(stderr,
                "[DLL TLS REQUIRED] %s\n",
                name.c_str());

            return false;
        }
    }

    return true;
}

}
