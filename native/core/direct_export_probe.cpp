#include "direct_exports.hpp"
#include <fstream>
#include <cstdio>

int main(int argc,char** argv) {
    if(argc!=2) return 1;

    try {
        std::ifstream f(
            argv[1],std::ios::binary|std::ios::ate);

        if(!f) return 2;

        auto size=f.tellg();

        if(size<=0 || size>2147483648LL)
            return 3;

        std::vector<std::byte> bytes(
            static_cast<size_t>(size));

        f.seekg(0);

        if(!f.read(
            reinterpret_cast<char*>(bytes.data()),
            bytes.size()))
            return 4;

        auto pe=alien::Pe64Image::parse(bytes);

        if(!pe.isDll())
            return 5;

        auto exports=alien::DirectExports::parse(pe);

        printf("DLL: yes\n");
        printf("Export bindings: %zu\n",
            exports.addresses.size());
        printf("Forwarders: %zu\n",
            exports.forwarders.size());

        for(const auto& [name,rva]:exports.addresses)
            if(name=="HCInitialize" ||
               name=="HCCleanup" ||
               name=="HCHttpCallCreate")
                printf("%s RVA=0x%x\n",
                    name.c_str(),rva);

        return 0;
    } catch(const std::exception& e) {
        fprintf(stderr,"%s\n",e.what());
        return 6;
    }
}
