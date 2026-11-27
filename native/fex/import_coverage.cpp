#include "../core/pe64_image.hpp"
#include "scarlett_dispatch.hpp"
#include <fstream>
#include <vector>
#include <map>
#include <cstdio>

int main(int argc,char** argv) {
    if(argc!=2) return 1;

    std::ifstream file(
        argv[1],std::ios::binary|std::ios::ate);

    if(!file) return 2;

    const auto size=file.tellg();

    if(size<=0 || size>2147483648LL)
        return 3;

    std::vector<std::byte> bytes(
        static_cast<size_t>(size));

    file.seekg(0);

    if(!file.read(
        reinterpret_cast<char*>(bytes.data()),
        bytes.size()))
        return 4;

    auto pe=alien::Pe64Image::parse(bytes);

    alien::ScarlettDispatch runtime;
    if(!runtime.initialize()) return 5;

    size_t resolved=0;
    size_t missing=0;

    std::map<std::string,size_t> unresolved;

    for(const auto& imp:pe.imports){
        uint64_t address=0;

        if(!imp.by_ordinal)
            address=runtime.imports.registerImport(
                imp.module,imp.symbol);

        if(address){
            ++resolved;
        }else{
            ++missing;
            ++unresolved[imp.module];

            printf("[MISSING] %s!%s\n",
                imp.module.c_str(),
                imp.symbol.c_str());
        }
    }

    puts("\n=== IMPORT COVERAGE ===");

    printf("Total: %zu\n",pe.imports.size());
    printf("Registered: %zu\n",resolved);
    printf("Unresolved: %zu\n",missing);

    for(const auto& [dll,count]:unresolved)
        printf("%zu %s\n",count,dll.c_str());

    return 0;
}
