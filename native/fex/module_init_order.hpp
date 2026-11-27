#pragma once

#include "../core/direct_module_linker.hpp"
#include <functional>
#include <map>
#include <vector>
#include <string>
#include <stdexcept>

namespace alien {

inline std::vector<std::string>
moduleInitializationOrder(
    const DirectModuleLinker& linker
){
    enum class State {
        Visiting,
        Complete
    };

    std::map<std::string,State> visited;
    std::vector<std::string> order;

    auto normalize=[](std::string name){
        for(auto& c:name)
            if(c>='A' && c<='Z')
                c=char(c-'A'+'a');

        if(name.find('.')==std::string::npos)
            name+=".dll";

        return name;
    };

    std::function<void(const std::string&)> visit;

    visit=[&](const std::string& name){
        auto module=linker.modules.find(name);

        if(module==linker.modules.end())
            return;

        if(visited.contains(name))
            return;

        if(!module->second.linked ||
           !module->second.loader)
            throw std::runtime_error(
                "Incomplete DLL: "+name);

        visited.emplace(name,State::Visiting);

        for(const auto& imp:
            module->second.imports){

            visit(normalize(imp.module));
        }

        visited[name]=State::Complete;
        order.push_back(name);
    };

    for(const auto& [name,module]:linker.modules)
        visit(name);

    return order;
}

}
