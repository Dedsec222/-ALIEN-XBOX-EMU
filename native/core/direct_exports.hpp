#pragma once

#include "pe64_image.hpp"
#include <map>
#include <string>
#include <stdexcept>
#include <cstdint>

namespace alien {

struct DirectExports {
    std::map<std::string,uint32_t> addresses;
    std::map<std::string,std::string> forwarders;

    static DirectExports parse(const Pe64Image& pe) {
        DirectExports out;

        if (!pe.export_rva)
            return out;

        auto read = [&](uint64_t r, unsigned n) {
            if (r > pe.image.size() ||
                n > pe.image.size()-r)
                throw std::runtime_error(
                    "Export read out of bounds");

            uint64_t v=0;
            for(unsigned i=0;i<n;++i)
                v |= uint64_t(
                    std::to_integer<uint8_t>(
                        pe.image[r+i])) << (8*i);

            return v;
        };

        auto str = [&](uint64_t r,uint64_t end) {
            std::string s;

            for(unsigned i=0;i<4096 &&
                r+i<end;++i) {
                auto c=read(r+i,1);

                if(!c) {
                    if(s.empty()) break;
                    return s;
                }

                s+=char(c);
            }

            throw std::runtime_error(
                "Invalid export string");
        };

        const uint64_t d=pe.export_rva;
        const uint64_t end=d+pe.export_size;

        const auto base=read(d+16,4);
        const auto nf=read(d+20,4);
        const auto nn=read(d+24,4);
        const auto ft=read(d+28,4);
        const auto nt=read(d+32,4);
        const auto ot=read(d+36,4);

        if(nf>65536 || nn>65536)
            throw std::runtime_error(
                "Export count exceeds limit");

        auto add = [&](const std::string& key,
                       uint64_t r) {
            if(!r) return;

            if(r>=pe.image_size)
                throw std::runtime_error(
                    "Export RVA outside image");

            if(r>=d && r<end)
                out.forwarders[key]=str(r,end);
            else
                out.addresses[key]=uint32_t(r);
        };

        for(uint64_t i=0;i<nf;++i)
            add("#"+std::to_string(base+i),
                read(ft+i*4,4));

        for(uint64_t i=0;i<nn;++i) {
            const auto name=read(nt+i*4,4);
            const auto ordinal=read(ot+i*2,2);

            if(ordinal>=nf)
                throw std::runtime_error(
                    "Invalid export ordinal");

            add(str(name,pe.image_size),
                read(ft+ordinal*4,4));
        }

        return out;
    }
};

}
