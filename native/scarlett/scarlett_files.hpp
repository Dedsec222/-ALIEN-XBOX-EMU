#pragma once
#include "guest_memory64.hpp"
#include <string>
#include <string_view>
#include <vector>
#include <cstring>
#include <set>

namespace genesis {
// Per-process binary scratch files. Guest paths never reach the host filesystem.
class GuestFiles {
    struct Stream {
        std::string path;
        size_t pos;
        bool readable, writable, append;
        bool windows=false;
        unsigned share=0;
        bool error=false;
        bool eof=false;
        int32_t pushback=-1;
        unsigned pushbackWidth=0;
        unsigned lockDepth=0;
    };
    static constexpr size_t quota=8*1024*1024;
    std::unordered_map<std::string,std::vector<uint8_t>> files;
    std::unordered_map<uint64_t,Stream> streams;
    size_t used=0;

    std::set<std::string> directories{
        "c:\\", "c:\\temp"
    };

    std::string cwd="c:\\";

    static std::string parent(
        const std::string& path){

        const auto pos=path.rfind('\\');

        if(pos==std::string::npos)
            return {};

        if(pos==2)
            return path.substr(0,3);

        return path.substr(0,pos);
    }

    bool normalize(std::string& path) const {
        if(path.empty() || path.size()>255)
            return false;

        for(auto& c:path){
            if(c=='/')c='\\';
            if(c>='A' && c<='Z')
                c=char(c+32);
        }

        if(path.size()>=2 && path[1]==':'){
            if(path[0]!='c' ||
               path.size()<3 ||
               path[2]!='\\')
                return false;
        }else if(path[0]=='\\'){
            path="c:"+path;
        }else{
            path=cwd+
                (cwd.back()=='\\'?"":"\\")+path;
        }

        std::vector<std::string> parts;

        size_t i=3;

        while(i<path.size()){
            auto end=path.find('\\',i);

            if(end==std::string::npos)
                end=path.size();

            auto part=path.substr(i,end-i);

            if(part==".."){
                if(parts.empty())
                    return false;

                parts.pop_back();
            }else if(!part.empty() && part!="."){
                if(part.find_first_of(
                    ":*?\"<>|")!=part.npos)
                    return false;

                if(part.back()=='.' ||
                   part.back()==' ')
                    return false;

                parts.push_back(part);
            }

            i=end+1;
        }

        path="c:\\";

        for(const auto& part:parts){
            if(path.back()!='\\')
                path+='\\';

            path+=part;
        }

        return path.size()<=255;
    }

    bool validFile(std::string& path) const {
        return normalize(path) &&
            !directories.contains(path) &&
            directories.contains(parent(path));
    }

    bool directoryEmpty(
        const std::string& path) const {

        for(const auto& item:files)
            if(parent(item.first)==path)
                return false;

        for(const auto& dir:directories)
            if(dir!=path && parent(dir)==path)
                return false;

        return true;
    }

    std::unordered_map<int,uint64_t> descriptors;

    uint64_t next=0x770000000000ULL;

    struct FindEntry {
        std::string name;
        uint64_t size;
        bool directory;
    };

    struct Search {
        std::vector<FindEntry> entries;
        size_t index=0;
    };

    std::unordered_map<uint64_t,Search> searches;

    static bool wildcard(
        std::string_view pattern,
        std::string_view name){

        if(pattern=="*.*")
            pattern="*";

        size_t p=0,n=0;
        size_t star=std::string_view::npos;
        size_t retry=0;

        while(n<name.size()){
            if(p<pattern.size() &&
               (pattern[p]=='?' ||
                pattern[p]==name[n])){
                ++p;
                ++n;
            }else if(p<pattern.size() &&
                     pattern[p]=='*'){
                star=p++;
                retry=n;
            }else if(star!=std::string_view::npos){
                p=star+1;
                n=++retry;
            }else{
                return false;
            }
        }

        while(p<pattern.size() &&
              pattern[p]=='*')
            ++p;

        return p==pattern.size();
    }

    static bool writeFindData(
        GuestMemory64& mem,
        uint64_t address,
        const FindEntry& entry){

        if(entry.name.size()>=260)
            return false;

        std::array<uint8_t,592> data{};

        const uint32_t attributes=
            entry.directory?0x10:0x80;

        const uint32_t high=entry.size>>32;
        const uint32_t low=uint32_t(entry.size);

        memcpy(data.data(),&attributes,4);
        memcpy(data.data()+28,&high,4);
        memcpy(data.data()+32,&low,4);

        // UTF-16 cFileName starts at offset 44.
        for(size_t i=0;i<entry.name.size();++i)
            data[44+i*2]=uint8_t(entry.name[i]);

        return mem.write(address,data)
            ==GuestMemory64::Fault::none;
    }

    bool isOpen(const std::string& path) const {
        return std::any_of(streams.begin(),streams.end(),[&](const auto& item){return item.second.path==path;});
    }
    static bool string(GuestMemory64& mem,uint64_t ptr,std::string& out,size_t limit,bool wide=false) {
        for (size_t i=0;i<=limit;++i) {
            uint16_t c=0;
            const size_t width=wide?2:1;
            if (ptr>UINT64_MAX-i*width || mem.read(ptr+i*width,{reinterpret_cast<uint8_t*>(&c),width})!=GuestMemory64::Fault::none) return false;
            if (!c) return true;
            if(wide && c>127)return false;
            out.push_back(char(c));
        }
        return false;
    }
public:
    static constexpr std::array<std::string_view,12> winNames={
        "CreateFileW","ReadFile","WriteFile","GetFileSizeEx","SetFilePointerEx",
        "SetEndOfFile","FlushFileBuffers","DeleteFileW","GetFileAttributesW",
        "GetFileAttributesA","GetDiskFreeSpaceExW","MoveFileExW"
    };
    bool windowsHandle(uint64_t h) const {
        auto it=streams.find(h);
        return it!=streams.end() && it->second.windows;
    }
    bool winCall(std::string_view n,GuestMemory64& mem,uint64_t a,uint64_t b,uint64_t c,
                 uint64_t d,uint64_t arg5,uint64_t arg6,uint64_t arg7,uint64_t& ret,uint32_t& error) {
        using F=GuestMemory64::Fault;
        auto fail=[&](uint32_t code){
            error=code;
            ret=(n=="CreateFileW" || n=="CreateFileA")?UINT64_MAX:(n=="GetFileAttributesW" ||
                     n=="GetFileAttributesA")
                        ?UINT32_MAX:0;
            return true;
        };
        auto writable=[&](uint64_t ptr,unsigned size){return ptr && mem.check(ptr,size,GuestMemory64::Write)==F::none;};
        auto put=[&](uint64_t ptr,uint64_t value,unsigned size){
            return mem.write(ptr,{reinterpret_cast<const uint8_t*>(&value),size})==F::none;
        };
        auto valid=[&](std::string& path){return validFile(path);};
        
            if(n=="FindFirstFileExW"){
                auto findFail=[&](uint32_t code){
                    error=code;
                    ret=UINT64_MAX;
                    return true;
                };

                if(b>1 || d>1 || arg5 ||
                   (arg6&~2ULL))
                    return findFail(50);

                std::string path;

                if(!string(mem,a,path,255,true) ||
                   path.empty())
                    return findFail(123);

                for(auto& ch:path){
                    if(ch=='/')ch='\\';
                    if(ch>='A' && ch<='Z')
                        ch=char(ch+32);
                }

                const auto split=path.rfind('\\');

                std::string dir=
                    split==path.npos?".": 
                    path.substr(0,split+1);

                std::string pattern=
                    split==path.npos?path:
                    path.substr(split+1);

                if(pattern.empty() ||
                   pattern.find_first_of(
                       ":\"<>|")!=pattern.npos)
                    return findFail(123);

                if(!normalize(dir) ||
                   !directories.contains(dir))
                    return findFail(3);

                if(!writable(c,592))
                    return findFail(998);

                if(searches.size()>=64)
                    return findFail(4);

                Search search;

                for(const auto& item:files){
                    if(d==1 || parent(item.first)!=dir)
                        continue;

                    auto name=item.first.substr(
                        item.first.rfind('\\')+1);

                    if(wildcard(pattern,name))
                        search.entries.push_back({
                            name,item.second.size(),false
                        });
                }

                for(const auto& item:directories){
                    if(item==dir || parent(item)!=dir)
                        continue;

                    auto name=item.substr(
                        item.rfind('\\')+1);

                    if(wildcard(pattern,name))
                        search.entries.push_back({
                            name,0,true
                        });
                }

                if(search.entries.empty())
                    return findFail(2);

                std::sort(
                    search.entries.begin(),
                    search.entries.end(),
                    [](const auto& x,const auto& y){
                        return x.name<y.name;
                    });

                if(!writeFindData(
                    mem,c,search.entries.front()))
                    return findFail(998);

                search.index=1;

                ret=next++;
                searches.emplace(ret,std::move(search));

                return true;
            }

            if(n=="FindNextFileW"){
                auto it=searches.find(a);

                if(it==searches.end())
                    return fail(6);

                auto& search=it->second;

                if(search.index>=search.entries.size())
                    return fail(18);

                if(!writable(b,592))
                    return fail(998);

                if(!writeFindData(
                    mem,b,search.entries[search.index]))
                    return fail(998);

                ++search.index;
                ret=1;
                return true;
            }

            if(n=="FindClose"){
                if(!searches.erase(a))
                    return fail(6);

                ret=1;
                return true;
            }

            if(n=="CreateDirectoryW"){
                std::string path;

                if(b)
                    return fail(50);

                if(!string(mem,a,path,255,true) ||
                   !normalize(path))
                    return fail(123);

                if(directories.contains(path) ||
                   files.contains(path))
                    return fail(183);

                if(!directories.contains(parent(path)))
                    return fail(3);

                if(directories.size()>=256)
                    return fail(112);

                directories.insert(path);
                ret=1;
                return true;
            }

            if(n=="GetTempPathW"){
                const std::string path="C:\\Temp\\";
                const uint32_t required=path.size()+1;

                if(uint32_t(a)<required){
                    ret=required;
                    return true;
                }

                std::vector<uint8_t> wide;

                for(unsigned char ch:path){
                    wide.push_back(ch);
                    wide.push_back(0);
                }

                wide.push_back(0);
                wide.push_back(0);

                if(!writable(b,wide.size()))
                    return fail(998);

                ret=path.size();

                return mem.write(b,wide)==F::none;
            }

            if(n=="GetDiskFreeSpaceExW"){
            std::string root;
            if(a && (!string(mem,a,root,255,true) || root!="."))return fail(3);
            if((b&&!writable(b,8)) || (c&&!writable(c,8)) || (d&&!writable(d,8)))return fail(998);
            ret=1;
            return (!b||put(b,quota-used,8)) && (!c||put(c,quota,8)) && (!d||put(d,quota-used,8));
        }
        if(n=="CreateFileW" || n=="CreateFileA" || n=="DeleteFileW" || n.starts_with("GetFileAttributes") || n=="MoveFileExW"){
            std::string path;
            if(!string(mem,a,path,255,n!="GetFileAttributesA" && n!="CreateFileA"))return fail(123);
            if(n.starts_with("GetFileAttributes")){
                if(!normalize(path))
                    return fail(123);

                if(directories.contains(path)){
                    if(n=="GetFileAttributesExW"){
                        if(uint32_t(b)!=0)
                            return fail(87);

                        if(!writable(c,36))
                            return fail(998);

                        std::array<uint8_t,36> info{};
                        info[0]=0x10;

                        ret=1;
                        return mem.write(c,info)
                            ==F::none;
                    }

                    ret=0x10;
                    return true;
                }
            }

            if(!valid(path))return fail(123);
            auto file=files.find(path);
            const bool exists=file!=files.end();
            if(n=="GetFileAttributesExW"){
                    if(!exists)return fail(2);
                    if(uint32_t(b)!=0)return fail(87);
                    if(!writable(c,36))return fail(998);

                    std::array<uint8_t,36> info{};
                    const uint32_t attributes=0x80;
                    const uint32_t high=
                        uint64_t(file->second.size())>>32;
                    const uint32_t low=
                        uint32_t(file->second.size());

                    memcpy(info.data(),&attributes,4);
                    memcpy(info.data()+28,&high,4);
                    memcpy(info.data()+32,&low,4);

                    ret=1;
                    return mem.write(c,info)==F::none;
                }

                if(n.starts_with("GetFileAttributes")){
                if(!exists)return fail(2);
                ret=0x80;return true;
            }
            if(n=="MoveFileExW" || n=="DeleteFileW"){
                if(!exists)return fail(2);
                if(isOpen(path))return fail(32);
                if(n=="DeleteFileW"){used-=file->second.size();files.erase(file);}
                else {
                    std::string dest;
                    if(c&~1u)return fail(50);
                    if(!string(mem,b,dest,255,true)||!valid(dest))return fail(123);
                    if(isOpen(dest))return fail(32);
                    if(dest==path){ret=1;return true;}
                    if(files.contains(dest)){
                        if(!(c&1))return fail(183);
                        used-=files.at(dest).size();
                        files.erase(dest);
                    }
                    auto node=files.extract(file);node.key()=dest;files.insert(std::move(node));
                }
                ret=1;return true;
            }
            // Synchronous flat files; reject unsupported security, flags and template handles.
            if(d || arg7 || (arg6&~0x80ull) || (b&~0xc0000000ull) || (c&~7ull) ||
               arg5<1 || arg5>5)return fail(50);
            const bool read=b&0x80000000,write=b&0x40000000;
            if(arg5==1 && exists)return fail(80);
            if((arg5==3 || arg5==5) && !exists)return fail(2);
            if(arg5==5 && !write)return fail(5);
            for(const auto& item:streams){
                const Stream& s=item.second;
                if(s.path!=path)continue;
                if(!s.windows || (read && !(s.share&1)) || (write && !(s.share&2)) ||
                   (s.readable && !(c&1)) || (s.writable && !(c&2)))return fail(32);
            }
            if(streams.size()>=64 || (!exists && files.size()>=256))return fail(4);
            auto& bytes=files[path];
            if(arg5==2 || arg5==5){used-=bytes.size();bytes.clear();}
            if(arg5==2 || arg5==4)error=exists?183:0;
            ret=next++;
            streams.emplace(ret,Stream{path,0,read,write,false,true,unsigned(c)});
            return true;
        }
        
        if(!windowsHandle(a)){
            if(n=="SetFilePointer"){
                error=6;
                ret=UINT32_MAX;
                return true;
            }
            return fail(6);
        }

        auto& stream=streams.at(a);
        auto& data=files.at(stream.path);
        ret=1;
        if(n=="GetFileInformationByHandle"){
                if(!writable(b,52))
                    return fail(998);

                std::array<uint8_t,52> info{};

                const uint32_t attributes=0x80;
                const uint32_t volume=1;
                const uint32_t high=
                    uint64_t(data.size())>>32;
                const uint32_t low=
                    uint32_t(data.size());
                const uint32_t links=1;

                memcpy(info.data(),&attributes,4);
                memcpy(info.data()+28,&volume,4);
                memcpy(info.data()+32,&high,4);
                memcpy(info.data()+36,&low,4);
                memcpy(info.data()+40,&links,4);

                return mem.write(b,info)==F::none;
            }

            if(n=="CloseHandle"){
                streams.erase(a);
                return true;
            }
        if(n=="FlushFileBuffers")return stream.writable?true:fail(5);
        if(n=="GetFileSizeEx")return writable(b,8)?put(b,data.size(),8):fail(998);

        if(n=="SetFilePointer"){
            auto seekFail=[&](uint32_t code){
                error=code;
                ret=UINT32_MAX;
                return true;
            };

            const uint32_t method=uint32_t(d);

            if(method>2)
                return seekFail(87);

            int64_t delta=int32_t(b);

            if(c){
                uint32_t high=0;

                if(mem.read(c,{
                    reinterpret_cast<uint8_t*>(&high),4
                })!=F::none)
                    return seekFail(998);

                if(!writable(c,4))
                    return seekFail(998);

                uint64_t bits=
                    (uint64_t(high)<<32)|uint32_t(b);

                std::memcpy(&delta,&bits,8);
            }

            const int64_t base=method==0?0:
                method==1?stream.pos:data.size();

            if(delta < -base)
                return seekFail(131);

            if(delta>int64_t(quota)-base)
                return seekFail(112);

            const uint64_t position=base+delta;

            if(c && !put(c,position>>32,4))
                return seekFail(998);

            stream.pos=size_t(position);
            ret=uint32_t(position);
            error=0;
            return true;
        }

        if(n=="SetFilePointerEx"){
            if(d>2)return fail(87);
            const int64_t base=d==0?0:d==1?stream.pos:data.size(),delta=int64_t(b);
            if(delta < -base)return fail(131);
            if(delta>int64_t(quota)-base)return fail(112);
            if(c && !writable(c,8))return fail(998);
            stream.pos=size_t(base+delta);
            return !c || put(c,stream.pos,8);
        }
        if(n!="ReadFile" &&
               n!="WriteFile" &&
               n!="SetEndOfFile")
                return fail(50);

            const bool read=n=="ReadFile";
        if(read?!stream.readable:!stream.writable)return fail(5);
        if(n=="SetEndOfFile"){
            if(stream.pos>data.size() && stream.pos-data.size()>quota-used)return fail(112);
            const auto old=data.size();
            data.resize(stream.pos);
            used=used-old+data.size();
            return true;
        }
        if(arg5)return fail(50); // OVERLAPPED requests need a completion mechanism
        if(!writable(d,4))return fail(998);
        if(!put(d,0,4))return false;
        const auto requested=uint32_t(c);
        if(!requested)return true;
        if(read){
            const auto count=std::min<size_t>(requested,data.size()-std::min(data.size(),stream.pos));
            if(count && mem.write(b,std::span(data).subspan(stream.pos,count))!=F::none)return fail(998);
            stream.pos+=count;return put(d,count,4);
        }
        if(requested>quota-stream.pos)return fail(112);
        const auto growth=std::max(data.size(),stream.pos+requested)-data.size();
        if(growth>quota-used)return fail(112);
        if(mem.check(b,requested,GuestMemory64::Read)!=F::none)return fail(998);
        data.resize(data.size()+growth);used+=growth;
        if(mem.read(b,std::span(data).subspan(stream.pos,requested))!=F::none)return false;
        stream.pos+=requested;return put(d,requested,4);
    }

    bool descriptorCall(
        std::string_view n,
        GuestMemory64& mem,
        uint64_t a,uint64_t b,uint64_t c,
        uint64_t& ret,uint64_t errnoPtr) {

        using F=GuestMemory64::Fault;

        auto fail=[&](uint8_t error){
            ret=n=="_lseeki64"?UINT64_MAX:UINT32_MAX;
            return mem.write(errnoPtr,
                std::array<uint8_t,4>{error,0,0,0})
                ==F::none;
        };

        if(n=="_open" || n=="_wopen"){
            std::string path;
            if(!string(mem,a,path,255,n=="_wopen"))
                return fail(22);

            if(!validFile(path))
                return fail(13);

            const uint32_t flags=uint32_t(b);
            const unsigned access=flags&3;

            constexpr uint32_t append=0x8;
            constexpr uint32_t create=0x100;
            constexpr uint32_t trunc=0x200;
            constexpr uint32_t excl=0x400;
            constexpr uint32_t binary=0x8000;

            constexpr uint32_t supported=
                3|append|create|trunc|excl|binary;

            if(access==3 ||
               (flags&~supported) ||
               !(flags&binary))
                return fail(22);

            const bool readable=access!=1;
            const bool writable=access!=0;

            if((flags&trunc) && !writable)
                return fail(22);

            const bool exists=files.contains(path);

            if(!exists && !(flags&create))
                return fail(2);

            if(exists && (flags&create) &&
               (flags&excl))
                return fail(17);

            for(const auto& item:streams)
                if(item.second.windows &&
                   item.second.path==path)
                    return fail(13);

            if(streams.size()>=64 ||
               (!exists && files.size()>=256))
                return fail(24);

            int fd=3;
            while(descriptors.contains(fd))
                ++fd;

            auto& data=files[path];

            if(flags&trunc){
                used-=data.size();
                data.clear();
            }

            const uint64_t handle=next++;

            streams.emplace(handle,Stream{
                path,0,readable,writable,
                bool(flags&append)
            });

            descriptors.emplace(fd,handle);
            ret=uint32_t(fd);
            return true;
        }

        auto fd=descriptors.find(int32_t(a));

        if(fd==descriptors.end())
            return fail(9);

        auto it=streams.find(fd->second);

        if(it==streams.end())
            return fail(9);

        auto& stream=it->second;
        auto& data=files.at(stream.path);

        if(n=="_close"){
            streams.erase(it);
            descriptors.erase(fd);
            ret=0;
            return true;
        }

        if(n=="_lseeki64"){
            if(uint32_t(c)>2)
                return fail(22);

            const int64_t base=
                c==0?0:c==1?
                stream.pos:data.size();

            const int64_t delta=int64_t(b);

            if(delta < -base ||
               delta > int64_t(quota)-base)
                return fail(22);

            stream.pos=size_t(base+delta);
            ret=stream.pos;
            return true;
        }

        const uint32_t count=uint32_t(c);

        if(count>INT32_MAX)
            return fail(22);

        if(n=="_read"){
            if(!stream.readable)
                return fail(9);

            const size_t amount=std::min<size_t>(
                count,data.size()-
                std::min(data.size(),stream.pos));

            if(amount && mem.write(
                b,std::span(data).subspan(
                    stream.pos,amount))!=F::none)
                return fail(22);

            stream.pos+=amount;
            ret=amount;
            return true;
        }

        if(n=="_write"){
            if(!stream.writable)
                return fail(9);

            if(!count){
                ret=0;
                return true;
            }

            const size_t pos=stream.append?
                data.size():stream.pos;

            if(count>quota-pos)
                return fail(28);

            const size_t growth=
                std::max(data.size(),pos+count)
                -data.size();

            if(growth>quota-used)
                return fail(28);

            std::vector<uint8_t> bytes(count);

            if(mem.read(b,bytes)!=F::none)
                return fail(22);

            data.resize(data.size()+growth);
            used+=growth;

            std::copy(bytes.begin(),bytes.end(),
                      data.begin()+pos);

            stream.pos=pos+count;
            ret=count;
            return true;
        }

        return false;
    }

    static constexpr std::array<std::string_view,11> names={"fopen","fclose","fflush","fread","fwrite","fseek","_fseeki64","ftell","rewind","fgetc","fputc"};
    bool call(std::string_view name,GuestMemory64& mem,uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t& result,uint64_t errnoPtr) {
        using Fault=GuestMemory64::Fault;
        auto fail=[&](uint8_t error,uint64_t value) {
            result=value;
            return mem.write(errnoPtr,std::array<uint8_t,4>{error,0,0,0})==Fault::none;
        };
        if (name=="remove" || name=="_wremove") {
            std::string path;
            if(!string(mem,a,path,255,name=="_wremove"))return false;
            if(!validFile(path))
                    return fail(13,UINT32_MAX);
                if(!files.contains(path))
                    return fail(2,UINT32_MAX);
            if(isOpen(path))return fail(13,UINT32_MAX);
            used-=files.at(path).size();files.erase(path);result=0;return true;
        }

        
            if(name=="_wchdir" || name=="_wrmdir"){
                std::string path;

                if(!string(mem,a,path,255,true) ||
                   !normalize(path))
                    return fail(22,UINT32_MAX);

                if(!directories.contains(path))
                    return fail(2,UINT32_MAX);

                if(name=="_wchdir"){
                    cwd=path;
                    result=0;
                    return true;
                }

                if(path=="c:\\" || path==cwd ||
                   cwd.starts_with(path+"\\"))
                    return fail(13,UINT32_MAX);

                if(!directoryEmpty(path))
                    return fail(41,UINT32_MAX);

                directories.erase(path);
                result=0;
                return true;
            }

            if(name=="_wrename"){
            std::string source,dest;

            if(!string(mem,a,source,255,true) ||
               !string(mem,b,dest,255,true))
                return fail(22,UINT32_MAX);

            auto valid=[&](std::string& path){return validFile(path);};

            if(!valid(source) || !valid(dest))
                return fail(13,UINT32_MAX);

            if(!files.contains(source))
                return fail(2,UINT32_MAX);

            if(source==dest){
                result=0;
                return true;
            }

            if(files.contains(dest))
                return fail(17,UINT32_MAX);

            if(isOpen(source))
                return fail(13,UINT32_MAX);

            auto node=files.extract(source);
            node.key()=dest;
            files.insert(std::move(node));

            result=0;
            return true;
        }

        if(name=="fputs"){
            auto it=streams.find(b);

            if(it==streams.end() ||
               it->second.windows)
                return fail(9,UINT32_MAX);

            auto& stream=it->second;

            if(!stream.writable){
                stream.error=true;
                return fail(9,UINT32_MAX);
            }

            std::string text;

            if(!string(mem,a,text,quota)){
                stream.error=true;
                return fail(22,UINT32_MAX);
            }

            auto& data=files.at(stream.path);

            const size_t pos=stream.append?
                data.size():stream.pos;

            if(text.empty()){
                result=0;
                return true;
            }

            if(text.size()>quota-pos){
                stream.error=true;
                return fail(28,UINT32_MAX);
            }

            const size_t growth=
                std::max(data.size(),pos+text.size())
                -data.size();

            if(growth>quota-used){
                stream.error=true;
                return fail(28,UINT32_MAX);
            }

            data.resize(data.size()+growth);
            used+=growth;

            std::copy(text.begin(),text.end(),
                      data.begin()+pos);

            stream.pos=pos+text.size();
            result=0;
            return true;
        }

        if (name=="fopen" || name=="_wfopen") {
            std::string path,mode;
            if (!string(mem,a,path,255,name=="_wfopen") || !string(mem,b,mode,5,name=="_wfopen")) return false;
            if(!validFile(path)) return fail(13,0);
            // Text translation is unavailable. Require an explicit binary mode.
            if (mode!="rb" && mode!="wb" && mode!="ab" && mode!="rb+" && mode!="wb+" && mode!="ab+" &&
                mode!="r+b" && mode!="w+b" && mode!="a+b") return fail(22,0);
            for (const auto& pair:streams) if(pair.second.windows && pair.second.path==path)return fail(13,0);
            if (mode[0]=='r' && !files.contains(path)) return fail(2,0);
            if (streams.size()>=64 || (!files.contains(path) && files.size()>=256)) return fail(24,0);
            auto& data=files[path];
            if (mode[0]=='w') { used-=data.size(); data.clear(); }
            const bool update=mode.find('+')!=mode.npos;
            result=next++;
            streams.emplace(result,Stream{path,0,update||mode[0]=='r',update||mode[0]!='r',mode[0]=='a'});
            return true;
        }
        if (name=="fflush" && !a) { result=0; return true; }
        if(name=="ungetc" || name=="ungetwc"){
            const auto it=streams.find(b);

            if(it==streams.end() ||
               it->second.windows)
                return fail(9,UINT32_MAX);

            auto& st=it->second;
            const bool wide=name=="ungetwc";
            const uint32_t failure=
                wide?0xffffu:UINT32_MAX;

            result=failure;

            if(!st.readable ||
               st.pushback!=-1)
                return true;

            if((wide && uint16_t(a)==0xffffu) ||
               (!wide && uint32_t(a)==UINT32_MAX))
                return true;

            st.pushback=wide?uint16_t(a):uint8_t(a);
            st.pushbackWidth=wide?2:1;
            st.eof=false;
            result=uint32_t(st.pushback);
            return true;
        }

        const bool block=name=="fread" || name=="fwrite";
        const auto handle=block?d:
            (name=="fputc" || name=="fputwc")?b:a;
        auto it=streams.find(handle);
        if (it==streams.end() || it->second.windows) return fail(9,block?0:UINT32_MAX);
        auto& stream=it->second;
        auto& data=files.at(stream.path);
        result=0;

        if(name=="fgetwc"){
            result=0xffff;

            if(!stream.readable){
                stream.error=true;
                return fail(9,0xffff);
            }

            if(stream.pushback!=-1){
                if(stream.pushbackWidth!=2)
                    return false;

                result=uint16_t(stream.pushback);
                stream.pushback=-1;
                stream.pushbackWidth=0;
                return true;
            }

            if(stream.pos>=data.size()){
                stream.eof=true;
                return true;
            }

            if(data.size()-stream.pos<2){
                stream.pos=data.size();
                stream.eof=true;
                stream.error=true;
                return fail(42,0xffff);
            }

            result=uint16_t(data[stream.pos]) |
                (uint16_t(data[stream.pos+1])<<8);

            stream.pos+=2;
            return true;
        }

        if(name=="fputwc"){
            if(!stream.writable){
                stream.error=true;
                return fail(9,0xffff);
            }

            const size_t pos=stream.append?
                data.size():stream.pos;

            if(pos>quota-2){
                stream.error=true;
                return fail(28,0xffff);
            }

            const size_t growth=
                std::max(data.size(),pos+2)
                -data.size();

            if(growth>quota-used){
                stream.error=true;
                return fail(28,0xffff);
            }

            data.resize(data.size()+growth);
            used+=growth;

            data[pos]=uint8_t(a);
            data[pos+1]=uint8_t(a>>8);

            stream.pos=pos+2;
            result=uint16_t(a);
            return true;
        }

        if(name=="_lock_file"){
                if(stream.lockDepth==UINT32_MAX)
                    return false;

                ++stream.lockDepth;
                return true;
            }

            if(name=="_unlock_file"){
                if(!stream.lockDepth)
                    return false;

                --stream.lockDepth;
                return true;
            }

            if(name=="fclose"){
                if(stream.lockDepth)
                    return false;

                streams.erase(it);
                return true;
            }
        if (name=="fflush") return true;

        if(name=="ferror"){
            result=stream.error?1:0;
            return true;
        }

        if(name=="fgetpos" || name=="fsetpos"){
            uint64_t pos=stream.pos;
            auto buf=std::span<uint8_t>(reinterpret_cast<uint8_t*>(&pos),8);
            if(name=="fgetpos")return mem.write(b,buf)==Fault::none;
            if(mem.read(b,buf)!=Fault::none)return false;
            if(pos>quota)return fail(22,UINT32_MAX);
            stream.pos=pos;return true;
        }
        if (name=="ftell" || name=="_ftelli64") { result=stream.pos; return true; }
        if(name=="rewind"){
            stream.pos=0;
            stream.error=false;
            stream.eof=false;
            stream.pushback=-1;
            stream.pushbackWidth=0;
            return true;
        }
        if (name=="fseek" || name=="_fseeki64") {
            if (c>2) return fail(22,UINT32_MAX);
            const int64_t offset=name=="fseek"?int32_t(b):int64_t(b);
            const int64_t base=c==0?0:c==1?stream.pos:data.size();
            if (offset < -base || offset>int64_t(quota)-base) return fail(22,UINT32_MAX);
            stream.pos=size_t(base+offset);
            stream.eof=false;
            stream.pushback=-1;
            stream.pushbackWidth=0;
            return true;
        }

        if(name=="fgetc" && stream.pushback!=-1){
            if(stream.pushbackWidth!=1)
                return false;

            result=uint8_t(stream.pushback);
            stream.pushback=-1;
            stream.pushbackWidth=0;
            return true;
        }

        if(name=="fread" && stream.pushback!=-1)
            return false;

        if(name=="feof"){
            result=stream.eof?1:0;
            return true;
        }

        if(name!="fread" && name!="fgetc" &&
               name!="fwrite" && name!="fputc")
                return false;

            const bool reading=
                name=="fread" || name=="fgetc";

        if(reading?!stream.readable:!stream.writable){
            stream.error=true;
            return fail(9,block?0:UINT32_MAX);
        }

        if (block && (!b || !c)) return true;
        if (block && c>UINT64_MAX/b) return fail(22,0);
        const auto count=block?b*c:1;
        if (reading) {
            const auto size=std::min<uint64_t>(count,data.size()-std::min(data.size(),stream.pos));
            if(size<count)stream.eof=true;
            if(!size){
                result=block?0:UINT32_MAX;
                return true;
            }
            if (block && mem.write(a,std::span(data).subspan(stream.pos,size))!=Fault::none) return false;
            result=block?size/b:data[stream.pos];
            stream.pos+=size;
        } else {
            const size_t pos=stream.append?data.size():stream.pos;
            if (count>quota-pos) return fail(28,block?0:UINT32_MAX);
            const auto growth=std::max(data.size(),size_t(pos+count))-data.size();
            if (growth>quota-used) return fail(28,block?0:UINT32_MAX);
            if (block && mem.check(a,count,GuestMemory64::Read)!=Fault::none) return false;
            data.resize(data.size()+growth);
            used+=growth;
            if (block) {
                if (mem.read(a,std::span(data).subspan(pos,count))!=Fault::none) return false;
                result=c;
            } else { data[pos]=uint8_t(a); result=uint8_t(a); }
            stream.pos=pos+count;
        }
        return true;
    }
};
}
