#include "module_initializer.hpp"
#include "module_executor.hpp"
#include <filesystem>
#include <map>
#include "threadpool_api.hpp"
#include "callback_scheduler.hpp"
#include "guest_callback.hpp"
#include "com_bridge.hpp"
#include "xbox_runtime.hpp"
#include "host_fault.hpp"
#include "callret_bridge.hpp"
#include "crt_initializers.hpp"
#include <fstream>
#include <iostream>
#include "native_import_gateway.hpp"
#include <vector>
#include "static_tls.hpp"
#include "shared_runtime_memory.hpp"
#include "scarlett_dispatch.hpp"
#include "scarlett_memory_adapter.hpp"
#include <exception>
#include "hle_bridge.hpp"
#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <csetjmp>
#include <cstdlib>
#include <utility>
#include <sys/mman.h>
#include <unistd.h>

using Frame = FEXCore::Core::CpuStateFrame;
using Thread = FEXCore::Core::InternalThreadState;
using Context = FEXCore::Context::Context;
using Syscalls = FEXCore::HLE::SyscallHandler;

static std::jmp_buf ExitPoint;
static Frame* SavedFrame = nullptr;
static bool UnexpectedSyscall = false;

static uint64_t HLECodeBase = 0;
static uint64_t CodeBase = 0;
static uint64_t CodeSize = 0;

struct GuestExecutableRange {
    uint64_t base;
    uint64_t size;
    bool writable;
};

static std::vector<GuestExecutableRange>
    ExecutableRanges;

static bool registerExecutableRange(
    uint64_t base,uint64_t size,
    bool writable=false){

    if(!base || !size || base>UINT64_MAX-size)
        return false;

    for(const auto& r:ExecutableRanges){

        if(base<r.base+r.size &&
           r.base<base+size)
            return false;
    }

    ExecutableRanges.push_back({
        base,size,writable
    });

    return true;
}


[[noreturn]]
static void ExceptionHandler(Context*, Frame* frame) {
    SavedFrame = frame;
    std::longjmp(ExitPoint, 1);
}

class AlienSyscalls final : public Syscalls {
public:
    void HandleSyscall(Frame* frame) override {
        UnexpectedSyscall = true;
        SavedFrame = frame;
        std::longjmp(ExitPoint, 1);
    }

    FEXCore::HLE::ExecutableRangeInfo
    QueryGuestExecutableRange(
        Thread*, uint64_t address) override {


        for(const auto& r:ExecutableRanges){

            if(address>=r.base &&
               address-r.base<r.size)
                return {
                    r.base,r.size,r.writable
                };
        }

        if (address >= CodeBase &&
            address - CodeBase < CodeSize)
            return {CodeBase, CodeSize, false};

        if (address >= HLECodeBase &&
            address - HLECodeBase < CodeSize)
            return {HLECodeBase, CodeSize, false};

        return {};
    }

    using SectionResult = decltype(
        std::declval<Syscalls&>()
        .LookupExecutableFileSection(
            nullptr, uint64_t{}));

    SectionResult LookupExecutableFileSection(
        Thread*, uint64_t) override {
        return std::nullopt;
    }
};


static int probeActualPE(const char* path){
    if(!alien::HostFault::install()){
        fprintf(stderr,"SIGBUS handler setup failed\n");
        return 1;
    }


    try {
        std::ifstream file(
            path,std::ios::binary|std::ios::ate);

        if(!file)
            throw std::runtime_error(
                "Cannot open PE executable");

        const auto length=file.tellg();

        if(length<=0 ||
           length>std::streamoff(2ULL<<30))
            throw std::runtime_error(
                "Invalid PE file size");

        std::vector<std::byte> bytes(
            static_cast<size_t>(length));

        file.seekg(0);

        if(!file.read(
            reinterpret_cast<char*>(bytes.data()),
            static_cast<std::streamsize>(bytes.size())))
            throw std::runtime_error(
                "PE file read failed");

        auto pe=alien::Pe64Image::parse(bytes);

        const auto sections=pe.sections;
        const size_t importCount=pe.imports.size();

        std::vector<std::byte>().swap(bytes);

        alien::ScarlettDispatch runtime;

        if(!runtime.initialize())
            throw std::runtime_error(
                "Scarlett initialization failed");

        alien::NativeImportGateway gateway;

        if(!gateway.initialize(importCount))
            throw std::runtime_error(
                "Import gateway allocation failed");

        alien::DirectPeLoader loader;

        loader.load(std::move(pe),0,
            [&](const alien::PeImport& imp){
                return gateway.bind(imp,runtime);
            });


        runtime.imports.setImageBase(loader.base());

        printf("[PE MODULE] Main image base: 0x%llx\n",
               (unsigned long long)loader.base());

        if(!gateway.seal())
            throw std::runtime_error(
                "Gateway protection failed");

        ExecutableRanges.clear();

        for(const auto& section:sections){

            if(!section.executable())
                continue;

            const uint64_t size=
                section.virtual_size>
                section.raw_size ?
                section.virtual_size:
                section.raw_size;

            if(!size)
                continue;

            const uint64_t address=
                loader.base()+section.virtual_address;

            if(!registerExecutableRange(
                address,size,section.writable()))
                throw std::runtime_error(
                    "Executable range registration failed");

            printf("EXEC RANGE: 0x%llx size=0x%llx\n",
                (unsigned long long)address,
                (unsigned long long)size);
        }

        if(!registerExecutableRange(
            gateway.base(),gateway.size()))
            throw std::runtime_error(
                "Gateway range registration failed");

        alien::HLEBridge bridge;

        bridge.executableAddress=[](uint64_t address){

            for(const auto& range:ExecutableRanges)
                if(address>=range.base &&
                   address-range.base<range.size)
                    return true;

            return false;
        };

        if(!gateway.install(bridge,runtime))
            throw std::runtime_error(
                "HLE gateway installation failed");

        alien::GuestCallback guestCallback;
        alien::CallbackScheduler callbackScheduler;

        alien::ThreadpoolApi threadpool(
            callbackScheduler,bridge,runtime);

        if(!threadpool.install(gateway))
            throw std::runtime_error(
                "Threadpool installation failed");

        alien::ModuleExecutor moduleExecutor;

        namespace fs=std::filesystem;

        std::map<std::string,fs::path> dllFiles;

        for(const auto& e:fs::directory_iterator(
            fs::absolute(fs::path(path)).parent_path())){

            if(!e.is_regular_file())
                continue;

            auto name=e.path().filename().string();

            for(auto& c:name)
                if(c>='A' && c<='Z')
                    c=char(c-'A'+'a');

            if(name.ends_with(".dll"))
                dllFiles.emplace(name,e.path());
        }

        alien::DirectModuleLinker moduleLinker(
            [&](const std::string& name)
                ->std::vector<std::byte>{

                auto it=dllFiles.find(name);

                if(it==dllFiles.end())
                    return {};

                std::ifstream f(
                    it->second,
                    std::ios::binary|std::ios::ate);

                if(!f)
                    return {};

                const auto size=f.tellg();

                if(size<=0 || size>536870912)
                    return {};

                std::vector<std::byte> data(
                    static_cast<size_t>(size));

                f.seekg(0);

                if(!f.read(
                    reinterpret_cast<char*>(data.data()),
                    static_cast<std::streamsize>(
                        data.size())))
                    return {};

                return data;
            },
            [&](const std::string& dll,
                const std::string& symbol)->uint64_t{

                return gateway.resolveModuleImport(
                    dll,symbol,bridge,runtime);
            });

        gateway.bindGuestAddressQuery(
            [&](uint64_t address){
                return moduleLinker.containsAddress(
                    address);
            });
        alien::XboxRuntime xboxRuntime;
        xboxRuntime.attachScheduler(callbackScheduler);

        if(!xboxRuntime.install(
            gateway,bridge,runtime))
            throw std::runtime_error(
                "Xbox runtime publication failed");




        if(const char* requested=
            std::getenv("ALIEN_LINK_PROBE")){

            const bool linked=
                moduleLinker.link(requested);

            printf("\n=== LIVE MODULE LINK REPORT ===\n");
            printf("Result: %s\n",
                linked?"LINKED":"FAILED");

            printf("Retained modules: %zu\n",
                moduleLinker.modules.size());

            printf("Unresolved symbols: %zu\n",
                moduleLinker.unresolved.size());

            for(const auto& symbol:
                moduleLinker.unresolved){

                printf("[UNRESOLVED] %s\n",
                    symbol.c_str());
            }

            return linked?0:3;
        }

        size_t verified=0;

        for(const auto& binding:gateway.bindings){

            uint64_t iat=0;

            if(!loader.read(
                loader.base()+binding.import.iat_rva,
                &iat,sizeof(iat)))
                throw std::runtime_error(
                    "IAT read failed");

            if(iat!=binding.thunk)
                throw std::runtime_error(
                    "IAT thunk mismatch");

            if(*reinterpret_cast<const uint8_t*>(iat)
                !=0xCC)
                throw std::runtime_error(
                    "Invalid native thunk opcode");

            if(!bridge.registry.count(iat))
                throw std::runtime_error(
                    "Missing HLE registration");

            ++verified;

            if(!binding.scarlettAddress){

                const auto& imp=binding.import;

                const std::string symbol=
                    imp.by_ordinal ?
                    "#"+std::to_string(imp.ordinal):
                    imp.symbol;

                printf("[UNSUPPORTED] %s!%s\n",
                    imp.module.c_str(),
                    symbol.c_str());
            }
        }

        if(verified!=importCount)
            throw std::runtime_error(
                "Incomplete IAT verification");

        printf("\n=== ACTUAL PE IMPORT REPORT ===\n");
        printf("Total imports: %zu\n",importCount);
        printf("Verified IAT thunks: %zu\n",verified);
        printf("Scarlett registered: %zu\n",
            gateway.registeredCount());
        printf("Unsupported imports: %zu\n",
            gateway.unsupportedCount());
        printf("Gateway bytes: %zu\n",gateway.size());
        printf("Executable ranges: %zu\n",
            ExecutableRanges.size());

        puts("ACTUAL PE IMPORT GATEWAY PASSED");

        const long hostPage=sysconf(_SC_PAGESIZE);

        if(hostPage!=4096)
            throw std::runtime_error(
                "Unsupported host page size");

        const size_t tebSize=8192;
        const size_t stackSize=8ULL<<20;
        const size_t mappingSize=tebSize+stackSize;

        void* allocation=mmap(
            nullptr,mappingSize,
            PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANONYMOUS,-1,0);

        if(allocation==MAP_FAILED)
            throw std::runtime_error(
                "Actual TEB/stack allocation failed");

        struct MappingGuard {
            void* address;
            size_t size;
            ~MappingGuard(){
                munmap(address,size);
            }
        } mappingGuard{allocation,mappingSize};

        const uint64_t tebAddress=
            reinterpret_cast<uint64_t>(allocation);

        const uint64_t stackAddress=
            tebAddress+tebSize;

        const uint64_t stackTop=
            stackAddress+stackSize;

        auto tebPut64=[&](size_t offset,uint64_t value){
            memcpy(reinterpret_cast<void*>(
                tebAddress+offset),&value,8);
        };

        auto tebPut32=[&](size_t offset,uint32_t value){
            memcpy(reinterpret_cast<void*>(
                tebAddress+offset),&value,4);
        };

        tebPut64(0x00,UINT64_MAX);
        tebPut64(0x08,stackTop);
        tebPut64(0x10,stackAddress);
        tebPut64(0x30,tebAddress);
        tebPut64(0x40,1000);
        tebPut64(0x48,1);
        tebPut32(0x68,0);

        runtime.stackBase=stackAddress;
        runtime.stackSize=stackSize;

        bridge.stackBase=stackAddress;
        bridge.stackSize=stackSize;

        alien::connectRuntimeMemory(
            runtime.memory,loader,
            stackAddress,stackSize,
            tebAddress,tebSize,&moduleLinker);

        runtime.imports.selectThread(1,tebAddress);

        if(!loader.tls())
            throw std::runtime_error(
                "Actual PE TLS directory missing");

        alien::StaticTls staticTls;

        if(!staticTls.initialize(
            loader,runtime.memory,tebAddress))
            throw std::runtime_error(
                "Actual static TLS initialization failed");

        const auto& tls=*loader.tls();

        std::vector<uint8_t> actual(
            tls.initial_data.size()+tls.zero_fill);

        if(!actual.empty() &&
           runtime.memory.read(
               staticTls.block,actual)
               !=genesis::GuestMemory64::Fault::none)
            throw std::runtime_error(
                "Actual TLS block read failed");

        if(!tls.initial_data.empty() &&
           memcmp(actual.data(),
                  tls.initial_data.data(),
                  tls.initial_data.size())!=0)
            throw std::runtime_error(
                "Actual TLS template mismatch");

        for(size_t i=tls.initial_data.size();
            i<actual.size();++i){

            if(actual[i]!=0)
                throw std::runtime_error(
                    "Actual TLS zero-fill mismatch");
        }

        uint32_t index=UINT32_MAX;

        if(!loader.read(
            tls.index_address,&index,4) ||
            index!=0)
            throw std::runtime_error(
                "Actual TLS index mismatch");

        uint64_t vectorAddress=0;
        uint64_t blockAddress=0;

        memcpy(&vectorAddress,
            reinterpret_cast<const void*>(
                tebAddress+0x58),8);

        if(vectorAddress!=staticTls.vectorAddress)
            throw std::runtime_error(
                "Actual TEB TLS vector mismatch");

        memcpy(&blockAddress,
            reinterpret_cast<const void*>(
                vectorAddress),8);

        if(blockAddress!=staticTls.block)
            throw std::runtime_error(
                "Actual TLS vector entry mismatch");

        printf("\n=== ACTUAL THREAD ENVIRONMENT ===\n");

        printf("TEB: 0x%llx\n",
            (unsigned long long)tebAddress);

        printf("Stack base: 0x%llx\n",
            (unsigned long long)stackAddress);

        printf("Stack top: 0x%llx\n",
            (unsigned long long)stackTop);

        printf("Stack bytes: %zu\n",stackSize);

        printf("TLS template bytes: %zu\n",
            tls.initial_data.size());

        printf("TLS zero-fill bytes: %u\n",
            tls.zero_fill);

        printf("TLS index: %u\n",index);

        printf("TLS vector: 0x%llx\n",
            (unsigned long long)vectorAddress);

        printf("TLS block: 0x%llx\n",
            (unsigned long long)blockAddress);

        printf("TLS callbacks: %zu\n",
            staticTls.callbacks.size());

        for(const uint64_t callback:
            staticTls.callbacks){

            if(!bridge.executableAddress(callback))
                throw std::runtime_error(
                    "TLS callback outside executable range");

            printf("ACTUAL TLS CALLBACK READY: 0x%llx\n",
                (unsigned long long)callback);
        }

        puts("ACTUAL TEB INITIALIZATION PASSED");
        puts("ACTUAL STATIC TLS TEMPLATE PASSED");
        puts("ACTUAL TLS VECTOR PASSED");
        puts("ACTUAL TLS CALLBACK ADDRESSES PASSED");

        const size_t page=4096;

        // Dedicated callback return sentinel.
        void* trapMapping=mmap(
            nullptr,page,
            PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANONYMOUS,-1,0);

        if(trapMapping==MAP_FAILED)
            throw std::runtime_error(
                "Return trap allocation failed");

        MappingGuard trapGuard{trapMapping,page};

        memset(trapMapping,0xCC,page);

        if(mprotect(trapMapping,page,PROT_READ)!=0)
            throw std::runtime_error(
                "Return trap protection failed");

        const uint64_t returnTrap=
            reinterpret_cast<uint64_t>(trapMapping);

        if(!registerExecutableRange(returnTrap,page))
            throw std::runtime_error(
                "Return trap registration failed");

        // Disable fallback synthetic code ranges.
        CodeBase=0;
        CodeSize=0;
        HLECodeBase=0;

    FEXCore::Config::Initialize();
    FEXCore::Config::Load();
    FEXCore::Config::ReloadMetaLayer();

    FEXCore::Config::Set(
        FEXCore::Config::CONFIG_ENABLECODECACHINGWIP, "0");

    FEXCore::Config::Set(
        FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

    FEXCore::HostFeatures features{};
    features.SupportsAVXInst = true;
    features.ProcessFeatures.SupportsSVE128 = false;
    features.ProcessFeatures.SupportsSVE256 = false;

    printf("FEX AVX translation: %s\n",
           features.SupportsAVX() ? "ENABLED" : "DISABLED");


    features.ProcessFeatures.HostType =
        FEXCore::HostFeatures::HostTypeEnum::Linux;

    features.ProcessFeatures.Is64BitMode = 1;
    features.DCacheLineLog2 = 4;
    features.ProcessPID = getpid();

    // Conservative initial host feature configuration.
    // Advanced ARM extensions remain disabled.

    FEXCore::SignalDelegator signals;
    AlienSyscalls syscalls;

    auto ctx = Context::CreateNewContext(features);

    if (!ctx) {
        puts("Context creation failed");
        return 1;
    }

    ctx->SetSignalDelegator(&signals);
    ctx->SetSyscallHandler(&syscalls);

    if (!ctx->InitCore()) {
        puts("FEXCore initialization failed");
        return 1;
    }

    


        FEXCore::Core::CPUState initial{};

        initial.rip=staticTls.callbacks.front();
        initial.gs_cached=tebAddress;
        initial.gregs[4]=(stackTop-128)&~15ULL;

        auto* thread=ctx->CreateThread(&initial);

        if(!thread || !thread->CurrentFrame)
            throw std::runtime_error(
                "Actual guest thread creation failed");

    using CPUState = FEXCore::Core::CPUState;

    static CPUState::gdt_segment gdt[32]{};
    static CPUState::gdt_segment ldt[8192]{};

    auto& cs = gdt[CPUState::DEFAULT_USER_CS];

    cs.L = 1;
    cs.D = 0;
    cs.P = 1;
    cs.S = 1;
    cs.DPL = 3;
    cs.Type = 0xB;
    cs.G = 1;

    CPUState::SetGDTBase(&cs, 0);
    CPUState::SetGDTLimit(&cs, 0xFFFFF);

    auto& state = thread->CurrentFrame->State;

    state.segment_arrays[
        CPUState::SEGMENT_ARRAY_INDEX_GDT] = gdt;

    state.segment_arrays[
        CPUState::SEGMENT_ARRAY_INDEX_LDT] = ldt;

    state.cs_idx = CPUState::DEFAULT_USER_CS << 3;

    state.gs_cached = tebAddress;


    const size_t callretSize =
        Thread::CALLRET_STACK_SIZE;

    const size_t callretMappingSize =
        callretSize + page * 2;

    auto* callretMapping = static_cast<uint8_t*>(
        mmap(nullptr, callretMappingSize,
             PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS,
             -1, 0));

    if (callretMapping == MAP_FAILED) {
        perror("CALLRET mmap");
        return 1;
    }

    auto* callretBase = callretMapping + page;

    if (mprotect(callretBase, callretSize,
                 PROT_READ | PROT_WRITE) != 0) {
        perror("CALLRET mprotect");
        munmap(callretMapping, callretMappingSize);
        return 1;
    }

    thread->CallRetStackBase = callretBase;

    const uint64_t callretTop =
        reinterpret_cast<uint64_t>(
            callretBase + callretSize - 16);

    state.callret_sp = callretTop;

    alien::CallRetBridge callret{
        reinterpret_cast<uint64_t>(callretBase),
        callretTop
    };

    uint64_t crtOuterCallret=0;


    printf("CALLRET stack initialized: %zu bytes\n",
           callretSize);

    puts("64-bit guest GDT initialized");

    thread->CurrentFrame->Pointers
        .SynchronousExceptionHandler =
        reinterpret_cast<uintptr_t>(&ExceptionHandler);

    
    


        size_t completedCallbacks=0;
        bool executionFailed=false;

        for(const uint64_t callback:
            staticTls.callbacks){

            printf("\nEXECUTING ACTUAL TLS CALLBACK: "
                   "0x%llx\n",
                (unsigned long long)callback);

            const uint64_t entryRsp=
                ((stackTop-128)&~15ULL)-8;

            memset(reinterpret_cast<void*>(entryRsp),
                0,128);

            memcpy(reinterpret_cast<void*>(entryRsp),
                &returnTrap,8);

            state.rip=callback;

            state.gregs[1]=loader.base();
            state.gregs[2]=1;
            state.gregs[8]=0;
            state.gregs[9]=0;
            state.gregs[4]=entryRsp;

            state.gs_cached=tebAddress;
            state.callret_sp=callretTop;
            callret.pushSentinel(state.callret_sp);


            thread->CurrentFrame
                ->SynchronousFaultData={};

            UnexpectedSyscall=false;

            bool completed=false;

            for(unsigned iteration=0;
                iteration<4096;++iteration){

                SavedFrame=nullptr;

                fflush(stdout);

                if(setjmp(ExitPoint)==0){
                    
alien::HostFault::setThread(thread, ctx.get());
runtime.attachCpu(ctx.get(),thread);

ctx->ExecuteThread(thread);

                }

                if(!SavedFrame){

                    puts("FEX returned without guest frame");
                    break;
                }

                auto& frame=*SavedFrame;

                if(UnexpectedSyscall){

                    printf("UNEXPECTED GUEST SYSCALL "
                           "RIP=0x%llx\n",
                        (unsigned long long)
                        frame.State.rip);

                    break;
                }

                if(frame.SynchronousFaultData.Signal
                    !=FEXCore::Core::FAULT_SIGTRAP){

                    printf("GUEST EXCEPTION: "
                           "signal=%u RIP=0x%llx\n",
                        unsigned(frame.SynchronousFaultData
                            .Signal),
                        (unsigned long long)
                        frame.State.rip);

                    break;
                }

                if(frame.State.rip==returnTrap+1){

                    completed=
                        frame.State.gregs[4]==entryRsp+8;

                    if(!completed)
                        puts("CALLBACK STACK MISMATCH");

                    break;
                }

                try {

                    if(!bridge.dispatch(frame)){

                        printf("UNHANDLED GUEST TRAP: "
                               "RIP=0x%llx\n",
                            (unsigned long long)
                            frame.State.rip);

                        break;
                    }

                }catch(const std::exception& e){

                    fprintf(stderr,
                        "GUEST IMPORT FAILURE: %s\n",
                        e.what());

                    break;
                }


                callret.consumeHleReturn(
                    frame.State.callret_sp);

            }

            if(!completed){

                puts("ACTUAL TLS CALLBACK STOPPED");
                executionFailed=true;
                break;
            }

            ++completedCallbacks;

            printf("ACTUAL TLS CALLBACK COMPLETED: "
                   "0x%llx\n",
                (unsigned long long)callback);
        }



        alien::CrtInitializers crt;

        auto restoreCrtRegisters=[&](){

            ctx->SetFlagsFromCompactedEFLAGS(
                thread,crt.savedFlags);

            ctx->SetXMMRegistersFromState(
                thread,
                crt.savedXmm.data(),
                crt.savedYmm.data());

            state.mxcsr=crt.savedMxcsr;
        };

        bool entryAttempted=false;
        bool entryCompleted=false;

        if(!executionFailed &&
           completedCallbacks==staticTls.callbacks.size()){

            entryAttempted=true;

            const uint64_t entry=loader.entry();

            if(!bridge.executableAddress(entry))
                throw std::runtime_error(
                    "Invalid PE entry address");

            const uint64_t entryRsp=
                ((stackTop-256)&~15ULL)-8;

            memset(reinterpret_cast<void*>(entryRsp),
                0,256);

            memcpy(reinterpret_cast<void*>(entryRsp),
                &returnTrap,8);

            for(unsigned i=0;i<16;++i)
                state.gregs[i]=0;

            state.rip=entry;
            state.gregs[4]=entryRsp;
            state.gs_cached=tebAddress;
            state.callret_sp=callretTop;
            callret.pushSentinel(state.callret_sp);


            ctx->SetFlagsFromCompactedEFLAGS(
                thread,0x202);

            std::array<__uint128_t,16> zeroXmm{};
            std::array<__uint128_t,16> zeroYmm{};

            ctx->SetXMMRegistersFromState(
                thread,zeroXmm.data(),zeroYmm.data());

            state.mxcsr=0x1F80;

            thread->CurrentFrame
                ->SynchronousFaultData={};

            UnexpectedSyscall=false;

            const uint64_t initialHleCalls=
                bridge.calls;

            printf("\n=== ACTUAL PE ENTRY EXECUTION ===\n");

            printf("Entry RIP: 0x%llx\n",
                (unsigned long long)entry);

            printf("Initial RSP: 0x%llx\n",
                (unsigned long long)entryRsp);

            for(unsigned iteration=0;
                iteration<100000;++iteration){

                SavedFrame=nullptr;

                fflush(stdout);
                fflush(stderr);

                if(setjmp(ExitPoint)==0){
                    
alien::HostFault::setThread(thread, ctx.get());
runtime.attachCpu(ctx.get(),thread);

ctx->ExecuteThread(thread);

                }

                if(!SavedFrame){
                    puts("FEX returned without guest frame");
                    break;
                }

                auto& frame=*SavedFrame;

                if(UnexpectedSyscall){

                    printf("UNEXPECTED SYSCALL: "
                           "RIP=0x%llx\n",
                        (unsigned long long)
                        frame.State.rip);

                    break;
                }

                if(frame.SynchronousFaultData.Signal
                    !=FEXCore::Core::FAULT_SIGTRAP){

                    printf("GUEST EXCEPTION: "
                           "signal=%u RIP=0x%llx\n",
                        unsigned(frame.SynchronousFaultData
                            .Signal),
                        (unsigned long long)
                        frame.State.rip);

                    break;
                }


                
if(moduleExecutor.active() &&
           frame.State.rip==returnTrap+1){

            try {
                if(!moduleExecutor.finish(
                    frame,*ctx,thread))
                    break;

                if(!moduleExecutor.complete()){
                    if(!moduleExecutor.advance(
                        frame,bridge,*ctx,thread,
                        callret,returnTrap))
                        break;
                }else{
                    puts("[DLL INIT COMPLETE]");
                }
            }catch(const std::exception& e){
                fprintf(stderr,
                    "DLL INIT BLOCKER: %s\\n",
                    e.what());
                break;
            }

            continue;
        }

        if(guestCallback.active &&
   frame.State.rip == returnTrap+1) {

    guestCallback.finish(frame,*ctx,thread);
    callbackScheduler.complete(
        guestCallback.returnValue);

    puts("[CALLBACK] Guest execution completed");
    continue;
}

if(crt.active &&
                   frame.State.rip==returnTrap+1){

                    if(frame.State.gregs[4]!=
                       crt.callbackRsp+8){

                        puts("CRT CALLBACK STACK MISMATCH");
                        break;
                    }

                    const uint32_t result=
                        static_cast<uint32_t>(
                            frame.State.gregs[0]);

                    ++crt.completed;

                    printf("[CRT] Callback returned 0x%x\n",
                        result);

                    if((crt.checked && result!=0) ||
                       crt.next==crt.functions.size()){

                        crt.finish(frame,
                            crt.checked?result:0);

                        restoreCrtRegisters();

                        ++bridge.calls;

                    }else{

                        restoreCrtRegisters();

                        for(unsigned i=0;i<16;++i)
                            state.gregs[i]=crt.savedGprs[i];

                        crt.schedule(
                            frame,bridge,returnTrap);
                    }


                    state.callret_sp=crtOuterCallret;

                    if(crt.active)
                        callret.pushSentinel(
                            state.callret_sp);

                    continue;

                }

                if(frame.State.rip==returnTrap+1){

                    entryCompleted=
                        frame.State.gregs[4]==entryRsp+8;

                    puts(entryCompleted ?
                        "PE ENTRY RETURNED" :
                        "PE ENTRY STACK MISMATCH");

                    break;
                }


                try {

                    const auto hit=bridge.registry.find(
                        frame.State.rip-1);

                    if(hit!=bridge.registry.end()){

                        const auto& name=hit->second.name;

                        const bool checked=
                            name.ends_with("!_initterm_e");

                        const bool unchecked=
                            name.ends_with("!_initterm");

                        if(checked || unchecked){


                            callret.consumeHleReturn(
                                state.callret_sp);

                            crtOuterCallret=
                                state.callret_sp;

                            crt.prepare(
                                frame,loader,bridge,checked);

                            crt.savedFlags=
                                ctx->ReconstructCompactedEFLAGS(
                                    thread,false,nullptr,0);

                            ctx->ReconstructXMMRegisters(
                                thread,
                                crt.savedXmm.data(),
                                crt.savedYmm.data());

                            if(!crt.schedule(
                                    frame,bridge,returnTrap)){

                                crt.finish(frame,0);
                                restoreCrtRegisters();
                                ++bridge.calls;
                            }


                            state.callret_sp=
                                crtOuterCallret;

                            if(crt.active)
                                callret.pushSentinel(
                                    state.callret_sp);

                            continue;
                        }
                    }

                    if(!bridge.dispatch(frame)){


                        printf("UNHANDLED ENTRY TRAP: "
                               "RIP=0x%llx\n",
                            (unsigned long long)
                            frame.State.rip);

                        break;
                    }

                }catch(const std::exception& e){

                    fprintf(stderr,
                        "ENTRY IMPORT BLOCKER: %s\n",
                        e.what());

                    break;
                }


                callret.consumeHleReturn(
                    frame.State.callret_sp);
    if(!crt.active &&
           !guestCallback.active &&
           !moduleExecutor.active()){
        try {
            threadpool.pollTimers();

            callbackScheduler.schedule(
                guestCallback,
                frame,bridge,*ctx,thread,
                callret,returnTrap);
        } catch(const std::exception& e){
            fprintf(stderr,
                "CALLBACK BLOCKER: %s\n",
                e.what());
            break;
        }
    }


            }

            printf("\n=== PE ENTRY EXECUTION REPORT ===\n");

            printf("Entry HLE calls: %llu\n",
                (unsigned long long)
                (bridge.calls-initialHleCalls));

            printf("Final RIP: 0x%llx\n",
                (unsigned long long)state.rip);

            static const char* regNames[]={
                "RAX","RCX","RDX","RBX",
                "RSP","RBP","RSI","RDI",
                "R8","R9","R10","R11",
                "R12","R13","R14","R15"
            };

            for(unsigned i=0;i<16;++i){

                printf("%s=0x%016llx\n",
                    regNames[i],
                    (unsigned long long)state.gregs[i]);
            }

            puts(entryCompleted ?
                "PE ENTRY EXECUTION COMPLETED" :
                "PE ENTRY EXECUTION STOPPED");
        }

        printf("\n=== ACTUAL FEX EXECUTION REPORT ===\n");

        printf("Completed callbacks: %zu/%zu\n",
            completedCallbacks,
            staticTls.callbacks.size());

        printf("HLE calls: %llu\n",
            (unsigned long long)bridge.calls);

        printf("Final guest RIP: 0x%llx\n",
            (unsigned long long)state.rip);

        printf("Final guest RAX: 0x%llx\n",
            (unsigned long long)state.gregs[0]);

        
alien::HostFault::setThread(nullptr);
runtime.attachCpu(nullptr,nullptr);

ctx->DestroyThread(thread);


        munmap(callretMapping,callretMappingSize);

        ctx.reset();

        FEXCore::Config::Shutdown();

        if(executionFailed)
            puts("ACTUAL FEX TLS EXECUTION INCOMPLETE");
        else
            puts("ACTUAL FEX TLS EXECUTION PASSED");



        if(!staticTls.cleanup(
            runtime.memory,tebAddress))
            throw std::runtime_error(
                "Actual static TLS cleanup failed");

        puts("ACTUAL STATIC TLS CLEANUP PASSED");



        printf("PE entry-point execution: %s\n",
            !entryAttempted ? "NOT ATTEMPTED" :
            entryCompleted ? "RETURNED" : "STOPPED");

        if(entryAttempted && !entryCompleted){
            ExecutableRanges.clear();
            return 3;
        }


        if(executionFailed){
            ExecutableRanges.clear();
            return 2;
        }


        ExecutableRanges.clear();

        return 0;

    }catch(const std::exception& e){

        ExecutableRanges.clear();

        fprintf(stderr,"PE integration failed: %s\n",
            e.what());

        return 1;
    }
}

int main(int argc,char** argv) {

    if(argc==2)
        return probeActualPE(argv[1]);

    if(argc!=1)
        return 1;

    const size_t page = sysconf(_SC_PAGESIZE);

    auto* memory = static_cast<uint8_t*>(
        mmap(nullptr, page * 4,
             PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS,
             -1, 0));

    if (memory == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    auto* code = memory;
    auto* teb = memory + page;
    auto* stack = memory + page * 3;

    CodeBase = reinterpret_cast<uint64_t>(code);
    CodeSize = page;

    // Windows x64 guest program:
    // mov rax, rcx
    // add rax, rdx
    // add rax, r8
    // add rax, r9
    // mov rbx, gs:[0x30]
    // int3

    const uint8_t guest[] = {
        0x48, 0x83, 0xEC, 0x48,
        0xFF, 0x15, 0xF6, 0x00, 0x00, 0x00,
        0x48, 0x89, 0xC3,
        0xFF, 0x15, 0xF5, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xC3,
        0xFF, 0x15, 0xF4, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xD8,
        0x48, 0x83, 0xC4, 0x48,
        
    // mov r10, [r12]
    0x4D,0x8B,0x14,0x24,

    // mov [r13], r10
    0x4D,0x89,0x55,0x00,

    // mov r11, [r13]
    0x4D,0x8B,0x5D,0x00,

    // mov [r12+8], r11
    0x4D,0x89,0x5C,0x24,0x08,

    
    // mov r10, [r14]
    0x4D,0x8B,0x16,

    // mov [r15], r10
    0x4D,0x89,0x17,

    
    // mov r10, 0x4000000000
    0x49,0xBA,0x00,0x00,0x00,0x00,
    0x40,0x00,0x00,0x00,

    // mov ecx, [r10+8] (argc)
    0x41,0x8B,0x4A,0x08,

    // mov rdx, [r10+16] (argv)
    0x49,0x8B,0x52,0x10,

    // mov rdx, [rdx] (argv[0])
    0x48,0x8B,0x12,

    // movzx r8d, byte ptr [rdx]
    0x44,0x0F,0xB6,0x02,

    // mov dword ptr [r10], 0x12345678
    0x41,0xC7,0x02,0x78,0x56,0x34,0x12,

    
    // mov rbx, gs:[0x30]
    0x65,0x48,0x8B,0x1C,0x25,
    0x30,0x00,0x00,0x00,

    // mov rsi, gs:[0x40]
    0x65,0x48,0x8B,0x34,0x25,
    0x40,0x00,0x00,0x00,

    // mov rdi, gs:[0x48]
    0x65,0x48,0x8B,0x3C,0x25,
    0x48,0x00,0x00,0x00,

    // mov r10, gs:[0x08]
    0x65,0x4C,0x8B,0x14,0x25,
    0x08,0x00,0x00,0x00,

    // mov r11, gs:[0x10]
    0x65,0x4C,0x8B,0x1C,0x25,
    0x10,0x00,0x00,0x00,

    // mov qword ptr gs:[0x1480], 0x12345678
    0x65,0x48,0xC7,0x04,0x25,
    0x80,0x14,0x00,0x00,
    0x78,0x56,0x34,0x12,

    
    // mov r9d, gs:[0x68]
    0x65,0x44,0x8B,0x0C,0x25,
    0x68,0x00,0x00,0x00,

    // mov dword ptr gs:[0x68], 0x5678
    0x65,0xC7,0x04,0x25,
    0x68,0x00,0x00,0x00,
    0x78,0x56,0x00,0x00,

    0xCC
    };

    memcpy(code, guest, sizeof(guest));

    alien::ScarlettDispatch runtime;
    runtime.stackBase =
        reinterpret_cast<uint64_t>(stack);
    runtime.stackSize = page;


    if (!runtime.initialize()) {
        puts("Scarlett initialization failed");
        return 1;
    }

    const char* dll =
        "api-ms-win-core-processthreads-l1-1-0.dll";

    const char* names[] = {
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "GetCurrentProcess"
    };

    uint64_t bindings[3]{};

    for (unsigned i = 0; i < 3; ++i) {
        bindings[i] = runtime.bind(dll, names[i]);

        if (!bindings[i]) {
            printf("Unresolved: %s\n", names[i]);
            return 1;
        }

        code[0x200 + i * 16] = 0xCC;
    }

    alien::Pe64Image pe;

    pe.image_base = 0x180000000ULL;
    pe.image_size = page * 3;
    pe.header_size = page;
    pe.entry_rva = page;
    pe.image.resize(pe.image_size);

    pe.sections.push_back({
        ".text", uint32_t(page),
        uint32_t(page), 0, 0, 0x60000000u
    });

    pe.sections.push_back({
        ".idata", uint32_t(page * 2),
        uint32_t(page), 0, 0, 0xc0000000u
    });

    // Copy guest instructions into the PE image.
    memcpy(pe.image.data() + page,
           guest, sizeof(guest));

    // Rewrite RIP-relative CALL displacements.
    const unsigned callOffsets[] = {4,13,22};

    for (unsigned i = 0; i < 3; ++i) {
        const uint32_t slot = page * 2 + i * 8;

        const int32_t displacement =
            int32_t(slot) -
            int32_t(page + callOffsets[i] + 6);

        memcpy(pe.image.data() + page +
               callOffsets[i] + 2,
               &displacement, 4);

        pe.imports.push_back({
            dll, names[i], 0, false, slot
        });
    }

    
    // Synthetic PE64 static TLS directory.
    const uint64_t tlsDir=page*2+0x100;
    const uint64_t tlsTemplate=page*2+0x180;
    const uint64_t tlsIndex=page*2+0x200;
    const uint64_t tlsCallbacks=page*2+0x220;

    const uint64_t callback1=page+0x400;
    const uint64_t callback2=page+0x440;
    const uint64_t callbackReturn=page+0x480;

    auto pePut64=[&](uint64_t rva,uint64_t value){
        memcpy(pe.image.data()+rva,&value,8);
    };

    auto pePut32=[&](uint64_t rva,uint32_t value){
        memcpy(pe.image.data()+rva,&value,4);
    };

    pe.tls_directory=alien::PeTlsDirectory{
        uint32_t(tlsDir),40
    };

    pePut64(tlsDir,pe.image_base+tlsTemplate);
    pePut64(tlsDir+8,pe.image_base+tlsTemplate+8);
    pePut64(tlsDir+16,pe.image_base+tlsIndex);
    pePut64(tlsDir+24,pe.image_base+tlsCallbacks);

    pePut32(tlsDir+32,24);
    pePut32(tlsDir+36,0x500000);

    pePut64(tlsTemplate,0x1122334455667788ULL);
    pePut32(tlsIndex,UINT32_MAX);

    pePut64(tlsCallbacks,pe.image_base+callback1);
    pePut64(tlsCallbacks+8,pe.image_base+callback2);
    pePut64(tlsCallbacks+16,0);

    // Callback 1:
    // Read GS:[0x58], dereference TLS vector,
    // write DLL_PROCESS_ATTACH reason to TLS+8.

    uint8_t cb1[]={
        // sub rsp,0x48
        0x48,0x83,0xEC,0x48,

        // call qword ptr [rip+disp32]
        0xFF,0x15,0x00,0x00,0x00,0x00,

        // add rsp,0x48
        0x48,0x83,0xC4,0x48,

        // mov rdx,gs:[0x58]
        0x65,0x48,0x8B,0x14,0x25,
        0x58,0x00,0x00,0x00,

        // mov rdx,[rdx]
        0x48,0x8B,0x12,

        // mov [rdx+8],rax
        0x48,0x89,0x42,0x08,

        // ret
        0xC3
    };

    const int32_t callbackDisp=
        int32_t(page*2)-int32_t(callback1+10);

    memcpy(cb1+6,&callbackDisp,4);


    // Callback 2:
    // Read callback 1's value, increment it,
    // and store the result at TLS+16.
    const uint8_t cb2[]={
        0x65,0x48,0x8B,0x04,0x25,
        0x58,0x00,0x00,0x00,
        0x48,0x8B,0x00,
        0x48,0x8B,0x50,0x08,
        0x48,0xFF,0xC2,
        0x48,0x89,0x50,0x10,
        0xC3
    };

    memcpy(pe.image.data()+callback1,
           cb1,sizeof(cb1));

    memcpy(pe.image.data()+callback2,
           cb2,sizeof(cb2));

    pe.image[callbackReturn]=std::byte{0xCC};

    const uint64_t thunkBase = CodeBase;
    HLECodeBase = thunkBase;

    alien::DirectPeLoader loader;

    loader.load(std::move(pe), 0,
        [&](const alien::PeImport& imp)
            -> std::optional<uint64_t> {

            for (unsigned i = 0; i < 3; ++i) {
                if (imp.module == dll &&
                    imp.symbol == names[i])
                    return thunkBase + 0x200 + i * 16;
            }

            return std::nullopt;
        });

    
    alien::connectRuntimeMemory(
        runtime.memory, loader,
        reinterpret_cast<uint64_t>(stack), page,
        reinterpret_cast<uint64_t>(teb), page * 2);

    using Fault = genesis::GuestMemory64::Fault;

    const uint64_t stackAddress =
        reinterpret_cast<uint64_t>(stack);

    const uint64_t tebTestAddress =
        reinterpret_cast<uint64_t>(teb) + 0x100;

    std::array<uint8_t,8> pattern{
        0x88,0x77,0x66,0x55,
        0x44,0x33,0x22,0x11
    };

    for (uint64_t address :
            {stackAddress, tebTestAddress}) {

        if (runtime.memory.write(address,pattern)
                != Fault::none)
            return 1;

        uint64_t actual = 0;

        memcpy(&actual,
               reinterpret_cast<void*>(address),8);

        if (actual != 0x1122334455667788ULL)
            return 1;

        actual = 0x8877665544332211ULL;

        memcpy(reinterpret_cast<void*>(address),
               &actual,8);

        std::array<uint8_t,8> output{};

        if (runtime.memory.read(address,output)
                != Fault::none ||
            output[0] != 0x11 ||
            output[7] != 0x88)
            return 1;

        if (runtime.memory.check(address,1,4)
                != Fault::permission)
            return 1;

        memset(reinterpret_cast<void*>(address),0,8);
    }

    puts("SHARED STACK MEMORY PASSED");
    puts("SHARED TEB MEMORY PASSED");

    {
        const char* heapDll =
            "api-ms-win-crt-heap-l1-1-0.dll";

        auto mallocStub=runtime.bind(heapDll,"malloc");
        auto callocStub=runtime.bind(heapDll,"calloc");
        auto reallocStub=runtime.bind(heapDll,"realloc");
        auto freeStub=runtime.bind(heapDll,"free");

        if(!mallocStub || !callocStub ||
           !reallocStub || !freeStub)
            return 1;

        uint64_t ptr=0;

        if(!runtime.imports.dispatch(
            mallocStub,runtime.memory,4096,ptr))
            return 1;

        if(!ptr ||
           ptr<genesis::GuestMemory64::DirectHeapBase ||
           ptr>=genesis::GuestMemory64::DirectHeapLimit)
            return 1;

        const uint64_t magic=0x1122334455667788ULL;

        memcpy(reinterpret_cast<void*>(ptr),&magic,8);

        std::array<uint8_t,8> bytes{};

        if(runtime.memory.read(ptr,bytes)!=Fault::none)
            return 1;

        uint64_t actual=0;
        memcpy(&actual,bytes.data(),8);

        if(actual!=magic)
            return 1;

        puts("NATIVE MALLOC SHARED ACCESS PASSED");

        uint64_t resized=0;

        if(!runtime.imports.dispatch(
            reallocStub,runtime.memory,
            ptr,resized,8192) || !resized)
            return 1;

        actual=0;
        memcpy(&actual,
            reinterpret_cast<const void*>(resized),8);

        if(actual!=magic)
            return 1;

        puts("NATIVE REALLOC PRESERVATION PASSED");

        uint64_t zero=0;

        if(!runtime.imports.dispatch(
            callocStub,runtime.memory,16,zero,32)
            || !zero)
            return 1;

        for(unsigned i=0;i<512;++i)
            if(reinterpret_cast<const uint8_t*>(zero)[i])
                return 1;

        puts("NATIVE CALLOC ZEROING PASSED");

        uint64_t ignored=0;

        if(!runtime.imports.dispatch(
            freeStub,runtime.memory,resized,ignored))
            return 1;

        if(!runtime.imports.dispatch(
            freeStub,runtime.memory,zero,ignored))
            return 1;

        if(runtime.memory.directHeapCount()!=0)
            return 1;

        if(runtime.memory.check(
            resized,1,genesis::GuestMemory64::Read)
            !=Fault::unmapped)
            return 1;

        puts("NATIVE FREE AND CLEANUP PASSED");

        const char* vmDll=
            "api-ms-win-core-memory-l1-1-0.dll";

        auto alloc=runtime.bind(vmDll,"VirtualAlloc");
        auto release=runtime.bind(vmDll,"VirtualFree");
        auto protect=runtime.bind(vmDll,"VirtualProtect");

        if(!alloc || !release || !protect)
            return 1;

        uint64_t base=0;

        if(!runtime.imports.dispatch(
            alloc,runtime.memory,
            0,base,65536,0x2000,4) || !base)
            return 1;

        if(runtime.memory.check(base,1,1)
            !=Fault::unmapped)
            return 1;

        puts("NATIVE VIRTUAL RESERVE PASSED");

        uint64_t result=0;

        if(!runtime.imports.dispatch(
            alloc,runtime.memory,
            base,result,8192,0x1000,4)
            || result!=base)
            return 1;

        const uint64_t vmMagic=0x123456789abcdef0ULL;

        memcpy(reinterpret_cast<void*>(base),
               &vmMagic,8);

        std::array<uint8_t,8> vmBytes{};

        if(runtime.memory.read(base,vmBytes)
            !=Fault::none)
            return 1;

        uint64_t vmActual=0;
        memcpy(&vmActual,vmBytes.data(),8);

        if(vmActual!=vmMagic)
            return 1;

        puts("NATIVE VIRTUAL COMMIT PASSED");

        uint64_t oldPtr=
            reinterpret_cast<uint64_t>(stack)+0x100;

        if(!runtime.imports.dispatch(
            protect,runtime.memory,
            base,result,4096,2,oldPtr)
            || result!=1)
            return 1;

        uint32_t oldProtection=0;

        memcpy(&oldProtection,
            reinterpret_cast<const void*>(oldPtr),4);

        if(oldProtection!=4 ||
           runtime.memory.write(base,vmBytes)
               !=Fault::permission)
            return 1;

        puts("NATIVE VIRTUAL PROTECT PASSED");

        if(!runtime.imports.dispatch(
            release,runtime.memory,
            base,result,8192,0x4000)
            || result!=1)
            return 1;

        if(runtime.memory.check(base,1,1)
            !=Fault::unmapped)
            return 1;

        puts("NATIVE VIRTUAL DECOMMIT PASSED");

        if(!runtime.imports.dispatch(
            alloc,runtime.memory,
            base,result,8192,0x1000,4)
            || result!=base)
            return 1;

        vmActual=1;

        memcpy(&vmActual,
            reinterpret_cast<const void*>(base),8);

        if(vmActual!=0)
            return 1;

        puts("NATIVE VIRTUAL RECOMMIT ZEROING PASSED");

        if(!runtime.imports.dispatch(
            release,runtime.memory,
            base,result,0,0x8000)
            || result!=1)
            return 1;

        if(runtime.memory.nativeReservationCount()!=0 ||
           runtime.memory.reservationCommittedPages()!=0)
            return 1;

        puts("NATIVE VIRTUAL RELEASE PASSED");

    }



    printf("PE imports resolved: %zu\n",
           size_t(loader.imports().resolved));

    if (loader.imports().resolved != 3 ||
        !loader.imports().unresolved.empty())
        return 1;

    CodeBase = loader.entry();
    CodeSize = page;

    const uint64_t tebAddress =
        reinterpret_cast<uint64_t>(teb);

    
    auto tebPut64=[&](size_t offset,uint64_t value){
        memcpy(teb+offset,&value,8);
    };

    auto tebPut32=[&](size_t offset,uint32_t value){
        memcpy(teb+offset,&value,4);
    };

    tebPut64(0x00,UINT64_MAX);
    tebPut64(0x08,
        reinterpret_cast<uint64_t>(stack+page));
    tebPut64(0x10,
        reinterpret_cast<uint64_t>(stack));

    tebPut64(0x30,tebAddress);

    // CLIENT_ID
    tebPut64(0x40,1000);
    tebPut64(0x48,1);

    // LastErrorValue
    tebPut32(0x68,0);

    // Initial TLS slots.
    memset(teb+0x1480,0,64*8);

    runtime.imports.selectThread(1,tebAddress);


    constexpr uint64_t tlsNative=0x1FFFFF0000ULL;

    if(runtime.memory.reserve(tlsNative,8192)
        !=genesis::GuestMemory64::Fault::none)
        return 1;

    if(runtime.memory.commit(tlsNative,8192,3)
        !=genesis::GuestMemory64::Fault::none)
        return 1;

    tebPut64(0x1780,tlsNative);

    runtime.imports.enableNativeTls();

    const char* tlsDll=
        "api-ms-win-core-processthreads-l1-1-0.dll";

    const auto tlsAlloc=runtime.bind(tlsDll,"TlsAlloc");
    const auto tlsFree=runtime.bind(tlsDll,"TlsFree");
    const auto tlsGet=runtime.bind(tlsDll,"TlsGetValue");
    const auto tlsSet=runtime.bind(tlsDll,"TlsSetValue");

    if(!tlsAlloc || !tlsFree || !tlsGet || !tlsSet)
        return 1;

    auto tlsCall=[&](uint64_t api,uint64_t a,
                     uint64_t b,uint64_t& result){
        return runtime.imports.dispatch(
            api,runtime.memory,a,result,b);
    };

    uint64_t tlsResult=0;

    for(uint32_t i=0;i<1088;++i){
        if(!tlsCall(tlsAlloc,0,0,tlsResult)
           || tlsResult!=i)
            return 1;

        if(!tlsCall(tlsSet,i,0xA1100000ULL+i,tlsResult)
           || tlsResult!=1)
            return 1;
    }

    puts("ALL 1088 NATIVE TLS INDICES ALLOCATED");

    if(!tlsCall(tlsAlloc,0,0,tlsResult)
       || tlsResult!=UINT32_MAX)
        return 1;

    puts("TLS EXHAUSTION HANDLING PASSED");

    for(uint32_t i=0;i<1088;++i){
        if(!tlsCall(tlsGet,i,0,tlsResult)
           || tlsResult!=0xA1100000ULL+i)
            return 1;
    }

    puts("ALL NATIVE TLS VALUES VERIFIED");

    for(uint32_t i=0;i<1088;++i){
        if(!tlsCall(tlsFree,i,0,tlsResult)
           || tlsResult!=1)
            return 1;
    }

    if(!tlsCall(tlsAlloc,0,0,tlsResult)
       || tlsResult!=0)
        return 1;

    if(!tlsCall(tlsGet,0,0,tlsResult)
       || tlsResult!=0)
        return 1;

    puts("TLS SLOT REUSE AND ZEROING PASSED");

    const char* errorDll=
        "api-ms-win-core-errorhandling-l1-1-0.dll";

    const auto errorSet=
        runtime.bind(errorDll,"SetLastError");

    const auto errorGet=
        runtime.bind(errorDll,"GetLastError");

    if(!errorSet || !errorGet)
        return 1;

    auto errorCall=[&](uint64_t api,uint64_t arg,
                       uint64_t& result){
        return runtime.imports.syncLastErrorFromTeb(
                   runtime.memory) &&
               runtime.imports.dispatch(
                   api,runtime.memory,arg,result) &&
               runtime.imports.syncLastErrorToTeb(
                   runtime.memory);
    };

    uint64_t errorResult=0;
    uint32_t nativeError=0;

    if(!errorCall(errorSet,0x1234,errorResult))
        return 1;

    memcpy(&nativeError,teb+0x68,4);

    if(nativeError!=0x1234)
        return 1;

    puts("SETLASTERROR TO NATIVE TEB PASSED");

    if(!errorCall(errorGet,0,errorResult)
       || errorResult!=0x1234)
        return 1;

    puts("GETLASTERROR PRESERVATION PASSED");

    if(!errorCall(tlsGet,9999,errorResult)
       || errorResult!=0)
        return 1;

    memcpy(&nativeError,teb+0x68,4);

    if(nativeError!=87)
        return 1;

    puts("TLS FAILURE LASTERROR PROPAGATION PASSED");

    if(!errorCall(tlsGet,0,errorResult))
        return 1;

    memcpy(&nativeError,teb+0x68,4);

    if(nativeError!=0)
        return 1;

    puts("TLS SUCCESS LASTERROR CLEARING PASSED");

    {
        const char* flsDll=
            "api-ms-win-core-fibers-l1-1-0.dll";

        const auto flsAlloc=
            runtime.bind(flsDll,"FlsAlloc");
        const auto flsFree=
            runtime.bind(flsDll,"FlsFree");
        const auto flsGet=
            runtime.bind(flsDll,"FlsGetValue");
        const auto flsSet=
            runtime.bind(flsDll,"FlsSetValue");

        if(!flsAlloc || !flsFree ||
           !flsGet || !flsSet)
            return 1;

        auto flsCall=[&](uint64_t api,
                         uint64_t a,
                         uint64_t b,
                         uint64_t& result){
            return
                runtime.imports.syncLastErrorFromTeb(
                    runtime.memory) &&
                runtime.imports.dispatch(
                    api,runtime.memory,a,result,b) &&
                runtime.imports.syncLastErrorToTeb(
                    runtime.memory);
        };

        uint64_t result=0;

        // Validate every currently supported FLS index.
        for(uint32_t i=0;i<128;++i){
            if(!flsCall(flsAlloc,0,0,result)
               || result!=i)
                return 1;

            if(!flsCall(flsGet,i,0,result)
               || result!=0)
                return 1;

            if(!flsCall(flsSet,i,
                0xF1500000ULL+i,result)
               || result!=1)
                return 1;
        }

        puts("ALL 128 FLS INDICES ALLOCATED");

        if(!flsCall(flsAlloc,0,0,result)
           || result!=UINT32_MAX)
            return 1;

        puts("FLS EXHAUSTION HANDLING PASSED");

        for(uint32_t i=0;i<128;++i){
            if(!flsCall(flsGet,i,0,result)
               || result!=0xF1500000ULL+i)
                return 1;
        }

        puts("ALL FLS VALUES VERIFIED");

        for(uint32_t i=0;i<128;++i){
            if(!flsCall(flsFree,i,0,result)
               || result!=1)
                return 1;
        }

        if(!flsCall(flsAlloc,0,0,result)
           || result!=0)
            return 1;

        if(!flsCall(flsGet,0,0,result)
           || result!=0)
            return 1;

        puts("FLS SLOT REUSE AND ZEROING PASSED");

        if(!flsCall(flsGet,9999,0,result)
           || result!=0)
            return 1;

        uint32_t flsError=0;
        memcpy(&flsError,teb+0x68,4);

        if(flsError!=87)
            return 1;

        puts("FLS LASTERROR PROPAGATION PASSED");

        if(!flsCall(flsFree,0,0,result)
           || result!=1)
            return 1;

        puts("FLS CLEANUP PASSED");
    }


    if(!errorCall(errorSet,0x1234,errorResult))
        return 1;



    puts("EXPANDED NATIVE TEB INITIALIZED");


    if (mprotect(code, page, PROT_READ) != 0) {
        perror("mprotect");
        return 1;
    }

    FEXCore::Config::Initialize();
    FEXCore::Config::Load();
    FEXCore::Config::ReloadMetaLayer();

    FEXCore::Config::Set(
        FEXCore::Config::CONFIG_ENABLECODECACHINGWIP, "0");

    FEXCore::Config::Set(
        FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

    FEXCore::HostFeatures features{};
    features.SupportsAVXInst = true;
    features.ProcessFeatures.SupportsSVE128 = false;
    features.ProcessFeatures.SupportsSVE256 = false;

    printf("FEX AVX translation: %s\n",
           features.SupportsAVX() ? "ENABLED" : "DISABLED");


    features.ProcessFeatures.HostType =
        FEXCore::HostFeatures::HostTypeEnum::Linux;

    features.ProcessFeatures.Is64BitMode = 1;
    features.DCacheLineLog2 = 4;
    features.ProcessPID = getpid();

    // Conservative initial host feature configuration.
    // Advanced ARM extensions remain disabled.

    FEXCore::SignalDelegator signals;
    AlienSyscalls syscalls;

    auto ctx = Context::CreateNewContext(features);

    if (!ctx) {
        puts("Context creation failed");
        return 1;
    }

    ctx->SetSignalDelegator(&signals);
    ctx->SetSyscallHandler(&syscalls);

    if (!ctx->InitCore()) {
        puts("FEXCore initialization failed");
        return 1;
    }

    
    const auto heapApi=runtime.bind(
        "api-ms-win-crt-heap-l1-1-0.dll","malloc");

    const auto virtualApi=runtime.bind(
        "api-ms-win-core-memory-l1-1-0.dll",
        "VirtualAlloc");

    uint64_t guestHeap=0;
    uint64_t guestVirtual=0;

    if(!heapApi || !virtualApi)
        return 1;

    if(!runtime.imports.dispatch(
        heapApi,runtime.memory,4096,guestHeap)
        || !guestHeap)
        return 1;

    if(!runtime.imports.dispatch(
        virtualApi,runtime.memory,
        0,guestVirtual,4096,0x3000,4)
        || !guestVirtual)
        return 1;

    constexpr uint64_t guestMagic=
        0xA11E0503C1234567ULL;

    std::array<uint8_t,8> seed{};
    memcpy(seed.data(),&guestMagic,8);

    if(runtime.memory.write(guestHeap,seed)
        !=genesis::GuestMemory64::Fault::none)
        return 1;

    printf("Guest heap: 0x%llx\n",
        (unsigned long long)guestHeap);

    printf("Guest virtual memory: 0x%llx\n",
        (unsigned long long)guestVirtual);

    
    constexpr uint64_t sparseBase=
        genesis::GuestMemory64::DirectSparseBase;

    constexpr uint64_t sparseSize=16ULL<<30;

    constexpr uint64_t sparseEnd=
        sparseBase+sparseSize-4096;

    if(runtime.memory.mapSparse(
        sparseBase,sparseSize,3)
        !=genesis::GuestMemory64::Fault::none)
        return 1;

    std::array<uint8_t,8> sparseSeed{};
    memcpy(sparseSeed.data(),&guestMagic,8);

    if(runtime.memory.write(
        sparseBase,sparseSeed)
        !=genesis::GuestMemory64::Fault::none)
        return 1;

    puts("16 GIB NATIVE SPARSE MAPPING PASSED");

    
    alien::StaticTls staticTls;

    if(!staticTls.initialize(
        loader,runtime.memory,tebAddress)){
        puts("STATIC TLS INITIALIZATION FAILED");
        return 1;
    }

    if(staticTls.callbacks.size()!=2)
        return 1;

    uint32_t staticIndex=UINT32_MAX;

    if(!loader.read(
        loader.base()+tlsIndex,
        &staticIndex,4) ||
        staticIndex!=0)
        return 1;

    puts("PE STATIC TLS INDEX PASSED");

    std::array<uint8_t,32> staticData{};

    if(runtime.memory.read(
        staticTls.block,staticData)
        !=Fault::none)
        return 1;

    uint64_t templateValue=0;
    memcpy(&templateValue,staticData.data(),8);

    if(templateValue!=0x1122334455667788ULL)
        return 1;

    puts("STATIC TLS TEMPLATE COPY PASSED");

    for(size_t i=8;i<staticData.size();++i){
        if(staticData[i]!=0)
            return 1;
    }

    puts("STATIC TLS ZERO FILL PASSED");

    if(staticTls.block%16)
        return 1;

    puts("STATIC TLS ALIGNMENT PASSED");

    uint64_t vectorPointer=0;
    memcpy(&vectorPointer,teb+0x58,8);

    if(vectorPointer!=staticTls.vectorAddress)
        return 1;

    puts("NATIVE STATIC TLS VECTOR PASSED");

    FEXCore::Core::CPUState initial{};
    initial.gregs[14]=sparseBase;
    initial.gregs[15]=sparseEnd;

    initial.gregs[12]=guestHeap;
    initial.gregs[13]=guestVirtual;


    initial.rip = CodeBase;
    initial.gs_cached = tebAddress;

    initial.gregs[1] = 10; // RCX
    initial.gregs[2] = 20; // RDX
    initial.gregs[8] = 30; // R8
    initial.gregs[9] = 40; // R9

    initial.gregs[4] =
        reinterpret_cast<uint64_t>(stack + page - 40);

    auto* thread = ctx->CreateThread(&initial);

    if (!thread || !thread->CurrentFrame) {
        puts("Guest thread creation failed");
        return 1;
    }

    using CPUState = FEXCore::Core::CPUState;

    static CPUState::gdt_segment gdt[32]{};
    static CPUState::gdt_segment ldt[8192]{};

    auto& cs = gdt[CPUState::DEFAULT_USER_CS];

    cs.L = 1;
    cs.D = 0;
    cs.P = 1;
    cs.S = 1;
    cs.DPL = 3;
    cs.Type = 0xB;
    cs.G = 1;

    CPUState::SetGDTBase(&cs, 0);
    CPUState::SetGDTLimit(&cs, 0xFFFFF);

    auto& state = thread->CurrentFrame->State;

    state.segment_arrays[
        CPUState::SEGMENT_ARRAY_INDEX_GDT] = gdt;

    state.segment_arrays[
        CPUState::SEGMENT_ARRAY_INDEX_LDT] = ldt;

    state.cs_idx = CPUState::DEFAULT_USER_CS << 3;

    state.gs_cached = tebAddress;


    const size_t callretSize =
        Thread::CALLRET_STACK_SIZE;

    const size_t callretMappingSize =
        callretSize + page * 2;

    auto* callretMapping = static_cast<uint8_t*>(
        mmap(nullptr, callretMappingSize,
             PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS,
             -1, 0));

    if (callretMapping == MAP_FAILED) {
        perror("CALLRET mmap");
        return 1;
    }

    auto* callretBase = callretMapping + page;

    if (mprotect(callretBase, callretSize,
                 PROT_READ | PROT_WRITE) != 0) {
        perror("CALLRET mprotect");
        munmap(callretMapping, callretMappingSize);
        return 1;
    }

    thread->CallRetStackBase = callretBase;

    const uint64_t callretTop =
        reinterpret_cast<uint64_t>(
            callretBase + callretSize - 16);

    state.callret_sp = callretTop;

    printf("CALLRET stack initialized: %zu bytes\n",
           callretSize);

    puts("64-bit guest GDT initialized");

    thread->CurrentFrame->Pointers
        .SynchronousExceptionHandler =
        reinterpret_cast<uintptr_t>(&ExceptionHandler);

    
    
    alien::HLEBridge bridge;

    bridge.stackBase =
        reinterpret_cast<uint64_t>(stack);
    bridge.stackSize = page;
    bridge.codeBase = CodeBase;
    bridge.codeSize = page;


    uint64_t expected[3]{};

    // Obtain reference results from Scarlett itself.
    for (unsigned i = 0; i < 3; ++i) {
        if (!runtime.imports.dispatch(
                bindings[i], runtime.memory,
                0, expected[i])) {
            puts("Reference dispatch failed");
            return 1;
        }

        bridge.bind(
            thunkBase + 0x200 + i * 16,
            names[i],
            [&, i](Frame& frame) -> uint64_t {
                return runtime.invoke(
                    bindings[i], frame);
            });
    }


    std::array<uint64_t,16> savedGprs{};

    for(size_t i=0;i<16;++i)
        savedGprs[i]=state.gregs[i];

    
    const uint32_t savedFlags=
        ctx->ReconstructCompactedEFLAGS(
            thread,false,nullptr,0);

    std::array<__uint128_t,16> savedXmm{};
    std::array<__uint128_t,16> savedYmm{};

    ctx->ReconstructXMMRegisters(
        thread,savedXmm.data(),savedYmm.data());

    const uint32_t savedMxcsr=state.mxcsr;

    const uint64_t savedRip=state.rip;
    const uint64_t savedGs=state.gs_cached;
    const uint64_t savedCallret=state.callret_sp;

    auto restoreGuestState=[&](){
        for(size_t i=0;i<16;++i)
            state.gregs[i]=savedGprs[i];

        state.rip=savedRip;
        state.gs_cached=savedGs;
        state.callret_sp=savedCallret;

        ctx->SetFlagsFromCompactedEFLAGS(
            thread,savedFlags);

        ctx->SetXMMRegistersFromState(
            thread,savedXmm.data(),savedYmm.data());

        state.mxcsr=savedMxcsr;

    };


    const uint64_t returnTrap=
        loader.base()+callbackReturn;

    for(const uint64_t callback:staticTls.callbacks){

        restoreGuestState();

        const uint64_t callbackRsp=
            (reinterpret_cast<uint64_t>(
                stack+page)-128)&~15ULL;

        // Windows x64 function entry: RSP % 16 == 8.
        const uint64_t entryRsp=callbackRsp-8;

        memcpy(reinterpret_cast<void*>(entryRsp),
               &returnTrap,8);

        state.rip=callback;
        state.gregs[1]=loader.base();
        state.gregs[2]=1;
        state.gregs[8]=0;
        state.gregs[4]=entryRsp;
        state.callret_sp=callretTop;

        thread->CurrentFrame->SynchronousFaultData={};

        SavedFrame=nullptr;
        UnexpectedSyscall=false;


        bool callbackCompleted=false;

        for(unsigned dispatchCount=0;
            dispatchCount<64;++dispatchCount){

            SavedFrame=nullptr;

            if(setjmp(ExitPoint)==0){
                
alien::HostFault::setThread(thread, ctx.get());
runtime.attachCpu(ctx.get(),thread);

ctx->ExecuteThread(thread);

            }

            if(!SavedFrame || UnexpectedSyscall)
                break;

            if(SavedFrame->SynchronousFaultData.Signal
                !=FEXCore::Core::FAULT_SIGTRAP)
                break;

            if(SavedFrame->State.rip==returnTrap+1){
                callbackCompleted=
                    SavedFrame->State.gregs[4]
                    ==entryRsp+8;
                break;
            }

            if(!bridge.dispatch(*SavedFrame)){
                printf("Unhandled callback trap: 0x%llx\n",
                    (unsigned long long)
                    SavedFrame->State.rip);
                break;
            }

            SavedFrame->State.callret_sp=callretTop;
        }

        if(!callbackCompleted){
            puts("TLS CALLBACK DISPATCH FAILED");
            return 1;
        }

        printf("FEX TLS CALLBACK PASSED: 0x%llx\n",
            (unsigned long long)callback);
    }

    std::array<uint8_t,16> callbackResults{};

    if(runtime.memory.read(
        staticTls.block+8,callbackResults)
        !=Fault::none)
        return 1;

    uint64_t firstResult=0;
    uint64_t secondResult=0;

    memcpy(&firstResult,callbackResults.data(),8);
    memcpy(&secondResult,callbackResults.data()+8,8);

    
    if(firstResult!=expected[0] ||
       secondResult!=expected[0]+1 ||
       bridge.calls!=1 ||
       runtime.calls!=1){

        puts("TLS CALLBACK ORDER VALIDATION FAILED");
        return 1;
    }

    puts("FEX STATIC TLS DEREFERENCE PASSED");
    puts("TLS CALLBACK EXECUTION ORDER PASSED");

    puts("FEX TLS CALLBACK TO HLE PASSED");

    printf("Callback API result: %llu\n",
        (unsigned long long)firstResult);

    printf("Second callback result: %llu\n",
        (unsigned long long)secondResult);

    const uint64_t callbackHleCalls=bridge.calls;
    const uint64_t callbackRuntimeCalls=runtime.calls;

    bridge.codeSize=sizeof(guest);


    // Restore original entry-point state.
    restoreGuestState();
    state.callret_sp=callretTop;

    thread->CurrentFrame->SynchronousFaultData={};

    SavedFrame=nullptr;
    UnexpectedSyscall=false;

    puts("Entering FEXCore guest execution...");
    fflush(stdout);

    if (setjmp(ExitPoint) == 0) {
        
alien::HostFault::setThread(thread, ctx.get());
runtime.attachCpu(ctx.get(),thread);

ctx->ExecuteThread(thread);

    }

    const uint64_t expectedRax =
        expected[0] + expected[1] + expected[2];

    bool passed = false;

    for (unsigned i = 0; i < 4; ++i) {
        if (!SavedFrame || UnexpectedSyscall)
            break;

        if (SavedFrame->State.rip ==
                CodeBase + sizeof(guest)) {

            const auto& result = SavedFrame->State;

            printf("RAX: %llu\n",
                (unsigned long long)result.gregs[0]);

            printf("HLE calls: %llu\n",
                (unsigned long long)bridge.calls);

            passed =
                result.gregs[0] == expectedRax &&
                result.gregs[4] == initial.gregs[4] &&
                
    bridge.calls == callbackHleCalls+3 &&
    runtime.calls == callbackRuntimeCalls+3 &&

                SavedFrame->SynchronousFaultData.Signal ==
                    FEXCore::Core::FAULT_SIGTRAP;

            break;
        }

        if (!bridge.dispatch(*SavedFrame)) {
            
            printf("Trap RIP: 0x%llx\n",
                (unsigned long long)SavedFrame->State.rip);
            printf("Trap signal: %u\n",
                unsigned(SavedFrame->SynchronousFaultData.Signal));
            printf("PE entry: 0x%llx\n",
                (unsigned long long)CodeBase);
            printf("Thunk base: 0x%llx\n",
                (unsigned long long)HLECodeBase);
            puts("UNHANDLED GUEST TRAP");

            break;
        }

        SavedFrame->State.callret_sp = callretTop;
        SavedFrame = nullptr;

        if (setjmp(ExitPoint) == 0) {
            
alien::HostFault::setThread(thread, ctx.get());
runtime.attachCpu(ctx.get(),thread);

ctx->ExecuteThread(thread);

        }
    }

    
    if(passed){
        std::array<uint8_t,8> heapResult{};
        std::array<uint8_t,8> virtualResult{};

        using MemoryFault=genesis::GuestMemory64::Fault;

        const bool heapRead=
            runtime.memory.read(
                guestHeap+8,heapResult)==MemoryFault::none;

        const bool virtualRead=
            runtime.memory.read(
                guestVirtual,virtualResult)==MemoryFault::none;

        uint64_t heapValue=0;
        uint64_t virtualValue=0;

        memcpy(&heapValue,heapResult.data(),8);
        memcpy(&virtualValue,virtualResult.data(),8);

        const bool heapOK=
            heapRead && heapValue==guestMagic;

        const bool virtualOK=
            virtualRead && virtualValue==guestMagic;

        puts(heapOK?
            "FEX TRANSLATED HEAP ACCESS PASSED":
            "FEX TRANSLATED HEAP ACCESS FAILED");

        puts(virtualOK?
            "FEX TRANSLATED VIRTUAL ACCESS PASSED":
            "FEX TRANSLATED VIRTUAL ACCESS FAILED");

        passed=passed && heapOK && virtualOK;
    }

    
    if(passed){
        std::array<uint8_t,8> sparseResult{};

        const bool readOK=
            runtime.memory.read(
                sparseEnd,sparseResult)
            ==genesis::GuestMemory64::Fault::none;

        uint64_t sparseValue=0;

        memcpy(&sparseValue,
            sparseResult.data(),8);

        const bool sparseOK=
            readOK && sparseValue==guestMagic;

        puts(sparseOK?
            "FEX TRANSLATED SPARSE ACCESS PASSED":
            "FEX TRANSLATED SPARSE ACCESS FAILED");

        passed=passed && sparseOK;
    }

    
    if(passed && SavedFrame){
        std::array<uint8_t,4> crtResult{};

        const bool readable=
            runtime.memory.read(
                runtime.imports.CrtBase,crtResult)
            ==genesis::GuestMemory64::Fault::none;

        uint32_t commode=0;
        memcpy(&commode,crtResult.data(),4);

        const auto& regs=SavedFrame->State.gregs;

        const bool argcOK=regs[1]==1;
        const bool argvOK=regs[8]=='g';
        const bool writeOK=
            readable && commode==0x12345678;

        puts(argcOK?
            "FEX CRT ARGC ACCESS PASSED":
            "FEX CRT ARGC ACCESS FAILED");

        puts(argvOK?
            "FEX CRT ARGV DEREFERENCE PASSED":
            "FEX CRT ARGV DEREFERENCE FAILED");

        puts(writeOK?
            "FEX CRT GLOBAL WRITE PASSED":
            "FEX CRT GLOBAL WRITE FAILED");

        passed=passed && argcOK && argvOK && writeOK;
    }

    
    if(passed && SavedFrame){
        const auto& regs=SavedFrame->State.gregs;

        const bool selfOK=
            regs[3]==tebAddress;

        const bool processOK=
            regs[6]==1000;

        const bool threadOK=
            regs[7]==1;

        const bool stackOK=
            regs[10]==reinterpret_cast<uint64_t>(
                stack+page) &&
            regs[11]==reinterpret_cast<uint64_t>(
                stack);

        std::array<uint8_t,8> tlsResult{};

        const bool tlsRead=
            runtime.memory.read(
                tebAddress+0x1480,tlsResult)
            ==genesis::GuestMemory64::Fault::none;

        uint64_t tlsValue=0;
        memcpy(&tlsValue,tlsResult.data(),8);

        const bool tlsOK=
            tlsRead && tlsValue==0x12345678;

        puts(selfOK?
            "FEX GS TEB SELF POINTER PASSED":
            "FEX GS TEB SELF POINTER FAILED");

        puts(processOK && threadOK?
            "FEX GS CLIENT ID PASSED":
            "FEX GS CLIENT ID FAILED");

        puts(stackOK?
            "FEX GS STACK LIMITS PASSED":
            "FEX GS STACK LIMITS FAILED");

        puts(tlsOK?
            "FEX GS EXPANDED TLS SLOT PASSED":
            "FEX GS EXPANDED TLS SLOT FAILED");

        passed=passed && selfOK &&
            processOK && threadOK &&
            stackOK && tlsOK;
    }

    
    
    if(passed && SavedFrame){

        const bool gsErrorRead=
            SavedFrame->State.gregs[9]==0x1234;

        uint64_t guestError=0;

        const bool gsErrorWrite=
            errorCall(errorGet,0,guestError) &&
            guestError==0x5678;

        puts(gsErrorRead?
            "FEX GS LASTERROR READ PASSED":
            "FEX GS LASTERROR READ FAILED");

        puts(gsErrorWrite?
            "FEX TO SCARLETT LASTERROR PASSED":
            "FEX TO SCARLETT LASTERROR FAILED");

        passed=passed &&
            gsErrorRead && gsErrorWrite;
    }

    uint64_t tlsFinal=0;

    const bool tlsGuestOK=
        tlsCall(tlsGet,0,0,tlsFinal) &&
        tlsFinal==0x12345678;

    puts(tlsGuestOK?
        "FEX TO SCARLETT TLS COHERENCE PASSED":
        "FEX TO SCARLETT TLS COHERENCE FAILED");

    passed=passed && tlsGuestOK;

    const bool tlsFreeOK=
        tlsCall(tlsFree,0,0,tlsFinal) &&
        tlsFinal==1;

    const bool tlsCleanup=
        runtime.memory.releaseReservation(tlsNative)
        ==genesis::GuestMemory64::Fault::none;

    tebPut64(0x1780,0);

    passed=passed && tlsFreeOK && tlsCleanup;

    puts(tlsCleanup?
        "NATIVE TLS EXPANSION CLEANUP PASSED":
        "NATIVE TLS EXPANSION CLEANUP FAILED");

    
alien::HostFault::setThread(nullptr);
runtime.attachCpu(nullptr,nullptr);

ctx->DestroyThread(thread);


    const bool staticCleanup=
        staticTls.cleanup(runtime.memory,tebAddress);

    puts(staticCleanup?
        "STATIC TLS CLEANUP PASSED":
        "STATIC TLS CLEANUP FAILED");

    passed=passed && staticCleanup;



    const bool crtClean=
        runtime.memory.unmap(
            runtime.imports.CrtBase,4096)
        ==genesis::GuestMemory64::Fault::none;

    puts(crtClean?
        "NATIVE CRT CLEANUP PASSED":
        "NATIVE CRT CLEANUP FAILED");

    passed=passed && crtClean;


    const bool sparseClean=
        runtime.memory.unmap(
            sparseBase,sparseSize)
        ==genesis::GuestMemory64::Fault::none
        && runtime.memory.nativeSparseCount()==0;

    puts(sparseClean?
        "NATIVE SPARSE CLEANUP PASSED":
        "NATIVE SPARSE CLEANUP FAILED");

    passed=passed && sparseClean;


    {
        uint64_t result=0;

        auto freeApi=runtime.bind(
            "api-ms-win-crt-heap-l1-1-0.dll","free");

        auto releaseApi=runtime.bind(
            "api-ms-win-core-memory-l1-1-0.dll",
            "VirtualFree");

        const bool heapReleased=
            freeApi && runtime.imports.dispatch(
                freeApi,runtime.memory,guestHeap,result);

        const bool virtualReleased=
            releaseApi && runtime.imports.dispatch(
                releaseApi,runtime.memory,
                guestVirtual,result,0,0x8000)
            && result==1;

        const bool clean=
            heapReleased && virtualReleased &&
            runtime.memory.directHeapCount()==0 &&
            runtime.memory.nativeReservationCount()==0;

        puts(clean?
            "TRANSLATED MEMORY CLEANUP PASSED":
            "TRANSLATED MEMORY CLEANUP FAILED");

        passed=passed && clean;
    }

    munmap(callretMapping, callretMappingSize);

    ctx.reset();

    FEXCore::Config::Shutdown();

    munmap(memory, page * 4);

    puts(passed
        ? "FEXCORE SCARLETT PE EXECUTION PASSED"
        : "FEXCORE GUEST EXECUTION FAILED");

    return passed ? 0 : 1;
}
