#pragma once

#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#include <cstdint>
#include <cstddef>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>


namespace alien {

class HostFault {
    static inline thread_local
        FEXCore::Core::InternalThreadState*
        activeThread = nullptr;

    static inline thread_local
        FEXCore::Context::Context*
        activeContext = nullptr;


    static bool recover(
        int sig,
        siginfo_t* info,
        void* context) noexcept {

#if defined(__aarch64__)
        if(sig != SIGBUS ||
           !info ||
           info->si_code != BUS_ADRALN ||
           !context ||
           !activeThread || !activeContext)
            return false;

        auto* uc =
            static_cast<ucontext_t*>(context);

        auto& m = uc->uc_mcontext;
        const uintptr_t pc = m.pc;

        if(!activeContext->
            IsAddressInCodeBuffer(activeThread, pc))
            return false;

        using namespace FEXCore::ArchHelpers::Arm64;

        const auto result = HandleUnalignedAccess(
            activeThread,
            UnalignedHandlerType::HalfBarrier,
            pc,
            reinterpret_cast<uint64_t*>(m.regs),
            true);

        if(!result.has_value())
            return false;

        m.pc = pc + static_cast<int64_t>(*result);

        constexpr char msg[] =
            "[FEX SIGBUS] Alignment recovered\\n";

        (void)::write(
            STDERR_FILENO,msg,sizeof(msg)-1);

        return true;
#else
        return false;
#endif
    }

    static void appendHex(
        char*& out, uint64_t value) noexcept {

        constexpr char hex[]="0123456789abcdef";

        *out++='0';
        *out++='x';

        for(int i=60;i>=0;i-=4)
            *out++=hex[(value>>i)&15];
    }

    static void field(
        const char* name,
        uint64_t value) noexcept {

        char buffer[128];
        char* out=buffer;

        while(*name)
            *out++=*name++;

        appendHex(out,value);
        *out++='\n';

        (void)::write(
            STDERR_FILENO,
            buffer,
            static_cast<size_t>(out-buffer));
    }

    static void handler(
        int sig,
        siginfo_t* info,
        void* context) noexcept {


        if(recover(sig,info,context))
            return;

        constexpr char message[]=
            "\n=== ALIEN HOST FAULT ===\n";

        (void)::write(
            STDERR_FILENO,
            message,sizeof(message)-1);

        field("Signal: ",sig);

        if(info){
            field("Signal code: ",info->si_code);
            field("Fault address: ",
                reinterpret_cast<uintptr_t>(
                    info->si_addr));
        }

#if defined(__aarch64__)
        if(context){
            auto* uc=
                static_cast<ucontext_t*>(context);

            const auto& m=uc->uc_mcontext;

            field("ARM64 PC: ",m.pc);
            field("ARM64 SP: ",m.sp);
            field("ARM64 LR: ",m.regs[30]);
            field("PSTATE: ",m.pstate);

            for(unsigned i=0;i<31;++i){
                char name[]="X00: ";
                name[1]='0'+i/10;
                name[2]='0'+i%10;
                field(name,m.regs[i]);
            }
        }
#endif

        _exit(128+sig);
    }

public:

    static void setThread(
        FEXCore::Core::InternalThreadState* thread,
        FEXCore::Context::Context* context = nullptr)
        noexcept {
        activeThread = thread;
        activeContext = context;
    }

    static bool install() noexcept {
        struct sigaction sa{};

        sa.sa_sigaction=&handler;
        sa.sa_flags=SA_SIGINFO;
        sigemptyset(&sa.sa_mask);

        return sigaction(SIGBUS,&sa,nullptr)==0;
    }
};

}
