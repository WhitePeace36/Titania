/*
 * mscoree.dll: the CLR shim. On Windows Vista and later it is a part of the OS (no .NET Framework
 * redistributable carries it: the 4.8 offline installer's Windows Installer package installs
 * mscoreei.dll, clr.dll and the rest of the framework, never system32\mscoree.dll), so it is
 * Titania's. Like Windows' it is thin: every export goes to the same export of mscoreei.dll, the
 * shim implementation of the installed .NET Framework 4 (C:\windows\Microsoft.NET\Framework64 or,
 * in the 32-bit runtime, Framework, \v4.0.30319), which picks the runtime a program asks for and
 * starts it. The exports are tail jumps (tt_mscoree_thunks): they work for any signature and
 * calling convention, the target is looked up once per export.
 *
 * The builtin exists only while the framework is installed (tt_mscoree_present, asked by the
 * loader's builtin_group): before that mscoree.dll is a missing DLL, which installs the framework
 * (src/redist.cpp, entry dotnet48), and a native mscoree.dll (next to a program, in system32) still
 * wins over the builtin. Without the framework there is no .NET 2.0/3.5 runtime either (open).
 */
#include "titania.h"
#include "util/try_alloc.h"
#include <atomic>
#include <mutex>
#include <string>
#include <unordered_set>
#include <sys/stat.h>

#define MSCOREE_FWD(X) \
    X(CLRCreateInstance) X(CallFunctionShim) X(CloseCtrs) X(ClrCreateManagedInstance) X(CoEEShutDownCOM) X(CoInitializeCor)   \
    X(CoInitializeEE) X(CoUninitializeCor) X(CoUninitializeEE) X(CollectCtrs) X(CorBindToCurrentRuntime) X(CorBindToRuntime)     \
    X(CorBindToRuntimeByCfg) X(CorBindToRuntimeByPath) X(CorBindToRuntimeByPathEx) X(CorBindToRuntimeEx) X(CorBindToRuntimeHost) \
    X(CorDllMainWorker) X(CorExitProcess) X(CorGetSvc) X(CorIsLatestSvc) X(CorMarkThreadInThreadPool) X(CorTickleSvc)              \
    X(CreateConfigStream) X(CreateDebuggingInterfaceFromVersion) X(CreateInterface) X(DllCanUnloadNow) X(DllGetClassObject)       \
    X(DllRegisterServer) X(DllUnregisterServer) X(EEDllGetClassObjectFromClass) X(EEDllRegisterServer) X(EEDllUnregisterServer)   \
    X(GetAssemblyMDImport) X(GetCORRequiredVersion) X(GetCORRootDirectory) X(GetCORSystemDirectory) X(GetCORVersion)              \
    X(GetCompileInfo) X(GetFileVersion) X(GetHashFromAssemblyFile) X(GetHashFromAssemblyFileW) X(GetHashFromBlob)                \
    X(GetHashFromFile) X(GetHashFromFileW) X(GetHashFromHandle) X(GetHostConfigurationFile) X(GetMetaDataInternalInterface)       \
    X(GetMetaDataInternalInterfaceFromPublic) X(GetMetaDataPublicInterfaceFromInternal) X(GetPermissionRequests)                  \
    X(GetPrivateContextsPerfCounters) X(GetProcessExecutableHeap) X(GetRealProcAddress) X(GetRequestedRuntimeInfo)                \
    X(GetRequestedRuntimeVersion) X(GetRequestedRuntimeVersionForCLSID) X(GetStartupFlags) X(GetTargetForVTableEntry)            \
    X(GetTokenForVTableEntry) X(GetVersionFromProcess) X(GetXMLElement) X(GetXMLElementAttribute) X(GetXMLObject) X(InitErrors)   \
    X(InitSSAutoEnterThread) X(LoadLibraryShim) X(LoadLibraryWithPolicyShim) X(LoadStringRC) X(LoadStringRCEx) X(LockClrVersion) \
    X(MetaDataGetDispenser) X(ND_CopyObjDst) X(ND_CopyObjSrc) X(ND_RI2) X(ND_RI4) X(ND_RI8) X(ND_RU1) X(ND_WI2) X(ND_WI4)        \
    X(ND_WI8) X(ND_WU1) X(OpenCtrs) X(PostError) X(ReOpenMetaDataWithMemory) X(ReOpenMetaDataWithMemoryEx) X(RunDll32ShimW)      \
    X(RuntimeOSHandle) X(RuntimeOpenImage) X(RuntimeReleaseHandle) X(SetTargetForVTableEntry) X(StrongNameCompareAssemblies)     \
    X(StrongNameErrorInfo) X(StrongNameFreeBuffer) X(StrongNameGetBlob) X(StrongNameGetBlobFromImage) X(StrongNameGetPublicKey)  \
    X(StrongNameHashSize) X(StrongNameKeyDelete) X(StrongNameKeyGen) X(StrongNameKeyGenEx) X(StrongNameKeyInstall)              \
    X(StrongNameSignatureGeneration) X(StrongNameSignatureGenerationEx) X(StrongNameSignatureSize)                              \
    X(StrongNameSignatureVerification) X(StrongNameSignatureVerificationEx) X(StrongNameSignatureVerificationFromImage)          \
    X(StrongNameTokenFromAssembly) X(StrongNameTokenFromAssemblyEx) X(StrongNameTokenFromPublicKey) X(TranslateSecurityAttributes) \
    X(UpdateError) X(_CorDllMain) X(_CorExeMain) X(_CorExeMain2)

namespace {
#define MSCOREE_ENUM(n) FWD_##n,
/* and the exports Windows' mscoree.dll has only by ordinal, forwarded to the same ordinal of mscoreei.dll
 * (#24: clr.dll asks for it at startup and fails with E_FAIL without it) */
const WORD fwd_ordinals[] = { 24 };
enum { MSCOREE_FWD(MSCOREE_ENUM) N_NAMED, N_FWD = N_NAMED + (int)(sizeof fwd_ordinals / sizeof *fwd_ordinals) };
#define MSCOREE_NAME(n) #n,
const char *const fwd_names[N_NAMED] = { MSCOREE_FWD(MSCOREE_NAME) };
constexpr int THUNK_SIZE = 16, MAX_THUNKS = 128;
static_assert(N_FWD <= MAX_THUNKS, "tt_mscoree_thunks has 128 entries");

const char *framework_dir() { return TT_64 ? "C:\\windows\\Microsoft.NET\\Framework64\\v4.0.30319\\" : "C:\\windows\\Microsoft.NET\\Framework\\v4.0.30319\\"; }
std::atomic<int> present_cache{0};   /* 1: seen installed (it stays: the framework is not removed under a running program) */
std::atomic<HMODULE> impl{nullptr};
} // namespace

extern "C" void *tt_mscoree_slots[MAX_THUNKS];
void *tt_mscoree_slots[MAX_THUNKS];

/* the .NET Framework 4 is installed in the prefix: its mscoreei.dll and clr.dll are there */
bool tt_mscoree_present(void)
{
    if (present_cache.load(std::memory_order_acquire)) return true;
    if (!tt_prefix || !*tt_prefix) return false;
    bool ok = true;
    for (const char *f : { "mscoreei.dll", "clr.dll" }) {
        std::string w = std::string(framework_dir()) + f;
        char *u = tt_win_to_unix(w.c_str());
        struct stat st;
        ok &= u && !stat(u, &st) && S_ISREG(st.st_mode);
        free(u);
    }
    if (ok) present_cache.store(1, std::memory_order_release);
    return ok;
}

/* the fallback of an export mscoreei.dll lacks: the call fails as the shim's do when it cannot load a runtime */
static WINAPI LONG shim_unavailable(void) { return (LONG)0x80131700; /* CLR_E_SHIM_RUNTIMELOAD */ }

/* the target of export i (called by the thunks with the export's arguments still in place) */
extern "C" WINAPI void *tt_mscoree_resolve(unsigned i)
{
    if (i >= (unsigned)N_FWD) {
#ifndef __x86_64__
        tt_log("mscoree: invalid export index %u; the program cannot go on\n", i);
        tt_exit_process(0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */);
#endif
        return (void *)shim_unavailable;
    }
    HMODULE m = impl.load(std::memory_order_acquire);
    if (!m) {
        std::string p = std::string(framework_dir()) + "mscoreei.dll";
        typedef HMODULE (WINAPI *ll_t)(const char *, HANDLE, DWORD);
        ll_t ll = (ll_t)tt_get_proc_address(tt_load_library("kernel32.dll", NULL), "LoadLibraryExA", 0);
        m = ll ? ll(p.c_str(), NULL, 8 /* LOAD_WITH_ALTERED_SEARCH_PATH: its DLLs from the framework directory */) : NULL;
        if (!m) {
            tt_log("mscoree: %s cannot be loaded: the .NET Framework 4 is not installed in this prefix (titania --install-redist dotnet48)\n", p.c_str());
#ifndef __x86_64__
            /* stdcall: a 0-arg stand-in corrupts %esp on i386 */
            tt_exit_process(0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */);
#endif
            return (void *)shim_unavailable;
        }
        HMODULE prev = nullptr;
        if (!impl.compare_exchange_strong(prev, m)) m = prev;   /* another thread got there first: the same module */
    }
    typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
    gpa_t gpa = (gpa_t)tt_get_proc_address(tt_load_library("kernel32.dll", NULL), "GetProcAddress", 0);   /* once per export: no cache needed */
    char ordname[8];
    if (i >= (unsigned)N_NAMED) snprintf(ordname, sizeof ordname, "#%u", fwd_ordinals[i - N_NAMED]);
    const char *name = i < (unsigned)N_NAMED ? fwd_names[i] : ordname;
    void *f = gpa ? gpa(m, i < (unsigned)N_NAMED ? name : (const char *)(uintptr_t)fwd_ordinals[i - N_NAMED]) : nullptr;
    if (!f) {
        TT_TRACE("mscoree: mscoreei.dll has no %s\n", name);
#ifndef __x86_64__
        /* stdcall: a stand-in cannot know how many argument bytes to remove */
        tt_log("mscoree: mscoreei.dll has no %s; the program cannot go on\n", name);
        tt_exit_process(0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */);
#endif
        f = (void *)shim_unavailable;
    }
    __atomic_store_n(&tt_mscoree_slots[i], f, __ATOMIC_RELEASE);
    return f;
}

/* 128 thunks of 16 bytes: each calls the common part, which finds its index from the return address,
 * jumps to the cached target or resolves it first (argument registers and the stack untouched) */
#ifdef __x86_64__
__asm__(".text\n\t.balign 16\n\t.globl tt_mscoree_thunks\n"
        "tt_mscoree_thunks:\n\t"
        ".rept 128\n\t.balign 16\n\tcall tt_mscoree_common\n\t.endr\n"
        "tt_mscoree_common:\n\t"
        "pop %rax\n\t"
        "lea tt_mscoree_thunks+5(%rip), %r10\n\t"
        "sub %r10, %rax\n\t"
        "shr $4, %rax\n\t"
        "lea tt_mscoree_slots(%rip), %r10\n\t"
        "mov (%r10,%rax,8), %r11\n\t"
        "test %r11, %r11\n\t"
        "jz 1f\n\t"
        "jmp *%r11\n"
        "1:\n\t"
        "push %rbp\n\tmov %rsp, %rbp\n\t"
        "and $-16, %rsp\n\tsub $0x80, %rsp\n\t"
        "mov %rcx, 0x20(%rsp)\n\tmov %rdx, 0x28(%rsp)\n\tmov %r8, 0x30(%rsp)\n\tmov %r9, 0x38(%rsp)\n\t"
        "movdqa %xmm0, 0x40(%rsp)\n\tmovdqa %xmm1, 0x50(%rsp)\n\tmovdqa %xmm2, 0x60(%rsp)\n\tmovdqa %xmm3, 0x70(%rsp)\n\t"
        "mov %eax, %ecx\n\t"
        "call tt_mscoree_resolve\n\t"
        "mov 0x20(%rsp), %rcx\n\tmov 0x28(%rsp), %rdx\n\tmov 0x30(%rsp), %r8\n\tmov 0x38(%rsp), %r9\n\t"
        "movdqa 0x40(%rsp), %xmm0\n\tmovdqa 0x50(%rsp), %xmm1\n\tmovdqa 0x60(%rsp), %xmm2\n\tmovdqa 0x70(%rsp), %xmm3\n\t"
        "mov %rbp, %rsp\n\tpop %rbp\n\t"
        "jmp *%rax\n");
#else
__asm__(".text\n\t.balign 16\n\t.globl tt_mscoree_thunks\n"
        "tt_mscoree_thunks:\n\t"
        ".rept 128\n\t.balign 16\n\tcall tt_mscoree_common\n\t.endr\n"
        "tt_mscoree_common:\n\t"
        "pop %eax\n\t"
        "call 2f\n"
        "2:\n\t"
        "pop %ecx\n\t"
        "lea (tt_mscoree_thunks+5)-2b(%ecx), %edx\n\t"
        "sub %edx, %eax\n\t"
        "shr $4, %eax\n\t"
        "lea tt_mscoree_slots-2b(%ecx), %edx\n\t"
        "mov (%edx,%eax,4), %edx\n\t"
        "test %edx, %edx\n\t"
        "jz 1f\n\t"
        "jmp *%edx\n"
        "1:\n\t"
        "pushl %ebp\n\tmovl %esp, %ebp\n\t"
        "andl $-16, %esp\n\tsubl $12, %esp\n\t"
        "pushl %eax\n\t"
        "call tt_mscoree_resolve\n\t"   /* stdcall: it removes its argument */
        "movl %ebp, %esp\n\tpopl %ebp\n\t"
        "jmp *%eax\n");
#endif
extern "C" char tt_mscoree_thunks[];

/* _CorValidateImage / _CorImageUnloading: OS loader hooks for IL images. Probe the image base pointer,
 * validate DOS/PE readability, and track loaded CLR images cleanly. */
static pthread_mutex_t g_cor_images_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_cor_images;

static WINAPI LONG tt__CorValidateImage(void **image_base, const WCHAR *file)
{
    if (!image_base || !tt_mem_readable(image_base, sizeof(*image_base)))
        return (LONG)0x80070057; /* E_INVALIDARG */
    void *base = *image_base;
    if (!base) return (LONG)0x80070057; /* E_INVALIDARG */
    if (!tt_mem_readable(base, 2)) return (LONG)0x8007000B; /* COR_E_BADIMAGEFORMAT / ERROR_BAD_FORMAT */
    if (file) {
        size_t flen = 0;
        if (!tt_safe_cwcsnlen(file, SIZE_MAX / sizeof(WCHAR), &flen)) return (LONG)0x80070057;
    }
    {
        tt::ScopedLock lk(g_cor_images_lock);
        if (g_cor_images.find(base) == g_cor_images.end()) {
            if (!tt::try_hash_insert_probe(g_cor_images))
                return (LONG)0x8007000E; /* E_OUTOFMEMORY */
            g_cor_images.insert(base);
        }
    }
    return 0;
}

static WINAPI void tt__CorImageUnloading(void *image_base)
{
    if (!image_base) return;
    /* Probe pointer safely before touching tracking table (image may already be unmapped on teardown). */
    (void)tt_mem_readable(image_base, 2);
    tt::ScopedLock lk(g_cor_images_lock);
    g_cor_images.erase(image_base);
}

#define MSCOREE_EXPORT(n) { #n, (void *)(tt_mscoree_thunks + THUNK_SIZE * FWD_##n) },
TT_EXPORTS("mscoree", mscoree, MSCOREE_FWD(MSCOREE_EXPORT) { "#24", (void *)(tt_mscoree_thunks + THUNK_SIZE * N_NAMED) },
           TT_X(_CorValidateImage), TT_X(_CorImageUnloading))
