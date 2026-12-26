/*
 * Regression test for Hunt-14 Wave p112-freed:
 *   - dbghelp.cpp: H14I-1 (non-LAA i386 ReadProcessMemory -> tt_vm_read), SIB-H14B-6 (non-LAA i386 MiniDumpWriteDump GetThreadContext),
 *                  H14I-10 (lock-held guest derefs / SymQueryInlineTrace), H14I-11 (22 callback sites AppCall + UnwindUndo),
 *                  H14I-12 (SymLoadModuleEx unprobed image/modname), H14I-13 (SymGetSourceFileToken stable guest heap across reallocation)
 *   - advapi32_ext.cpp: H14I-3 (LsaStorePrivateData off-lock snapshot), H14I-28 (SeSecurityPrivilege on LSA trusted-domain/secret open/create),
 *                       H14I-29 (IsTokenRestricted includes WRITE_RESTRICTED), H14I-37 (LsaSetSecret rejects Length > 0xFFFD)
 *   - setupapi_inf.cpp: H14L-26 (FLG_ADDREG_TYPE_NONE writes REG_NONE, not REG_EXPAND_SZ),
 *                       H14L-27 (unprobed pointers & LastError in SetupGetInfInformation, SetupDefaultQueueCallback, SetupQueueDefaultCopy,
 *                                SetupQueueCopyIndirect, LookUpStringInTable)
 *   - opencl.cpp: H14G-8 (clCreateImage* host_ptr probe & mem_object validation)
 *   - amd_adl.cpp: H14G-46 / SIB-H14A-4 (smoke test if atiadlxx.dll present)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal ABI structs ---- */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_US_T;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    LSA_US_T *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} LSA_OA_T;

typedef struct {
    LSA_US_T Name;
    LSA_US_T FlatName;
    PSID     Sid;
    ULONG    TrustDirection;
    ULONG    TrustType;
    ULONG    TrustAttributes;
} TD_INFO_EX_T;

typedef struct {
    DWORD64 Offset;
    WORD    Segment;
    DWORD   Mode;
} ADDR64_T;

typedef struct {
    DWORD64 Thread;
    DWORD ThCallbackStack, ThCallbackBStore, NextCallback, FramePointer;
    DWORD64 KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, KiUserExceptionDispatcher, StackBase, StackLimit;
    DWORD BuildVersion, RetpolineStubFunctionTableSize;
    DWORD64 RetpolineStubFunctionTable;
    DWORD RetpolineStubOffset, RetpolineStubSize;
    DWORD64 Reserved0[2];
} KDHELP64_T;

typedef struct {
    ADDR64_T AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore;
    void *FuncTableEntry;
    DWORD64 Params[4];
    BOOL Far, Virtual;
    DWORD64 Reserved[3];
    KDHELP64_T KdHelp;
} STACKFRAME64_T;

typedef struct {
    DWORD cbSize;
    void *QueueHandle;
    const WCHAR *SourceRootPath;
    const WCHAR *SourcePath;
    const WCHAR *SourceFilename;
    const WCHAR *SourceDescription;
    const WCHAR *SourceTagfile;
    const WCHAR *TargetDirectory;
    const WCHAR *TargetFilename;
    DWORD CopyStyle;
    void *LayoutInf;
    const WCHAR *SecurityDescriptor;
} SP_COPY_PARAMS_W_T;

typedef struct {
    const WCHAR *String;
    UINT Data;
} STR_TO_DATA_T;

typedef struct {
    uint32_t image_channel_order;
    uint32_t image_channel_data_type;
} CL_IMAGE_FMT_T;

typedef struct {
    uint32_t image_type;
    size_t   image_width;
    size_t   image_height;
    size_t   image_depth;
    size_t   image_array_size;
    size_t   image_row_pitch;
    size_t   image_slice_pitch;
    uint32_t num_mip_levels;
    uint32_t num_samples;
    void    *mem_object;
} CL_IMAGE_DESC_T;

/* ---- SEH / VEH unwind helper for dbghelp callback test (H14I-11) ---- */
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_seh_armed = 0;
        InterlockedIncrement(&g_seh_hits);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL WINAPI throwing_enum_mod_cb(const char *name, DWORD64 base, void *ctx)
{
    (void)name; (void)base; (void)ctx;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI throwing_enum_loaded_cb(const char *name, DWORD64 base, ULONG sz, void *ctx)
{
    (void)name; (void)base; (void)sz; (void)ctx;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI throwing_enum_proc_cb(HANDLE h, void *ctx)
{
    (void)h; (void)ctx;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}

static HANDLE g_worker_ready = NULL;
static HANDLE g_worker_stop = NULL;
static DWORD WINAPI idle_worker(LPVOID arg)
{
    (void)arg;
    SetEvent(g_worker_ready);
    WaitForSingleObject(g_worker_stop, 5000);
    return 0;
}

static void test_dbghelp(void *noaccess)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    CHECK(hDbg != NULL, "LoadLibrary(dbghelp.dll) failed");
    if (!hDbg) return;

    typedef BOOL (WINAPI *pSymInitialize)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *pSymCleanup)(HANDLE);
    typedef DWORD64 (WINAPI *pSymLoadModuleEx)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *pSymAddSourceStream)(HANDLE, ULONG64, const char *, BYTE *, size_t);
    typedef BOOL (WINAPI *pSymGetSourceFileToken)(HANDLE, ULONG64, const char *, void **, DWORD *);
    typedef BOOL (WINAPI *pSymGetSourceFileTokenW)(HANDLE, ULONG64, const WCHAR *, void **, DWORD *);
    typedef BOOL (WINAPI *pSymEnumerateModules64)(HANDLE, BOOL (WINAPI *)(const char *, DWORD64, void *), void *);
    typedef BOOL (WINAPI *pEnumerateLoadedModules64)(HANDLE, BOOL (WINAPI *)(const char *, DWORD64, ULONG, void *), void *);
    typedef BOOL (WINAPI *pSymEnumProcesses)(BOOL (WINAPI *)(HANDLE, void *), void *);
    typedef BOOL (WINAPI *pStackWalk64)(DWORD, HANDLE, HANDLE, STACKFRAME64_T *, void *, void *, void *, void *, void *);
    typedef BOOL (WINAPI *pMiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
    typedef BOOL (WINAPI *pMiniDumpReadDumpStream)(void *, ULONG, void *, void **, ULONG *);
    typedef BOOL (WINAPI *pSymQueryInlineTrace)(HANDLE, DWORD64, DWORD, DWORD64, DWORD64, DWORD *, DWORD *);

    pSymInitialize fnInit = (pSymInitialize)GetProcAddress(hDbg, "SymInitialize");
    pSymCleanup fnClean = (pSymCleanup)GetProcAddress(hDbg, "SymCleanup");
    pSymLoadModuleEx fnLoadEx = (pSymLoadModuleEx)GetProcAddress(hDbg, "SymLoadModuleEx");
    pSymAddSourceStream fnAddSrc = (pSymAddSourceStream)GetProcAddress(hDbg, "SymAddSourceStream");
    pSymGetSourceFileToken fnGetTokA = (pSymGetSourceFileToken)GetProcAddress(hDbg, "SymGetSourceFileToken");
    pSymGetSourceFileTokenW fnGetTokW = (pSymGetSourceFileTokenW)GetProcAddress(hDbg, "SymGetSourceFileTokenW");
    pSymEnumerateModules64 fnEnumMod = (pSymEnumerateModules64)GetProcAddress(hDbg, "SymEnumerateModules64");
    pEnumerateLoadedModules64 fnEnumLoaded = (pEnumerateLoadedModules64)GetProcAddress(hDbg, "EnumerateLoadedModules64");
    pSymEnumProcesses fnEnumProcs = (pSymEnumProcesses)GetProcAddress(hDbg, "SymEnumProcesses");
    pStackWalk64 fnWalk64 = (pStackWalk64)GetProcAddress(hDbg, "StackWalk64");
    pMiniDumpWriteDump fnDump = (pMiniDumpWriteDump)GetProcAddress(hDbg, "MiniDumpWriteDump");
    pMiniDumpReadDumpStream fnReadStream = (pMiniDumpReadDumpStream)GetProcAddress(hDbg, "MiniDumpReadDumpStream");
    pSymQueryInlineTrace fnInline = (pSymQueryInlineTrace)GetProcAddress(hDbg, "SymQueryInlineTrace");

    HANDLE hProc = GetCurrentProcess();
    CHECK(fnInit && fnInit(hProc, NULL, TRUE), "SymInitialize failed");

    /* H14I-12: SymLoadModuleEx with unprobed bad image/modname must not crash */
    SetLastError(0);
    DWORD64 bad_mod = fnLoadEx(hProc, NULL, (const char *)noaccess, NULL, 0x20000000ULL, 0x1000, NULL, 0);
    CHECK(bad_mod == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H14I-12 bad image: ret=%llu err=%lu", (unsigned long long)bad_mod, (unsigned long)GetLastError());

    SetLastError(0);
    bad_mod = fnLoadEx(hProc, NULL, "valid.dll", (const char *)noaccess, 0x20000000ULL, 0x1000, NULL, 0);
    CHECK(bad_mod == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H14I-12 bad modname: ret=%llu err=%lu", (unsigned long long)bad_mod, (unsigned long)GetLastError());

    /* H14I-13: SymGetSourceFileToken{,W} stable guest-heap pointers across vector reallocations */
    DWORD64 vbase = fnLoadEx(hProc, NULL, "vsrc.dll", "vsrc", 0x33000000ULL, 0x10000, NULL, 1 /* SLMFLAG_VIRTUAL */);
    CHECK(vbase == 0x33000000ULL, "virtual SymLoadModuleEx failed: %llu", (unsigned long long)vbase);
    const char *s0 = "SRCSRV: ini ------------------------------------------------\n"
                     "SRCSRV: source files ---------------------------------------\n"
                     "C:\\src\\alpha.c*repo*alpha.c*1\n"
                     "SRCSRV: end ------------------------------------------------\n";
    CHECK(fnAddSrc(hProc, vbase, NULL, (BYTE *)s0, strlen(s0)), "SymAddSourceStream(0) failed");

    void *tok_a = NULL, *tok_w = NULL;
    DWORD sz_a = 0, sz_w = 0;
    CHECK(fnGetTokA(hProc, vbase, "C:\\src\\alpha.c", &tok_a, &sz_a) && tok_a != NULL, "SymGetSourceFileToken failed");
    CHECK(fnGetTokW(hProc, vbase, L"C:\\src\\alpha.c", &tok_w, &sz_w) && tok_w != NULL, "SymGetSourceFileTokenW failed");
#ifndef _WIN64
    CHECK((uintptr_t)tok_a < 0x7FFF0000u && (uintptr_t)tok_w < 0x7FFF0000u,
          "H14I-13 non-LAA i386 token ptr >= 2GiB: a=%p w=%p", tok_a, tok_w);
#endif
    /* Force many vector reallocations of m->srcsrv */
    char sbuf[256];
    for (int i = 0; i < 160; i++) {
        int n = snprintf(sbuf, sizeof sbuf,
            "SRCSRV: source files\nC:\\src\\file_%04d.c*repo*file_%04d.c*%d\nSRCSRV: end\n", i, i, i);
        CHECK(fnAddSrc(hProc, vbase, NULL, (BYTE *)sbuf, (size_t)n), "SymAddSourceStream(%d) failed", i);
    }
    if (tok_a && tok_w) {
        CHECK(strcmp((const char *)tok_a, "C:\\src\\alpha.c*repo*alpha.c*1") == 0,
              "H14I-13 tok_a corrupted after srcsrv realloc: '%s'", (const char *)tok_a);
        CHECK(wcscmp((const WCHAR *)tok_w, L"C:\\src\\alpha.c*repo*alpha.c*1") == 0,
              "H14I-13 tok_w corrupted after srcsrv realloc");
    }

    /* H14I-1: StackWalk64 with ReadProcessMemoryRoutine == NULL (fails on non-LAA i386 if using clamped RPM) */
    if (fnWalk64) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ctx);
        STACKFRAME64_T sf;
        memset(&sf, 0, sizeof sf);
        sf.AddrPC.Mode = sf.AddrFrame.Mode = sf.AddrStack.Mode = 3;
#ifdef _WIN64
        DWORD mach = 0x8664;
        sf.AddrPC.Offset = ctx.Rip;
        sf.AddrFrame.Offset = ctx.Rbp;
        sf.AddrStack.Offset = ctx.Rsp;
#else
        DWORD mach = 0x014C;
        sf.AddrPC.Offset = ctx.Eip;
        sf.AddrFrame.Offset = ctx.Ebp;
        sf.AddrStack.Offset = ctx.Esp;
#endif
        int frames = 0;
        for (int step = 0; step < 16; step++) {
            if (!fnWalk64(mach, hProc, GetCurrentThread(), &sf, &ctx, NULL, NULL, NULL, NULL)) break;
            frames++;
        }
        CHECK(frames >= 2, "H14I-1 StackWalk64 with NULL ReadProcessMemoryRoutine got only %d frame(s)", frames);
    }

    /* SIB-H14B-6: MiniDumpWriteDump with a second thread (non-LAA i386 GetThreadContext(&c) failed and dropped worker!) */
    if (fnDump && fnReadStream) {
        g_worker_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_worker_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wtid = 0;
        HANDLE hW = CreateThread(NULL, 0, idle_worker, NULL, 0, &wtid);
        CHECK(hW != NULL, "CreateThread failed");
        if (hW) {
            WaitForSingleObject(g_worker_ready, 3000);
            char tmpdir[MAX_PATH], dmp_path[MAX_PATH];
            GetTempPathA(MAX_PATH, tmpdir);
            snprintf(dmp_path, sizeof dmp_path, "%s\\h14_p112f_%lu.dmp", tmpdir, (unsigned long)GetCurrentProcessId());
            HANDLE hFile = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hFile != INVALID_HANDLE_VALUE, "CreateFile dmp failed");
            if (hFile != INVALID_HANDLE_VALUE) {
                BOOL dok = fnDump(hProc, GetCurrentProcessId(), hFile, 0x2000 /* MiniDumpWithCodeSegs */, NULL, NULL, NULL);
                CHECK(dok, "MiniDumpWriteDump failed err=%lu", (unsigned long)GetLastError());
                DWORD fsz = GetFileSize(hFile, NULL);
                if (dok && fsz > 32) {
                    HANDLE hMap = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
                    void *base = hMap ? MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0) : NULL;
                    if (base) {
                        void *tstream = NULL;
                        ULONG tsize = 0;
                        BOOL rok = fnReadStream(base, 3 /* ThreadListStream */, NULL, &tstream, &tsize);
                        CHECK(rok && tstream && tsize >= 4, "MiniDumpReadDumpStream(ThreadListStream) failed");
                        if (rok && tstream && tsize >= 4) {
                            ULONG tcount = *(const ULONG *)tstream;
                            CHECK(tcount >= 2, "SIB-H14B-6 MiniDumpWriteDump captured only %lu thread(s), worker dropped!", (unsigned long)tcount);
                        }
                        UnmapViewOfFile(base);
                    }
                    if (hMap) CloseHandle(hMap);
                }
                CloseHandle(hFile);
                DeleteFileA(dmp_path);
            }
            SetEvent(g_worker_stop);
            WaitForSingleObject(hW, 3000);
            CloseHandle(hW);
        }
        if (g_worker_ready) CloseHandle(g_worker_ready);
        if (g_worker_stop) CloseHandle(g_worker_stop);
    }

    /* H14I-10: SymQueryInlineTrace with unwritable outputs must fail cleanly without wedging sym_lock */
    if (fnInline) {
        DWORD tmp_v = 0;
        CHECK(!fnInline(hProc, 0, 0, 0, 0, (DWORD *)noaccess, &tmp_v), "SymQueryInlineTrace bad out unexpectedly succeeded");
        CHECK(!fnInline(hProc, 0, 0, 0, 0, &tmp_v, (DWORD *)noaccess), "SymQueryInlineTrace bad idx unexpectedly succeeded");
    }

    /* H14I-11: SEH unwind out of dbghelp callbacks must unwind cleanly under AppCall + UnwindUndo */
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    g_seh_hits = 0;
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        fnEnumMod(hProc, throwing_enum_mod_cb, NULL);
        g_seh_armed = 0;
    }
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        fnEnumLoaded(hProc, throwing_enum_loaded_cb, NULL);
        g_seh_armed = 0;
    }
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        fnEnumProcs(throwing_enum_proc_cb, NULL);
        g_seh_armed = 0;
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_seh_hits == 3, "H14I-11 expected 3 SEH callback unwinds, got %ld", (long)g_seh_hits);

    /* Review #4: NX / unmapped callback pointers rejected with FALSE + ERROR_INVALID_PARAMETER across dbghelp enum APIs */
    BYTE *rw_nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_nx != NULL, "VirtualAlloc(PAGE_READWRITE) failed");
    if (rw_nx) {
        typedef BOOL (WINAPI *pSymEnumSymbols)(HANDLE, DWORD64, const char *, void *, void *);
        typedef BOOL (WINAPI *pSymEnumerateSymbols64)(HANDLE, DWORD64, void *, void *);
        typedef BOOL (WINAPI *pSymEnumSourceFiles)(HANDLE, ULONG64, const char *, void *, void *);
        typedef BOOL (WINAPI *pSymEnumTypes)(HANDLE, ULONG64, void *, void *);
        typedef BOOL (WINAPI *pSymSearch)(HANDLE, ULONG64, DWORD, DWORD, const char *, DWORD64, void *, void *, DWORD);
        typedef BOOL (WINAPI *pSymEnumSourceFileTokens)(HANDLE, ULONG64, void *);
        typedef BOOL (WINAPI *pEnumDirTree)(HANDLE, const char *, const char *, char *, void *, void *);
        pSymEnumSymbols fnEnumSyms = (pSymEnumSymbols)GetProcAddress(hDbg, "SymEnumSymbols");
        pSymEnumerateSymbols64 fnEnumSyms64 = (pSymEnumerateSymbols64)GetProcAddress(hDbg, "SymEnumerateSymbols64");
        pSymEnumSourceFiles fnEnumSrc = (pSymEnumSourceFiles)GetProcAddress(hDbg, "SymEnumSourceFiles");
        pSymEnumTypes fnEnumTypes = (pSymEnumTypes)GetProcAddress(hDbg, "SymEnumTypes");
        pSymSearch fnSearch = (pSymSearch)GetProcAddress(hDbg, "SymSearch");
        pSymEnumSourceFileTokens fnEnumTok = (pSymEnumSourceFileTokens)GetProcAddress(hDbg, "SymEnumSourceFileTokens");
        pEnumDirTree fnEnumDir = (pEnumDirTree)GetProcAddress(hDbg, "EnumDirTree");

        void *bad_cbs[2] = { rw_nx, noaccess };
        for (int bi = 0; bi < 2; bi++) {
            void *bad_cb = bad_cbs[bi];
            SetLastError(0);
            CHECK(!fnEnumMod(hProc, (BOOL (WINAPI *)(const char *, DWORD64, void *))bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "R1#4 SymEnumerateModules64 bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!fnEnumLoaded(hProc, (BOOL (WINAPI *)(const char *, DWORD64, ULONG, void *))bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "R1#4 EnumerateLoadedModules64 bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!fnEnumProcs((BOOL (WINAPI *)(HANDLE, void *))bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "R1#4 SymEnumProcesses bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            if (fnEnumSyms) {
                SetLastError(0);
                CHECK(!fnEnumSyms(hProc, vbase, "*", bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymEnumSymbols bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnEnumSyms64) {
                SetLastError(0);
                CHECK(!fnEnumSyms64(hProc, vbase, bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymEnumerateSymbols64 bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnEnumSrc) {
                SetLastError(0);
                CHECK(!fnEnumSrc(hProc, vbase, "*", bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymEnumSourceFiles bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnEnumTypes) {
                SetLastError(0);
                CHECK(!fnEnumTypes(hProc, vbase, bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymEnumTypes bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnSearch) {
                SetLastError(0);
                CHECK(!fnSearch(hProc, vbase, 0, 0, "*", 0, bad_cb, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymSearch bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnEnumTok) {
                SetLastError(0);
                CHECK(!fnEnumTok(hProc, vbase, bad_cb) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 SymEnumSourceFileTokens bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
            if (fnEnumDir) {
                SetLastError(0);
                CHECK(!fnEnumDir(hProc, "C:\\", "nonexistent", NULL, bad_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "R1#4 EnumDirTree bad_cb[%d] err=%lu", bi, (unsigned long)GetLastError());
            }
        }
        VirtualFree(rw_nx, 0, MEM_RELEASE);
    }

    CHECK(fnClean(hProc), "SymCleanup failed");
    FreeLibrary(hDbg);
}

static void test_advapi32_ext(void *noaccess)
{
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "advapi32.dll missing");
    if (!hAdv) return;

    /* Win11 26100 (p8_sweep168_win26100_{x64,x86}.tsv:245-249, p34_sweep306_win26100_x64.tsv:334-335):
     * WRITE_RESTRICTED token with 0 restricting SIDs has TokenIsRestricted(40) == 1 and IsTokenRestricted() == FALSE */
    HANDLE hTok = NULL, hRestr = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hTok), "OpenProcessToken failed");
    if (hTok) {
        typedef BOOL (WINAPI *pCreateRestrictedToken)(HANDLE, DWORD, DWORD, void *, DWORD, void *, DWORD, void *, PHANDLE);
        typedef BOOL (WINAPI *pIsTokenRestricted)(HANDLE);
        pCreateRestrictedToken fnCRT = (pCreateRestrictedToken)GetProcAddress(hAdv, "CreateRestrictedToken");
        pIsTokenRestricted fnITR = (pIsTokenRestricted)GetProcAddress(hAdv, "IsTokenRestricted");
        if (fnCRT && fnITR) {
            CHECK(fnCRT(hTok, 0x08 /* WRITE_RESTRICTED */, 0, NULL, 0, NULL, 0, NULL, &hRestr) && hRestr,
                  "CreateRestrictedToken(WRITE_RESTRICTED) failed err=%lu", (unsigned long)GetLastError());
            if (hRestr) {
#ifdef _WIN64
                DWORD info_restr = 0, rlen = 0;
                BOOL qok = GetTokenInformation(hRestr, (TOKEN_INFORMATION_CLASS)40 /* TokenIsRestricted */, &info_restr, sizeof info_restr, &rlen);
                CHECK(qok && info_restr == 1, "TokenIsRestricted(40) expected 1, got qok=%d val=%lu", qok, (unsigned long)info_restr);
#endif
                BOOL is_r = fnITR(hRestr);
                CHECK(is_r == FALSE, "Win11 26100: IsTokenRestricted must return FALSE for WRITE_RESTRICTED token with 0 restricting SIDs");
                CloseHandle(hRestr);
            }
        }
        CloseHandle(hTok);
    }

    /* LSA APIs: H14I-3, H14I-28, H14I-37 */
    typedef LONG (WINAPI *pLsaOpenPolicy)(LSA_US_T *, LSA_OA_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaClose)(HANDLE);
    typedef LONG (WINAPI *pLsaStorePrivateData)(HANDLE, LSA_US_T *, LSA_US_T *);
    typedef LONG (WINAPI *pLsaRetrievePrivateData)(HANDLE, LSA_US_T *, LSA_US_T **);
    typedef LONG (WINAPI *pLsaFreeMemory)(void *);
    typedef LONG (WINAPI *pLsaCreateSecret)(HANDLE, LSA_US_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenSecret)(HANDLE, LSA_US_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaSetSecret)(HANDLE, LSA_US_T *, LSA_US_T *);
    typedef LONG (WINAPI *pLsaCreateTrustedDomainEx)(HANDLE, TD_INFO_EX_T *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenTrustedDomainByName)(HANDLE, LSA_US_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaCreateTrustedDomain)(HANDLE, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenTrustedDomain)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaDeleteTrustedDomain)(HANDLE, PSID);

    pLsaOpenPolicy fnOpenPol = (pLsaOpenPolicy)GetProcAddress(hAdv, "LsaOpenPolicy");
    pLsaClose fnClose = (pLsaClose)GetProcAddress(hAdv, "LsaClose");
    pLsaStorePrivateData fnStorePD = (pLsaStorePrivateData)GetProcAddress(hAdv, "LsaStorePrivateData");
    pLsaRetrievePrivateData fnRetrPD = (pLsaRetrievePrivateData)GetProcAddress(hAdv, "LsaRetrievePrivateData");
    pLsaFreeMemory fnFreeMem = (pLsaFreeMemory)GetProcAddress(hAdv, "LsaFreeMemory");
    pLsaCreateSecret fnCreateSec = (pLsaCreateSecret)GetProcAddress(hAdv, "LsaCreateSecret");
    pLsaOpenSecret fnOpenSec = (pLsaOpenSecret)GetProcAddress(hAdv, "LsaOpenSecret");
    pLsaSetSecret fnSetSec = (pLsaSetSecret)GetProcAddress(hAdv, "LsaSetSecret");
    pLsaCreateTrustedDomainEx fnCreateTdEx = (pLsaCreateTrustedDomainEx)GetProcAddress(hAdv, "LsaCreateTrustedDomainEx");
    pLsaOpenTrustedDomainByName fnOpenTdName = (pLsaOpenTrustedDomainByName)GetProcAddress(hAdv, "LsaOpenTrustedDomainByName");
    pLsaCreateTrustedDomain fnCreateTd = (pLsaCreateTrustedDomain)GetProcAddress(hAdv, "LsaCreateTrustedDomain");
    pLsaOpenTrustedDomain fnOpenTd = (pLsaOpenTrustedDomain)GetProcAddress(hAdv, "LsaOpenTrustedDomain");
    pLsaDeleteTrustedDomain fnDelTd = (pLsaDeleteTrustedDomain)GetProcAddress(hAdv, "LsaDeleteTrustedDomain");

    /* Ensure SeSecurityPrivilege is disabled on current process token before testing H14I-28 */
    HANDLE hAdj = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hAdj)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid.LowPart = 8; /* SeSecurityPrivilege */
        tp.Privileges[0].Luid.HighPart = 0;
        tp.Privileges[0].Attributes = 0;   /* disable */
        AdjustTokenPrivileges(hAdj, FALSE, &tp, sizeof tp, NULL, NULL);
        CloseHandle(hAdj);
    }

    LSA_OA_T oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    HANDLE hPol = NULL;
    LONG st = fnOpenPol(NULL, &oa, 0x00000001u /* VIEW_LOCAL */ | 0x00000004u /* GET_PRIVATE */ | 0x00000020u /* CREATE_SECRET */ | 0x00000008u /* TRUST_ADMIN */, &hPol);
    CHECK(st == 0 && hPol != NULL, "LsaOpenPolicy failed st=0x%08lX", (unsigned long)st);
    if (st == 0 && hPol) {
        /* H14I-3: LsaStorePrivateData roundtrip + bad buffer */
        WCHAR kstr[] = L"H14P112F_Key";
        WCHAR vstr[] = L"SecretPayload";
        LSA_US_T ku = { (USHORT)(wcslen(kstr) * 2), (USHORT)((wcslen(kstr) + 1) * 2), kstr };
        LSA_US_T vu = { (USHORT)(wcslen(vstr) * 2), (USHORT)((wcslen(vstr) + 1) * 2), vstr };
        LSA_US_T bad_vu = { 16, 16, (PWSTR)noaccess };
        st = fnStorePD(hPol, &ku, &bad_vu);
        CHECK((ULONG)st == 0xC0000005u, "H14I-3 bad buffer expected 0xC0000005, got 0x%08lX", (unsigned long)st);
        CHECK(fnStorePD(hPol, &ku, &vu) == 0, "LsaStorePrivateData valid failed");
        LSA_US_T *out_vu = NULL;
        CHECK(fnRetrPD(hPol, &ku, &out_vu) == 0 && out_vu && out_vu->Length == vu.Length &&
              memcmp(out_vu->Buffer, vstr, vu.Length) == 0, "LsaRetrievePrivateData mismatch");
        if (out_vu) fnFreeMem(out_vu);
        fnStorePD(hPol, &ku, NULL); /* delete */

        /* H14I-37: LsaSetSecret rejects Length 0xFFFE / 0xFFFF */
        if (fnCreateSec && fnSetSec) {
            WCHAR sname[] = L"H14P112F_Secret";
            LSA_US_T su = { (USHORT)(wcslen(sname) * 2), (USHORT)((wcslen(sname) + 1) * 2), sname };
            HANDLE hSec = NULL;
            /* H14I-28 on LsaCreateSecret */
            st = fnCreateSec(hPol, &su, 0x01000000u /* ACCESS_SYSTEM_SECURITY */, &hSec);
            CHECK((ULONG)st == 0xC0000061u && !hSec, "H14I-28 LsaCreateSecret(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);

            st = fnCreateSec(hPol, &su, 0x00000003u, &hSec);
            CHECK(st == 0 && hSec != NULL, "LsaCreateSecret failed st=0x%08lX", (unsigned long)st);
            if (hSec) {
                BYTE *big = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(big != NULL, "VirtualAlloc 64K failed");
                if (big) {
                    LSA_US_T big_u = { 0xFFFEu, 0xFFFEu, (PWSTR)big };
                    st = fnSetSec(hSec, &big_u, NULL);
                    CHECK((ULONG)st == 0xC000000Du, "H14I-37 LsaSetSecret(0xFFFE) expected STATUS_INVALID_PARAMETER, got 0x%08lX", (unsigned long)st);
                    LSA_US_T big_u2 = { 0xFFFFu, 0xFFFFu, (PWSTR)big };
                    st = fnSetSec(hSec, NULL, &big_u2);
                    CHECK((ULONG)st == 0xC000000Du, "H14I-37 LsaSetSecret(0xFFFF) expected STATUS_INVALID_PARAMETER, got 0x%08lX", (unsigned long)st);
                    VirtualFree(big, 0, MEM_RELEASE);
                }
                fnClose(hSec);
                if (fnOpenSec) {
                    HANDLE hSec2 = NULL;
                    st = fnOpenSec(hPol, &su, 0x01000000u, &hSec2);
                    CHECK((ULONG)st == 0xC0000061u && !hSec2, "H14I-28 LsaOpenSecret(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);
                }
            }
        }

        /* H14I-28: LSA trusted domain open/create APIs require SeSecurityPrivilege for ACCESS_SYSTEM_SECURITY */
        if (fnCreateTdEx && fnOpenTdName) {
            BYTE sid_buf[24];
            memset(sid_buf, 0, sizeof sid_buf);
            sid_buf[0] = 1; sid_buf[1] = 4; sid_buf[7] = 5;
            *(DWORD *)(sid_buf + 8) = 21;
            *(DWORD *)(sid_buf + 12) = 1001;
            *(DWORD *)(sid_buf + 16) = 2002;
            *(DWORD *)(sid_buf + 20) = 3003;

            WCHAR dname[] = L"h14td.example.local";
            WCHAR dflat[] = L"H14TD";
            TD_INFO_EX_T ti;
            memset(&ti, 0, sizeof ti);
            ti.Name.Length = (USHORT)(wcslen(dname) * 2); ti.Name.MaximumLength = (USHORT)((wcslen(dname) + 1) * 2); ti.Name.Buffer = dname;
            ti.FlatName.Length = (USHORT)(wcslen(dflat) * 2); ti.FlatName.MaximumLength = (USHORT)((wcslen(dflat) + 1) * 2); ti.FlatName.Buffer = dflat;
            ti.Sid = sid_buf;
            ti.TrustDirection = 2; ti.TrustType = 2;

            HANDLE hTd = NULL;
            st = fnCreateTdEx(hPol, &ti, NULL, 0x01000000u, &hTd);
            CHECK((ULONG)st == 0xC0000061u && !hTd, "H14I-28 LsaCreateTrustedDomainEx(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);
            if (hTd) fnClose(hTd);

            st = fnCreateTdEx(hPol, &ti, NULL, 0x00000001u, &hTd);
            CHECK(st == 0 && hTd != NULL, "LsaCreateTrustedDomainEx normal failed st=0x%08lX", (unsigned long)st);
            if (hTd) fnClose(hTd);

            HANDLE hTd2 = NULL;
            st = fnOpenTdName(hPol, &ti.Name, 0x01000000u, &hTd2);
            CHECK((ULONG)st == 0xC0000061u && !hTd2, "H14I-28 LsaOpenTrustedDomainByName(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);
            if (hTd2) fnClose(hTd2);

            if (fnOpenTd) {
                HANDLE hTd3 = NULL;
                st = fnOpenTd(hPol, sid_buf, 0x01000000u, &hTd3);
                CHECK((ULONG)st == 0xC0000061u && !hTd3, "H14I-28 LsaOpenTrustedDomain(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);
                if (hTd3) fnClose(hTd3);
            }
            if (fnDelTd) fnDelTd(hPol, sid_buf);

            if (fnCreateTd) {
                struct { LSA_US_T Name; PSID Sid; } basic_td = { ti.Name, sid_buf };
                HANDLE hTd4 = NULL;
                st = fnCreateTd(hPol, &basic_td, 0x01000000u, &hTd4);
                CHECK((ULONG)st == 0xC0000061u && !hTd4, "H14I-28 LsaCreateTrustedDomain(ACCESS_SYSTEM_SECURITY) expected 0xC0000061, got 0x%08lX", (unsigned long)st);
                if (hTd4) { fnClose(hTd4); if (fnDelTd) fnDelTd(hPol, sid_buf); }
            }
        }
        fnClose(hPol);
    }
}

static void test_setupapi_inf(void *noaccess)
{
    HMODULE hSup = LoadLibraryA("setupapi.dll");
    CHECK(hSup != NULL, "LoadLibrary(setupapi.dll) failed");
    if (!hSup) return;

    typedef void *(WINAPI *pOpenInfW)(const WCHAR *, const WCHAR *, DWORD, UINT *);
    typedef void (WINAPI *pCloseInf)(void *);
    typedef BOOL (WINAPI *pInstallFromInfW)(HWND, void *, const WCHAR *, UINT, HKEY, const WCHAR *, UINT, void *, void *, void *, void *);
    typedef BOOL (WINAPI *pGetInfInfoW)(const void *, DWORD, void *, DWORD, DWORD *);
    typedef void *(WINAPI *pOpenQueue)(void);
    typedef BOOL (WINAPI *pCloseQueue)(void *);
    typedef BOOL (WINAPI *pQueueDefCopyW)(void *, void *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *pQueueCopyIndirectW)(SP_COPY_PARAMS_W_T *);
    typedef void *(WINAPI *pInitDefCb)(HWND);
    typedef void (WINAPI *pTermDefCb)(void *);
    typedef UINT (WINAPI *pDefCbW)(void *, UINT, UINT_PTR, UINT_PTR);
    typedef BOOL (WINAPI *pLookUpStr)(const STR_TO_DATA_T *, const WCHAR *, UINT *);

    pOpenInfW fnOpenInf = (pOpenInfW)GetProcAddress(hSup, "SetupOpenInfFileW");
    pCloseInf fnCloseInf = (pCloseInf)GetProcAddress(hSup, "SetupCloseInfFile");
    pInstallFromInfW fnInst = (pInstallFromInfW)GetProcAddress(hSup, "SetupInstallFromInfSectionW");
    pGetInfInfoW fnGetInfo = (pGetInfInfoW)GetProcAddress(hSup, "SetupGetInfInformationW");
    pOpenQueue fnOpenQ = (pOpenQueue)GetProcAddress(hSup, "SetupOpenFileQueue");
    pCloseQueue fnCloseQ = (pCloseQueue)GetProcAddress(hSup, "SetupCloseFileQueue");
    pQueueDefCopyW fnQDefCopy = (pQueueDefCopyW)GetProcAddress(hSup, "SetupQueueDefaultCopyW");
    pQueueCopyIndirectW fnQCopyInd = (pQueueCopyIndirectW)GetProcAddress(hSup, "SetupQueueCopyIndirectW");
    pInitDefCb fnInitDef = (pInitDefCb)GetProcAddress(hSup, "SetupInitDefaultQueueCallback");
    pTermDefCb fnTermDef = (pTermDefCb)GetProcAddress(hSup, "SetupTermDefaultQueueCallback");
    pDefCbW fnDefCbW = (pDefCbW)GetProcAddress(hSup, "SetupDefaultQueueCallbackW");
    pLookUpStr fnLookUp = (pLookUpStr)GetProcAddress(hSup, "LookUpStringInTable");

    /* H14L-26: FLG_ADDREG_TYPE_NONE (0x20001) must write REG_NONE (0), not REG_EXPAND_SZ (2) */
    WCHAR tmpdir[MAX_PATH], inf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(inf_path, L"%s\\h14_p112f_%lu.inf", tmpdir, (unsigned long)GetCurrentProcessId());
    const char *inf_txt =
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "[DefaultInstall]\r\n"
        "AddReg=TestAddReg\r\n"
        "[TestAddReg]\r\n"
        "HKCU,Software\\TitaniaTest_H14P112F,NoneVal,0x00020001,DE,AD,BE,EF\r\n"
        "HKCU,Software\\TitaniaTest_H14P112F,BinVal,0x00000001,11,22\r\n"
        "HKCU,Software\\TitaniaTest_H14P112F,ExpVal,0x00020000,hello\r\n";
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, inf_txt, (DWORD)strlen(inf_txt), &wr, NULL);
        CloseHandle(hf);

        void *hinf = fnOpenInf(inf_path, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
        CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW failed err=%lu", (unsigned long)GetLastError());
        if (hinf != INVALID_HANDLE_VALUE) {
            CHECK(fnInst(NULL, hinf, L"DefaultInstall", 4 /* SPINST_REGISTRY */, NULL, NULL, 0, NULL, NULL, NULL, NULL),
                  "SetupInstallFromInfSectionW failed err=%lu", (unsigned long)GetLastError());
            HKEY hk = NULL;
            LONG ro = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H14P112F", 0, KEY_READ, &hk);
            CHECK(ro == 0 && hk != NULL, "RegOpenKeyExW failed %ld", ro);
            if (hk) {
                DWORD ty = 999, sz = 16;
                BYTE buf[16];
                LONG rq = RegQueryValueExW(hk, L"NoneVal", NULL, &ty, buf, &sz);
                CHECK(rq == 0 && ty == REG_NONE && sz == 4 &&
                      buf[0] == 0xDE && buf[1] == 0xAD && buf[2] == 0xBE && buf[3] == 0xEF,
                      "H14L-26 NoneVal expected REG_NONE(0)/4B DEADBEEF, got rq=%ld ty=%lu sz=%lu", rq, (unsigned long)ty, (unsigned long)sz);

                ty = 999; sz = 16;
                rq = RegQueryValueExW(hk, L"BinVal", NULL, &ty, buf, &sz);
                CHECK(rq == 0 && ty == REG_BINARY && sz == 2 && buf[0] == 0x11 && buf[1] == 0x22,
                      "BinVal expected REG_BINARY(3), got ty=%lu sz=%lu", (unsigned long)ty, (unsigned long)sz);

                ty = 999; sz = 16;
                rq = RegQueryValueExW(hk, L"ExpVal", NULL, &ty, buf, &sz);
                CHECK(rq == 0 && ty == REG_EXPAND_SZ, "ExpVal expected REG_EXPAND_SZ(2), got ty=%lu", (unsigned long)ty);
                RegCloseKey(hk);
            }
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H14P112F");

            /* H14L-27: unprobed pointers & missing LastError */
            SetLastError(0);
            CHECK(!fnGetInfo(noaccess, 2 /* INFINFO_INF_NAME_IS_ABSOLUTE */, NULL, 0, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "H14L-27 SetupGetInfInformationW bad spec err=%lu", (unsigned long)GetLastError());

            SetLastError(0);
            CHECK(!fnGetInfo(hinf, 1 /* INFINFO_INF_SPEC_IS_HINF */, NULL, 0, (DWORD *)noaccess) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "H14L-27 SetupGetInfInformationW bad req err=%lu", (unsigned long)GetLastError());

            void *hq = fnOpenQ();
            CHECK(hq != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed");
            if (hq != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                CHECK(!fnQDefCopy(hq, hinf, NULL, (const WCHAR *)noaccess, NULL, 0) &&
                      GetLastError() == ERROR_INVALID_PARAMETER,
                      "H14L-27 SetupQueueDefaultCopyW bad src err=%lu", (unsigned long)GetLastError());

                SP_COPY_PARAMS_W_T cp;
                memset(&cp, 0, sizeof cp);
                cp.cbSize = sizeof cp;
                cp.QueueHandle = hq;
                cp.SourceFilename = (const WCHAR *)noaccess;
                SetLastError(0x1234u);
                CHECK(!fnQCopyInd(&cp) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "H14L-27 SetupQueueCopyIndirectW bad SourceFilename err=%lu", (unsigned long)GetLastError());
                fnCloseQ(hq);
            }
            fnCloseInf(hinf);
        }
        DeleteFileW(inf_path);
    }

    if (fnInitDef && fnTermDef && fnDefCbW) {
        void *dctx = fnInitDef(NULL);
        CHECK(dctx != NULL, "SetupInitDefaultQueueCallback failed");
        if (dctx) {
            UINT r1 = fnDefCbW(dctx, 4 /* SPFILENOTIFY_DELETEERROR */, (UINT_PTR)noaccess, 0);
            UINT r2 = fnDefCbW(dctx, 13 /* SPFILENOTIFY_COPYERROR */, (UINT_PTR)noaccess, 0);
            CHECK(r1 == 0 /* FILEOP_ABORT */ && r2 == 0 /* FILEOP_ABORT */,
                  "H14L-27 SetupDefaultQueueCallbackW bad p1 returned r1=%u r2=%u", r1, r2);
            fnTermDef(dctx);
        }
    }

    if (fnLookUp) {
        STR_TO_DATA_T tbl[2] = { { (const WCHAR *)noaccess, 42 }, { NULL, 0 } };
        UINT out_val = 0;
        CHECK(!fnLookUp(tbl, L"abc", &out_val), "H14L-27 LookUpStringInTable bad entry string unexpectedly succeeded");
    }

    FreeLibrary(hSup);
}

static void test_opencl(void *noaccess)
{
    HMODULE hCl = LoadLibraryA("OpenCL.dll");
    CHECK(hCl != NULL, "LoadLibrary(OpenCL.dll) failed");
    if (!hCl) return;

    typedef void *(WINAPI *pCreateImage)(void *, uint64_t, const CL_IMAGE_FMT_T *, const CL_IMAGE_DESC_T *, void *, int32_t *);
    typedef void *(WINAPI *pCreateImageWithProps)(void *, const intptr_t *, uint64_t, const CL_IMAGE_FMT_T *, const CL_IMAGE_DESC_T *, void *, int32_t *);
    typedef void *(WINAPI *pCreateImage2D)(void *, uint64_t, const CL_IMAGE_FMT_T *, size_t, size_t, size_t, void *, int32_t *);
    typedef void *(WINAPI *pCreateImage3D)(void *, uint64_t, const CL_IMAGE_FMT_T *, size_t, size_t, size_t, size_t, size_t, void *, int32_t *);

    pCreateImage fnImg = (pCreateImage)GetProcAddress(hCl, "clCreateImage");
    pCreateImageWithProps fnImgProps = (pCreateImageWithProps)GetProcAddress(hCl, "clCreateImageWithProperties");
    pCreateImage2D fnImg2D = (pCreateImage2D)GetProcAddress(hCl, "clCreateImage2D");
    pCreateImage3D fnImg3D = (pCreateImage3D)GetProcAddress(hCl, "clCreateImage3D");

    CL_IMAGE_FMT_T fmt = { 0x10B5u /* CL_RGBA */, 0x10D2u /* CL_UNORM_INT8 */ };
    CL_IMAGE_DESC_T desc;
    memset(&desc, 0, sizeof desc);
    desc.image_type = 0x10F1u; /* CL_MEM_OBJECT_IMAGE2D */
    desc.image_width = 16;
    desc.image_height = 16;

    const uint64_t CL_MEM_COPY_HOST_PTR_ = (1ULL << 5);
    const int32_t CL_INVALID_HOST_PTR_ = -37;
    int32_t err = 0;

    if (fnImg) {
        err = 0;
        void *m = fnImg((void *)(uintptr_t)0x1234, CL_MEM_COPY_HOST_PTR_, &fmt, &desc, noaccess, &err);
        CHECK(m == NULL && err == CL_INVALID_HOST_PTR_, "H14G-8 clCreateImage bad host_ptr err=%d", (int)err);
    }
    if (fnImgProps) {
        err = 0;
        void *m = fnImgProps((void *)(uintptr_t)0x1234, NULL, CL_MEM_COPY_HOST_PTR_, &fmt, &desc, noaccess, &err);
        CHECK(m == NULL && err == CL_INVALID_HOST_PTR_, "H14G-8 clCreateImageWithProperties bad host_ptr err=%d", (int)err);
    }
    if (fnImg2D) {
        err = 0;
        void *m = fnImg2D((void *)(uintptr_t)0x1234, CL_MEM_COPY_HOST_PTR_, &fmt, 16, 16, 0, noaccess, &err);
        CHECK(m == NULL && err == CL_INVALID_HOST_PTR_, "H14G-8 clCreateImage2D bad host_ptr err=%d", (int)err);
    }
    if (fnImg3D) {
        err = 0;
        void *m = fnImg3D((void *)(uintptr_t)0x1234, CL_MEM_COPY_HOST_PTR_, &fmt, 8, 8, 4, 0, 0, noaccess, &err);
        CHECK(m == NULL && err == CL_INVALID_HOST_PTR_, "H14G-8 clCreateImage3D bad host_ptr err=%d", (int)err);
    }
    /* Review #5: CL_DEPTH_STENCIL (0x10BE) + CL_FLOAT (0x10DE) is 8 bytes/pixel, so 4B before PAGE_NOACCESS must fail */
    if (fnImg2D) {
        BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two_pages != NULL, "VirtualAlloc(8K) failed");
        if (two_pages) {
            DWORD oldp = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            CL_IMAGE_FMT_T ds_fmt = { 0x10BEu /* CL_DEPTH_STENCIL */, 0x10DEu /* CL_FLOAT */ };
            err = 0;
            void *m = fnImg2D((void *)(uintptr_t)0x1234, CL_MEM_COPY_HOST_PTR_, &ds_fmt, 1, 1, 0, two_pages + 4092, &err);
            CHECK(m == NULL && err == CL_INVALID_HOST_PTR_, "R1#5 D32F_S8 4B-short host_ptr err=%d", (int)err);
            VirtualFree(two_pages, 0, MEM_RELEASE);
        }
    }

    FreeLibrary(hCl);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
    if (!noaccess) return 1;

    test_dbghelp(noaccess);
    test_advapi32_ext(noaccess);
    test_setupapi_inf(noaccess);
    test_opencl(noaccess);

    VirtualFree(noaccess, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H14_P112F_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P112F_1440 OK\n");
    return 0;
}
