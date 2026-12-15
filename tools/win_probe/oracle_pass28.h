/*
 * oracle_pass28.h: Oracle Pass 28 — ICB/UEF, Memory Probe/Protect, Message/Timer/TME,
 * NLS Flags/Lengths, COM/OLE/RPC Edges, Win32/Crypto/ESENT/TP, and Anti-Cheat Invariants.
 *
 *   p28.icb.*    (6)  x64 Instrumentation Callback (syscall, KUED, NtContinue/Ex bypass),
 *                     UEF continue-exec and reentrant UnhandledExceptionFilter
 *   p28.mem.*    (15) IsBad{Read,Write,StringA,StringW}Ptr edges/prots/PAGE_GUARD,
 *                     VirtualProtect & NtProtectVirtualMemory NULL/RO/GUARD/self-page oldProt
 *   p28.msg.*    (5)  PeekMessage/GetMessage HWND & range filter with pending WM_TIMER,
 *                     TrackMouseEvent(TME_LEAVE) with cursor outside visible popup
 *   p28.nls.*    (11) CompareStringW/Ex/Ordinal negative lengths, GetDateFormat/Ex &
 *                     EnumDateFormatsEx/EnumTimeFormatsEx LOCALE_USE_CP_ACP & bad flags,
 *                     GetCPInfoExW(CP_UTF8, badflag)
 *   p28.com.*    (19) CoCreateInstanceFromApp (uninit/init/CLSCTX_PS_DLL/AAA_AS_IU/bad ctx),
 *                     CoSetState (uninit/init), OACreateTypeLib2 SYSKINDs,
 *                     HGLOBAL/HBITMAP/HWND_User{Size,Marshal,Unmarshal}(NULL),
 *                     OleCreateDefaultHandler unconnected, RpcMgmtEpEltInqBegin ok/invalid
 *   p28.win32.*  (19) EnumResource{Types,Names}Ex{W,A} NULL cb, FindFirstVolumeMountPoint{W,A} NULL,
 *                     Get/SetHandleContext, SHGetFolderPathAndSubDirW NULL, SfcIsFileProtected NULL,
 *                     InternetCrackUrlW ICU_DECODE non-ASCII, CryptEncrypt OAEP small/oversize,
 *                     CryptQueryObject NULL blob data, CryptCATPutMemberInfo oversize,
 *                     JetGetTableColumnInfoW bad sesid NULL/unmapped, CallbackMayRunLong NULL/bogus,
 *                     GetFileInformationByHandleEx min sizes
 *   p28.ac.*     (7)  NtQueryVirtualMemory WorkingSetEx & ImageInformation edges,
 *                     NtSetInformationThread(ThreadHideFromDebugger) foreign denied,
 *                     NtQueryInformationThread(Win32StartAddress) limited handle,
 *                     LdrGetDllHandleEx flags, RtlPcToFileHeader non-PE & NULL out
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass28_all()
 */

#define P28_MISSING 0xDEADFEEDu
#define P28_VTBL(p) (*(void ***)(p))
#define P28_M(p, s, r, a) ((r (WINAPI *) a)(P28_VTBL(p)[s]))

#ifndef _MSC_VER
#define P28_VEH_DISARM() do { g_veh_armed = 0; } while (0)
#define P28_VEH_REARM()  do { g_veh_armed = 1; } while (0)
#else
#define P28_VEH_DISARM() do { } while (0)
#define P28_VEH_REARM()  do { } while (0)
#endif

static void p28_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p28_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P28_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p28_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P28_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static void p28_us_init(TT_UNICODE_STRING *us, WCHAR *buf)
{
    size_t len = buf ? wcslen(buf) : 0;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    us->Buffer = buf;
}

static const GUID p28_iid_unknown    = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_iid_imarshal   = {0x00000003u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_iid_ipersistst = {0x0000010Au,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_iid_idataobj   = {0x0000010Eu,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_iid_ioleobj    = {0x00000112u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_iid_irunnable  = {0x00000126u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p28_clsid_dummy    = {0x28282801u,0x2802u,0x2803u,{0x28,0x04,0x05,0x06,0x07,0x08,0x09,0x0A}};

/* ================================================================== 1. ICB / UEF (6 probes) */

#if defined(_WIN64)
typedef struct _P28_ICB_INFO {
    ULONG Version;
    ULONG Reserved;
    PVOID Callback;
} P28_ICB_INFO;

typedef struct _P28_ICB_DATA {
    volatile uint64_t target_tid;   /* stub + 0x200 */
    volatile uint64_t total_hits;   /* stub + 0x208 */
    volatile uint64_t kued_addr;    /* stub + 0x210 */
    volatile uint64_t kued_hits;    /* stub + 0x218 */
    volatile uint64_t last_r10;     /* stub + 0x220 */
} P28_ICB_DATA;

typedef NTSTATUS (NTAPI *fn_p28_NtContinue)(CONTEXT *, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_p28_NtContinueEx)(CONTEXT *, PVOID);

static P28_ICB_DATA * volatile g_p28_icb_data = NULL;
static volatile DWORD g_p28_guard_tid = 0;
static volatile int   g_p28_guard_hits = 0;

static LONG CALLBACK p28_guard_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_p28_guard_tid &&
        ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        g_p28_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Build x64 RWX ICB stub: filters by gs:[0x48] == target_tid, preserves RFLAGS/RAX, jumps to R10. */
static void p28_build_icb_stub(unsigned char *stub)
{
    static const unsigned char tmpl[] = {
        0x9C,                                           /* 0x00: pushfq */
        0x50,                                           /* 0x01: push rax */
        0x65, 0x48, 0x8B, 0x04, 0x25, 0x48, 0x00, 0x00, 0x00, /* 0x02: mov rax, gs:[0x48] */
        0x48, 0x3B, 0x05, 0xEE, 0x01, 0x00, 0x00,       /* 0x0B: cmp rax, [rip+0x1EE] -> 0x200 */
        0x75, 0x1E,                                     /* 0x12: jne 0x32 */
        0x48, 0xFF, 0x05, 0xED, 0x01, 0x00, 0x00,       /* 0x14: inc qword ptr [rip+0x1ED] -> 0x208 */
        0x4C, 0x89, 0x15, 0xFE, 0x01, 0x00, 0x00,       /* 0x1B: mov [rip+0x1FE], r10 -> 0x220 */
        0x4C, 0x3B, 0x15, 0xE7, 0x01, 0x00, 0x00,       /* 0x22: cmp r10, [rip+0x1E7] -> 0x210 */
        0x75, 0x07,                                     /* 0x29: jne 0x32 */
        0x48, 0xFF, 0x05, 0xE6, 0x01, 0x00, 0x00,       /* 0x2B: inc qword ptr [rip+0x1E6] -> 0x218 */
        0x58,                                           /* 0x32: pop rax */
        0x9D,                                           /* 0x33: popfq */
        0x41, 0xFF, 0xE2                                /* 0x34: jmp r10 */
    };
    memcpy(stub, tmpl, sizeof(tmpl));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(tmpl));
}

#ifdef _MSC_VER
__declspec(noinline)
#else
__attribute__((noinline))
#endif
static uint64_t p28_do_ntcontinue(fn_p28_NtContinue pCont, fn_p28_NtContinueEx pContEx, int use_ex, NTSTATUS *out_st)
{
    static CONTEXT s_ctx;
    volatile int resumed = 0;
    *out_st = 0;
    memset(&s_ctx, 0, sizeof(s_ctx));
    RtlCaptureContext(&s_ctx);
    if (!resumed) {
        resumed = 1;
        g_p28_icb_data->total_hits = 0;
        g_p28_icb_data->last_r10 = 0;
        if (use_ex)
            *out_st = pContEx(&s_ctx, (PVOID)0);
        else
            *out_st = pCont(&s_ctx, FALSE);
    }
    return g_p28_icb_data->total_hits;
}
#endif

static volatile int  g_p28_uef_cont_hits = 0;
static volatile int  g_p28_uef_reent_calls = 0;
static volatile LONG g_p28_uef_reent_inner = 0x7777;

static LONG WINAPI p28_uef_cont_cb(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    g_p28_uef_cont_hits++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG WINAPI p28_uef_reent_cb(EXCEPTION_POINTERS *ep)
{
    int c = ++g_p28_uef_reent_calls;
    if (c == 1) {
        g_p28_uef_reent_inner = UnhandledExceptionFilter(ep);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void probe_pass28_icb(void)
{
#if defined(_WIN64)
    typedef NTSTATUS (NTAPI *fn_NtSetInfoProc)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtYield)(void);
    fn_NtSetInfoProc   pSIP    = (fn_NtSetInfoProc)gpa("ntdll.dll", "NtSetInformationProcess");
    fn_NtYield         pYield  = (fn_NtYield)gpa("ntdll.dll", "NtYieldExecution");
    fn_p28_NtContinue  pCont   = (fn_p28_NtContinue)gpa("ntdll.dll", "NtContinue");
    fn_p28_NtContinueEx pContEx = (fn_p28_NtContinueEx)gpa("ntdll.dll", "NtContinueEx");
    void *pKued = gpa("ntdll.dll", "KiUserExceptionDispatcher");

    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    P28_ICB_DATA *data = stub ? (P28_ICB_DATA *)(stub + 0x200) : NULL;
    NTSTATUS reg_st = (NTSTATUS)0xC0000001u;
    int icb_on = 0;

    if (stub && pSIP) {
        memset(stub, 0, 4096);
        p28_build_icb_stub(stub);
        data->target_tid = (uint64_t)GetCurrentThreadId();
        data->kued_addr = (uint64_t)(uintptr_t)pKued;
        g_p28_icb_data = data;

        P28_ICB_INFO info;
        info.Version = 0;
        info.Reserved = 0;
        info.Callback = stub;
        reg_st = pSIP(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &info, (ULONG)sizeof(info));
        icb_on = (reg_st == 0);
    }

    PROBE_BEGIN("p28.icb.syscall_fire");
        if (!icb_on || !pYield) {
            _ret = (uint32_t)reg_st;
            snprintf(_extra, sizeof(_extra), "reg=0x%lx", (unsigned long)reg_st);
        } else {
            data->total_hits = 0;
            pYield();
            uint64_t hits = data->total_hits;
            _ret = (hits > 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "hits=%llu", (unsigned long long)hits);
        }
    PROBE_END();

    PROBE_BEGIN("p28.icb.kued_fire");
        if (!icb_on || !pKued) {
            _ret = (uint32_t)reg_st;
            snprintf(_extra, sizeof(_extra), "reg=0x%lx", (unsigned long)reg_st);
        } else {
            void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            if (!gp) {
                _ret = 0;
            } else {
                P28_VEH_DISARM();
                g_p28_guard_tid = GetCurrentThreadId();
                g_p28_guard_hits = 0;
                PVOID vh = AddVectoredExceptionHandler(1, p28_guard_veh);
                data->total_hits = 0;
                data->kued_hits = 0;
                (void)(*(volatile DWORD *)gp);
                uint64_t kh = data->kued_hits;
                uint64_t th = data->total_hits;
                int gh = g_p28_guard_hits;
                if (vh) RemoveVectoredExceptionHandler(vh);
                g_p28_guard_tid = 0;
                P28_VEH_REARM();
                VirtualFree(gp, 0, MEM_RELEASE);
                _ret = (gh == 1 && kh > 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "gh=%d kued=%llu tot=%llu", gh, (unsigned long long)kh, (unsigned long long)th);
            }
        }
    PROBE_END();

    PROBE_BEGIN("p28.icb.ntcontinue_bypass");
        if (!icb_on || !pCont) {
            _ret = (uint32_t)reg_st;
            snprintf(_extra, sizeof(_extra), "reg=0x%lx", (unsigned long)reg_st);
        } else {
            NTSTATUS cst = 0;
            uint64_t hits = p28_do_ntcontinue(pCont, NULL, 0, &cst);
            _ret = (cst == 0 && hits == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "st=0x%lx hits=%llu", (unsigned long)cst, (unsigned long long)hits);
        }
    PROBE_END();

    PROBE_BEGIN("p28.icb.ntcontinue_ex_bypass");
        if (!icb_on || !pContEx) {
            _ret = !pContEx ? P28_MISSING : (uint32_t)reg_st;
            snprintf(_extra, sizeof(_extra), "reg=0x%lx", (unsigned long)reg_st);
        } else {
            NTSTATUS cst = 0;
            uint64_t hits = p28_do_ntcontinue(NULL, pContEx, 1, &cst);
            _ret = (cst == 0 && hits == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "st=0x%lx hits=%llu", (unsigned long)cst, (unsigned long long)hits);
        }
    PROBE_END();

    if (icb_on && pSIP) {
        P28_ICB_INFO clr;
        clr.Version = 0;
        clr.Reserved = 0;
        clr.Callback = NULL;
        pSIP(GetCurrentProcess(), 40, &clr, (ULONG)sizeof(clr));
        Sleep(10);
    }
    g_p28_icb_data = NULL;
    if (stub) VirtualFree(stub, 0, MEM_RELEASE);
#else
    p28_skip("p28.icb.syscall_fire", "x64_only");
    p28_skip("p28.icb.kued_fire", "x64_only");
    p28_skip("p28.icb.ntcontinue_bypass", "x64_only");
    p28_skip("p28.icb.ntcontinue_ex_bypass", "x64_only");
#endif

    /* UEF probes: only run when !IsDebuggerPresent(), suppress error dialogs, restore immediately */
    if (IsDebuggerPresent()) {
        p28_skip("p28.icb.uef_continue_exec", "debugger_present");
        p28_skip("p28.icb.uef_reentrant", "debugger_present");
    } else {
        PROBE_BEGIN("p28.icb.uef_continue_exec");
            UINT prev_em = SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
            g_p28_uef_cont_hits = 0;
            LPTOP_LEVEL_EXCEPTION_FILTER prev_uef = SetUnhandledExceptionFilter(p28_uef_cont_cb);
            EXCEPTION_RECORD rec;
            CONTEXT ctx;
            memset(&rec, 0, sizeof(rec));
            memset(&ctx, 0, sizeof(ctx));
            rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
            RtlCaptureContext(&ctx);
            EXCEPTION_POINTERS ep;
            ep.ExceptionRecord = &rec;
            ep.ContextRecord = &ctx;
            LONG r = UnhandledExceptionFilter(&ep);
            SetUnhandledExceptionFilter(prev_uef);
            SetErrorMode(prev_em);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "hits=%d", g_p28_uef_cont_hits);
        PROBE_END();

        PROBE_BEGIN("p28.icb.uef_reentrant");
            UINT prev_em = SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
            g_p28_uef_reent_calls = 0;
            g_p28_uef_reent_inner = 0x7777;
            LPTOP_LEVEL_EXCEPTION_FILTER prev_uef = SetUnhandledExceptionFilter(p28_uef_reent_cb);
            EXCEPTION_RECORD rec;
            CONTEXT ctx;
            memset(&rec, 0, sizeof(rec));
            memset(&ctx, 0, sizeof(ctx));
            rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
            RtlCaptureContext(&ctx);
            EXCEPTION_POINTERS ep;
            ep.ExceptionRecord = &rec;
            ep.ContextRecord = &ctx;
            LONG r = UnhandledExceptionFilter(&ep);
            SetUnhandledExceptionFilter(prev_uef);
            SetErrorMode(prev_em);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "calls=%d inner=0x%lx",
                     g_p28_uef_reent_calls, (unsigned long)(uint32_t)g_p28_uef_reent_inner);
        PROBE_END();
    }
}

/* ================================================================== 2. Memory Probes & Protect (15 probes) */

static void probe_pass28_mem(void)
{
    typedef NTSTATUS (NTAPI *fn_NtPVM)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
    fn_NtPVM pNtPVM = (fn_NtPVM)gpa("ntdll.dll", "NtProtectVirtualMemory");

    /* 2-page reserved region with only page 0 committed -> exact boundary into uncommitted page 1 */
    unsigned char *pair = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    unsigned char *pg0 = pair ? (unsigned char *)VirtualAlloc(pair, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;
    unsigned char *unmapped = pair ? (pair + 4096) : NULL;

    PROBE_BEGIN("p28.mem.isbad_read_edges");
        P28_VEH_DISARM();
        int r0 = IsBadReadPtr(NULL, 0) ? 1 : 0;
        int r1 = IsBadReadPtr(NULL, 1) ? 1 : 0;
        int r2 = IsBadReadPtr((const void *)(uintptr_t)0x1000u, 0) ? 1 : 0;
        int r3 = unmapped ? (IsBadReadPtr(unmapped, 1) ? 1 : 0) : -1;
        int r4 = pg0 ? (IsBadReadPtr(pg0, 4096) ? 1 : 0) : -1;
        int r5 = pg0 ? (IsBadReadPtr(pg0 + 4095, 2) ? 1 : 0) : -1;
        P28_VEH_REARM();
        _ret = (uint64_t)((r0 << 0) | (r1 << 1) | (r2 << 2) | ((r3 & 1) << 3) | ((r4 & 1) << 4) | ((r5 & 1) << 5));
        snprintf(_extra, sizeof(_extra), "n0=%d n1=%d b0=%d u1=%d ok=%d span=%d", r0, r1, r2, r3, r4, r5);
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_read_prots");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { _ret = 0; }
        else {
            static const DWORD prots[6] = {
                PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
                PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE
            };
            int res[6];
            DWORD oldp = 0;
            P28_VEH_DISARM();
            for (int i = 0; i < 6; i++) {
                VirtualProtect(p, 4096, prots[i], &oldp);
                res[i] = IsBadReadPtr(p, 1) ? 1 : 0;
            }
            P28_VEH_REARM();
            VirtualFree(p, 0, MEM_RELEASE);
            _ret = (uint64_t)((res[0]<<0)|(res[1]<<1)|(res[2]<<2)|(res[3]<<3)|(res[4]<<4)|(res[5]<<5));
            snprintf(_extra, sizeof(_extra), "na=%d ro=%d rw=%d x=%d rx=%d rwx=%d",
                     res[0], res[1], res[2], res[3], res[4], res[5]);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_read_guard");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { _ret = 0; }
        else {
            DWORD oldp = 0;
            VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            P28_VEH_DISARM();
            int r1 = IsBadReadPtr(p, 1) ? 1 : 0;
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(p, &mbi, sizeof(mbi));
            int r2 = IsBadReadPtr(p, 1) ? 1 : 0;
            P28_VEH_REARM();
            VirtualFree(p, 0, MEM_RELEASE);
            int g_after = (mbi.Protect & PAGE_GUARD) ? 1 : 0;
            _ret = (uint64_t)(r1 | (g_after << 1) | (r2 << 2));
            snprintf(_extra, sizeof(_extra), "r1=%d guard=%d prot=0x%lx r2=%d",
                     r1, g_after, (unsigned long)mbi.Protect, r2);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_write_edges");
        P28_VEH_DISARM();
        int r0 = IsBadWritePtr(NULL, 0) ? 1 : 0;
        int r1 = IsBadWritePtr(NULL, 1) ? 1 : 0;
        int r2 = IsBadWritePtr((void *)(uintptr_t)0x1000u, 0) ? 1 : 0;
        int r3 = unmapped ? (IsBadWritePtr(unmapped, 1) ? 1 : 0) : -1;
        int r4 = pg0 ? (IsBadWritePtr(pg0, 4096) ? 1 : 0) : -1;
        int r5 = pg0 ? (IsBadWritePtr(pg0 + 4095, 2) ? 1 : 0) : -1;
        P28_VEH_REARM();
        _ret = (uint64_t)((r0 << 0) | (r1 << 1) | (r2 << 2) | ((r3 & 1) << 3) | ((r4 & 1) << 4) | ((r5 & 1) << 5));
        snprintf(_extra, sizeof(_extra), "n0=%d n1=%d b0=%d u1=%d ok=%d span=%d", r0, r1, r2, r3, r4, r5);
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_write_prots");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { _ret = 0; }
        else {
            static const DWORD prots[6] = {
                PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
                PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE
            };
            int res[6];
            DWORD oldp = 0;
            P28_VEH_DISARM();
            for (int i = 0; i < 6; i++) {
                VirtualProtect(p, 4096, prots[i], &oldp);
                res[i] = IsBadWritePtr(p, 1) ? 1 : 0;
            }
            P28_VEH_REARM();
            VirtualFree(p, 0, MEM_RELEASE);
            _ret = (uint64_t)((res[0]<<0)|(res[1]<<1)|(res[2]<<2)|(res[3]<<3)|(res[4]<<4)|(res[5]<<5));
            snprintf(_extra, sizeof(_extra), "na=%d ro=%d rw=%d x=%d rx=%d rwx=%d",
                     res[0], res[1], res[2], res[3], res[4], res[5]);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_write_guard_rw");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { _ret = 0; }
        else {
            *(volatile DWORD *)p = 0x11223344u;
            DWORD oldp = 0;
            VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            P28_VEH_DISARM();
            int r1 = IsBadWritePtr(p, 1) ? 1 : 0;
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(p, &mbi, sizeof(mbi));
            int r2 = IsBadWritePtr(p, 1) ? 1 : 0;
            P28_VEH_REARM();
            VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
            int intact = (*(volatile DWORD *)p == 0x11223344u) ? 1 : 0;
            VirtualFree(p, 0, MEM_RELEASE);
            int g_after = (mbi.Protect & PAGE_GUARD) ? 1 : 0;
            _ret = (uint64_t)(r1 | (g_after << 1) | (r2 << 2) | (intact << 3));
            snprintf(_extra, sizeof(_extra), "r1=%d guard=%d prot=0x%lx r2=%d intact=%d",
                     r1, g_after, (unsigned long)mbi.Protect, r2, intact);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_write_guard_ro");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { _ret = 0; }
        else {
            DWORD oldp = 0;
            VirtualProtect(p, 4096, PAGE_READONLY | PAGE_GUARD, &oldp);
            P28_VEH_DISARM();
            int r1 = IsBadWritePtr(p, 1) ? 1 : 0;
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(p, &mbi, sizeof(mbi));
            int r2 = IsBadWritePtr(p, 1) ? 1 : 0;
            P28_VEH_REARM();
            VirtualFree(p, 0, MEM_RELEASE);
            int g_after = (mbi.Protect & PAGE_GUARD) ? 1 : 0;
            _ret = (uint64_t)(r1 | (g_after << 1) | (r2 << 2));
            snprintf(_extra, sizeof(_extra), "r1=%d guard=%d prot=0x%lx r2=%d",
                     r1, g_after, (unsigned long)mbi.Protect, r2);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_stra_edges");
        if (!pg0 || !unmapped) { _ret = 0; }
        else {
            pg0[4093] = 'h'; pg0[4094] = 'i'; pg0[4095] = '\0';
            P28_VEH_DISARM();
            int r0 = IsBadStringPtrA(NULL, 0) ? 1 : 0;
            int r1 = IsBadStringPtrA(NULL, 10) ? 1 : 0;
            int r2 = IsBadStringPtrA((LPCSTR)unmapped, 0) ? 1 : 0;
            int r3 = IsBadStringPtrA((LPCSTR)unmapped, 10) ? 1 : 0;
            int r4 = IsBadStringPtrA((LPCSTR)(pg0 + 4093), 100) ? 1 : 0;
            pg0[4092] = 'A'; pg0[4093] = 'B'; pg0[4094] = 'C'; pg0[4095] = 'D';
            int r5 = IsBadStringPtrA((LPCSTR)(pg0 + 4092), 100) ? 1 : 0;
            int r6 = IsBadStringPtrA((LPCSTR)(pg0 + 4092), 4) ? 1 : 0;
            P28_VEH_REARM();
            _ret = (uint64_t)((r0<<0)|(r1<<1)|(r2<<2)|(r3<<3)|(r4<<4)|(r5<<5)|(r6<<6));
            snprintf(_extra, sizeof(_extra), "n0=%d n10=%d u0=%d u10=%d nul=%d cross=%d cap4=%d",
                     r0, r1, r2, r3, r4, r5, r6);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.isbad_strw_edges");
        if (!pg0 || !unmapped) { _ret = 0; }
        else {
            WCHAR *w = (WCHAR *)(pg0 + 4090);
            w[0] = L'h'; w[1] = L'i'; w[2] = L'\0';
            P28_VEH_DISARM();
            int r0 = IsBadStringPtrW(NULL, 0) ? 1 : 0;
            int r1 = IsBadStringPtrW(NULL, 10) ? 1 : 0;
            int r2 = IsBadStringPtrW((LPCWSTR)unmapped, 0) ? 1 : 0;
            int r3 = IsBadStringPtrW((LPCWSTR)unmapped, 10) ? 1 : 0;
            int r4 = IsBadStringPtrW((LPCWSTR)(pg0 + 4090), 100) ? 1 : 0;
            WCHAR *w2 = (WCHAR *)(pg0 + 4092);
            w2[0] = L'A'; w2[1] = L'B';
            int r5 = IsBadStringPtrW((LPCWSTR)(pg0 + 4092), 100) ? 1 : 0;
            int r6 = IsBadStringPtrW((LPCWSTR)(pg0 + 4092), 2) ? 1 : 0;
            P28_VEH_REARM();
            _ret = (uint64_t)((r0<<0)|(r1<<1)|(r2<<2)|(r3<<3)|(r4<<4)|(r5<<5)|(r6<<6));
            snprintf(_extra, sizeof(_extra), "n0=%d n10=%d u0=%d u10=%d nul=%d cross=%d cap2=%d",
                     r0, r1, r2, r3, r4, r5, r6);
        }
    PROBE_END();

    if (pair) VirtualFree(pair, 0, MEM_RELEASE);

    /* VirtualProtect & NtProtectVirtualMemory lpflOldProtect edge probes */
    PROBE_BEGIN("p28.mem.vp_null_old");
        void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!t) { _ret = 0; }
        else {
            SetLastError(GLE_SENTINEL);
            BOOL ok = VirtualProtect(t, 4096, PAGE_READONLY, NULL);
            DWORD gle = GetLastError();
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(t, &mbi, sizeof(mbi));
            VirtualFree(t, 0, MEM_RELEASE);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "prot=0x%lx", (unsigned long)mbi.Protect);
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.vp_ro_old");
        void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!t || !ro) {
            if (t) VirtualFree(t, 0, MEM_RELEASE);
            if (ro) VirtualFree(ro, 0, MEM_RELEASE);
            _ret = 0;
        } else {
            DWORD tmp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &tmp);
            SetLastError(GLE_SENTINEL);
            BOOL ok = VirtualProtect(t, 4096, PAGE_READONLY, (PDWORD)ro);
            DWORD gle = GetLastError();
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(t, &mbi, sizeof(mbi));
            VirtualFree(t, 0, MEM_RELEASE);
            VirtualFree(ro, 0, MEM_RELEASE);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "prot=0x%lx", (unsigned long)mbi.Protect);
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.vp_guard_old");
        void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!t || !gp) {
            if (t) VirtualFree(t, 0, MEM_RELEASE);
            if (gp) VirtualFree(gp, 0, MEM_RELEASE);
            _ret = 0;
        } else {
            DWORD tmp = 0;
            VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &tmp);
            SetLastError(GLE_SENTINEL);
            BOOL ok = VirtualProtect(t, 4096, PAGE_READONLY, (PDWORD)gp);
            DWORD gle = GetLastError();
            MEMORY_BASIC_INFORMATION tmbi, gmbi;
            memset(&tmbi, 0, sizeof(tmbi));
            memset(&gmbi, 0, sizeof(gmbi));
            VirtualQuery(t, &tmbi, sizeof(tmbi));
            VirtualQuery(gp, &gmbi, sizeof(gmbi));
            VirtualFree(t, 0, MEM_RELEASE);
            VirtualFree(gp, 0, MEM_RELEASE);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "tprot=0x%lx gprot=0x%lx",
                     (unsigned long)tmbi.Protect, (unsigned long)gmbi.Protect);
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.vp_self_page_old");
        void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!t) { _ret = 0; }
        else {
            SetLastError(GLE_SENTINEL);
            BOOL ok1 = VirtualProtect(t, 4096, PAGE_READONLY, (PDWORD)t);
            DWORD gle1 = GetLastError();
            MEMORY_BASIC_INFORMATION m1;
            memset(&m1, 0, sizeof(m1));
            VirtualQuery(t, &m1, sizeof(m1));
            DWORD tmp = 0;
            VirtualProtect(t, 4096, PAGE_READONLY, &tmp);
            SetLastError(GLE_SENTINEL);
            BOOL ok2 = VirtualProtect(t, 4096, PAGE_READWRITE, (PDWORD)t);
            DWORD gle2 = GetLastError();
            MEMORY_BASIC_INFORMATION m2;
            memset(&m2, 0, sizeof(m2));
            VirtualQuery(t, &m2, sizeof(m2));
            VirtualFree(t, 0, MEM_RELEASE);
            _ret = (uint64_t)((ok1 ? 1u : 0u) | ((ok2 ? 1u : 0u) << 1));
            snprintf(_extra, sizeof(_extra), "rw2ro=%d:0x%lx:0x%lx ro2rw=%d:0x%lx:0x%lx",
                     ok1 ? 1 : 0, (unsigned long)(gle1 == GLE_SENTINEL ? 0u : gle1), (unsigned long)m1.Protect,
                     ok2 ? 1 : 0, (unsigned long)(gle2 == GLE_SENTINEL ? 0u : gle2), (unsigned long)m2.Protect);
            SetLastError(gle1);
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.ntpvm_null_ro_old");
        if (!pNtPVM) { _ret = P28_MISSING; }
        else {
            void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!t || !ro) {
                if (t) VirtualFree(t, 0, MEM_RELEASE);
                if (ro) VirtualFree(ro, 0, MEM_RELEASE);
                _ret = 0;
            } else {
                DWORD tmp = 0;
                VirtualProtect(ro, 4096, PAGE_READONLY, &tmp);
                PVOID base = t; SIZE_T sz = 4096;
                NTSTATUS st1 = pNtPVM(GetCurrentProcess(), &base, &sz, PAGE_READONLY, NULL);
                MEMORY_BASIC_INFORMATION m1, m2;
                memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
                VirtualQuery(t, &m1, sizeof(m1));
                VirtualProtect(t, 4096, PAGE_READWRITE, &tmp);
                base = t; sz = 4096;
                NTSTATUS st2 = pNtPVM(GetCurrentProcess(), &base, &sz, PAGE_READONLY, (PULONG)ro);
                VirtualQuery(t, &m2, sizeof(m2));
                VirtualFree(t, 0, MEM_RELEASE);
                VirtualFree(ro, 0, MEM_RELEASE);
                _ret = (uint32_t)st1;
                snprintf(_extra, sizeof(_extra), "p1=0x%lx ro_st=0x%lx p2=0x%lx",
                         (unsigned long)m1.Protect, (unsigned long)(uint32_t)st2, (unsigned long)m2.Protect);
            }
        }
    PROBE_END();

    PROBE_BEGIN("p28.mem.ntpvm_guard_self_old");
        if (!pNtPVM) { _ret = P28_MISSING; }
        else {
            void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!t || !gp) {
                if (t) VirtualFree(t, 0, MEM_RELEASE);
                if (gp) VirtualFree(gp, 0, MEM_RELEASE);
                _ret = 0;
            } else {
                DWORD tmp = 0;
                VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &tmp);
                PVOID base = t; SIZE_T sz = 4096;
                NTSTATUS st_g = pNtPVM(GetCurrentProcess(), &base, &sz, PAGE_READONLY, (PULONG)gp);
                MEMORY_BASIC_INFORMATION gmbi;
                memset(&gmbi, 0, sizeof(gmbi));
                VirtualQuery(gp, &gmbi, sizeof(gmbi));

                VirtualProtect(t, 4096, PAGE_READWRITE, &tmp);
                base = t; sz = 4096;
                NTSTATUS st_rw2ro = pNtPVM(GetCurrentProcess(), &base, &sz, PAGE_READONLY, (PULONG)t);

                VirtualProtect(t, 4096, PAGE_READONLY, &tmp);
                base = t; sz = 4096;
                NTSTATUS st_ro2rw = pNtPVM(GetCurrentProcess(), &base, &sz, PAGE_READWRITE, (PULONG)t);

                VirtualFree(t, 0, MEM_RELEASE);
                VirtualFree(gp, 0, MEM_RELEASE);
                _ret = (uint32_t)st_g;
                snprintf(_extra, sizeof(_extra), "gp=0x%lx rw2ro=0x%lx ro2rw=0x%lx",
                         (unsigned long)gmbi.Protect,
                         (unsigned long)(uint32_t)st_rw2ro,
                         (unsigned long)(uint32_t)st_ro2rw);
            }
        }
    PROBE_END();
}

/* ================================================================== 3. Message / Timer / TME (5 probes) */

static void p28_drain_msgs(HWND hw)
{
    MSG m;
    for (int i = 0; i < 64; i++) {
        if (!PeekMessageW(&m, hw, 0, 0, PM_REMOVE)) break;
    }
}

static void probe_pass28_msg(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P28MsgTestCls";
    ATOM atom = RegisterClassW(&wc);

    HWND hw1 = CreateWindowExW(0, L"P28MsgTestCls", L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    HWND hw2 = CreateWindowExW(0, L"P28MsgTestCls", L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    p28_drain_msgs(NULL);

    PROBE_BEGIN("p28.msg.peek_hwnd_filter_timer");
        if (!hw1 || !hw2) { _ret = 0; }
        else {
            p28_drain_msgs(NULL);
            SetTimer(hw1, 1, 10, NULL);
            Sleep(40);
            MSG m1, m2;
            memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
            BOOL r_other = PeekMessageW(&m1, hw2, 0, 0, PM_REMOVE);
            BOOL r_own   = PeekMessageW(&m2, hw1, 0, 0, PM_REMOVE);
            KillTimer(hw1, 1);
            _ret = (!r_other && r_own && m2.message == WM_TIMER && m2.hwnd == hw1 && m2.wParam == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "other=%d own=%d msg=0x%x wp=%lu",
                     r_other ? 1 : 0, r_own ? 1 : 0, (unsigned)m2.message, (unsigned long)m2.wParam);
        }
    PROBE_END();

    PROBE_BEGIN("p28.msg.peek_range_filter_timer");
        if (!hw1) { _ret = 0; }
        else {
            p28_drain_msgs(NULL);
            SetTimer(hw1, 2, 10, NULL);
            Sleep(40);
            MSG m1, m2;
            memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
            BOOL r_excl = PeekMessageW(&m1, hw1, WM_USER, WM_USER + 10, PM_REMOVE);
            BOOL r_incl = PeekMessageW(&m2, hw1, WM_TIMER, WM_TIMER, PM_REMOVE);
            KillTimer(hw1, 2);
            _ret = (!r_excl && r_incl && m2.message == WM_TIMER && m2.wParam == 2) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "excl=%d incl=%d msg=0x%x",
                     r_excl ? 1 : 0, r_incl ? 1 : 0, (unsigned)m2.message);
        }
    PROBE_END();

    PROBE_BEGIN("p28.msg.getmsg_hwnd_filter_timer");
        if (!hw1 || !hw2) { _ret = 0; }
        else {
            p28_drain_msgs(NULL);
            SetTimer(hw1, 3, 10, NULL);
            Sleep(40);
            PostMessageW(hw2, WM_USER + 7, 0x2803u, 0);
            MSG m1, m2;
            memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
            BOOL g = GetMessageW(&m1, hw2, 0, 0);
            BOOL t = PeekMessageW(&m2, hw1, 0, 0, PM_REMOVE);
            KillTimer(hw1, 3);
            _ret = (g > 0 && m1.hwnd == hw2 && m1.message == (WM_USER + 7) &&
                    t && m2.message == WM_TIMER && m2.hwnd == hw1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "g=%d m1=0x%x t=%d m2=0x%x",
                     g, (unsigned)m1.message, t ? 1 : 0, (unsigned)m2.message);
        }
    PROBE_END();

    PROBE_BEGIN("p28.msg.getmsg_range_filter_timer");
        if (!hw1) { _ret = 0; }
        else {
            p28_drain_msgs(NULL);
            SetTimer(hw1, 4, 10, NULL);
            Sleep(40);
            PostMessageW(hw1, WM_USER + 8, 0x2804u, 0);
            MSG m1, m2;
            memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
            BOOL g = GetMessageW(&m1, hw1, WM_USER, WM_USER + 20);
            BOOL t = PeekMessageW(&m2, hw1, WM_TIMER, WM_TIMER, PM_REMOVE);
            KillTimer(hw1, 4);
            _ret = (g > 0 && m1.message == (WM_USER + 8) && t && m2.message == WM_TIMER) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "g=%d m1=0x%x t=%d m2=0x%x",
                     g, (unsigned)m1.message, t ? 1 : 0, (unsigned)m2.message);
        }
    PROBE_END();

    PROBE_BEGIN("p28.msg.track_mouse_leave_outside");
        POINT pt = { 0, 0 };
        GetCursorPos(&pt);
        HWND hpop = CreateWindowExW(0, L"P28MsgTestCls", L"", WS_POPUP | WS_VISIBLE,
                                    pt.x + 200, pt.y + 200, 64, 64, NULL, NULL, wc.hInstance, NULL);
        if (!hpop) { _ret = 0; }
        else {
            p28_drain_msgs(hpop);
            TRACKMOUSEEVENT tme;
            memset(&tme, 0, sizeof(tme));
            tme.cbSize = sizeof(tme);
            tme.dwFlags = 0x00000002u /* TME_LEAVE */;
            tme.hwndTrack = hpop;
            BOOL ok = TrackMouseEvent(&tme);
            int got_leave = 0;
            for (int i = 0; i < 6 && !got_leave; i++) {
                MSG m;
                if (PeekMessageW(&m, hpop, 0x02A3u /* WM_MOUSELEAVE */, 0x02A3u, PM_REMOVE)) {
                    got_leave = 1;
                    break;
                }
                Sleep(10);
            }
            TRACKMOUSEEVENT q;
            memset(&q, 0, sizeof(q));
            q.cbSize = sizeof(q);
            q.dwFlags = 0x40000000u /* TME_QUERY */;
            q.hwndTrack = hpop;
            TrackMouseEvent(&q);
            DestroyWindow(hpop);
            _ret = (ok && got_leave) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d leave=%d qflags=0x%lx",
                     ok ? 1 : 0, got_leave, (unsigned long)q.dwFlags);
        }
    PROBE_END();

    if (hw1) DestroyWindow(hw1);
    if (hw2) DestroyWindow(hw2);
    if (atom) UnregisterClassW(L"P28MsgTestCls", wc.hInstance);
}

/* ================================================================== 4. NLS (11 probes) */

static volatile int g_p28_nls_cnt = 0;
static BOOL CALLBACK p28_enum_date_exw_cb(LPWSTR fmt, CALID cal)
{
    (void)fmt; (void)cal;
    g_p28_nls_cnt++;
    return FALSE;
}
static BOOL CALLBACK p28_enum_date_exex_cb(LPWSTR fmt, CALID cal, LPARAM lp)
{
    (void)fmt; (void)cal; (void)lp;
    g_p28_nls_cnt++;
    return FALSE;
}
static BOOL CALLBACK p28_enum_time_ex_cb(LPWSTR fmt, LPARAM lp)
{
    (void)fmt; (void)lp;
    g_p28_nls_cnt++;
    return FALSE;
}

static void probe_pass28_nls(void)
{
    typedef int  (WINAPI *fn_CmpStrEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
    typedef int  (WINAPI *fn_CmpStrOrd)(LPCWSTR, int, LPCWSTR, int, BOOL);
    typedef int  (WINAPI *fn_GetDateEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR);
    typedef BOOL (WINAPI *fn_EnumDateExEx)(void *, LPCWSTR, DWORD, LPARAM);
    typedef BOOL (WINAPI *fn_EnumTimeEx)(void *, LPCWSTR, DWORD, LPARAM);

    fn_CmpStrEx    pCSEx   = (fn_CmpStrEx)gpa("kernel32.dll", "CompareStringEx");
    fn_CmpStrOrd   pCSOrd  = (fn_CmpStrOrd)gpa("kernel32.dll", "CompareStringOrdinal");
    fn_GetDateEx   pGDEx   = (fn_GetDateEx)gpa("kernel32.dll", "GetDateFormatEx");
    fn_EnumDateExEx pEDExEx = (fn_EnumDateExEx)gpa("kernel32.dll", "EnumDateFormatsExEx");
    fn_EnumTimeEx  pETEx   = (fn_EnumTimeEx)gpa("kernel32.dll", "EnumTimeFormatsEx");

    SYSTEMTIME st = { 2025, 1, 3, 15, 12, 0, 0, 0 };

    PROBE_BEGIN("p28.nls.cmpstrw_neg_len");
        int r1 = CompareStringW(LOCALE_INVARIANT, 0, L"abc", -2, L"abc", -5);
        int r2 = CompareStringW(LOCALE_INVARIANT, 0, L"abc", -2, L"abd", -5);
        _ret = (uint32_t)r1;
        snprintf(_extra, sizeof(_extra), "eq=%d lt=%d", r1, r2);
    PROBE_END();

    PROBE_BEGIN("p28.nls.cmpstrex_neg_len");
        if (!pCSEx) { _ret = P28_MISSING; }
        else {
            int r1 = pCSEx(L"", 0, L"abc", -3, L"abc", -7, NULL, NULL, 0);
            int r2 = pCSEx(L"", 0, L"abc", -3, L"abd", -7, NULL, NULL, 0);
            _ret = (uint32_t)r1;
            snprintf(_extra, sizeof(_extra), "eq=%d lt=%d", r1, r2);
        }
    PROBE_END();

    PROBE_BEGIN("p28.nls.cmpstr_ord_neg2");
        if (!pCSOrd) { _ret = P28_MISSING; }
        else {
            SetLastError(GLE_SENTINEL);
            int r2 = pCSOrd(L"abc", -2, L"abc", -2, FALSE);
            DWORD gle = GetLastError();
            int r1 = pCSOrd(L"abc", -1, L"abc", -1, FALSE);
            _ret = (uint32_t)r2;
            snprintf(_extra, sizeof(_extra), "neg1=%d", r1);
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p28.nls.getdate_w_use_cp_acp");
        WCHAR buf[64];
        memset(buf, 0, sizeof(buf));
        int n = GetDateFormatW(LOCALE_INVARIANT, 0x40000000u | DATE_SHORTDATE, &st, NULL, buf, 64);
        _ret = (n > 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "len=%d", n);
    PROBE_END();

    PROBE_BEGIN("p28.nls.getdate_ex_use_cp_acp");
        if (!pGDEx) { _ret = P28_MISSING; }
        else {
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            int n = pGDEx(L"", 0x40000000u | DATE_SHORTDATE, &st, NULL, buf, 64, NULL);
            _ret = (n > 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "len=%d", n);
        }
    PROBE_END();

    PROBE_BEGIN("p28.nls.getdate_w_bad_flags");
        WCHAR buf[64];
        int n = GetDateFormatW(LOCALE_INVARIANT, 0x00008000u, &st, NULL, buf, 64);
        _ret = (uint32_t)n;
    PROBE_END();

    PROBE_BEGIN("p28.nls.enum_date_ex_use_cp_acp");
        g_p28_nls_cnt = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok = EnumDateFormatsExW(p28_enum_date_exw_cb, LOCALE_INVARIANT, 0x40000000u | DATE_SHORTDATE);
        DWORD gle = GetLastError();
        int c1 = g_p28_nls_cnt;
        BOOL ok2 = FALSE; DWORD gle2 = 0;
        if (pEDExEx) {
            g_p28_nls_cnt = 0;
            SetLastError(GLE_SENTINEL);
            ok2 = pEDExEx((void *)(uintptr_t)p28_enum_date_exex_cb, L"", 0x40000000u | DATE_SHORTDATE, 0);
            gle2 = GetLastError();
        }
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "cnt=%d exex=%d:0x%lx", c1, ok2 ? 1 : 0,
                 (unsigned long)(gle2 == GLE_SENTINEL ? 0u : gle2));
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p28.nls.enum_date_ex_bad_flags");
        g_p28_nls_cnt = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok = EnumDateFormatsExW(p28_enum_date_exw_cb, LOCALE_INVARIANT, 0x00008000u);
        DWORD gle = GetLastError();
        BOOL ok2 = FALSE; DWORD gle2 = 0;
        if (pEDExEx) {
            SetLastError(GLE_SENTINEL);
            ok2 = pEDExEx((void *)(uintptr_t)p28_enum_date_exex_cb, L"", 0x00008000u, 0);
            gle2 = GetLastError();
        }
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "exex=%d:0x%lx", ok2 ? 1 : 0, (unsigned long)gle2);
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p28.nls.enum_time_ex_use_cp_acp");
        if (!pETEx) { _ret = P28_MISSING; }
        else {
            g_p28_nls_cnt = 0;
            BOOL ok = pETEx((void *)(uintptr_t)p28_enum_time_ex_cb, L"", 0x40000000u | TIME_NOSECONDS, 0);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt=%d", g_p28_nls_cnt);
        }
    PROBE_END();

    PROBE_BEGIN("p28.nls.enum_time_ex_bad_flags");
        if (!pETEx) { _ret = P28_MISSING; }
        else {
            g_p28_nls_cnt = 0;
            BOOL ok = pETEx((void *)(uintptr_t)p28_enum_time_ex_cb, L"", 0x00008000u, 0);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt=%d", g_p28_nls_cnt);
        }
    PROBE_END();

    PROBE_BEGIN("p28.nls.getcpinfoex_utf8_badflag");
        CPINFOEXW ci;
        memset(&ci, 0, sizeof(ci));
        BOOL ok = GetCPInfoExW(CP_UTF8, 1u, &ci);
        _ret = ok ? 1u : 0u;
    PROBE_END();
}

/* ================================================================== 5. COM / OLE / RPC (19 probes) */

typedef struct _P28_MQI {
    const GUID *pIID;
    void       *pItf;
    HRESULT     hr;
} P28_MQI;

typedef HRESULT (WINAPI *fn_p28_CoInitEx)(void *, DWORD);
typedef void    (WINAPI *fn_p28_CoUninit)(void);
typedef HRESULT (WINAPI *fn_p28_CCFA)(const GUID *, void *, DWORD, void *, DWORD, P28_MQI *);
typedef HRESULT (WINAPI *fn_p28_CoSetState)(void *);
typedef HRESULT (WINAPI *fn_p28_CoGetState)(void **);

/* Minimal real IUnknown object for CoSetState probes */
typedef struct _P28_MIN_UNK {
    void **vtbl;
    LONG refs;
    LONG addref_cnt;
    LONG rel_cnt;
} P28_MIN_UNK;

static HRESULT WINAPI p28_unk_qi(void *self, const GUID *iid, void **out)
{
    P28_MIN_UNK *u = (P28_MIN_UNK *)self;
    if (!out) return (HRESULT)0x80004003u;
    if (iid && memcmp(iid, &p28_iid_unknown, sizeof(GUID)) == 0) {
        u->refs++;
        u->addref_cnt++;
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return (HRESULT)0x80004002u;
}
static ULONG WINAPI p28_unk_ar(void *self)
{
    P28_MIN_UNK *u = (P28_MIN_UNK *)self;
    u->addref_cnt++;
    return (ULONG)(++u->refs);
}
static ULONG WINAPI p28_unk_rl(void *self)
{
    P28_MIN_UNK *u = (P28_MIN_UNK *)self;
    u->rel_cnt++;
    return (ULONG)(--u->refs);
}

typedef struct _P28_COM_TH_RES {
    HRESULT hr_uninit_ps;
    HRESULT hr_bad_uninit;
    HRESULT hr_set_uninit;
    LONG    uninit_ar;
    LONG    uninit_rl;
    HRESULT hr_init_ps;
    HRESULT hr_init_aaa;
    HRESULT hr_bad_init;
    HRESULT hr_set_init;
    HRESULT hr_clr_init;
    int     get_same;
    LONG    init_ar;
    LONG    init_rl;
    int     has_ccfa;
    int     has_set;
} P28_COM_TH_RES;

/* Dedicated fresh worker thread so main-thread COM init cannot leak in */
static DWORD WINAPI p28_com_worker(LPVOID param)
{
    P28_COM_TH_RES *r = (P28_COM_TH_RES *)param;
    fn_p28_CoInitEx   pInit   = (fn_p28_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_p28_CoUninit   pUninit = (fn_p28_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_p28_CCFA       pCCFA   = (fn_p28_CCFA)gpa("ole32.dll", "CoCreateInstanceFromApp");
    fn_p28_CoSetState pSet    = (fn_p28_CoSetState)gpa("ole32.dll", "CoSetState");
    fn_p28_CoGetState pGet    = (fn_p28_CoGetState)gpa("ole32.dll", "CoGetState");

    void *unk_vtbl[3];
    unk_vtbl[0] = (void *)(uintptr_t)p28_unk_qi;
    unk_vtbl[1] = (void *)(uintptr_t)p28_unk_ar;
    unk_vtbl[2] = (void *)(uintptr_t)p28_unk_rl;

    r->has_ccfa = pCCFA ? 1 : 0;
    r->has_set = pSet ? 1 : 0;

    /* Phase 1: UNINITIALIZED COM */
    if (pCCFA) {
        P28_MQI mqi = { &p28_iid_unknown, NULL, 0 };
        r->hr_uninit_ps = pCCFA(&p28_clsid_dummy, NULL, 0x80000000u /* CLSCTX_PS_DLL */, NULL, 1, &mqi);
        if (mqi.pItf) p28_rel(&mqi.pItf);
        mqi.pIID = &p28_iid_unknown; mqi.pItf = NULL; mqi.hr = 0;
        r->hr_bad_uninit = pCCFA(&p28_clsid_dummy, NULL, 0x7F55AA55u, NULL, 1, &mqi);
        if (mqi.pItf) p28_rel(&mqi.pItf);
    }
    if (pSet) {
        P28_MIN_UNK obj;
        obj.vtbl = unk_vtbl; obj.refs = 1; obj.addref_cnt = 0; obj.rel_cnt = 0;
        r->hr_set_uninit = pSet(&obj);
        if (SUCCEEDED(r->hr_set_uninit)) pSet(NULL);
        r->uninit_ar = obj.addref_cnt;
        r->uninit_rl = obj.rel_cnt;
    }

    /* Phase 2: INITIALIZED COM (MTA) */
    if (pInit && SUCCEEDED(pInit(NULL, 0 /* COINIT_MULTITHREADED */))) {
        if (pCCFA) {
            P28_MQI mqi = { &p28_iid_unknown, NULL, 0 };
            r->hr_init_ps = pCCFA(&p28_clsid_dummy, NULL, 0x80000000u /* CLSCTX_PS_DLL */, NULL, 1, &mqi);
            if (mqi.pItf) p28_rel(&mqi.pItf);
            mqi.pIID = &p28_iid_unknown; mqi.pItf = NULL; mqi.hr = 0;
            r->hr_init_aaa = pCCFA(&p28_clsid_dummy, NULL, 0x00800001u /* INPROC|ACTIVATE_AAA_AS_IU */, NULL, 1, &mqi);
            if (mqi.pItf) p28_rel(&mqi.pItf);
            mqi.pIID = &p28_iid_unknown; mqi.pItf = NULL; mqi.hr = 0;
            r->hr_bad_init = pCCFA(&p28_clsid_dummy, NULL, 0x7F55AA55u, NULL, 1, &mqi);
            if (mqi.pItf) p28_rel(&mqi.pItf);
        }
        if (pSet) {
            P28_MIN_UNK obj;
            obj.vtbl = unk_vtbl; obj.refs = 1; obj.addref_cnt = 0; obj.rel_cnt = 0;
            r->hr_set_init = pSet(&obj);
            if (pGet) {
                void *got = NULL;
                if (SUCCEEDED(pGet(&got)) && got) {
                    r->get_same = (got == (void *)&obj) ? 1 : 0;
                    p28_rel(&got);
                }
            }
            r->hr_clr_init = pSet(NULL);
            r->init_ar = obj.addref_cnt;
            r->init_rl = obj.rel_cnt;
        }
        if (pUninit) pUninit();
    }
    return 0;
}

#ifndef _MSC_VER
static LONG CALLBACK p28_rpc_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == 1780u /* RPC_X_NULL_REF_POINTER */ ||
            c == 1783u /* RPC_X_BAD_STUB_DATA */ ||
            c == 1733u /* RPC_S_INVALID_TAG */ ||
            c == 1781u /* RPC_X_ENUM_VALUE_OUT_OF_RANGE */ ||
            c == 1782u /* RPC_X_BYTE_COUNT_TOO_SMALL */ ||
            c == 0x80070057u || c == 0x80004003u || c == 0x8007000Eu) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void probe_pass28_com(void)
{
    P28_COM_TH_RES cres;
    memset(&cres, 0, sizeof(cres));
    HANDLE hth = CreateThread(NULL, 0, p28_com_worker, &cres, 0, NULL);
    if (hth) {
        WaitForSingleObject(hth, 10000);
        CloseHandle(hth);
    }

    PROBE_BEGIN("p28.com.ccfa_uninit_ps_dll");
        _ret = cres.has_ccfa ? (uint32_t)cres.hr_uninit_ps : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.com.ccfa_init_ps_dll");
        _ret = cres.has_ccfa ? (uint32_t)cres.hr_init_ps : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.com.ccfa_init_aaa_as_iu");
        _ret = cres.has_ccfa ? (uint32_t)cres.hr_init_aaa : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.com.ccfa_bad_ctx");
        _ret = cres.has_ccfa ? (uint32_t)cres.hr_bad_uninit : P28_MISSING;
        snprintf(_extra, sizeof(_extra), "init=0x%lx", (unsigned long)(uint32_t)cres.hr_bad_init);
    PROBE_END();

    PROBE_BEGIN("p28.com.cosetstate_uninit");
        _ret = cres.has_set ? (uint32_t)cres.hr_set_uninit : P28_MISSING;
        snprintf(_extra, sizeof(_extra), "ar=%ld rl=%ld", (long)cres.uninit_ar, (long)cres.uninit_rl);
    PROBE_END();

    PROBE_BEGIN("p28.com.cosetstate_init");
        _ret = cres.has_set ? (uint32_t)cres.hr_set_init : P28_MISSING;
        snprintf(_extra, sizeof(_extra), "same=%d clr=0x%lx ar=%ld rl=%ld",
                 cres.get_same, (unsigned long)(uint32_t)cres.hr_clr_init,
                 (long)cres.init_ar, (long)cres.init_rl);
    PROBE_END();

    PROBE_BEGIN("p28.com.oacreatetypelib2_syskind");
        typedef HRESULT (WINAPI *fn_OACreateTL2)(int, LPCWSTR, void **);
        fn_OACreateTL2 pOA = (fn_OACreateTL2)gpa("oleaut32.dll", "OACreateTypeLib2");
        if (!pOA) pOA = (fn_OACreateTL2)gpa("oleaut32.dll", "CreateTypeLib2");
        if (!pOA) { _ret = P28_MISSING; }
        else {
            WCHAR tlb[MAX_PATH];
            swprintf(tlb, MAX_PATH, L"%ls\\tt_p28_%lu.tlb", g_tmp_dir, (unsigned long)GetCurrentProcessId());
            static const int sks[5] = { 0 /* WIN16 */, 1 /* WIN32 */, 2 /* MAC */, 3 /* WIN64 */, 4 /* INVALID */ };
            HRESULT hrs[5];
            uint32_t mask = 0;
            for (int i = 0; i < 5; i++) {
                void *tl = NULL;
                DeleteFileW(tlb);
                hrs[i] = pOA(sks[i], tlb, &tl);
                if (SUCCEEDED(hrs[i])) mask |= (1u << i);
                if (tl) p28_rel(&tl);
                DeleteFileW(tlb);
            }
            _ret = mask;
            snprintf(_extra, sizeof(_extra), "sk0=0x%lx sk1=0x%lx sk2=0x%lx sk3=0x%lx sk4=0x%lx",
                     (unsigned long)(uint32_t)hrs[0], (unsigned long)(uint32_t)hrs[1],
                     (unsigned long)(uint32_t)hrs[2], (unsigned long)(uint32_t)hrs[3],
                     (unsigned long)(uint32_t)hrs[4]);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    /* User marshaling NULL probes: consistently resolved from ole32.dll, isolated per call */
    {
        typedef ULONG          (WINAPI *fn_USize)(ULONG *, ULONG, void *);
        typedef unsigned char *(WINAPI *fn_UMarshal)(ULONG *, unsigned char *, void *);
        typedef unsigned char *(WINAPI *fn_UUnmarshal)(ULONG *, unsigned char *, void *);

        fn_USize      pHgSz = (fn_USize)gpa("ole32.dll", "HGLOBAL_UserSize");
        fn_UMarshal   pHgM  = (fn_UMarshal)gpa("ole32.dll", "HGLOBAL_UserMarshal");
        fn_UUnmarshal pHgU  = (fn_UUnmarshal)gpa("ole32.dll", "HGLOBAL_UserUnmarshal");
        fn_USize      pHbSz = (fn_USize)gpa("ole32.dll", "HBITMAP_UserSize");
        fn_UMarshal   pHbM  = (fn_UMarshal)gpa("ole32.dll", "HBITMAP_UserMarshal");
        fn_UUnmarshal pHbU  = (fn_UUnmarshal)gpa("ole32.dll", "HBITMAP_UserUnmarshal");
        fn_USize      pHwSz = (fn_USize)gpa("ole32.dll", "HWND_UserSize");
        fn_UMarshal   pHwM  = (fn_UMarshal)gpa("ole32.dll", "HWND_UserMarshal");
        fn_UUnmarshal pHwU  = (fn_UUnmarshal)gpa("ole32.dll", "HWND_UserUnmarshal");

#ifndef _MSC_VER
        PVOID rpc_vh = AddVectoredExceptionHandler(1, p28_rpc_veh);
#endif
        PROBE_BEGIN("p28.com.hglobal_usersize_null");
            _ret = pHgSz ? (uint64_t)pHgSz(NULL, 0, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hglobal_usrmarshal_null");
            _ret = pHgM ? (uint64_t)(uintptr_t)pHgM(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hglobal_usrunmarshal_null");
            _ret = pHgU ? (uint64_t)(uintptr_t)pHgU(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();

        PROBE_BEGIN("p28.com.hbitmap_usersize_null");
            _ret = pHbSz ? (uint64_t)pHbSz(NULL, 0, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hbitmap_usrmarshal_null");
            _ret = pHbM ? (uint64_t)(uintptr_t)pHbM(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hbitmap_usrunmarshal_null");
            _ret = pHbU ? (uint64_t)(uintptr_t)pHbU(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();

        PROBE_BEGIN("p28.com.hwnd_usersize_null");
            _ret = pHwSz ? (uint64_t)pHwSz(NULL, 0, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hwnd_usrmarshal_null");
            _ret = pHwM ? (uint64_t)(uintptr_t)pHwM(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();
        PROBE_BEGIN("p28.com.hwnd_usrunmarshal_null");
            _ret = pHwU ? (uint64_t)(uintptr_t)pHwU(NULL, NULL, NULL) : P28_MISSING;
        PROBE_END();
#ifndef _MSC_VER
        if (rpc_vh) RemoveVectoredExceptionHandler(rpc_vh);
#endif
    }

    PROBE_BEGIN("p28.com.defhandler_unconnected");
        typedef HRESULT (WINAPI *fn_OleCreateDefH)(const GUID *, void *, const GUID *, void **);
        fn_p28_CoInitEx pInit = (fn_p28_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_p28_CoUninit pUninit = (fn_p28_CoUninit)gpa("ole32.dll", "CoUninitialize");
        fn_OleCreateDefH pDefH = (fn_OleCreateDefH)gpa("ole32.dll", "OleCreateDefaultHandler");
        if (!pDefH) { _ret = P28_MISSING; }
        else {
            HRESULT hi = pInit ? pInit(NULL, 0) : S_FALSE;
            void *unk = NULL;
            HRESULT hr = pDefH(&p28_clsid_dummy, NULL, &p28_iid_unknown, &unk);
            int qi_mask = 0;
            BOOL running = -1;
            HRESULT hr_close = (HRESULT)0x8000FFFFu;
            HRESULT hr_disc = (HRESULT)0x8000FFFFu;
            if (SUCCEEDED(hr) && unk) {
                void *oo = NULL, *ro = NULL, *im = NULL, *ido = NULL, *ips = NULL;
                if (SUCCEEDED(p28_qi(unk, &p28_iid_ioleobj, &oo)) && oo) {
                    qi_mask |= 1;
                    hr_close = P28_M(oo, 6, HRESULT, (void *, DWORD))(oo, 1 /* OLECLOSE_NOSAVE */);
                }
                if (SUCCEEDED(p28_qi(unk, &p28_iid_irunnable, &ro)) && ro) {
                    qi_mask |= 2;
                    running = P28_M(ro, 5, BOOL, (void *))(ro);
                }
                if (SUCCEEDED(p28_qi(unk, &p28_iid_imarshal, &im)) && im) {
                    qi_mask |= 4;
                    hr_disc = P28_M(im, 8, HRESULT, (void *, DWORD))(im, 0);
                }
                if (SUCCEEDED(p28_qi(unk, &p28_iid_idataobj, &ido)) && ido) qi_mask |= 8;
                if (SUCCEEDED(p28_qi(unk, &p28_iid_ipersistst, &ips)) && ips) qi_mask |= 16;
                p28_rel(&ips); p28_rel(&ido); p28_rel(&im); p28_rel(&ro); p28_rel(&oo);
                p28_rel(&unk);
            }
            if (SUCCEEDED(hi) && pUninit) pUninit();
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "qi=0x%x run=%d close=0x%lx disc=0x%lx",
                     qi_mask, running ? 1 : 0, (unsigned long)(uint32_t)hr_close, (unsigned long)(uint32_t)hr_disc);
        }
    PROBE_END();

    {
        typedef LONG (WINAPI *fn_EpInqBegin)(void *, ULONG, void *, ULONG, void *, void **);
        typedef LONG (WINAPI *fn_EpInqDone)(void **);
        fn_EpInqBegin pBegin = (fn_EpInqBegin)gpa("rpcrt4.dll", "RpcMgmtEpEltInqBegin");
        fn_EpInqDone  pDone  = (fn_EpInqDone)gpa("rpcrt4.dll", "RpcMgmtEpEltInqDone");

        PROBE_BEGIN("p28.com.rpc_ep_inq_ok");
            if (!pBegin || !pDone) { _ret = P28_MISSING; }
            else {
                void *ctx = NULL;
                LONG rc = pBegin(NULL, 0 /* RPC_C_EP_ALL_ELTS */, NULL, 0, NULL, &ctx);
                LONG rc_done = -1;
                if (rc == 0 && ctx) rc_done = pDone(&ctx);
                _ret = (uint32_t)rc;
                snprintf(_extra, sizeof(_extra), "done=0x%lx ctx_nul=%d",
                         (unsigned long)(uint32_t)rc_done, ctx == NULL ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p28.com.rpc_ep_inq_invalid");
            if (!pBegin) { _ret = P28_MISSING; }
            else {
                void *ctx = NULL;
                LONG rc_type = pBegin(NULL, 99u, NULL, 0, NULL, &ctx);
                if (rc_type == 0 && ctx && pDone) pDone(&ctx);
                ctx = NULL;
                LONG rc_if = pBegin(NULL, 1u /* RPC_C_EP_MATCH_BY_IF */, NULL, 0, NULL, &ctx);
                if (rc_if == 0 && ctx && pDone) pDone(&ctx);
                LONG rc_ctx = pBegin(NULL, 0, NULL, 0, NULL, NULL);
                _ret = (uint32_t)rc_type;
                snprintf(_extra, sizeof(_extra), "null_if=0x%lx null_ctx=0x%lx",
                         (unsigned long)(uint32_t)rc_if, (unsigned long)(uint32_t)rc_ctx);
            }
        PROBE_END();
    }
}

/* ================================================================== 6. Win32 / Crypto / ESENT / TP (19 probes) */

typedef struct _P28_URL_COMPONENTSW {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;       DWORD dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;     DWORD dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;     DWORD dwUserNameLength;
    LPWSTR lpszPassword;     DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;      DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;    DWORD dwExtraInfoLength;
} P28_URL_COMPONENTSW;

typedef struct _P28_CRYPTO_BLOB {
    DWORD cbData;
    BYTE *pbData;
} P28_CRYPTO_BLOB;

static void probe_pass28_win32(void)
{
    typedef BOOL    (WINAPI *fn_EnumResTypesExW)(HMODULE, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL    (WINAPI *fn_EnumResTypesExA)(HMODULE, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL    (WINAPI *fn_EnumResNamesExW)(HMODULE, LPCWSTR, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL    (WINAPI *fn_EnumResNamesExA)(HMODULE, LPCSTR, void *, LONG_PTR, DWORD, WORD);
    typedef HANDLE  (WINAPI *fn_FindVolMpW)(LPCWSTR, LPWSTR, DWORD);
    typedef HANDLE  (WINAPI *fn_FindVolMpA)(LPCSTR, LPSTR, DWORD);
    typedef DWORD   (WINAPI *fn_GetHC)(HANDLE);
    typedef BOOL    (WINAPI *fn_SetHC)(HANDLE, DWORD);
    typedef HRESULT (WINAPI *fn_SHGetSubW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR);
    typedef BOOL    (WINAPI *fn_SfcProt)(HANDLE, LPCWSTR);
    typedef BOOL    (WINAPI *fn_CrackUrlW)(LPCWSTR, DWORD, DWORD, P28_URL_COMPONENTSW *);
    typedef BOOL    (WINAPI *fn_CryptAcqW)(ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL    (WINAPI *fn_CryptRel)(ULONG_PTR, DWORD);
    typedef BOOL    (WINAPI *fn_CryptGenK)(ULONG_PTR, UINT, DWORD, ULONG_PTR *);
    typedef BOOL    (WINAPI *fn_CryptDesK)(ULONG_PTR);
    typedef BOOL    (WINAPI *fn_CryptEnc)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL    (WINAPI *fn_CryptQueryObj)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
    typedef HANDLE  (WINAPI *fn_CatOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
    typedef void   *(WINAPI *fn_CatPutMem)(HANDLE, LPWSTR, LPWSTR, GUID *, DWORD, DWORD, BYTE *);
    typedef BOOL    (WINAPI *fn_CatClose)(HANDLE);
    typedef LONG    (WINAPI *fn_JetColW)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, ULONG, ULONG);
    typedef BOOL    (WINAPI *fn_CbMayRunLong)(void *);
    typedef BOOL    (WINAPI *fn_GFIBHE)(HANDLE, int, void *, DWORD);

    HMODULE hres = LoadLibraryA("shell32.dll");
    if (!hres) hres = GetModuleHandleA("kernel32.dll");

    fn_EnumResTypesExW pERTW = (fn_EnumResTypesExW)gpa("kernel32.dll", "EnumResourceTypesExW");
    fn_EnumResTypesExA pERTA = (fn_EnumResTypesExA)gpa("kernel32.dll", "EnumResourceTypesExA");
    fn_EnumResNamesExW pERNW = (fn_EnumResNamesExW)gpa("kernel32.dll", "EnumResourceNamesExW");
    fn_EnumResNamesExA pERNA = (fn_EnumResNamesExA)gpa("kernel32.dll", "EnumResourceNamesExA");

    PROBE_BEGIN("p28.win32.enum_res_types_ex_w_null_cb");
        _ret = pERTW ? (pERTW(hres, NULL, 0, 1u /* RESOURCE_ENUM_LN */, 0) ? 1u : 0u) : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.win32.enum_res_types_ex_a_null_cb");
        _ret = pERTA ? (pERTA(hres, NULL, 0, 1u, 0) ? 1u : 0u) : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.win32.enum_res_names_ex_w_null_cb");
        _ret = pERNW ? (pERNW(hres, MAKEINTRESOURCEW(16), NULL, 0, 1u, 0) ? 1u : 0u) : P28_MISSING;
    PROBE_END();

    PROBE_BEGIN("p28.win32.enum_res_names_ex_a_null_cb");
        _ret = pERNA ? (pERNA(hres, MAKEINTRESOURCEA(16), NULL, 0, 1u, 0) ? 1u : 0u) : P28_MISSING;
    PROBE_END();

    {
        fn_FindVolMpW pFVMPW = (fn_FindVolMpW)gpa("kernel32.dll", "FindFirstVolumeMountPointW");
        fn_FindVolMpA pFVMPA = (fn_FindVolMpA)gpa("kernel32.dll", "FindFirstVolumeMountPointA");
        PROBE_BEGIN("p28.win32.find_vol_mp_w_null");
            if (!pFVMPW) { _ret = P28_MISSING; }
            else {
                WCHAR vb[64];
                HANDLE h = pFVMPW(NULL, vb, 64);
                _ret = (h == INVALID_HANDLE_VALUE) ? 0u : 1u;
            }
        PROBE_END();

        PROBE_BEGIN("p28.win32.find_vol_mp_a_null");
            if (!pFVMPA) { _ret = P28_MISSING; }
            else {
                char vb[64];
                HANDLE h = pFVMPA(NULL, vb, 64);
                _ret = (h == INVALID_HANDLE_VALUE) ? 0u : 1u;
            }
        PROBE_END();
    }

    PROBE_BEGIN("p28.win32.handle_context");
        fn_GetHC pGHC = (fn_GetHC)gpa("kernel32.dll", "GetHandleContext");
        fn_SetHC pSHC = (fn_SetHC)gpa("kernel32.dll", "SetHandleContext");
        if (!pGHC && !pSHC) { _ret = P28_MISSING; }
        else {
            SetLastError(GLE_SENTINEL);
            BOOL s = pSHC ? pSHC(GetCurrentProcess(), 1u) : FALSE;
            DWORD s_gle = GetLastError();
            SetLastError(GLE_SENTINEL);
            DWORD g = pGHC ? pGHC(GetCurrentProcess()) : 0u;
            DWORD g_gle = GetLastError();
            _ret = s ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "sgle=0x%lx get=0x%lx ggle=0x%lx",
                     (unsigned long)s_gle, (unsigned long)g, (unsigned long)g_gle);
            SetLastError(s_gle);
        }
    PROBE_END();

    PROBE_BEGIN("p28.win32.shgetfolder_subdir_null");
        fn_SHGetSubW pSH = (fn_SHGetSubW)gpa("shell32.dll", "SHGetFolderPathAndSubDirW");
        if (!pSH) { _ret = P28_MISSING; }
        else {
            WCHAR out[MAX_PATH];
            memset(out, 0, sizeof(out));
            HRESULT h1 = pSH(NULL, 0x0005 /* CSIDL_PERSONAL */, NULL, 0, NULL, out);
            HRESULT h2 = pSH(NULL, 0x0005, NULL, 0, L"sub", NULL);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "nonempty=%d null_out=0x%lx",
                     out[0] != 0 ? 1 : 0, (unsigned long)(uint32_t)h2);
        }
    PROBE_END();

    PROBE_BEGIN("p28.win32.sfc_is_protected_null");
        fn_SfcProt pSfc = (fn_SfcProt)gpa("sfc.dll", "SfcIsFileProtected");
        if (!pSfc) { _ret = P28_MISSING; }
        else {
            SetLastError(GLE_SENTINEL);
            BOOL r1 = pSfc(NULL, NULL);
            DWORD g1 = GetLastError();
            SetLastError(GLE_SENTINEL);
            BOOL r2 = pSfc(NULL, L"");
            DWORD g2 = GetLastError();
            _ret = r1 ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "empty=%d:0x%lx", r2 ? 1 : 0, (unsigned long)g2);
            SetLastError(g1);
        }
    PROBE_END();

    PROBE_BEGIN("p28.win32.inet_crack_decode_nonascii");
        fn_CrackUrlW pCrack = (fn_CrackUrlW)gpa("wininet.dll", "InternetCrackUrlW");
        if (!pCrack) { _ret = P28_MISSING; }
        else {
            WCHAR path[128];
            memset(path, 0, sizeof(path));
            P28_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof(uc));
            uc.dwStructSize = sizeof(uc);
            uc.lpszUrlPath = path;
            uc.dwUrlPathLength = 128;
            BOOL ok = pCrack(L"http://example.com/a%C3%A9b/%FF", 0, 0x10000000u /* ICU_DECODE */, &uc);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "len=%lu u=%04x,%04x,%04x,%04x,%04x",
                     (unsigned long)uc.dwUrlPathLength,
                     (unsigned)path[0], (unsigned)path[1], (unsigned)path[2], (unsigned)path[3], (unsigned)path[4]);
        }
    PROBE_END();

    /* CryptEncrypt OAEP small buffer & oversize plaintext */
    {
        fn_CryptAcqW  pAcq  = (fn_CryptAcqW)gpa("advapi32.dll", "CryptAcquireContextW");
        fn_CryptRel   pRel  = (fn_CryptRel)gpa("advapi32.dll", "CryptReleaseContext");
        fn_CryptGenK  pGen  = (fn_CryptGenK)gpa("advapi32.dll", "CryptGenKey");
        fn_CryptDesK  pDes  = (fn_CryptDesK)gpa("advapi32.dll", "CryptDestroyKey");
        fn_CryptEnc   pEnc  = (fn_CryptEnc)gpa("advapi32.dll", "CryptEncrypt");
        ULONG_PTR hProv = 0, hKey = 0;
        if (pAcq && pGen) {
            if (pAcq(&hProv, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */) ||
                pAcq(&hProv, NULL, NULL, 1  /* PROV_RSA_FULL */, 0xF0000000u)) {
                pGen(hProv, 1 /* AT_KEYEXCHANGE */, (1024u << 16) | 1u /* CRYPT_EXPORTABLE */, &hKey);
            }
        }

        PROBE_BEGIN("p28.win32.crypt_encrypt_oaep_small");
            if (!pEnc || !hKey) { _ret = P28_MISSING; }
            else {
                BYTE buf[64];
                memset(buf, 0x41, sizeof(buf));
                DWORD dlen = 16;
                BOOL ok = pEnc(hKey, 0, TRUE, 0x40u /* CRYPT_OAEP */, buf, &dlen, (DWORD)sizeof(buf));
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "dlen=%lu", (unsigned long)dlen);
            }
        PROBE_END();

        PROBE_BEGIN("p28.win32.crypt_encrypt_oaep_oversize");
            if (!pEnc || !hKey) { _ret = P28_MISSING; }
            else {
                BYTE buf[256];
                memset(buf, 0x42, sizeof(buf));
                DWORD dlen = 100; /* > 86-byte max for 1024-bit RSA SHA-1 OAEP */
                BOOL ok = pEnc(hKey, 0, TRUE, 0x40u /* CRYPT_OAEP */, buf, &dlen, (DWORD)sizeof(buf));
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "dlen=%lu", (unsigned long)dlen);
            }
        PROBE_END();

        if (hKey && pDes) pDes(hKey);
        if (hProv && pRel) pRel(hProv, 0);
    }

    PROBE_BEGIN("p28.win32.crypt_query_blob_null_data");
        fn_CryptQueryObj pCQO = (fn_CryptQueryObj)gpa("crypt32.dll", "CryptQueryObject");
        if (!pCQO) { _ret = P28_MISSING; }
        else {
            P28_CRYPTO_BLOB blob = { 16u, NULL };
            DWORD enc = 0, ctype = 0, ftype = 0;
            BOOL ok = pCQO(2u /* CERT_QUERY_OBJECT_BLOB */, &blob, 0x3FFFu, 0x0Eu, 0, &enc, &ctype, &ftype, NULL, NULL, NULL);
            _ret = ok ? 1u : 0u;
        }
    PROBE_END();

    {
        fn_CatOpen   pCO = (fn_CatOpen)gpa("wintrust.dll", "CryptCATOpen");
        fn_CatPutMem pCP = (fn_CatPutMem)gpa("wintrust.dll", "CryptCATPutMemberInfo");
        fn_CatClose  pCC = (fn_CatClose)gpa("wintrust.dll", "CryptCATClose");
        WCHAR catp[MAX_PATH];
        catp[0] = 0;
        HANDLE hcat = INVALID_HANDLE_VALUE;
        unsigned char *reg = NULL;
        unsigned char *pg = NULL;
        if (pCO && pCP && pCC) {
            swprintf(catp, MAX_PATH, L"%ls\\tt_p28_%lu.cat", g_tmp_dir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(catp);
            hcat = pCO(catp, 0x00000001u /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100u, 0x00010001u);
            reg = (unsigned char *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
            pg = reg ? (unsigned char *)VirtualAlloc(reg, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;
        }

        PROBE_BEGIN("p28.win32.crypt_cat_put_member_oversize");
            if (!pCO || !pCP || !pCC) {
                _ret = P28_MISSING;
            } else if (!hcat || hcat == INVALID_HANDLE_VALUE || !pg) {
                _ret = 0;
                snprintf(_extra, sizeof(_extra), "open_fail=1");
            } else {
                GUID subj = p28_clsid_dummy;
                void *m = pCP(hcat, L"a.dll", L"tag1", &subj, 0x200u, 0x10000u /* 64 KiB > 4 KiB readable */, pg);
                _ret = m ? 1u : 0u;
            }
        PROBE_END();

        if (hcat && hcat != INVALID_HANDLE_VALUE && pCC) pCC(hcat);
        if (reg) VirtualFree(reg, 0, MEM_RELEASE);
        if (catp[0]) DeleteFileW(catp);
    }

    /* JetGetTableColumnInfoW with bad sesid + NULL vs unmapped column name */
    {
        fn_JetColW pJet = (fn_JetColW)gpa("esent.dll", "JetGetTableColumnInfoW");
        void *unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);

        PROBE_BEGIN("p28.win32.jet_colinfo_bad_sesid_null");
            if (!pJet) { _ret = P28_MISSING; }
            else {
                unsigned char out[128];
                memset(out, 0, sizeof(out));
                LONG rc = pJet((ULONG_PTR)0xDEADBEEFu, (ULONG_PTR)1u, NULL, out, (ULONG)sizeof(out), 0u);
                _ret = (uint32_t)rc;
            }
        PROBE_END();

        PROBE_BEGIN("p28.win32.jet_colinfo_bad_sesid_unmapped");
            if (!pJet || !unmapped) { _ret = P28_MISSING; }
            else {
                unsigned char out[128];
                memset(out, 0, sizeof(out));
                LONG rc = pJet((ULONG_PTR)0xDEADBEEFu, (ULONG_PTR)1u, (LPCWSTR)unmapped, out, (ULONG)sizeof(out), 0u);
                _ret = (uint32_t)rc;
            }
        PROBE_END();

        if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    }

    /* CallbackMayRunLong NULL & bogus instance (isolated EXC probes) */
    {
        fn_CbMayRunLong pCML = (fn_CbMayRunLong)gpa("kernel32.dll", "CallbackMayRunLong");

        PROBE_BEGIN("p28.win32.callback_may_run_long_null");
            _ret = pCML ? (pCML(NULL) ? 1u : 0u) : P28_MISSING;
        PROBE_END();

        PROBE_BEGIN("p28.win32.callback_may_run_long_bogus");
            if (!pCML) { _ret = P28_MISSING; }
            else {
                uintptr_t fake[16];
                memset(fake, 0, sizeof(fake));
                fake[0] = (uintptr_t)0x12345678u;
                _ret = pCML(fake) ? 1u : 0u;
            }
        PROBE_END();
    }

    /* GetFileInformationByHandleEx minimum/undersized buffers across info classes */
    PROBE_BEGIN("p28.win32.gfibhe_min_sizes");
        fn_GFIBHE pGF = (fn_GFIBHE)gpa("kernel32.dll", "GetFileInformationByHandleEx");
        HANDLE hf = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (!pGF || hf == INVALID_HANDLE_VALUE) {
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            _ret = P28_MISSING;
        } else {
            static const struct { int cls; DWORD sz; } cases[6] = {
                { 0  /* FileBasicInfo */,         39u },
                { 1  /* FileStandardInfo */,      23u },
                { 2  /* FileNameInfo */,           4u },
                { 4  /* FileStreamInfo */,        16u },
                { 6  /* FileAttributeTagInfo */,   7u },
                { 18 /* FileIdInfo */,            23u }
            };
            unsigned char buf[64];
            DWORD gles[6];
            uint32_t okmask = 0;
            for (int i = 0; i < 6; i++) {
                memset(buf, 0, sizeof(buf));
                SetLastError(GLE_SENTINEL);
                BOOL ok = pGF(hf, cases[i].cls, buf, cases[i].sz);
                gles[i] = GetLastError();
                if (ok) okmask |= (1u << i);
            }
            CloseHandle(hf);
            _ret = okmask;
            snprintf(_extra, sizeof(_extra), "g=%lx,%lx,%lx,%lx,%lx,%lx",
                     (unsigned long)gles[0], (unsigned long)gles[1], (unsigned long)gles[2],
                     (unsigned long)gles[3], (unsigned long)gles[4], (unsigned long)gles[5]);
        }
    PROBE_END();
}

/* ================================================================== 7. Anti-Cheat / NTDLL (7 probes) */

typedef struct _P28_WSEX_ENTRY {
    PVOID     VirtualAddress;
    ULONG_PTR VirtualAttributes;
} P28_WSEX_ENTRY;

typedef struct _P28_MEM_IMAGE_INFO {
    PVOID  ImageBase;
    SIZE_T SizeOfImage;
    ULONG  ImageFlags;
} P28_MEM_IMAGE_INFO;

static DWORD WINAPI p28_wait_ev_worker(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 5000);
    return 0;
}

static void probe_pass28_ac(void)
{
    typedef NTSTATUS (NTAPI *fn_NtQVM)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtSIT)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS (NTAPI *fn_LdrGDHE)(ULONG, PWSTR, PULONG, TT_UNICODE_STRING *, HMODULE *);
    typedef PVOID    (NTAPI *fn_RtlPcToFH)(PVOID, PVOID *);

    fn_NtQVM     pQVM   = (fn_NtQVM)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_NtSIT     pSIT   = (fn_NtSIT)gpa("ntdll.dll", "NtSetInformationThread");
    fn_NtQIT     pQIT   = (fn_NtQIT)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_LdrGDHE   pLdrEx = (fn_LdrGDHE)gpa("ntdll.dll", "LdrGetDllHandleEx");
    fn_RtlPcToFH pPcFH  = (fn_RtlPcToFH)gpa("ntdll.dll", "RtlPcToFileHeader");

    PROBE_BEGIN("p28.ac.qvm_wsex_edges");
        if (!pQVM) { _ret = P28_MISSING; }
        else {
            void *comm = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *resv = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
            if (comm) *(volatile DWORD *)comm = 0x28u;
            SIZE_T rl = 0;
            P28_WSEX_ENTRY e;
            memset(&e, 0, sizeof(e));
            NTSTATUS st_len0 = pQVM(GetCurrentProcess(), NULL, 4 /* MemoryWorkingSetExInformation */, &e, 0, &rl);
            NTSTATUS st_part = pQVM(GetCurrentProcess(), NULL, 4, &e, sizeof(e) - 1, &rl);
            NTSTATUS st_null = pQVM(GetCurrentProcess(), NULL, 4, NULL, sizeof(e), &rl);
            e.VirtualAddress = comm; e.VirtualAttributes = 0;
            NTSTATUS st_comm = pQVM(GetCurrentProcess(), NULL, 4, &e, sizeof(e), &rl);
            int comm_valid = (e.VirtualAttributes & 1u) ? 1 : 0;
            e.VirtualAddress = resv; e.VirtualAttributes = 0;
            NTSTATUS st_resv = pQVM(GetCurrentProcess(), NULL, 4, &e, sizeof(e), &rl);
            int resv_valid = (e.VirtualAttributes & 1u) ? 1 : 0;
            if (comm) VirtualFree(comm, 0, MEM_RELEASE);
            if (resv) VirtualFree(resv, 0, MEM_RELEASE);
            _ret = (uint32_t)st_comm;
            snprintf(_extra, sizeof(_extra), "l0=0x%lx pt=0x%lx nl=0x%lx cv=%d rv=%d rs=0x%lx",
                     (unsigned long)(uint32_t)st_len0, (unsigned long)(uint32_t)st_part,
                     (unsigned long)(uint32_t)st_null, comm_valid, resv_valid,
                     (unsigned long)(uint32_t)st_resv);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.qvm_image_edges");
        if (!pQVM) { _ret = P28_MISSING; }
        else {
            HMODULE self = GetModuleHandleW(NULL);
            void *priv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *resv = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
            P28_MEM_IMAGE_INFO mii;
            SIZE_T rl = 0;
            memset(&mii, 0, sizeof(mii));
            NTSTATUS st_small = pQVM(GetCurrentProcess(), self, 6 /* MemoryImageInformation */, &mii, 4, &rl);
            memset(&mii, 0, sizeof(mii));
            NTSTATUS st_self = pQVM(GetCurrentProcess(), self, 6, &mii, sizeof(mii), &rl);
            int self_ok = (st_self == 0 && mii.ImageBase == (PVOID)self && mii.SizeOfImage > 0) ? 1 : 0;
            memset(&mii, 0, sizeof(mii));
            NTSTATUS st_priv = pQVM(GetCurrentProcess(), priv, 6, &mii, sizeof(mii), &rl);
            memset(&mii, 0, sizeof(mii));
            NTSTATUS st_resv = pQVM(GetCurrentProcess(), resv, 6, &mii, sizeof(mii), &rl);
            if (priv) VirtualFree(priv, 0, MEM_RELEASE);
            if (resv) VirtualFree(resv, 0, MEM_RELEASE);
            _ret = (uint32_t)st_priv;
            snprintf(_extra, sizeof(_extra), "sm=0x%lx self=%d resv=0x%lx",
                     (unsigned long)(uint32_t)st_small, self_ok, (unsigned long)(uint32_t)st_resv);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.sit_hide_foreign_denied");
        if (!pSIT) { _ret = P28_MISSING; }
        else {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD tid = 0;
            HANDLE hth = ev ? CreateThread(NULL, 0, p28_wait_ev_worker, ev, 0, &tid) : NULL;
            HANDLE hlim = tid ? OpenThread(0x0800u /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, tid) : NULL;
            NTSTATUS st0 = (NTSTATUS)0xC0000001u, st4 = (NTSTATUS)0xC0000001u;
            DWORD dummy = 0;
            if (hlim) {
                st0 = pSIT(hlim, 17 /* ThreadHideFromDebugger */, NULL, 0);
                st4 = pSIT(hlim, 17, &dummy, sizeof(dummy));
                CloseHandle(hlim);
            }
            if (ev) SetEvent(ev);
            if (hth) { WaitForSingleObject(hth, 5000); CloseHandle(hth); }
            if (ev) CloseHandle(ev);
            _ret = (uint32_t)st0;
            snprintf(_extra, sizeof(_extra), "len4=0x%lx", (unsigned long)(uint32_t)st4);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.qit_win32start_limited");
        if (!pQIT) { _ret = P28_MISSING; }
        else {
            HANDLE hlim = OpenThread(0x0800u /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, GetCurrentThreadId());
            PVOID sa_lim = NULL, sa_cur = NULL;
            ULONG rl = 0;
            NTSTATUS st_lim = hlim ? pQIT(hlim, 9 /* ThreadQuerySetWin32StartAddress */, &sa_lim, (ULONG)sizeof(sa_lim), &rl) : (NTSTATUS)0xC0000001u;
            NTSTATUS st_cur = pQIT(GetCurrentThread(), 9, &sa_cur, (ULONG)sizeof(sa_cur), &rl);
            if (hlim) CloseHandle(hlim);
            _ret = (uint32_t)st_lim;
            snprintf(_extra, sizeof(_extra), "cur=0x%lx same=%d",
                     (unsigned long)(uint32_t)st_cur, (st_lim == 0 && st_cur == 0 && sa_lim == sa_cur) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.ldr_get_dll_handle_ex_flags");
        if (!pLdrEx) { _ret = P28_MISSING; }
        else {
            WCHAR ntdll_w[] = L"ntdll.dll";
            TT_UNICODE_STRING us;
            p28_us_init(&us, ntdll_w);
            HMODULE h_nt = GetModuleHandleW(L"ntdll.dll");
            HMODULE h1 = NULL, h2 = NULL, h3 = NULL, h4 = NULL;
            NTSTATUS st_unch = pLdrEx(0x2u /* UNCHANGED_REFCOUNT */, NULL, NULL, &us, &h1);
            NTSTATUS st_pin  = pLdrEx(0x1u /* PIN */, NULL, NULL, &us, &h2);
            NTSTATUS st_both = pLdrEx(0x3u /* PIN | UNCHANGED */, NULL, NULL, &us, &h3);
            NTSTATUS st_bad  = pLdrEx(0x80u, NULL, NULL, &us, &h4);
            NTSTATUS st_null = pLdrEx(0x2u, NULL, NULL, &us, NULL);
            _ret = (st_unch == 0 && h1 == h_nt && st_pin == 0 && h2 == h_nt) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "both=0x%lx bad=0x%lx null=0x%lx",
                     (unsigned long)(uint32_t)st_both, (unsigned long)(uint32_t)st_bad,
                     (unsigned long)(uint32_t)st_null);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.pc_to_file_hdr_nonpe");
        if (!pPcFH) { _ret = P28_MISSING; }
        else {
            void *priv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            PVOID base_priv = (PVOID)(uintptr_t)0xDEADu;
            PVOID r_priv = priv ? pPcFH(priv, &base_priv) : NULL;
            PVOID base_self = NULL;
            PVOID r_self = pPcFH((PVOID)(uintptr_t)&probe_pass28_ac, &base_self);
            if (priv) VirtualFree(priv, 0, MEM_RELEASE);
            _ret = (r_priv == NULL && base_priv == NULL && r_self == (PVOID)GetModuleHandleW(NULL) && base_self == r_self) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rp=%d bp_nul=%d bp_dead=%d self=%d",
                     r_priv != NULL ? 1 : 0, base_priv == NULL ? 1 : 0,
                     base_priv == (PVOID)(uintptr_t)0xDEADu ? 1 : 0,
                     r_self == (PVOID)GetModuleHandleW(NULL) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p28.ac.pc_to_file_hdr_null_out");
        if (!pPcFH) { _ret = P28_MISSING; }
        else {
            PVOID r = pPcFH((PVOID)(uintptr_t)&probe_pass28_ac, NULL);
            _ret = r ? 1u : 0u;
        }
    PROBE_END();
}

static void probe_pass28_all(void)
{
    probe_pass28_icb();
    probe_pass28_mem();
    probe_pass28_msg();
    probe_pass28_nls();
    probe_pass28_com();
    probe_pass28_win32();
    probe_pass28_ac();
}
