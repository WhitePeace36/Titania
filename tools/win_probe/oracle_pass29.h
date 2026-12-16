/*
 * oracle_pass29.h: Oracle Pass 29 — Win11 10.0.26100 Invariants (Waves 887-906).
 *
 *   p29.peb.*   (3)  PEB KernelCallbackTable, TlsExpansionBitmap/SparePointers[0], core PEB fields
 *   p29.nt.*   (15)  OpenProcess implicit QLI, NtCreateDirectoryObject/Symlink under QUERY root,
 *                    NtRenameKey ro+empty, RtlQueryAtomInAtomTable NULL name, RtlUnicodeToUTF8N odd bytes,
 *                    NtGetNextThread/Process flags=0/1/2, NtProtectVirtualMemory uncommitted/unmapped,
 *                    TEB::FlsSlots & FlsAlloc, TlsAlloc slot 0 reserved, new thread FCW/MXCSR,
 *                    NtCreateThreadEx NULL start (SUSPENDED|HIDE) & CreateThread(NULL),
 *                    NtCreateFile(\Device\NamedPipe\) + NtQueryDirectoryFile (DirInfo & NamesInfo)
 *   p29.seh.*   (1)  x64 RtlRestoreContext STATUS_LONGJUMP restoring Xmm6/MXCSR without CONTEXT_FLOATING_POINT
 *   p29.k32.*   (9)  FormatMessageA 32766/32767 & FormatMessageW NULL alloc / partial insuff / IGNORE_INSERTS,
 *                    CreateFileMappingW(NULL) + FILE_MAP_EXECUTE alone, GetVolumePathNameW case & short buf,
 *                    GetVolumeInformationW path forms, QueryActCtxW class 4 & root asm dir
 *   p29.sec.*   (4)  CreateProcessAsUserA TokenImpersonation, GetNamedSecurityInfoA MACHINE\Software group,
 *                    MakeSelfRelativeSD oversized len, SetEntriesInAclW REVOKE_ACCESS order
 *   p29.gui.*  (19)  CreateDIBSection BI_ALPHABITFIELDS (RGB/PAL/zero-alpha/overlap/16bpp),
 *                    GetDIBits biHeight>bmHeight, GetObjectW DIBSECTION 16bpp BI_BITFIELDS,
 *                    CreateBitmap(0,1,0,0,0) vs CreateBitmapIndirect, GdiAlphaBlend overlap & AF=0,
 *                    GDI+ indexed graphics ctx (v1/v2), path world bounds shear+cap, LockBits write-only conv,
 *                    AdjustWindowRectExForDpi 192, GetKeyState vs GetKeyboardState split,
 *                    SetProcessDpiAwarenessContext 0x80000012/0x1ff11, GetMonitorInfoW & GetPointerDeviceProperties
 *                    bad-handle+bad-ptr order, cross-process HWND queries (desktop + child process),
 *                    HDM_SETORDERARRAY invalid, ImageList_Create negative cGrow / ILC_COLOR(0), DTP WM_SETTEXT
 *   p29.shell.* (9)  SHGetFileInfoW empty path, SHGetFolderPathW DONT_VERIFY, IShellFolder2::GetDefaultColumn,
 *                    IShellItem::BindToHandler unknown BHID, SHReleaseThreadRef, SHCreateShellPalette bad HDC,
 *                    SHRegisterValidateTemplate, StrDupW/AssocIsDangerous/StrStrNW, DelayLoadFailureHook bad ptr
 *   p29.com.*  (10)  DispCallFunc VT_HRESULT vs VT_ERROR, VariantClear union payload, VarParseNumFromStr ".000",
 *                    QueryPathOfRegTypeLib minor match, CoRegisterClassObject ctx/flags before pUnk,
 *                    CoCreateInstanceEx/GetRunningObjectTable uninit before out-ptr, CreateBindCtx reserved,
 *                    CoGetClassObject CLSCTX_APPCONTAINER, IBindCtx::EnumObjectParam, STGMEDIUM_UserUnmarshal pUnk
 *   p29.wic.*   (5)  IWICMetadataReader cold GetMetadataHandlerInfo, IWICMetadataBlockReader OOB GIF vs PNG,
 *                    IWICMetadataQueryReader::GetLocation short buf, CLSID_WICDdsDecoder pre-init GetFrameCount,
 *                    IWICBitmapScaler pre-init GetSize/GetPixelFormat/CopyPalette
 *   p29.crt.*   (4)  msvcrt vs ucrtbase setlocale, msvcrt vs ucrtbase _gcvt_s, ucrtbase __acrt_iob_func FILE layout,
 *                    msvcrt mbrlen split-DBCS return width
 *   p29.net.*   (2)  wininet InternetTimeToSystemTimeA("Fr") & InternetCanonicalizeUrlW NULL buf,
 *                    urlmon CreateUri DOS path flags & IUri::GetPropertyBSTR(Uri_PROPERTY_ZONE)
 *
 * Included by errcode_oracle.c right before main(). Entry points:
 *   p29_run_child_mode(argc, argv)
 *   probe_pass29_all()
 */

#define P29_MISSING 0xDEADFEEDu
#define P29_VTBL(p) (*(void ***)(p))
#define P29_M(p, s, r, a) ((r (WINAPI *) a)(P29_VTBL(p)[s]))
#define P29_N(a) (sizeof(a) / sizeof((a)[0]))

#if !defined(_WIN64)
static void p29_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}
#endif

static void p29_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P29_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p29_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P29_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static void p29_us_init(TT_UNICODE_STRING *us, WCHAR *buf)
{
    size_t len = buf ? wcslen(buf) : 0;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    us->Buffer = buf;
}

static void p29_oa_init(TT_OBJECT_ATTRIBUTES *oa, HANDLE root, TT_UNICODE_STRING *name, ULONG attr)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attr;
}

#ifndef _MSC_VER
static LONG CALLBACK p29_extra_exc_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if ((c & 0xFFFF0000u) == 0xC06D0000u ||
            c == 0x000006F7u || c == 0x000006F4u ||
            c == 0x80070057u || c == 0x80004003u || c == 0x8007000Eu) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

/* ================================================================== Child mode (cross-process HWND) */

static int p29_run_child_mode(int argc, char **argv)
{
    /* --p29-hwnd <ready_ev> <stop_ev> <shm_name>: create hidden top-level window, write HWND to shm, wait */
    if (argc >= 5 && strcmp(argv[1], "--p29-hwnd") == 0) {
        HANDLE ev_r = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE ev_s = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        HANDLE hmap = OpenFileMappingA(FILE_MAP_WRITE, FALSE, argv[4]);
        HWND hw = CreateWindowExW(0, L"STATIC", L"p29_child_win", WS_OVERLAPPEDWINDOW,
                                  10, 10, 120, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hmap) {
            uint64_t *slot = (uint64_t *)MapViewOfFile(hmap, FILE_MAP_WRITE, 0, 0, sizeof(uint64_t));
            if (slot) {
                *slot = (uint64_t)(uintptr_t)hw;
                UnmapViewOfFile(slot);
            }
            CloseHandle(hmap);
        }
        if (ev_r) {
            SetEvent(ev_r);
            CloseHandle(ev_r);
        }
        if (ev_s) {
            for (;;) {
                DWORD wr = MsgWaitForMultipleObjects(1, &ev_s, FALSE, 5000, QS_ALLINPUT);
                if (wr == WAIT_OBJECT_0 + 1) {
                    MSG m;
                    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&m);
                        DispatchMessageW(&m);
                    }
                    continue;
                }
                break;
            }
            CloseHandle(ev_s);
        }
        if (hw) DestroyWindow(hw);
        return 0;
    }

    /* --p29-wic-cold: fresh-process cold WIC metadata reader GetMetadataHandlerInfo -> exit with HRESULT */
    if (argc >= 2 && strcmp(argv[1], "--p29-wic-cold") == 0) {
        typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
        typedef void    (WINAPI *fn_CoUninit)(void);
        typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
        static const GUID clsid_unkmr = {0x699745C2u,0x5066u,0x4B82u,{0xA8,0xE3,0xD4,0x04,0x78,0xDB,0xEC,0x8C}};
        static const GUID iid_mr      = {0x9204FE99u,0xD8FCu,0x4FD5u,{0xA0,0x01,0x95,0x36,0xB0,0x67,0xA8,0x99}};
        fn_CoInitEx pCI = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_CoUninit pCU = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
        fn_CoCI pCoCI = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
        HRESULT hr_ci = pCI ? pCI(NULL, 2u) : E_FAIL;
        HRESULT hr = (HRESULT)P29_MISSING;
        if (pCoCI) {
            void *mr = NULL, *info = NULL;
            hr = pCoCI(&clsid_unkmr, NULL, 1u, &iid_mr, &mr);
            if (SUCCEEDED(hr) && mr) {
                hr = P29_M(mr, 4, HRESULT, (void *, void **))(mr, &info);
                p29_rel(&info);
                p29_rel(&mr);
            }
        }
        if (SUCCEEDED(hr_ci) && pCU) pCU();
        ExitProcess((UINT)(uint32_t)hr);
    }

    /* --p29-dpi <hex>: fresh-process SetProcessDpiAwarenessContext probe */
    if (argc >= 3 && strcmp(argv[1], "--p29-dpi") == 0) {
        typedef BOOL (WINAPI *fn_SetDpi)(void *);
        typedef BOOL (WINAPI *fn_ValDpi)(void *);
        fn_SetDpi pSet = (fn_SetDpi)gpa("user32.dll", "SetProcessDpiAwarenessContext");
        fn_ValDpi pVal = (fn_ValDpi)gpa("user32.dll", "IsValidDpiAwarenessContext");
        if (!pSet) ExitProcess((UINT)P29_MISSING);
        uintptr_t v = (uintptr_t)strtoull(argv[2], NULL, 16);
        BOOL is_v = pVal ? pVal((void *)v) : FALSE;
        SetLastError(0);
        BOOL ok = pSet((void *)v);
        DWORD gle = GetLastError();
        ExitProcess((UINT)((is_v ? 0x80000000u : 0u) | (ok ? 0x40000000u : 0u) | (gle & 0x3FFFFFFFu)));
    }

    return -1;
}

static int p29_run_self_exitcode(const WCHAR *args, DWORD *out_ec)
{
    WCHAR self_path[MAX_PATH];
    DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    if (spl == 0 || spl >= MAX_PATH) return 0;
    WCHAR cmd[MAX_PATH + 128];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    swprintf(cmd, P29_N(cmd), L"\"%ls\" %ls", self_path, args);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = P29_MISSING;
    int ok = (wr == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &ec)) ? 1 : 0;
    if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (ok && out_ec) *out_ec = ec;
    return ok;
}

/* ================================================================== 1. PEB / NT / SEH (16 probes) */

typedef struct _P29_FPU_STATE {
    HANDLE ready_ev;
    HANDLE stop_ev;
    volatile uint16_t fcw;
    volatile uint32_t mxcsr;
    volatile int direct_ok;
} P29_FPU_STATE;

static DWORD WINAPI p29_fpu_thread(void *arg)
{
    P29_FPU_STATE *st = (P29_FPU_STATE *)arg;
#if !defined(_MSC_VER)
    uint16_t cw = 0;
    uint32_t mx = 0;
    __asm__ __volatile__("fnstcw %0" : "=m"(cw));
    __asm__ __volatile__("stmxcsr %0" : "=m"(mx));
    st->fcw = cw;
    st->mxcsr = mx;
    st->direct_ok = 1;
#elif !defined(_WIN64)
    uint16_t cw = 0;
    uint32_t mx = 0;
    __asm { fnstcw cw }
    __asm { stmxcsr mx }
    st->fcw = cw;
    st->mxcsr = mx;
    st->direct_ok = 1;
#else
    st->direct_ok = 0;
#endif
    SetEvent(st->ready_ev);
    WaitForSingleObject(st->stop_ev, 5000);
    return 0;
}

#if defined(_WIN64)
typedef struct DECLSPEC_ALIGN(16) _P29_XMM128 {
    uint64_t Low;
    uint64_t High;
} P29_XMM128;

typedef struct DECLSPEC_ALIGN(16) _P29_JUMP_BUFFER {
    uint64_t Frame;
    uint64_t Rbx;
    uint64_t Rsp;
    uint64_t Rbp;
    uint64_t Rsi;
    uint64_t Rdi;
    uint64_t R12;
    uint64_t R13;
    uint64_t R14;
    uint64_t R15;
    uint64_t Rip;
    uint32_t MxCsr;
    uint16_t FpCsr;
    uint16_t Spare;
    P29_XMM128 Xmm6;
    P29_XMM128 Xmm7;
    P29_XMM128 Xmm8;
    P29_XMM128 Xmm9;
    P29_XMM128 Xmm10;
    P29_XMM128 Xmm11;
    P29_XMM128 Xmm12;
    P29_XMM128 Xmm13;
    P29_XMM128 Xmm14;
    P29_XMM128 Xmm15;
} P29_JUMP_BUFFER;

typedef VOID (NTAPI *fn_p29_RtlRestoreContext)(PCONTEXT, PEXCEPTION_RECORD);

#ifdef _MSC_VER
__declspec(noinline)
#else
__attribute__((noinline))
#endif
static void p29_do_restore_longjump(fn_p29_RtlRestoreContext pRestore,
                                    uint64_t *out_lo, uint64_t *out_hi, uint32_t *out_mxcsr)
{
    static CONTEXT s_cap;
    static CONTEXT s_after;
    static CONTEXT s_ctx;
    static DECLSPEC_ALIGN(16) P29_JUMP_BUFFER s_jb;
    static EXCEPTION_RECORD s_er;
    static volatile int s_phase;

    s_phase = 0;
    memset(&s_cap, 0, sizeof(s_cap));
    memset(&s_after, 0, sizeof(s_after));
    RtlCaptureContext(&s_cap);

    if (s_phase == 0) {
        s_phase = 1;
        memset(&s_jb, 0, sizeof(s_jb));
        s_jb.Rbx = s_cap.Rbx;
        s_jb.Rsp = s_cap.Rsp;
        s_jb.Rbp = s_cap.Rbp;
        s_jb.Rsi = s_cap.Rsi;
        s_jb.Rdi = s_cap.Rdi;
        s_jb.R12 = s_cap.R12;
        s_jb.R13 = s_cap.R13;
        s_jb.R14 = s_cap.R14;
        s_jb.R15 = s_cap.R15;
        s_jb.Rip = s_cap.Rip;
        s_jb.MxCsr = 0x1F81u;
        s_jb.FpCsr = 0x027Fu;
        s_jb.Xmm6.Low  = 0x1122334455667788ULL;
        s_jb.Xmm6.High = 0x99AABBCCDDEEFF00ULL;
        memcpy(&s_jb.Xmm7, &s_cap.Xmm7, 9 * sizeof(P29_XMM128));

        s_ctx = s_cap;
        s_ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER; /* deliberately omit CONTEXT_FLOATING_POINT */
        s_ctx.Xmm6.Low = 0;
        s_ctx.Xmm6.High = 0;
        s_ctx.MxCsr = 0x1F80u;

        memset(&s_er, 0, sizeof(s_er));
        s_er.ExceptionCode = 0x80000026u; /* STATUS_LONGJUMP */
        s_er.NumberParameters = 1;
        s_er.ExceptionInformation[0] = (ULONG_PTR)&s_jb;
        pRestore(&s_ctx, &s_er);
    } else if (s_phase == 1) {
        s_phase = 2;
        RtlCaptureContext(&s_after);
        /* Restore original callee-saved Xmm6 & MxCsr before returning */
        s_ctx.ContextFlags = CONTEXT_FULL;
        s_jb.MxCsr = s_cap.MxCsr;
        memcpy(&s_jb.Xmm6, &s_cap.Xmm6, sizeof(P29_XMM128));
        pRestore(&s_ctx, &s_er);
    }

    *out_lo = s_after.Xmm6.Low;
    *out_hi = s_after.Xmm6.High;
    *out_mxcsr = s_after.MxCsr;
}
#endif

static void probe_pass29_peb_nt_seh(void)
{
    typedef NTSTATUS (NTAPI *fn_NtCreateDirObj)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (NTAPI *fn_NtOpenDirObj)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (NTAPI *fn_NtCreateSymLink)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_UNICODE_STRING *);
    typedef NTSTATUS (NTAPI *fn_NtRenameKey)(HANDLE, TT_UNICODE_STRING *);
    typedef NTSTATUS (NTAPI *fn_RtlCreateAtomTable)(ULONG, PVOID *);
    typedef NTSTATUS (NTAPI *fn_RtlDestroyAtomTable)(PVOID);
    typedef NTSTATUS (NTAPI *fn_RtlAddAtom)(PVOID, PCWSTR, PUSHORT);
    typedef NTSTATUS (NTAPI *fn_RtlQueryAtom)(PVOID, USHORT, PULONG, PULONG, PWSTR, PULONG);
    typedef NTSTATUS (NTAPI *fn_RtlU2Utf8N)(PCHAR, ULONG, PULONG, PCWCH, ULONG);
    typedef NTSTATUS (NTAPI *fn_NtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
    typedef NTSTATUS (NTAPI *fn_NtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
    typedef NTSTATUS (NTAPI *fn_NtProtectVM)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);

    fn_NtCreateDirObj    pCreateDir  = (fn_NtCreateDirObj)gpa("ntdll.dll", "NtCreateDirectoryObject");
    fn_NtOpenDirObj      pOpenDir    = (fn_NtOpenDirObj)gpa("ntdll.dll", "NtOpenDirectoryObject");
    fn_NtCreateSymLink   pCreateSym  = (fn_NtCreateSymLink)gpa("ntdll.dll", "NtCreateSymbolicLinkObject");
    fn_NtRenameKey       pRenameKey  = (fn_NtRenameKey)gpa("ntdll.dll", "NtRenameKey");
    fn_RtlCreateAtomTable pAtomCr    = (fn_RtlCreateAtomTable)gpa("ntdll.dll", "RtlCreateAtomTable");
    fn_RtlDestroyAtomTable pAtomDes  = (fn_RtlDestroyAtomTable)gpa("ntdll.dll", "RtlDestroyAtomTable");
    fn_RtlAddAtom        pAtomAdd    = (fn_RtlAddAtom)gpa("ntdll.dll", "RtlAddAtomToAtomTable");
    fn_RtlQueryAtom      pAtomQry    = (fn_RtlQueryAtom)gpa("ntdll.dll", "RtlQueryAtomInAtomTable");
    fn_RtlU2Utf8N        pU2Utf8N    = (fn_RtlU2Utf8N)gpa("ntdll.dll", "RtlUnicodeToUTF8N");
    fn_NtGetNextThread   pNextThr    = (fn_NtGetNextThread)gpa("ntdll.dll", "NtGetNextThread");
    fn_NtGetNextProcess  pNextProc   = (fn_NtGetNextProcess)gpa("ntdll.dll", "NtGetNextProcess");
    fn_NtProtectVM       pNtPVM      = (fn_NtProtectVM)gpa("ntdll.dll", "NtProtectVirtualMemory");

    const unsigned char *peb = (const unsigned char *)read_teb_ptr(sizeof(void *) == 8 ? 0x60 : 0x30);

    PROBE_BEGIN("p29.peb.kernel_callback_table");
        HMODULE hu32 = LoadLibraryA("user32.dll");
        uintptr_t u32_lo = (uintptr_t)hu32;
        uintptr_t u32_hi = u32_lo;
        if (hu32) {
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)hu32;
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const unsigned char *)hu32 + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE)
                    u32_hi = u32_lo + nt->OptionalHeader.SizeOfImage;
            }
        }
        const void *kct = peb ? *(void *const *)(peb + (sizeof(void *) == 8 ? 0x58 : 0x2C)) : NULL;
        int rd400 = 0, nz = 0, in_u32 = 0;
        if (kct) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery(kct, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT) {
                SIZE_T rem = (SIZE_T)(((const unsigned char *)mbi.BaseAddress + mbi.RegionSize) - (const unsigned char *)kct);
                DWORD p = mbi.Protect & 0xFFu;
                if (rem >= 0x400 && (p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                                     p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY)) {
                    rd400 = 1;
                    size_t nslots = 0x400 / sizeof(uintptr_t);
                    const uintptr_t *slots = (const uintptr_t *)kct;
                    for (size_t i = 0; i < nslots; i++) {
                        if (slots[i] != 0) {
                            nz++;
                            if (u32_hi > u32_lo && slots[i] >= u32_lo && slots[i] < u32_hi)
                                in_u32++;
                        }
                    }
                }
            }
        }
        _ret = (kct != NULL && rd400 && nz >= 16 && in_u32 >= 16) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "nn=%d rd400=%d nz16=%d u32_16=%d",
                 kct != NULL ? 1 : 0, rd400, nz >= 16 ? 1 : 0, in_u32 >= 16 ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p29.peb.tls_and_spare");
        typedef struct _P29_RTL_BITMAP { ULONG SizeOfBitMap; PULONG Buffer; } P29_RTL_BITMAP;
        const P29_RTL_BITMAP *teb_bm = peb ? *(P29_RTL_BITMAP *const *)(peb + (sizeof(void *) == 8 ? 0x238 : 0x150)) : NULL;
        const void *teb_bits = peb ? (const void *)(peb + (sizeof(void *) == 8 ? 0x240 : 0x154)) : NULL;
        const void *spare0 = peb ? *(void *const *)(peb + (sizeof(void *) == 8 ? 0x320 : 0x20C)) : (const void *)1;
        int bm_ok = (teb_bm != NULL && teb_bm->SizeOfBitMap == 1024 && (const void *)teb_bm->Buffer == teb_bits) ? 1 : 0;
        int sp0_null = (spare0 == NULL) ? 1 : 0;
        _ret = (bm_ok && sp0_null) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "bm=%d sz=%lu buf_ok=%d sp0_nul=%d",
                 teb_bm != NULL ? 1 : 0, teb_bm ? (unsigned long)teb_bm->SizeOfBitMap : 0ul,
                 (teb_bm && (const void *)teb_bm->Buffer == teb_bits) ? 1 : 0, sp0_null);
    PROBE_END();

    PROBE_BEGIN("p29.peb.core_fields");
        HANDLE mutant      = *(HANDLE const *)(peb + (sizeof(void *) == 8 ? 0x008 : 0x004));
        const void *fplock = *(void *const *)(peb + (sizeof(void *) == 8 ? 0x038 : 0x01C));
        const void *acp_d  = *(void *const *)(peb + (sizeof(void *) == 8 ? 0x0A0 : 0x058));
        const void *ocp_d  = *(void *const *)(peb + (sizeof(void *) == 8 ? 0x0A8 : 0x05C));
        const void *ucase  = *(void *const *)(peb + (sizeof(void *) == 8 ? 0x0B0 : 0x060));
        int64_t cs_to      = *(const int64_t *)(peb + (sizeof(void *) == 8 ? 0x0C0 : 0x070));
        uintptr_t h_resv   = *(const uintptr_t *)(peb + (sizeof(void *) == 8 ? 0x0C8 : 0x078));
        uintptr_t h_comm   = *(const uintptr_t *)(peb + (sizeof(void *) == 8 ? 0x0D0 : 0x07C));
        ULONG gdi_attr     = *(const ULONG *)(peb + (sizeof(void *) == 8 ? 0x108 : 0x09C));
        USHORT act_cp      = *(const USHORT *)(peb + (sizeof(void *) == 8 ? 0x34C : 0x228));
        USHORT oem_cp      = *(const USHORT *)(peb + (sizeof(void *) == 8 ? 0x34E : 0x22A));
        const LIST_ENTRY *tpp = (const LIST_ENTRY *)(peb + (sizeof(void *) == 8 ? 0x390 : 0x254));
        int tpp_ok = (tpp->Flink != NULL && tpp->Blink != NULL && tpp->Flink->Blink == tpp) ? 1 : 0;
        int ok = (mutant == (HANDLE)(intptr_t)-1) && fplock && acp_d && ocp_d && ucase &&
                 cs_to != 0 && h_resv != 0 && h_comm != 0 && gdi_attr == 20 &&
                 act_cp != 0 && oem_cp != 0 && tpp_ok;
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "mut=%d fp=%d cp=%d/%d/%d gdi=%lu cs=%d hr=%d hc=%d acp=%d ocp=%d tpp=%d",
                 mutant == (HANDLE)(intptr_t)-1 ? 1 : 0, fplock != NULL ? 1 : 0,
                 acp_d != NULL ? 1 : 0, ocp_d != NULL ? 1 : 0, ucase != NULL ? 1 : 0,
                 (unsigned long)gdi_attr, cs_to != 0 ? 1 : 0,
                 h_resv != 0 ? 1 : 0, h_comm != 0 ? 1 : 0,
                 act_cp != 0 ? 1 : 0, oem_cp != 0 ? 1 : 0, tpp_ok);
    PROBE_END();

    PROBE_BEGIN("p29.nt.open_process_implicit_qli");
        DWORD pid = GetCurrentProcessId();
        HANDLE h_vm = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, pid);
        HANDLE h_sy = OpenProcess(SYNCHRONIZE, FALSE, pid);
        DWORD c1 = 0, c2 = 0, e1 = 0, e2 = 0;
        BOOL b1 = FALSE, b2 = FALSE;
        if (h_vm) { SetLastError(0); b1 = GetProcessHandleCount(h_vm, &c1); e1 = GetLastError(); CloseHandle(h_vm); }
        if (h_sy) { SetLastError(0); b2 = GetProcessHandleCount(h_sy, &c2); e2 = GetLastError(); CloseHandle(h_sy); }
        _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u);
        snprintf(_extra, sizeof(_extra), "vm_e=%lu vm_c=%d sy_e=%lu",
                 (unsigned long)e1, c1 > 0 ? 1 : 0, (unsigned long)e2);
    PROBE_END();

    {
        HANDLE h_root_rw = NULL, h_root_q = NULL;
        WCHAR rname[96];
        TT_UNICODE_STRING rus;
        TT_OBJECT_ATTRIBUTES roa;
        swprintf(rname, P29_N(rname), L"\\BaseNamedObjects\\tt_p29_dir_%lu", (unsigned long)GetCurrentProcessId());
        p29_us_init(&rus, rname);
        p29_oa_init(&roa, NULL, &rus, 0x40u /* OBJ_CASE_INSENSITIVE */);
        if (pCreateDir && pOpenDir) {
            if (pCreateDir(&h_root_rw, 0x000Fu /* DIRECTORY_ALL_ACCESS */, &roa) == 0) {
                pOpenDir(&h_root_q, 0x0001u /* DIRECTORY_QUERY */, &roa);
            }
        }

        PROBE_BEGIN("p29.nt.create_dir_under_query_root");
            if (!pCreateDir || !h_root_q) { _ret = P29_MISSING; }
            else {
                WCHAR cname[] = L"sub_dir";
                TT_UNICODE_STRING cus;
                TT_OBJECT_ATTRIBUTES coa;
                HANDLE hsub = NULL;
                p29_us_init(&cus, cname);
                p29_oa_init(&coa, h_root_q, &cus, 0x40u);
                NTSTATUS st = pCreateDir(&hsub, 0x000Fu, &coa);
                if (hsub) CloseHandle(hsub);
                _ret = (uint32_t)st;
            }
        PROBE_END();

        PROBE_BEGIN("p29.nt.create_symlink_under_query_root");
            if (!pCreateSym || !h_root_q) { _ret = P29_MISSING; }
            else {
                WCHAR sname[] = L"sub_sym";
                WCHAR tgt[] = L"\\BaseNamedObjects";
                TT_UNICODE_STRING sus, tus;
                TT_OBJECT_ATTRIBUTES soa;
                HANDLE hsym = NULL;
                p29_us_init(&sus, sname);
                p29_us_init(&tus, tgt);
                p29_oa_init(&soa, h_root_q, &sus, 0x40u);
                NTSTATUS st = pCreateSym(&hsym, 0x0001u /* SYMBOLIC_LINK_QUERY */, &soa, &tus);
                if (hsym) CloseHandle(hsym);
                _ret = (uint32_t)st;
            }
        PROBE_END();

        if (h_root_q) CloseHandle(h_root_q);
        if (h_root_rw) CloseHandle(h_root_rw);
    }

    PROBE_BEGIN("p29.nt.rename_key_ro_empty");
        if (!pRenameKey) { _ret = P29_MISSING; }
        else {
            WCHAR kpath[96];
            HKEY hk_cr = NULL, hk_ro = NULL;
            swprintf(kpath, P29_N(kpath), L"Software\\tt_p29_rk_%lu", (unsigned long)GetCurrentProcessId());
            if (RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_cr, NULL) == ERROR_SUCCESS) {
                if (RegOpenKeyExW(HKEY_CURRENT_USER, kpath, 0, KEY_READ, &hk_ro) == ERROR_SUCCESS) {
                    WCHAR empty_w[] = L"";
                    TT_UNICODE_STRING eus;
                    p29_us_init(&eus, empty_w);
                    _ret = (uint32_t)pRenameKey((HANDLE)hk_ro, &eus);
                    RegCloseKey(hk_ro);
                } else {
                    _ret = P29_MISSING;
                }
                RegCloseKey(hk_cr);
                RegDeleteKeyW(HKEY_CURRENT_USER, kpath);
            } else {
                _ret = P29_MISSING;
            }
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.query_atom_null_name");
        if (!pAtomCr || !pAtomAdd || !pAtomQry || !pAtomDes) { _ret = P29_MISSING; }
        else {
            PVOID tbl = NULL;
            USHORT atom = 0;
            ULONG ref = 0xDEADu, pin = 0xDEADu;
            NTSTATUS st_cr = pAtomCr(37, &tbl);
            NTSTATUS st_add = (st_cr == 0 && tbl) ? pAtomAdd(tbl, L"p29_atom", &atom) : (NTSTATUS)0xC0000001u;
            NTSTATUS st_q = (st_add == 0) ? pAtomQry(tbl, atom, &ref, &pin, NULL, NULL) : (NTSTATUS)0xC0000001u;
            if (tbl) pAtomDes(tbl);
            _ret = (uint32_t)st_q;
            snprintf(_extra, sizeof(_extra), "ref=%lu pin=%lu", (unsigned long)ref, (unsigned long)pin);
        }
    PROBE_END();

    /* integer atoms with NULL NameLength (Wine ntdll atom.c 383-389 expects success with no name; settles what 26100 does) */
    PROBE_BEGIN("p29.nt.query_int_atom_null_name");
        if (!pAtomCr || !pAtomQry || !pAtomDes) { _ret = P29_MISSING; }
        else {
            PVOID tbl = NULL;
            ULONG r1 = 0xDEADu, p1 = 0xDEADu, r2 = 0xDEADu, p2 = 0xDEADu, r3 = 0xDEADu;
            WCHAR nb[16];
            NTSTATUS st_cr = pAtomCr(37, &tbl);
            NTSTATUS s1 = st_cr == 0 && tbl ? pAtomQry(tbl, 1, &r1, &p1, NULL, NULL) : (NTSTATUS)0xC0000001u;
            NTSTATUS s2 = st_cr == 0 && tbl ? pAtomQry(tbl, 0xBFFF, &r2, &p2, NULL, NULL) : (NTSTATUS)0xC0000001u;
            NTSTATUS s3 = st_cr == 0 && tbl ? pAtomQry(tbl, 99, &r3, NULL, nb, NULL) : (NTSTATUS)0xC0000001u;
            if (tbl) pAtomDes(tbl);
            _ret = (uint32_t)s1;
            snprintf(_extra, sizeof(_extra), "ref=%lu pin=%lu bfff=%#lx/%lu/%lu named=%#lx/%lu", (unsigned long)r1, (unsigned long)p1,
                     (unsigned long)s2, (unsigned long)r2, (unsigned long)p2, (unsigned long)s3, (unsigned long)r3);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.unicode_to_utf8n_odd_bytes");
        if (!pU2Utf8N) { _ret = P29_MISSING; }
        else {
            char dst[32];
            ULONG act1 = 0xDEADu, act2 = 0xDEADu;
            WCHAR src[] = L"AB";
            NTSTATUS st1 = pU2Utf8N(dst, sizeof(dst), &act1, src, 3);
            NTSTATUS st2 = pU2Utf8N(NULL, 0, &act2, src, 3);
            _ret = (uint32_t)st1;
            snprintf(_extra, sizeof(_extra), "a1=%lu nul=0x%lx a2=%lu",
                     (unsigned long)act1, (unsigned long)(uint32_t)st2, (unsigned long)act2);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.get_next_thread_flags");
        if (!pNextThr) { _ret = P29_MISSING; }
        else {
            HANDLE h0 = NULL, h1 = NULL, h2 = (HANDLE)(uintptr_t)0xDEADu;
            NTSTATUS st0 = pNextThr(GetCurrentProcess(), NULL, 0x0800u, 0, 0, &h0);
            NTSTATUS st1 = pNextThr(GetCurrentProcess(), NULL, 0x0800u, 0, 1, &h1);
            NTSTATUS st2 = pNextThr(GetCurrentProcess(), NULL, 0x0800u, 0, 2, &h2);
            if (st0 == 0 && h0) CloseHandle(h0);
            if (st1 == 0 && h1) CloseHandle(h1);
            if (st2 == 0 && h2) CloseHandle(h2);
            _ret = (uint32_t)st2;
            snprintf(_extra, sizeof(_extra), "f0=0x%lx f1=0x%lx h2_nul=%d h2_dead=%d",
                     (unsigned long)(uint32_t)st0, (unsigned long)(uint32_t)st1,
                     h2 == NULL ? 1 : 0, h2 == (HANDLE)(uintptr_t)0xDEADu ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.get_next_process_flags");
        if (!pNextProc) { _ret = P29_MISSING; }
        else {
            HANDLE h0 = NULL, h1 = NULL, h2 = (HANDLE)(uintptr_t)0xDEADu;
            NTSTATUS st0 = pNextProc(NULL, 0x1000u, 0, 0, &h0);
            NTSTATUS st1 = pNextProc(NULL, 0x1000u, 0, 1, &h1);
            NTSTATUS st2 = pNextProc(NULL, 0x1000u, 0, 2, &h2);
            if (st0 == 0 && h0) CloseHandle(h0);
            if (st1 == 0 && h1) CloseHandle(h1);
            if (st2 == 0 && h2) CloseHandle(h2);
            _ret = (uint32_t)st2;
            snprintf(_extra, sizeof(_extra), "f0=0x%lx f1=0x%lx h2_nul=%d h2_dead=%d",
                     (unsigned long)(uint32_t)st0, (unsigned long)(uint32_t)st1,
                     h2 == NULL ? 1 : 0, h2 == (HANDLE)(uintptr_t)0xDEADu ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.protect_vm_uncommitted_oldprot");
        if (!pNtPVM) { _ret = P29_MISSING; }
        else {
            void *resv = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
            PVOID b1 = resv;
            SIZE_T s1 = 4096;
            ULONG old1 = 0xDEADu;
            NTSTATUS st1 = resv ? pNtPVM(GetCurrentProcess(), &b1, &s1, PAGE_READONLY, &old1) : (NTSTATUS)0xC0000001u;
            if (resv) VirtualFree(resv, 0, MEM_RELEASE);
            PVOID b2 = resv;
            SIZE_T s2 = 4096;
            ULONG old2 = 0xDEADu;
            NTSTATUS st2 = resv ? pNtPVM(GetCurrentProcess(), &b2, &s2, PAGE_READONLY, &old2) : (NTSTATUS)0xC0000001u;
            _ret = (uint32_t)st1;
            snprintf(_extra, sizeof(_extra), "o1=0x%lx st2=0x%lx o2=0x%lx",
                     (unsigned long)old1, (unsigned long)(uint32_t)st2, (unsigned long)old2);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.teb_fls_slots_layout");
        DWORD fls = FlsAlloc(NULL);
        void *marker = (void *)(uintptr_t)0x51525354u;
        BOOL s_ok = (fls != FLS_OUT_OF_INDEXES) ? FlsSetValue(fls, marker) : FALSE;
        void *got = (fls != FLS_OUT_OF_INDEXES) ? FlsGetValue(fls) : NULL;
        uintptr_t fls_ptr = read_teb_ptr(sizeof(void *) == 8 ? 0x17C8 : 0xFB4);
        int fls_rd = 0;
        if (fls_ptr) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery((const void *)fls_ptr, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT)
                fls_rd = 1;
        }
        if (fls != FLS_OUT_OF_INDEXES) FlsFree(fls);
        _ret = (fls != FLS_OUT_OF_INDEXES && fls >= 1 && s_ok && got == marker && fls_ptr != 0 && fls_rd) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ge1=%d rt=%d teb_nn=%d rd=%d",
                 (fls != FLS_OUT_OF_INDEXES && fls >= 1) ? 1 : 0,
                 (s_ok && got == marker) ? 1 : 0, fls_ptr != 0 ? 1 : 0, fls_rd);
    PROBE_END();

    PROBE_BEGIN("p29.nt.tls_slot0_reserved");
        const ULONG *bits = peb ? (const ULONG *)(peb + (sizeof(void *) == 8 ? 0x080 : 0x044)) : NULL;
        int bit0_before = bits ? (int)(bits[0] & 1u) : 0;
        DWORD tls = TlsAlloc();
        if (tls != TLS_OUT_OF_INDEXES) TlsFree(tls);
        _ret = (tls != TLS_OUT_OF_INDEXES && tls >= 1 && bit0_before == 1) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ge1=%d bit0=%d",
                 (tls != TLS_OUT_OF_INDEXES && tls >= 1) ? 1 : 0, bit0_before);
    PROBE_END();

    PROBE_BEGIN("p29.nt.new_thread_fpu_mxcsr");
        P29_FPU_STATE fst;
        memset(&fst, 0, sizeof(fst));
        fst.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        fst.stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ht = (fst.ready_ev && fst.stop_ev) ? CreateThread(NULL, 0, p29_fpu_thread, &fst, 0, NULL) : NULL;
        uint16_t fcw = 0;
        uint32_t mxcsr = 0;
        if (ht) {
            WaitForSingleObject(fst.ready_ev, 5000);
            if (fst.direct_ok) {
                fcw = fst.fcw;
                mxcsr = fst.mxcsr;
            } else {
                if (SuspendThread(ht) != (DWORD)-1) {
                    CONTEXT ctx;
                    memset(&ctx, 0, sizeof(ctx));
                    ctx.ContextFlags = CONTEXT_FLOATING_POINT;
                    if (GetThreadContext(ht, &ctx)) {
#if defined(_WIN64)
                        fcw = ctx.FltSave.ControlWord;
                        mxcsr = ctx.FltSave.MxCsr;
#else
                        fcw = (uint16_t)ctx.FloatSave.ControlWord;
                        mxcsr = 0x1F80u;
#endif
                    }
                    ResumeThread(ht);
                }
            }
            SetEvent(fst.stop_ev);
            WaitForSingleObject(ht, 5000);
            CloseHandle(ht);
        }
        if (fst.ready_ev) CloseHandle(fst.ready_ev);
        if (fst.stop_ev) CloseHandle(fst.stop_ev);
        _ret = (fcw == 0x027Fu && mxcsr == 0x1F80u) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "fcw=0x%x mxcsr=0x%lx", (unsigned)fcw, (unsigned long)mxcsr);
    PROBE_END();

    PROBE_BEGIN("p29.nt.create_thread_ex_null_start");
        typedef NTSTATUS (NTAPI *fn_NtCrThrEx)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
        typedef NTSTATUS (NTAPI *fn_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_NtTermThr)(HANDLE, NTSTATUS);
        typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
        fn_NtCrThrEx pCTEx = (fn_NtCrThrEx)gpa("ntdll.dll", "NtCreateThreadEx");
        fn_NtQIT     pQIT  = (fn_NtQIT)gpa("ntdll.dll", "NtQueryInformationThread");
        fn_NtTermThr pTerm = (fn_NtTermThr)gpa("ntdll.dll", "NtTerminateThread");
        fn_NtClose   pCls  = (fn_NtClose)gpa("ntdll.dll", "NtClose");
        if (!pCTEx || !pQIT || !pTerm || !pCls) { _ret = P29_MISSING; }
        else {
            HANDLE hth = NULL;
            NTSTATUS st = pCTEx(&hth, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), NULL, NULL,
                                0x5u /* CREATE_SUSPENDED | HIDE_FROM_DEBUGGER */, 0, 0, 0, NULL);
            PVOID sa = (PVOID)(uintptr_t)0xDEADu;
            BOOLEAN hid = 0x55;
            NTSTATUS st_sa = (NTSTATUS)P29_MISSING, st_hd = (NTSTATUS)P29_MISSING;
            if (st == 0 && hth) {
                ULONG rl = 0;
                st_sa = pQIT(hth, 9 /* ThreadQuerySetWin32StartAddress */, &sa, (ULONG)sizeof(sa), &rl);
                st_hd = pQIT(hth, 17 /* ThreadHideFromDebugger */, &hid, (ULONG)sizeof(hid), &rl);
                pTerm(hth, 0);
                WaitForSingleObject(hth, 2000);
                pCls(hth);
            }
            SetLastError(0);
            HANDLE hct = CreateThread(NULL, 0, NULL, NULL, CREATE_SUSPENDED, NULL);
            DWORD e_ct = GetLastError();
            if (hct) {
                pTerm(hct, 0);
                WaitForSingleObject(hct, 2000);
                CloseHandle(hct);
            }
            _ret = (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "sa=0x%lx/%d hd=0x%lx/%u ct=%d/%lu",
                     (unsigned long)(uint32_t)st_sa, sa == NULL ? 1 : 0,
                     (unsigned long)(uint32_t)st_hd, (unsigned)hid,
                     hct != NULL ? 1 : 0, (unsigned long)e_ct);
        }
    PROBE_END();

    PROBE_BEGIN("p29.nt.named_pipe_query_dir");
        typedef NTSTATUS (NTAPI *fn_NtCrFile)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_IO_STATUS_BLOCK *,
                                              PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        typedef NTSTATUS (NTAPI *fn_NtQDF)(HANDLE, HANDLE, PVOID, PVOID, TT_IO_STATUS_BLOCK *,
                                           PVOID, ULONG, ULONG, BOOLEAN, TT_UNICODE_STRING *, BOOLEAN);
        fn_NtCrFile pNCF = (fn_NtCrFile)gpa("ntdll.dll", "NtCreateFile");
        fn_NtQDF    pQDF = (fn_NtQDF)gpa("ntdll.dll", "NtQueryDirectoryFile");
        if (!pNCF || !pQDF) { _ret = P29_MISSING; }
        else {
            WCHAR pshort[64], pfull[96];
            swprintf(pshort, P29_N(pshort), L"tt_p29_np_%lu", (unsigned long)GetCurrentProcessId());
            swprintf(pfull, P29_N(pfull), L"\\\\.\\pipe\\%ls", pshort);
            HANDLE hpipe = CreateNamedPipeW(pfull, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT,
                                            1, 512, 512, 0, NULL);
            WCHAR dev[] = L"\\Device\\NamedPipe\\";
            TT_UNICODE_STRING dus, fus;
            TT_OBJECT_ATTRIBUTES doa;
            TT_IO_STATUS_BLOCK iosb;
            p29_us_init(&dus, dev);
            p29_us_init(&fus, pshort);
            p29_oa_init(&doa, NULL, &dus, 0x40u);
            memset(&iosb, 0, sizeof(iosb));
            HANDLE hdir = NULL;
            NTSTATUS st_op = pNCF(&hdir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &doa, &iosb, NULL,
                                  0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */,
                                  0x20u /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
            unsigned char dbuf[512], nbuf[512];
            memset(dbuf, 0, sizeof(dbuf)); memset(nbuf, 0, sizeof(nbuf));
            NTSTATUS st_di = (NTSTATUS)P29_MISSING, st_ni = (NTSTATUS)P29_MISSING;
            SIZE_T info_di = 0, info_ni = 0;
            if (st_op == 0 && hdir) {
                memset(&iosb, 0, sizeof(iosb));
                st_di = pQDF(hdir, NULL, NULL, NULL, &iosb, dbuf, sizeof(dbuf), 1 /* FileDirectoryInformation */, TRUE, &fus, TRUE);
                info_di = iosb.Information;
                memset(&iosb, 0, sizeof(iosb));
                st_ni = pQDF(hdir, NULL, NULL, NULL, &iosb, nbuf, sizeof(nbuf), 12 /* FileNamesInformation */, TRUE, &fus, TRUE);
                info_ni = iosb.Information;
                CloseHandle(hdir);
            }
            if (hpipe != INVALID_HANDLE_VALUE) CloseHandle(hpipe);
            _ret = (uint32_t)st_op;
            snprintf(_extra, sizeof(_extra), "di=0x%lx/%d ni=0x%lx/%d",
                     (unsigned long)(uint32_t)st_di, info_di > 0 ? 1 : 0,
                     (unsigned long)(uint32_t)st_ni, info_ni > 0 ? 1 : 0);
        }
    PROBE_END();

#if defined(_WIN64)
    PROBE_BEGIN("p29.seh.rtl_restore_longjump_xmm");
        fn_p29_RtlRestoreContext pRestore = (fn_p29_RtlRestoreContext)gpa("ntdll.dll", "RtlRestoreContext");
        if (!pRestore) { _ret = P29_MISSING; }
        else {
            uint64_t lo = 0, hi = 0;
            uint32_t mx = 0;
            p29_do_restore_longjump(pRestore, &lo, &hi, &mx);
            int xmm_ok = (lo == 0x1122334455667788ULL && hi == 0x99AABBCCDDEEFF00ULL) ? 1 : 0;
            int mx_ok = (mx == 0x1F81u) ? 1 : 0;
            _ret = (xmm_ok && mx_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "xmm=%d mx=0x%lx", xmm_ok, (unsigned long)mx);
        }
    PROBE_END();
#else
    p29_skip("p29.seh.rtl_restore_longjump_xmm", "x64_only");
#endif
}

/* ================================================================== 2. Kernel32 / ActCtx / Security (13 probes) */

typedef struct _P29_ACTCTX_QIDX {
    ULONG ulAssemblyIndex;
    ULONG ulFileIndexInAssembly;
} P29_ACTCTX_QIDX;

typedef struct _P29_ASM_FILE_INFO {
    ULONG ulFlags;
    ULONG ulFilenameLength;
    ULONG ulPathLength;
    PCWSTR lpFileName;
    PCWSTR lpFilePath;
} P29_ASM_FILE_INFO;

typedef struct _P29_ASM_DETAIL_INFO {
    ULONG ulFlags;
    ULONG ulEncodedAssemblyIdentityLength;
    ULONG ulManifestPathType;
    ULONG ulManifestPathLength;
    LARGE_INTEGER liManifestLastWriteTime;
    ULONG ulPolicyPathType;
    ULONG ulPolicyPathLength;
    LARGE_INTEGER liPolicyLastWriteTime;
    ULONG ulMetadataSatelliteRosterIndex;
    ULONG ulManifestVersionMajor;
    ULONG ulManifestVersionMinor;
    ULONG ulPolicyVersionMajor;
    ULONG ulPolicyVersionMinor;
    ULONG ulAssemblyDirectoryNameLength;
    PCWSTR lpAssemblyEncodedAssemblyIdentity;
    PCWSTR lpAssemblyManifestPath;
    PCWSTR lpAssemblyPolicyPath;
    PCWSTR lpAssemblyDirectoryName;
    ULONG ulFileCount;
} P29_ASM_DETAIL_INFO;

typedef struct _P29_TRUSTEE_W {
    struct _P29_TRUSTEE_W *pMultipleTrustee;
    DWORD MultipleTrusteeOperation;
    DWORD TrusteeForm;
    DWORD TrusteeType;
    LPWSTR ptstrName;
} P29_TRUSTEE_W;

typedef struct _P29_EXPLICIT_ACCESS_W {
    DWORD grfAccessPermissions;
    DWORD grfAccessMode;
    DWORD grfInheritance;
    P29_TRUSTEE_W Trustee;
} P29_EXPLICIT_ACCESS_W;

static void probe_pass29_k32_sec(void)
{
    PROBE_BEGIN("p29.k32.format_message_len_boundary");
        char *src = (char *)HeapAlloc(GetProcessHeap(), 0, 32800);
        char *out = (char *)HeapAlloc(GetProcessHeap(), 0, 32800);
        if (!src || !out) { _ret = P29_MISSING; }
        else {
            memset(src, 'A', 32766); src[32766] = '\0';
            SetLastError(0);
            DWORD r66 = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                       src, 0, 0, out, 32800, NULL);
            DWORD e66 = GetLastError();
            src[32766] = 'A'; src[32767] = '\0';
            SetLastError(0);
            DWORD r67 = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                       src, 0, 0, out, 32800, NULL);
            DWORD e67 = GetLastError();
            _ret = r67;
            snprintf(_extra, sizeof(_extra), "r66=%lu e66=%lu e67=%lu",
                     (unsigned long)r66, (unsigned long)e66, (unsigned long)e67);
        }
        if (src) HeapFree(GetProcessHeap(), 0, src);
        if (out) HeapFree(GetProcessHeap(), 0, out);
    PROBE_END();

    PROBE_BEGIN("p29.k32.format_message_w_alloc_null");
        DWORD r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS,
                                 L"hello", 0, 0, NULL, 0, NULL);
        _ret = r;
    PROBE_END();

    PROBE_BEGIN("p29.k32.format_message_w_insuff_partial");
        WCHAR buf[12];
        for (size_t i = 0; i < P29_N(buf); i++) buf[i] = 0x5555;
        SetLastError(0);
        DWORD r1 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                  L"ABCDEFGHIJ", 0, 0, buf, 5, NULL);
        DWORD e1 = GetLastError();
        WCHAR ign_buf[32];
        memset(ign_buf, 0, sizeof(ign_buf));
        DWORD r2 = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                  L"x%1y", 0, 0, ign_buf, 32, NULL);
        _ret = r1;
        snprintf(_extra, sizeof(_extra), "e1=%lu b0=0x%x b3=0x%x b4=0x%x r2=%lu ign=%d",
                 (unsigned long)e1, (unsigned)buf[0], (unsigned)buf[3], (unsigned)buf[4],
                 (unsigned long)r2, (wcscmp(ign_buf, L"x%1y") == 0) ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p29.k32.map_view_execute_only");
        SetLastError(0);
        HANDLE h_null = CreateFileMappingW(NULL, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
        DWORD e_null = h_null ? 0 : GetLastError();
        HANDLE hmap = h_null;
        if (!hmap) hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
        SetLastError(0);
        void *view = hmap ? MapViewOfFile(hmap, FILE_MAP_EXECUTE, 0, 0, 4096) : NULL;
        DWORD e_mv = view ? 0 : GetLastError();
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (view) VirtualQuery(view, &mbi, sizeof(mbi));
        if (view) UnmapViewOfFile(view);
        if (hmap) CloseHandle(hmap);
        _ret = mbi.Protect;
        snprintf(_extra, sizeof(_extra), "hnul=%d enul=%lu vw=%d emv=%lu",
                 h_null != NULL ? 1 : 0, (unsigned long)e_null, view != NULL ? 1 : 0, (unsigned long)e_mv);
    PROBE_END();

    PROBE_BEGIN("p29.k32.get_vol_path_name_case");
        WCHAR o1[64], o2[64];
        memset(o1, 0, sizeof(o1));
        memset(o2, 0, sizeof(o2));
        BOOL b1 = GetVolumePathNameW(L"\\\\?\\c:\\", o1, 64);
        BOOL b2 = GetVolumePathNameW(L"c:\\", o2, 64);
        _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u);
        snprintf(_extra, sizeof(_extra), "o1_4=0x%x o2_0=0x%x l1=%u l2=%u",
                 (unsigned)o1[4], (unsigned)o2[0], (unsigned)wcslen(o1), (unsigned)wcslen(o2));
    PROBE_END();

    PROBE_BEGIN("p29.k32.get_vol_path_name_short_buf");
        WCHAR o4[8], o3[8], o2[8];
        memset(o4, 0, sizeof(o4));
        memset(o3, 0, sizeof(o3));
        memset(o2, 0, sizeof(o2));
        SetLastError(0); BOOL b4 = GetVolumePathNameW(L"C:\\Windows", o4, 4); DWORD e4 = GetLastError();
        SetLastError(0); BOOL b3 = GetVolumePathNameW(L"C:\\Windows", o3, 3); DWORD e3 = GetLastError();
        SetLastError(0); BOOL b2 = GetVolumePathNameW(L"C:\\Windows", o2, 2); DWORD e2 = GetLastError();
        _ret = (b4 ? 1u : 0u) | (b3 ? 2u : 0u) | (b2 ? 4u : 0u);
        snprintf(_extra, sizeof(_extra), "e4=%lu o3_l=%u o3_2=0x%x e3=%lu e2=%lu",
                 (unsigned long)e4, (unsigned)wcslen(o3), (unsigned)o3[2], (unsigned long)e3, (unsigned long)e2);
    PROBE_END();

    PROBE_BEGIN("p29.k32.get_vol_info_paths");
        DWORD sn = 0, mcl = 0, flg = 0;
        SetLastError(0); BOOL b1 = GetVolumeInformationW(L"C:", NULL, 0, &sn, &mcl, &flg, NULL, 0); DWORD e1 = GetLastError();
        SetLastError(0); BOOL b2 = GetVolumeInformationW(L"C:\\Windows", NULL, 0, &sn, &mcl, &flg, NULL, 0); DWORD e2 = GetLastError();
        SetLastError(0); BOOL b3 = GetVolumeInformationW(L"C:\\Windows\\", NULL, 0, &sn, &mcl, &flg, NULL, 0); DWORD e3 = GetLastError();
        _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u) | (b3 ? 4u : 0u);
        snprintf(_extra, sizeof(_extra), "e1=%lu e2=%lu e3=%lu",
                 (unsigned long)e1, (unsigned long)e2, (unsigned long)e3);
    PROBE_END();

    {
        WCHAR mf_path[MAX_PATH];
        swprintf(mf_path, P29_N(mf_path), L"%ls\\tt_p29_actctx_%lu.manifest", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        static const char mf_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"tt.p29.test\" version=\"1.0.0.0\"/>\r\n"
            "  <file name=\"p29_dummy.dll\"/>\r\n"
            "</assembly>\r\n";
        HANDLE hf = CreateFileW(mf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, mf_xml, (DWORD)(sizeof(mf_xml) - 1), &w, NULL);
            CloseHandle(hf);
        }
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = mf_path;
        HANDLE hact = CreateActCtxW(&ac);

        PROBE_BEGIN("p29.k32.query_actctx_file_info");
            if (hact == INVALID_HANDLE_VALUE) { _ret = P29_MISSING; }
            else {
                unsigned char qbuf[2048];
                P29_ACTCTX_QIDX idx0 = { 0, 0 };
                P29_ACTCTX_QIDX idx1 = { 1, 0 };
                SIZE_T w0 = 0xDEADu, w1 = 0xDEADu;
                memset(qbuf, 0, sizeof(qbuf));
                SetLastError(0);
                BOOL b0 = QueryActCtxW(0, hact, &idx0, 4 /* FileInformationInAssembly */, qbuf, sizeof(qbuf), &w0);
                DWORD e0 = GetLastError();
                const P29_ASM_FILE_INFO *fi = (const P29_ASM_FILE_INFO *)qbuf;
                int fn0 = (b0 && fi->lpFileName && wcscmp(fi->lpFileName, L"p29_dummy.dll") == 0) ? 1 : 0;
                memset(qbuf, 0, sizeof(qbuf));
                SetLastError(0);
                BOOL b1 = QueryActCtxW(0, hact, &idx1, 4, qbuf, sizeof(qbuf), &w1);
                DWORD e1 = GetLastError();
                int fn1 = (b1 && fi->lpFileName && wcscmp(fi->lpFileName, L"p29_dummy.dll") == 0) ? 1 : 0;
                int w0s = (w0 == 0xDEADu) ? -1 : (w0 == 0 ? 0 : (w0 > sizeof(P29_ASM_FILE_INFO) ? 1 : 2));
                int w1s = (w1 == 0xDEADu) ? -1 : (w1 == 0 ? 0 : (w1 > sizeof(P29_ASM_FILE_INFO) ? 1 : 2));
                _ret = (b0 ? 1u : 0u) | (b1 ? 2u : 0u);
                snprintf(_extra, sizeof(_extra), "e0=%lu w0s=%d fn0=%d e1=%lu w1s=%d fn1=%d",
                         (unsigned long)e0, w0s, fn0, (unsigned long)e1, w1s, fn1);
            }
        PROBE_END();

        PROBE_BEGIN("p29.k32.query_actctx_root_asm_dir");
            if (hact == INVALID_HANDLE_VALUE) { _ret = P29_MISSING; }
            else {
                unsigned char qbuf[2048];
                DWORD aidx = 1;
                SIZE_T wr = 0;
                memset(qbuf, 0, sizeof(qbuf));
                BOOL b = QueryActCtxW(0, hact, &aidx, 3 /* AssemblyDetailedInformation */, qbuf, sizeof(qbuf), &wr);
                const P29_ASM_DETAIL_INFO *di = (const P29_ASM_DETAIL_INFO *)qbuf;
                _ret = b ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "dir_nul=%d dir_nz=%d fcnt=%lu",
                         (b && di->lpAssemblyDirectoryName == NULL) ? 1 : 0,
                         (b && di->ulAssemblyDirectoryNameLength != 0) ? 1 : 0,
                         b ? (unsigned long)di->ulFileCount : 0ul);
            }
        PROBE_END();

        if (hact != INVALID_HANDLE_VALUE) ReleaseActCtx(hact);
        DeleteFileW(mf_path);
    }

    PROBE_BEGIN("p29.sec.create_proc_as_user_imp_token");
        HANDLE htok = NULL, himp = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &htok)) {
            _ret = P29_MISSING;
        } else {
            if (!DuplicateTokenEx(htok, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &himp)) {
                CloseHandle(htok);
                _ret = P29_MISSING;
            } else {
                STARTUPINFOA si;
                PROCESS_INFORMATION pi;
                char cmd[] = "p29_nonexistent_dummy_binary.exe";
                memset(&si, 0, sizeof(si));
                si.cb = sizeof(si);
                memset(&pi, 0, sizeof(pi));
                BOOL b = CreateProcessAsUserA(himp, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
                if (b) {
                    TerminateProcess(pi.hProcess, 0);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                CloseHandle(himp);
                CloseHandle(htok);
                _ret = b ? 1u : 0u;
            }
        }
    PROBE_END();

    PROBE_BEGIN("p29.sec.get_named_sec_info_reg_group");
        typedef DWORD (WINAPI *fn_GNSIA)(LPCSTR, DWORD, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
        typedef BOOL  (WINAPI *fn_SidToStrA)(PSID, LPSTR *);
        fn_GNSIA pGNSI = (fn_GNSIA)gpa("advapi32.dll", "GetNamedSecurityInfoA");
        fn_SidToStrA pSid2Str = (fn_SidToStrA)gpa("advapi32.dll", "ConvertSidToStringSidA");
        if (!pGNSI) { _ret = P29_MISSING; }
        else {
            PSID pGrp = NULL;
            PACL pDacl = NULL;
            PSECURITY_DESCRIPTOR pSD = NULL;
            DWORD rc = pGNSI("MACHINE\\Software", 4 /* SE_REGISTRY_KEY */,
                             GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                             NULL, &pGrp, &pDacl, NULL, &pSD);
            LPSTR sstr = NULL;
            if (rc == ERROR_SUCCESS && pGrp && pSid2Str) pSid2Str(pGrp, &sstr);
            _ret = rc;
            snprintf(_extra, sizeof(_extra), "grp=%d dacl=%d sid=%s",
                     pGrp != NULL ? 1 : 0, pDacl != NULL ? 1 : 0, sstr ? sstr : "none");
            if (sstr) LocalFree(sstr);
            if (pSD) LocalFree(pSD);
        }
    PROBE_END();

    PROBE_BEGIN("p29.sec.make_self_relative_sd_len");
        SECURITY_DESCRIPTOR abs_sd;
        unsigned char buf[1024];
        DWORD len = 1024;
        InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE);
        BOOL b = MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)buf, &len);
        _ret = b ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)len);
    PROBE_END();

    PROBE_BEGIN("p29.sec.set_entries_in_acl_revoke_order");
        typedef DWORD (WINAPI *fn_SEIAW)(ULONG, P29_EXPLICIT_ACCESS_W *, PACL, PACL *);
        fn_SEIAW pSEIA = (fn_SEIAW)gpa("advapi32.dll", "SetEntriesInAclW");
        if (!pSEIA) { _ret = P29_MISSING; }
        else {
            SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
            SID_IDENTIFIER_AUTHORITY nt_auth    = SECURITY_NT_AUTHORITY;
            PSID sid_wd = NULL, sid_au = NULL, sid_ba = NULL;
            AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &sid_wd);
            AllocateAndInitializeSid(&nt_auth, 1, SECURITY_AUTHENTICATED_USER_RID, 0,0,0,0,0,0,0, &sid_au);
            AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &sid_ba);
            P29_EXPLICIT_ACCESS_W ea1[2];
            memset(ea1, 0, sizeof(ea1));
            ea1[0].grfAccessPermissions = GENERIC_READ;
            ea1[0].grfAccessMode = 1; /* GRANT_ACCESS */
            ea1[0].Trustee.TrusteeForm = 0; /* TRUSTEE_IS_SID */
            ea1[0].Trustee.ptstrName = (LPWSTR)sid_wd;
            ea1[1].grfAccessPermissions = GENERIC_WRITE;
            ea1[1].grfAccessMode = 1; /* GRANT_ACCESS */
            ea1[1].Trustee.TrusteeForm = 0;
            ea1[1].Trustee.ptstrName = (LPWSTR)sid_au;

            PACL acl1 = NULL, acl2 = NULL;
            DWORD rc1 = (sid_wd && sid_au && sid_ba) ? pSEIA(2, ea1, NULL, &acl1) : ERROR_INVALID_PARAMETER;
            P29_EXPLICIT_ACCESS_W ea2[2];
            memset(ea2, 0, sizeof(ea2));
            ea2[0].grfAccessPermissions = 0;
            ea2[0].grfAccessMode = 4; /* REVOKE_ACCESS */
            ea2[0].Trustee.TrusteeForm = 0;
            ea2[0].Trustee.ptstrName = (LPWSTR)sid_wd;
            ea2[1].grfAccessPermissions = GENERIC_ALL;
            ea2[1].grfAccessMode = 1; /* GRANT_ACCESS */
            ea2[1].Trustee.TrusteeForm = 0;
            ea2[1].Trustee.ptstrName = (LPWSTR)sid_ba;
            DWORD rc2 = (rc1 == ERROR_SUCCESS && acl1) ? pSEIA(2, ea2, acl1, &acl2) : rc1;
            ACL_SIZE_INFORMATION asi;
            memset(&asi, 0, sizeof(asi));
            int first_is_ba = -1, second_is_au = -1;
            if (rc2 == ERROR_SUCCESS && acl2 && GetAclInformation(acl2, &asi, sizeof(asi), AclSizeInformation)) {
                void *ace = NULL;
                if (asi.AceCount >= 1 && GetAce(acl2, 0, &ace))
                    first_is_ba = EqualSid((PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart, sid_ba) ? 1 : 0;
                if (asi.AceCount >= 2 && GetAce(acl2, 1, &ace))
                    second_is_au = EqualSid((PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart, sid_au) ? 1 : 0;
            }
            if (acl2) LocalFree(acl2);
            if (acl1) LocalFree(acl1);
            if (sid_wd) FreeSid(sid_wd);
            if (sid_au) FreeSid(sid_au);
            if (sid_ba) FreeSid(sid_ba);
            _ret = rc2;
            snprintf(_extra, sizeof(_extra), "cnt=%lu a0_ba=%d a1_au=%d",
                     (unsigned long)asi.AceCount, first_is_ba, second_is_au);
        }
    PROBE_END();
}

/* ================================================================== 3. GDI / GDI+ / User32 / ComCtl / Shell / Shlwapi (28 probes) */

typedef struct _P29_BMI_MASKS4 {
    BITMAPINFOHEADER bmiHeader;
    DWORD masks[4];
} P29_BMI_MASKS4;

typedef struct _P29_GDIP_STARTUP_INPUT {
    UINT32 GdiplusVersion;
    void  *DebugEventCallback;
    BOOL   SuppressBackgroundThread;
    BOOL   SuppressExternalCodecs;
    INT    StartupParameters;
} P29_GDIP_STARTUP_INPUT;

typedef struct _P29_GP_RECT { int X, Y, Width, Height; } P29_GP_RECT;
typedef struct _P29_GP_RECTF { float X, Y, Width, Height; } P29_GP_RECTF;
typedef struct _P29_GP_BMDATA {
    UINT Width;
    UINT Height;
    INT  Stride;
    INT  PixelFormat;
    void *Scan0;
    UINT_PTR Reserved;
} P29_GP_BMDATA;

typedef struct _P29_KBD_ARG {
    HANDLE done_ev;
    SHORT  ks_a;
    BYTE   kb_a;
} P29_KBD_ARG;

static DWORD WINAPI p29_kbd_worker(void *arg)
{
    P29_KBD_ARG *ka = (P29_KBD_ARG *)arg;
    BYTE ks[256];
    memset(ks, 0, sizeof(ks));
    ka->ks_a = GetKeyState('A');
    if (GetKeyboardState(ks)) ka->kb_a = ks['A'];
    SetEvent(ka->done_ev);
    return 0;
}

typedef struct _P29_INITCCEX { DWORD dwSize; DWORD dwICC; } P29_INITCCEX;
typedef struct _P29_HDITEMW {
    UINT mask;
    int cxy;
    LPWSTR pszText;
    HBITMAP hbm;
    int cchTextMax;
    int fmt;
    LPARAM lParam;
    int iImage;
    int iOrder;
    UINT type;
    void *pvFilter;
    UINT state;
} P29_HDITEMW;

typedef struct _P29_IMAGEINFO {
    HBITMAP hbmImage;
    HBITMAP hbmMask;
    int Unused1;
    int Unused2;
    RECT rcImage;
} P29_IMAGEINFO;

typedef struct _P29_SHFILEINFOW {
    HICON hIcon;
    int   iIcon;
    DWORD dwAttributes;
    WCHAR szDisplayName[MAX_PATH];
    WCHAR szTypeName[80];
} P29_SHFILEINFOW;

static const GUID p29_iid_isf2 = {0x93F2F68Cu,0x1D1Bu,0x11D3u,{0xA3,0x0E,0x00,0xC0,0x4F,0x79,0xAB,0xD1}};
static const GUID p29_iid_isi  = {0x43826D1Eu,0xE718u,0x42EEu,{0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE}};
static const GUID p29_iid_unk  = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p29_bhid_bad = {0x29292901u,0x2902u,0x2903u,{0x29,0x04,0x05,0x06,0x07,0x08,0x09,0x0A}};

static void p29_probe_hwnd_queries(HWND hw, const char *probe_id)
{
    typedef HRESULT (WINAPI *fn_DwmGetAttr)(HWND, DWORD, PVOID, DWORD);
    typedef BOOL    (WINAPI *fn_GetWDA)(HWND, DWORD *);
    fn_DwmGetAttr pDwm = (fn_DwmGetAttr)gpa("dwmapi.dll", "DwmGetWindowAttribute");
    fn_GetWDA pWDA = (fn_GetWDA)gpa("user32.dll", "GetWindowDisplayAffinity");

    PROBE_BEGIN(probe_id);
        if (!hw) { _ret = P29_MISSING; }
        else {
            SetLastError(0); HMENU hm = GetMenu(hw); DWORD e_menu = GetLastError();
            DWORD cloaked = 0xDEADu;
            HRESULT hr_clk = pDwm ? pDwm(hw, 14 /* DWMWA_CLOAKED */, &cloaked, sizeof(cloaked)) : (HRESULT)P29_MISSING;
            RECT efb; memset(&efb, 0, sizeof(efb));
            HRESULT hr_efb = pDwm ? pDwm(hw, 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */, &efb, sizeof(efb)) : (HRESULT)P29_MISSING;
            DWORD aff = 0xDEADu;
            SetLastError(0); BOOL b_wda = pWDA ? pWDA(hw, &aff) : FALSE; DWORD e_wda = GetLastError();
            WINDOWINFO wi; memset(&wi, 0, sizeof(wi)); wi.cbSize = sizeof(wi);
            SetLastError(0); BOOL b_wi = GetWindowInfo(hw, &wi); DWORD e_wi = GetLastError();
            WCHAR cls[64]; cls[0] = 0;
            SetLastError(0); UINT clen = RealGetWindowClassW(hw, cls, 64); DWORD e_cls = GetLastError();
            int no_inv = (e_menu != ERROR_INVALID_WINDOW_HANDLE && e_wda != ERROR_INVALID_WINDOW_HANDLE &&
                          e_wi != ERROR_INVALID_WINDOW_HANDLE && e_cls != ERROR_INVALID_WINDOW_HANDLE) ? 1 : 0;
            _ret = (b_wi && clen > 0 && no_inv) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "mn=%d/%lu clk=0x%lx efb=0x%lx wda=%d/%lu wi=%d/%lu cl=%u",
                     hm != NULL ? 1 : 0, (unsigned long)e_menu,
                     (unsigned long)(uint32_t)hr_clk, (unsigned long)(uint32_t)hr_efb,
                     b_wda ? 1 : 0, (unsigned long)e_wda,
                     b_wi ? 1 : 0, (unsigned long)e_wi, (unsigned)clen);
        }
    PROBE_END();
}

static void probe_pass29_gui_shell(void)
{
    PROBE_BEGIN("p29.gui.dib_alpha_bitfields_rgb");
        P29_BMI_MASKS4 bmi;
        void *bits = NULL;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4;
        bmi.bmiHeader.biHeight = -4;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = 6 /* BI_ALPHABITFIELDS */;
        bmi.masks[0] = 0x00FF0000u;
        bmi.masks[1] = 0x0000FF00u;
        bmi.masks[2] = 0x000000FFu;
        bmi.masks[3] = 0xFF000000u;
        SetLastError(0);
        HBITMAP h_rgb = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DWORD e_rgb = GetLastError();
        if (h_rgb) DeleteObject(h_rgb);
        bits = NULL;
        SetLastError(0);
        HBITMAP h_pal = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_PAL_COLORS, &bits, NULL, 0);
        DWORD e_pal = GetLastError();
        if (h_pal) DeleteObject(h_pal);
        _ret = (h_rgb ? 1u : 0u) | (h_pal ? 2u : 0u);
        snprintf(_extra, sizeof(_extra), "ergb=%lu epal=%lu", (unsigned long)e_rgb, (unsigned long)e_pal);
    PROBE_END();

    PROBE_BEGIN("p29.gui.dib_alpha_bitfields_masks");
        P29_BMI_MASKS4 bmi;
        void *bits = NULL;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4;
        bmi.bmiHeader.biHeight = -4;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = 6;
        /* zero alpha mask */
        bmi.masks[0] = 0x00FF0000u; bmi.masks[1] = 0x0000FF00u; bmi.masks[2] = 0x000000FFu; bmi.masks[3] = 0;
        SetLastError(0);
        HBITMAP h_za = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DWORD e_za = GetLastError();
        if (h_za) DeleteObject(h_za);
        /* overlapping masks */
        bmi.masks[0] = 0x00FF0000u; bmi.masks[1] = 0x00FFFF00u; bmi.masks[2] = 0x000000FFu; bmi.masks[3] = 0xFF000000u;
        SetLastError(0);
        HBITMAP h_ov = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DWORD e_ov = GetLastError();
        if (h_ov) DeleteObject(h_ov);
        /* 16-bpp BI_ALPHABITFIELDS */
        bmi.bmiHeader.biBitCount = 16;
        bmi.masks[0] = 0x7C00u; bmi.masks[1] = 0x03E0u; bmi.masks[2] = 0x001Fu; bmi.masks[3] = 0x8000u;
        SetLastError(0);
        HBITMAP h_16 = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DWORD e_16 = GetLastError();
        if (h_16) DeleteObject(h_16);
        _ret = (h_za ? 1u : 0u) | (h_ov ? 2u : 0u) | (h_16 ? 4u : 0u);
        snprintf(_extra, sizeof(_extra), "eza=%lu eov=%lu e16=%lu",
                 (unsigned long)e_za, (unsigned long)e_ov, (unsigned long)e_16);
    PROBE_END();

    PROBE_BEGIN("p29.gui.get_dibits_tall_biheight");
        HDC hdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        void *bits = NULL;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4;
        bmi.bmiHeader.biHeight = 4;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        if (bits) memset(bits, 0x33, 4 * 4 * 4);
        uint32_t out_px[4 * 8];
        for (size_t i = 0; i < P29_N(out_px); i++) out_px[i] = 0xDEADBEEFu;
        BITMAPINFO qbmi = bmi;
        qbmi.bmiHeader.biHeight = 8;
        int lines = hbm ? GetDIBits(hdc, hbm, 0, 8, out_px, &qbmi, DIB_RGB_COLORS) : -1;
        int written_rows = 0;
        for (int r = 0; r < 8; r++) {
            if (out_px[r * 4] != 0xDEADBEEFu) written_rows++;
        }
        if (hbm) DeleteObject(hbm);
        if (hdc) DeleteDC(hdc);
        _ret = (uint32_t)lines;
        snprintf(_extra, sizeof(_extra), "wrows=%d r0=0x%lx r4=0x%lx",
                 written_rows, (unsigned long)out_px[0], (unsigned long)out_px[16]);
    PROBE_END();

    PROBE_BEGIN("p29.gui.get_object_dibsection_16bf");
        P29_BMI_MASKS4 bmi;
        void *bits = NULL;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 4;
        bmi.bmiHeader.biHeight = 4;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 16;
        bmi.bmiHeader.biCompression = BI_BITFIELDS;
        bmi.masks[0] = 0xF800u; bmi.masks[1] = 0x07E0u; bmi.masks[2] = 0x001Fu;
        HBITMAP h_pos = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DIBSECTION ds_pos; memset(&ds_pos, 0, sizeof(ds_pos));
        int sz_pos = h_pos ? GetObjectW(h_pos, sizeof(ds_pos), &ds_pos) : 0;
        if (h_pos) DeleteObject(h_pos);
        bmi.bmiHeader.biHeight = -4;
        HBITMAP h_neg = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        DIBSECTION ds_neg; memset(&ds_neg, 0, sizeof(ds_neg));
        int sz_neg = h_neg ? GetObjectW(h_neg, sizeof(ds_neg), &ds_neg) : 0;
        if (h_neg) DeleteObject(h_neg);
        _ret = (uint32_t)sz_pos;
        snprintf(_extra, sizeof(_extra), "ph=%ld pc=%lu m0=0x%lx nh=%ld nsz=%d",
                 (long)ds_pos.dsBmih.biHeight, (unsigned long)ds_pos.dsBmih.biCompression,
                 (unsigned long)ds_pos.dsBitfields[0], (long)ds_neg.dsBmih.biHeight, sz_neg);
    PROBE_END();

    PROBE_BEGIN("p29.gui.create_bitmap_zero_dim");
        SetLastError(0); HBITMAP h1 = CreateBitmap(0, 1, 0, 0, NULL); DWORD e1 = GetLastError();
        if (h1) DeleteObject(h1);
        SetLastError(0); HBITMAP h2 = CreateBitmap(1, 0, 1, 32, NULL); DWORD e2 = GetLastError();
        if (h2) DeleteObject(h2);
        BITMAP bm; memset(&bm, 0, sizeof(bm));
        bm.bmWidth = 0; bm.bmHeight = 1; bm.bmPlanes = 0; bm.bmBitsPixel = 0;
        SetLastError(0); HBITMAP h3 = CreateBitmapIndirect(&bm); DWORD e3 = GetLastError();
        if (h3) DeleteObject(h3);
        _ret = (h1 ? 1u : 0u) | (h2 ? 2u : 0u) | (h3 ? 4u : 0u);
        snprintf(_extra, sizeof(_extra), "e1=%lu e2=%lu e3=%lu",
                 (unsigned long)e1, (unsigned long)e2, (unsigned long)e3);
    PROBE_END();

    PROBE_BEGIN("p29.gui.alpha_blend_overlap_af0");
        typedef BOOL (WINAPI *fn_GdiAB)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
        fn_GdiAB pAB = (fn_GdiAB)gpa("gdi32.dll", "GdiAlphaBlend");
        if (!pAB) { _ret = P29_MISSING; }
        else {
            HDC hdc = CreateCompatibleDC(NULL);
            BITMAPINFO bmi; void *bits = NULL;
            memset(&bmi, 0, sizeof(bmi));
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 8; bmi.bmiHeader.biHeight = -8;
            bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
            HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
            HGDIOBJ old = (hdc && hbm) ? SelectObject(hdc, hbm) : NULL;
            BOOL ok_ov = FALSE, ok_no = FALSE;
            DWORD e_ov = 0;
            uint32_t px_after = 0;
            if (bits) {
                uint32_t *px = (uint32_t *)bits;
                for (int y = 0; y < 8; y++)
                    for (int x = 0; x < 8; x++)
                        px[y * 8 + x] = (x < 4) ? 0x00FF0000u : 0x000000FFu;
                BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 /* AlphaFormat == 0 */ };
                SetLastError(0);
                ok_ov = pAB(hdc, 2, 0, 4, 4, hdc, 0, 0, 4, 4, bf);
                e_ov = GetLastError();
                ok_no = pAB(hdc, 4, 0, 4, 4, hdc, 0, 0, 4, 4, bf);
                px_after = px[4]; /* x=4,y=0: dst was B=255, src(x=0) was R=255, SCA=128, AF=0 */
            }
            if (old) SelectObject(hdc, old);
            if (hbm) DeleteObject(hbm);
            if (hdc) DeleteDC(hdc);
            _ret = (ok_ov ? 1u : 0u) | (ok_no ? 2u : 0u);
            snprintf(_extra, sizeof(_extra), "eov=%lu px=0x%08lx", (unsigned long)e_ov, (unsigned long)px_after);
        }
    PROBE_END();

    {
        typedef int (WINAPI *fn_GpStartup)(ULONG_PTR *, const P29_GDIP_STARTUP_INPUT *, void *);
        typedef void (WINAPI *fn_GpShutdown)(ULONG_PTR);
        typedef int (WINAPI *fn_GpCrBmScan0)(int, int, int, int, unsigned char *, void **);
        typedef int (WINAPI *fn_GpGetImgGfx)(void *, void **);
        typedef int (WINAPI *fn_GpDelGfx)(void *);
        typedef int (WINAPI *fn_GpDispImg)(void *);
        typedef int (WINAPI *fn_GpCrPath)(int, void **);
        typedef int (WINAPI *fn_GpAddLine)(void *, float, float, float, float);
        typedef int (WINAPI *fn_GpCrPen1)(DWORD, float, int, void **);
        typedef int (WINAPI *fn_GpSetEndCap)(void *, int);
        typedef int (WINAPI *fn_GpCrMat2)(float, float, float, float, float, float, void **);
        typedef int (WINAPI *fn_GpGetPathB)(void *, P29_GP_RECTF *, void *, void *);
        typedef int (WINAPI *fn_GpDelObj)(void *);
        typedef int (WINAPI *fn_GpLockBits)(void *, const P29_GP_RECT *, UINT, int, P29_GP_BMDATA *);
        typedef int (WINAPI *fn_GpUnlockBits)(void *, P29_GP_BMDATA *);
        typedef int (WINAPI *fn_GpGetPx)(void *, int, int, DWORD *);

        fn_GpStartup    pGStart  = (fn_GpStartup)gpa("gdiplus.dll", "GdiplusStartup");
        fn_GpShutdown   pGShut   = (fn_GpShutdown)gpa("gdiplus.dll", "GdiplusShutdown");
        fn_GpCrBmScan0  pGCrBm   = (fn_GpCrBmScan0)gpa("gdiplus.dll", "GdipCreateBitmapFromScan0");
        fn_GpGetImgGfx  pGGetGfx = (fn_GpGetImgGfx)gpa("gdiplus.dll", "GdipGetImageGraphicsContext");
        fn_GpDelGfx     pGDelGfx = (fn_GpDelGfx)gpa("gdiplus.dll", "GdipDeleteGraphics");
        fn_GpDispImg    pGDisp   = (fn_GpDispImg)gpa("gdiplus.dll", "GdipDisposeImage");
        fn_GpCrPath     pGCrPath = (fn_GpCrPath)gpa("gdiplus.dll", "GdipCreatePath");
        fn_GpAddLine    pGLine   = (fn_GpAddLine)gpa("gdiplus.dll", "GdipAddPathLine");
        fn_GpCrPen1     pGCrPen  = (fn_GpCrPen1)gpa("gdiplus.dll", "GdipCreatePen1");
        fn_GpSetEndCap  pGCap    = (fn_GpSetEndCap)gpa("gdiplus.dll", "GdipSetPenEndCap");
        fn_GpCrMat2     pGCrMat  = (fn_GpCrMat2)gpa("gdiplus.dll", "GdipCreateMatrix2");
        fn_GpGetPathB   pGPBnds  = (fn_GpGetPathB)gpa("gdiplus.dll", "GdipGetPathWorldBounds");
        fn_GpDelObj     pGDelPth = (fn_GpDelObj)gpa("gdiplus.dll", "GdipDeletePath");
        fn_GpDelObj     pGDelPen = (fn_GpDelObj)gpa("gdiplus.dll", "GdipDeletePen");
        fn_GpDelObj     pGDelMat = (fn_GpDelObj)gpa("gdiplus.dll", "GdipDeleteMatrix");
        fn_GpLockBits   pGLock   = (fn_GpLockBits)gpa("gdiplus.dll", "GdipBitmapLockBits");
        fn_GpUnlockBits pGUnlock = (fn_GpUnlockBits)gpa("gdiplus.dll", "GdipBitmapUnlockBits");
        fn_GpGetPx      pGGetPx  = (fn_GpGetPx)gpa("gdiplus.dll", "GdipBitmapGetPixel");

        PROBE_BEGIN("p29.gui.gdip_indexed_graphics_ctx");
            if (!pGStart || !pGShut || !pGCrBm || !pGGetGfx || !pGDisp) { _ret = P29_MISSING; }
            else {
                const int fmts[3] = { 0x00030101, 0x00030402, 0x00030803 }; /* 1bpp, 4bpp, 8bpp indexed */
                int st_v1[3] = {-1,-1,-1}, st_v2[3] = {-1,-1,-1};
                for (int ver = 1; ver <= 2; ver++) {
                    ULONG_PTR tok = 0;
                    P29_GDIP_STARTUP_INPUT si = { (UINT32)ver, NULL, FALSE, FALSE, 0 };
                    if (pGStart(&tok, &si, NULL) == 0) {
                        for (int i = 0; i < 3; i++) {
                            void *bm = NULL, *gfx = NULL;
                            if (pGCrBm(8, 8, 0, fmts[i], NULL, &bm) == 0 && bm) {
                                int s = pGGetGfx(bm, &gfx);
                                if (ver == 1) st_v1[i] = s; else st_v2[i] = s;
                                if (gfx && pGDelGfx) pGDelGfx(gfx);
                                pGDisp(bm);
                            }
                        }
                        pGShut(tok);
                    }
                }
                _ret = (uint32_t)st_v1[2];
                snprintf(_extra, sizeof(_extra), "v1=%d,%d,%d v2=%d,%d,%d",
                         st_v1[0], st_v1[1], st_v1[2], st_v2[0], st_v2[1], st_v2[2]);
            }
        PROBE_END();

        PROBE_BEGIN("p29.gui.gdip_path_bounds_shear_cap");
            if (!pGStart || !pGShut || !pGCrPath || !pGLine || !pGCrPen || !pGCap || !pGCrMat || !pGPBnds) {
                _ret = P29_MISSING;
            } else {
                ULONG_PTR tok = 0;
                P29_GDIP_STARTUP_INPUT si = { 1, NULL, FALSE, FALSE, 0 };
                int st = -1;
                P29_GP_RECTF rc = { 0, 0, 0, 0 };
                if (pGStart(&tok, &si, NULL) == 0) {
                    void *path = NULL, *pen = NULL, *mat = NULL;
                    pGCrPath(0, &path);
                    if (path) pGLine(path, 0.0f, 0.0f, 100.0f, 0.0f);
                    pGCrPen(0xFF000000u, 10.0f, 2 /* UnitPixel */, &pen);
                    if (pen) pGCap(pen, 0x14 /* LineCapArrowAnchor */);
                    pGCrMat(2.0f, 0.5f, 0.5f, 3.0f, 0.0f, 0.0f, &mat);
                    if (path && pen && mat) st = pGPBnds(path, &rc, mat, pen);
                    if (mat && pGDelMat) pGDelMat(mat);
                    if (pen && pGDelPen) pGDelPen(pen);
                    if (path && pGDelPth) pGDelPth(path);
                    pGShut(tok);
                }
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "x=%.1f y=%.1f w=%.1f h=%.1f", rc.X, rc.Y, rc.Width, rc.Height);
            }
        PROBE_END();

        PROBE_BEGIN("p29.gui.gdip_lockbits_writeonly_conv");
            if (!pGStart || !pGShut || !pGCrBm || !pGLock || !pGUnlock || !pGGetPx || !pGDisp) {
                _ret = P29_MISSING;
            } else {
                ULONG_PTR tok = 0;
                P29_GDIP_STARTUP_INPUT si = { 1, NULL, FALSE, FALSE, 0 };
                int st_l = -1, st_u = -1;
                DWORD argb = 0;
                if (pGStart(&tok, &si, NULL) == 0) {
                    void *bm = NULL;
                    if (pGCrBm(4, 4, 0, 0x0026200A /* 32bppARGB */, NULL, &bm) == 0 && bm) {
                        P29_GP_RECT r = { 0, 0, 4, 4 };
                        P29_GP_BMDATA bd;
                        memset(&bd, 0, sizeof(bd));
                        st_l = pGLock(bm, &r, 2 /* ImageLockModeWrite */, 0x00021808 /* 24bppRGB */, &bd);
                        if (st_l == 0 && bd.Scan0) {
                            unsigned char *p = (unsigned char *)bd.Scan0;
                            p[0] = 0x11; p[1] = 0x22; p[2] = 0x33; /* BGR -> 0xFF332211 */
                            st_u = pGUnlock(bm, &bd);
                        }
                        pGGetPx(bm, 0, 0, &argb);
                        pGDisp(bm);
                    }
                    pGShut(tok);
                }
                _ret = (uint32_t)st_l;
                snprintf(_extra, sizeof(_extra), "u=%d argb=0x%08lx", st_u, (unsigned long)argb);
            }
        PROBE_END();
    }

    PROBE_BEGIN("p29.gui.adjust_window_rect_dpi192");
        typedef BOOL (WINAPI *fn_AWRDpi)(LPRECT, DWORD, BOOL, DWORD, UINT);
        fn_AWRDpi pAWR = (fn_AWRDpi)gpa("user32.dll", "AdjustWindowRectExForDpi");
        if (!pAWR) { _ret = P29_MISSING; }
        else {
            RECT r96  = { 0, 0, 100, 100 };
            RECT r192 = { 0, 0, 100, 100 };
            BOOL b96  = pAWR(&r96, WS_OVERLAPPEDWINDOW, FALSE, 0, 96);
            BOOL b192 = pAWR(&r192, WS_OVERLAPPEDWINDOW, FALSE, 0, 192);
            _ret = (b96 ? 1u : 0u) | (b192 ? 2u : 0u);
            snprintf(_extra, sizeof(_extra), "d96=%ld,%ld,%ld,%ld d192=%ld,%ld,%ld,%ld",
                     (long)r96.left, (long)r96.top, (long)(r96.right - 100), (long)(r96.bottom - 100),
                     (long)r192.left, (long)r192.top, (long)(r192.right - 100), (long)(r192.bottom - 100));
        }
    PROBE_END();

    PROBE_BEGIN("p29.gui.key_state_sync_async_split");
        BYTE orig_ks[256], mod_ks[256], chk_ks[256];
        memset(orig_ks, 0, sizeof(orig_ks));
        memset(chk_ks, 0, sizeof(chk_ks));
        BOOL g0 = GetKeyboardState(orig_ks);
        memcpy(mod_ks, orig_ks, sizeof(mod_ks));
        mod_ks['A'] = 0x81;
        BOOL s1 = SetKeyboardState(mod_ks);
        SHORT main_gks = GetKeyState('A');
        BOOL g1 = GetKeyboardState(chk_ks);
        P29_KBD_ARG ka;
        memset(&ka, 0, sizeof(ka));
        ka.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ht = ka.done_ev ? CreateThread(NULL, 0, p29_kbd_worker, &ka, 0, NULL) : NULL;
        if (ht) {
            WaitForSingleObject(ka.done_ev, 5000);
            WaitForSingleObject(ht, 5000);
            CloseHandle(ht);
        }
        if (ka.done_ev) CloseHandle(ka.done_ev);
        if (g0) SetKeyboardState(orig_ks);
        _ret = (s1 && g1) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "m_gks=0x%x m_kb=0x%x w_gks=0x%x w_kb=0x%x",
                 (unsigned)(uint16_t)main_gks, (unsigned)chk_ks['A'],
                 (unsigned)(uint16_t)ka.ks_a, (unsigned)ka.kb_a);
    PROBE_END();

    PROBE_BEGIN("p29.gui.set_proc_dpi_ctx_vals");
        DWORD r1 = P29_MISSING, r2 = P29_MISSING;
        int ok1 = p29_run_self_exitcode(L"--p29-dpi 80000012", &r1);
        int ok2 = p29_run_self_exitcode(L"--p29-dpi 0001ff11", &r2);
        if (!ok1 || !ok2 || r1 == P29_MISSING || r2 == P29_MISSING) { _ret = P29_MISSING; }
        else {
            int v1 = (r1 & 0x80000000u) ? 1 : 0, b1 = (r1 & 0x40000000u) ? 1 : 0;
            int v2 = (r2 & 0x80000000u) ? 1 : 0, b2 = (r2 & 0x40000000u) ? 1 : 0;
            DWORD e1 = r1 & 0x3FFFFFFFu, e2 = r2 & 0x3FFFFFFFu;
            _ret = (uint32_t)(b1 | (b2 << 1));
            snprintf(_extra, sizeof(_extra), "v1=%d e1=%lu v2=%d e2=%lu",
                     v1, (unsigned long)e1, v2, (unsigned long)e2);
        }
    PROBE_END();

    PROBE_BEGIN("p29.gui.get_monitor_info_bad_both");
        SetLastError(0);
        BOOL b1 = GetMonitorInfoW((HMONITOR)(uintptr_t)0x1234u, NULL);
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL b2 = GetMonitorInfoW((HMONITOR)(uintptr_t)0x1234u, (LPMONITORINFO)(uintptr_t)0x10u);
        DWORD e2 = GetLastError();
        _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u);
        snprintf(_extra, sizeof(_extra), "enul=%lu ebad=%lu", (unsigned long)e1, (unsigned long)e2);
    PROBE_END();

    PROBE_BEGIN("p29.gui.get_ptr_dev_props_bad_both");
        typedef BOOL (WINAPI *fn_GPDP)(HANDLE, UINT32 *, void *);
        fn_GPDP pGPDP = (fn_GPDP)gpa("user32.dll", "GetPointerDeviceProperties");
        if (!pGPDP) { _ret = P29_MISSING; }
        else {
            SetLastError(0);
            BOOL b1 = pGPDP((HANDLE)(uintptr_t)0x1234u, NULL, NULL);
            DWORD e1 = GetLastError();
            SetLastError(0);
            BOOL b2 = pGPDP((HANDLE)(uintptr_t)0x1234u, (UINT32 *)(uintptr_t)0x10u, NULL);
            DWORD e2 = GetLastError();
            _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u);
            snprintf(_extra, sizeof(_extra), "enul=%lu ebad=%lu", (unsigned long)e1, (unsigned long)e2);
        }
    PROBE_END();

    p29_probe_hwnd_queries(GetDesktopWindow(), "p29.gui.desktop_hwnd_queries");

    {
        char ev_r_name[64], ev_s_name[64], shm_name[64];
        DWORD pid = GetCurrentProcessId();
        snprintf(ev_r_name, sizeof(ev_r_name), "Local\\tt_p29_hr_%lu", (unsigned long)pid);
        snprintf(ev_s_name, sizeof(ev_s_name), "Local\\tt_p29_hs_%lu", (unsigned long)pid);
        snprintf(shm_name, sizeof(shm_name), "Local\\tt_p29_hm_%lu", (unsigned long)pid);
        HANDLE ev_r = CreateEventA(NULL, TRUE, FALSE, ev_r_name);
        HANDLE ev_s = CreateEventA(NULL, TRUE, FALSE, ev_s_name);
        HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, shm_name);
        uint64_t *slot = hmap ? (uint64_t *)MapViewOfFile(hmap, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(uint64_t)) : NULL;
        if (slot) *slot = 0;

        WCHAR self_path[MAX_PATH];
        DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL spawned = FALSE;
        if (spl > 0 && spl < MAX_PATH && ev_r && ev_s && slot) {
            WCHAR cmd[MAX_PATH + 256];
            STARTUPINFOW si;
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            swprintf(cmd, P29_N(cmd), L"\"%ls\" --p29-hwnd %hs %hs %hs",
                     self_path, ev_r_name, ev_s_name, shm_name);
            spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        }
        HWND foreign_hw = NULL;
        if (spawned) {
            if (WaitForSingleObject(ev_r, 5000) == WAIT_OBJECT_0)
                foreign_hw = (HWND)(uintptr_t)(*slot);
        }
        p29_probe_hwnd_queries(foreign_hw, "p29.gui.foreign_hwnd_queries");
        if (ev_s) SetEvent(ev_s);
        if (spawned) {
            if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0)
                TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (slot) UnmapViewOfFile(slot);
        if (hmap) CloseHandle(hmap);
        if (ev_r) CloseHandle(ev_r);
        if (ev_s) CloseHandle(ev_s);
    }

    {
        typedef BOOL (WINAPI *fn_InitCCEx)(const P29_INITCCEX *);
        typedef void *(WINAPI *fn_ILCreate)(int, int, UINT, int, int);
        typedef BOOL (WINAPI *fn_ILDestroy)(void *);
        typedef BOOL (WINAPI *fn_ILGetInfo)(void *, int, P29_IMAGEINFO *);
        typedef int  (WINAPI *fn_ILAdd)(void *, HBITMAP, HBITMAP);
        fn_InitCCEx pICC = (fn_InitCCEx)gpa("comctl32.dll", "InitCommonControlsEx");
        fn_ILCreate pILC = (fn_ILCreate)gpa("comctl32.dll", "ImageList_Create");
        fn_ILDestroy pILD = (fn_ILDestroy)gpa("comctl32.dll", "ImageList_Destroy");
        fn_ILGetInfo pILInfo = (fn_ILGetInfo)gpa("comctl32.dll", "ImageList_GetImageInfo");
        fn_ILAdd pILAdd = (fn_ILAdd)gpa("comctl32.dll", "ImageList_Add");

        if (pICC) {
            P29_INITCCEX icc = { sizeof(icc), 0x0000FFFFu };
            pICC(&icc);
        }

        PROBE_BEGIN("p29.gui.hdm_setorderarray_invalid");
            HWND hw = CreateWindowExW(0, L"SysHeader32", L"", WS_POPUP, 0, 0, 200, 30, NULL, NULL, GetModuleHandleW(NULL), NULL);
            if (!hw) { _ret = P29_MISSING; }
            else {
                for (int i = 0; i < 3; i++) {
                    P29_HDITEMW hdi;
                    WCHAR txt[8] = L"col";
                    memset(&hdi, 0, sizeof(hdi));
                    hdi.mask = 0x03u; /* HDI_WIDTH | HDI_TEXT */
                    hdi.cxy = 50;
                    hdi.pszText = txt;
                    SendMessageW(hw, 0x120Au /* HDM_INSERTITEMW */, (WPARAM)i, (LPARAM)&hdi);
                }
                int a_ok[3]  = { 2, 0, 1 };
                int a_oob[3] = { 0, 1, 5 };
                int a_neg[3] = { 0, -1, 2 };
                int a_dup[3] = { 0, 0, 1 };
                int got[3]   = { -9, -9, -9 };
                LRESULT r_ok  = SendMessageW(hw, 0x1212u /* HDM_SETORDERARRAY */, 3, (LPARAM)a_ok);
                LRESULT r_oob = SendMessageW(hw, 0x1212u, 3, (LPARAM)a_oob);
                LRESULT r_neg = SendMessageW(hw, 0x1212u, 3, (LPARAM)a_neg);
                LRESULT r_dup = SendMessageW(hw, 0x1212u, 3, (LPARAM)a_dup);
                SendMessageW(hw, 0x1211u /* HDM_GETORDERARRAY */, 3, (LPARAM)got);
                DestroyWindow(hw);
                _ret = (r_ok ? 1u : 0u) | (r_oob ? 2u : 0u) | (r_neg ? 4u : 0u) | (r_dup ? 8u : 0u);
                snprintf(_extra, sizeof(_extra), "ord=%d,%d,%d", got[0], got[1], got[2]);
            }
        PROBE_END();

        PROBE_BEGIN("p29.gui.imagelist_create_edges");
            if (!pILC || !pILD) { _ret = P29_MISSING; }
            else {
                void *il_neg = pILC(16, 16, 0 /* ILC_COLOR */, 1, -5);
                int bpp0 = -1;
                if (il_neg && pILAdd && pILInfo) {
                    HBITMAP hb = CreateBitmap(16, 16, 1, 32, NULL);
                    if (hb) {
                        pILAdd(il_neg, hb, NULL);
                        P29_IMAGEINFO ii;
                        memset(&ii, 0, sizeof(ii));
                        if (pILInfo(il_neg, 0, &ii) && ii.hbmImage) {
                            BITMAP bm; memset(&bm, 0, sizeof(bm));
                            if (GetObjectW(ii.hbmImage, sizeof(bm), &bm)) bpp0 = bm.bmBitsPixel;
                        }
                        DeleteObject(hb);
                    }
                }
                if (il_neg) pILD(il_neg);
                void *il_m1 = pILC(16, 16, 4 /* ILC_COLOR4 */, 1, -1);
                if (il_m1) pILD(il_m1);
                void *il_big = pILC(16, 16, 4, 1, -32768);
                if (il_big) pILD(il_big);
                _ret = (il_neg ? 1u : 0u) | (il_m1 ? 2u : 0u) | (il_big ? 4u : 0u);
                snprintf(_extra, sizeof(_extra), "bpp0=%d", bpp0);
            }
        PROBE_END();

        PROBE_BEGIN("p29.gui.dtp_wm_settext");
            HWND hw = CreateWindowExW(0, L"SysDateTimePick32", L"", WS_POPUP, 0, 0, 120, 24, NULL, NULL, GetModuleHandleW(NULL), NULL);
            if (!hw) { _ret = P29_MISSING; }
            else {
                LRESULT r = SendMessageW(hw, WM_SETTEXT, 0, (LPARAM)L"2026-01-01");
                DestroyWindow(hw);
                _ret = (uint32_t)r;
            }
        PROBE_END();
    }

    /* Shell32 & Shlwapi */
    PROBE_BEGIN("p29.shell.shgetfileinfo_empty");
        typedef DWORD_PTR (WINAPI *fn_SHGFIW)(LPCWSTR, DWORD, P29_SHFILEINFOW *, UINT, UINT);
        fn_SHGFIW pSHGFI = (fn_SHGFIW)gpa("shell32.dll", "SHGetFileInfoW");
        if (!pSHGFI) { _ret = P29_MISSING; }
        else {
            P29_SHFILEINFOW s0, s1, s2;
            memset(&s0, 0, sizeof(s0)); memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2));
            DWORD_PTR r0 = pSHGFI(L"", 0, &s0, sizeof(s0), 0);
            DWORD_PTR r1 = pSHGFI(L"", 0, &s1, sizeof(s1), 0x200u /* SHGFI_DISPLAYNAME */);
            DWORD_PTR r2 = pSHGFI(L"", 0, &s2, sizeof(s2), 0x400u /* SHGFI_TYPENAME */);
            _ret = (r0 ? 1u : 0u) | (r1 ? 2u : 0u) | (r2 ? 4u : 0u);
            snprintf(_extra, sizeof(_extra), "r0=%llu dn=%d tn=%d",
                     (unsigned long long)r0, s1.szDisplayName[0] != 0 ? 1 : 0, s2.szTypeName[0] != 0 ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p29.shell.shgetfolderpath_dont_verify");
        typedef HRESULT (WINAPI *fn_SHGFPW)(HWND, int, HANDLE, DWORD, LPWSTR);
        fn_SHGFPW pGFP = (fn_SHGFPW)gpa("shell32.dll", "SHGetFolderPathW");
        if (!pGFP) { _ret = P29_MISSING; }
        else {
            WCHAR b1[MAX_PATH], b2[MAX_PATH];
            b1[0] = 0; b2[0] = 0;
            HRESULT hr1 = pGFP(NULL, 0x001A | 0x4000 /* CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY */, NULL, 0, b1);
            HRESULT hr2 = pGFP(NULL, 0x0005 | 0x4000 /* CSIDL_PERSONAL | CSIDL_FLAG_DONT_VERIFY */, NULL, 0, b2);
            _ret = (uint32_t)hr1;
            snprintf(_extra, sizeof(_extra), "l1=%d hr2=0x%lx l2=%d",
                     b1[0] != 0 ? 1 : 0, (unsigned long)(uint32_t)hr2, b2[0] != 0 ? 1 : 0);
        }
    PROBE_END();

    {
        typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
        typedef void    (WINAPI *fn_CoUninit)(void);
        typedef HRESULT (WINAPI *fn_SHGetDesktop)(void **);
        typedef HRESULT (WINAPI *fn_SHCreateItem)(LPCWSTR, void *, const GUID *, void **);
        fn_CoInitEx pCI = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_CoUninit pCU = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
        fn_SHGetDesktop pDesk = (fn_SHGetDesktop)gpa("shell32.dll", "SHGetDesktopFolder");
        fn_SHCreateItem pCrItem = (fn_SHCreateItem)gpa("shell32.dll", "SHCreateItemFromParsingName");
        HRESULT hr_ci = pCI ? pCI(NULL, 2u /* COINIT_APARTMENTTHREADED */) : E_FAIL;

        PROBE_BEGIN("p29.shell.isf2_get_default_column");
            if (!pDesk) { _ret = P29_MISSING; }
            else {
                void *psf = NULL, *psf2 = NULL;
                HRESULT hr = pDesk(&psf);
                if (SUCCEEDED(hr) && psf) {
                    hr = p29_qi(psf, &p29_iid_isf2, &psf2);
                    if (SUCCEEDED(hr) && psf2) {
                        ULONG sort = 0xDEADu, disp = 0xDEADu;
                        hr = P29_M(psf2, 15, HRESULT, (void *, DWORD, ULONG *, ULONG *))(psf2, 0, &sort, &disp);
                        snprintf(_extra, sizeof(_extra), "s=0x%lx d=0x%lx", (unsigned long)sort, (unsigned long)disp);
                        p29_rel(&psf2);
                    }
                    p29_rel(&psf);
                }
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        PROBE_BEGIN("p29.shell.isi_bind_unknown_bhid");
            if (!pCrItem) { _ret = P29_MISSING; }
            else {
                void *psi = NULL, *out = NULL;
                HRESULT hr = pCrItem(L"C:\\", NULL, &p29_iid_isi, &psi);
                if (SUCCEEDED(hr) && psi) {
                    hr = P29_M(psi, 3, HRESULT, (void *, void *, const GUID *, const GUID *, void **))(
                            psi, NULL, &p29_bhid_bad, &p29_iid_unk, &out);
                    p29_rel(&out);
                    p29_rel(&psi);
                }
                _ret = (uint32_t)hr;
            }
        PROBE_END();

        if (SUCCEEDED(hr_ci) && pCU) pCU();
    }

    PROBE_BEGIN("p29.shell.sh_release_thread_ref_none");
        typedef HRESULT (WINAPI *fn_SHRelTR)(void);
        fn_SHRelTR pRel = (fn_SHRelTR)gpa("shlwapi.dll", "SHReleaseThreadRef");
        _ret = pRel ? (uint32_t)pRel() : P29_MISSING;
    PROBE_END();

    PROBE_BEGIN("p29.shell.sh_create_shell_palette_bad_hdc");
        typedef HPALETTE (WINAPI *fn_SHCrPal)(HDC);
        fn_SHCrPal pPal = (fn_SHCrPal)gpa("shlwapi.dll", "SHCreateShellPalette");
        if (!pPal) { _ret = P29_MISSING; }
        else {
            HPALETTE hp = pPal((HDC)(uintptr_t)0x1234u);
            DWORD gle = GetLastError();
            if (hp) DeleteObject(hp);
            SetLastError(gle);
            _ret = hp ? 1u : 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p29.shell.sh_register_validate_template");
        typedef HRESULT (WINAPI *fn_SHRVT)(LPCWSTR, DWORD);
        fn_SHRVT pRVT = (fn_SHRVT)gpa("shlwapi.dll", "SHRegisterValidateTemplate");
        _ret = pRVT ? (uint32_t)pRVT(L"C:\\nonexistent_p29.html", 0) : P29_MISSING;
    PROBE_END();

    PROBE_BEGIN("p29.shell.shlwapi_str_assoc");
        typedef LPWSTR (WINAPI *fn_StrDupW)(LPCWSTR);
        typedef BOOL   (WINAPI *fn_AssocDng)(LPCWSTR);
        typedef PCWSTR (WINAPI *fn_StrStrNW)(PCWSTR, PCWSTR, UINT);
        fn_StrDupW pDup = (fn_StrDupW)gpa("shlwapi.dll", "StrDupW");
        fn_AssocDng pDng = (fn_AssocDng)gpa("shlwapi.dll", "AssocIsDangerous");
        fn_StrStrNW pSSN = (fn_StrStrNW)gpa("shlwapi.dll", "StrStrNW");
        if (!pDup || !pDng || !pSSN) { _ret = P29_MISSING; }
        else {
            LPWSTR d = pDup(NULL);
            if (d) LocalFree(d);
            BOOL dng = pDng(L"");
            static const WCHAR s_hex[] = L"DeAdBeEf";
            static const WCHAR s_abc[] = L"abcd";
            PCWSTR m5 = pSSN(s_hex, L"BeEf", 5);
            PCWSTR m8 = pSSN(s_hex, L"BeEf", 8);
            PCWSTR m1 = pSSN(s_abc, L"abcd", 1);
            _ret = (d == NULL ? 1u : 0u) | (dng ? 2u : 0u);
            snprintf(_extra, sizeof(_extra), "m5=%d m8=%d m1=%d",
                     m5 ? (int)(m5 - s_hex) : -1, m8 ? (int)(m8 - s_hex) : -1, m1 ? (int)(m1 - s_abc) : -1);
        }
    PROBE_END();

    {
        typedef FARPROC (WINAPI *fn_DLFH)(LPCSTR, LPCSTR);
        fn_DLFH pDLFH = (fn_DLFH)gpa("shlwapi.dll", "DelayLoadFailureHook");
        if (!pDLFH) pDLFH = (fn_DLFH)gpa("kernel32.dll", "DelayLoadFailureHook");
#ifndef _MSC_VER
        PVOID vh = AddVectoredExceptionHandler(1, p29_extra_exc_veh);
#endif
        PROBE_BEGIN("p29.shell.delay_load_failure_hook_badptr");
            if (!pDLFH) { _ret = P29_MISSING; }
            else {
                FARPROC r = pDLFH((LPCSTR)(uintptr_t)0x10u, "foo");
                _ret = r ? 1u : 0u;
            }
        PROBE_END();
#ifndef _MSC_VER
        if (vh) RemoveVectoredExceptionHandler(vh);
#endif
    }
}

/* ================================================================== 4. COM / OLEAUT / WIC / CRT / NET (21 probes) */

static HRESULT WINAPI p29_disp_target(void) { return (HRESULT)0x12345678u; }

typedef struct _P29_VARIANT {
    USHORT vt;
    USHORT r1, r2, r3;
    union {
        int64_t  llVal;
        int32_t  scode;
        void    *byref;
        struct { void *p1; void *p2; } pad;
    } u;
} P29_VARIANT;

typedef struct _P29_STGMEDIUM {
    DWORD  tymed;
    void  *hGlobal;
    void  *pUnkForRelease;
} P29_STGMEDIUM;

typedef struct _P29_NUMPARSE {
    INT   cDig;
    ULONG dwInFlags;
    ULONG dwOutFlags;
    INT   cchUsed;
    INT   nBaseShift;
    INT   nPwr10;
} P29_NUMPARSE;

typedef struct _P29_DUMMY_UNK {
    void **lpVtbl;
    LONG   refs;
    LONG   releases;
} P29_DUMMY_UNK;

static HRESULT WINAPI p29_dunk_qi(P29_DUMMY_UNK *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(iid, &p29_iid_unk, sizeof(GUID)) == 0) {
        self->refs++;
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p29_dunk_addref(P29_DUMMY_UNK *self) { return (ULONG)++self->refs; }
static ULONG WINAPI p29_dunk_release(P29_DUMMY_UNK *self) { self->releases++; return (ULONG)--self->refs; }
static void *p29_dunk_vtbl[3] = { (void *)p29_dunk_qi, (void *)p29_dunk_addref, (void *)p29_dunk_release };

typedef struct _P29_UNINIT_COM_RES {
    HRESULT hr_ccie;
    HRESULT hr_grot;
} P29_UNINIT_COM_RES;

#ifndef _MSC_VER
static volatile DWORD g_p29_wtid = 0;
static volatile int   g_p29_warmed = 0;
static jmp_buf        g_p29_wjmp;
static volatile DWORD g_p29_wcode = 0;

static LONG CALLBACK p29_worker_veh(EXCEPTION_POINTERS *ep)
{
    if (g_p29_warmed && GetCurrentThreadId() == g_p29_wtid) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION || c == EXCEPTION_IN_PAGE_ERROR ||
            c == EXCEPTION_DATATYPE_MISALIGNMENT || c == EXCEPTION_ILLEGAL_INSTRUCTION) {
            g_p29_warmed = 0;
            g_p29_wcode = c;
            longjmp(g_p29_wjmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static DWORD WINAPI p29_uninit_com_thread(void *arg)
{
    P29_UNINIT_COM_RES *r = (P29_UNINIT_COM_RES *)arg;
    typedef HRESULT (WINAPI *fn_CCIE)(const GUID *, void *, DWORD, void *, DWORD, void *);
    typedef HRESULT (WINAPI *fn_GROT)(DWORD, void **);
    fn_CCIE pCCIE = (fn_CCIE)gpa("ole32.dll", "CoCreateInstanceEx");
    fn_GROT pGROT = (fn_GROT)gpa("ole32.dll", "GetRunningObjectTable");
#ifdef _MSC_VER
    __try {
        r->hr_ccie = pCCIE ? pCCIE(&p29_bhid_bad, NULL, 1u /* CLSCTX_INPROC_SERVER */, NULL, 1, NULL) : (HRESULT)P29_MISSING;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r->hr_ccie = (HRESULT)GetExceptionCode();
    }
    __try {
        r->hr_grot = pGROT ? pGROT(0, NULL) : (HRESULT)P29_MISSING;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r->hr_grot = (HRESULT)GetExceptionCode();
    }
#else
    g_p29_wtid = GetCurrentThreadId();
    PVOID wvh = AddVectoredExceptionHandler(1, p29_worker_veh);
    if (setjmp(g_p29_wjmp) == 0) {
        g_p29_warmed = 1;
        r->hr_ccie = pCCIE ? pCCIE(&p29_bhid_bad, NULL, 1u /* CLSCTX_INPROC_SERVER */, NULL, 1, NULL) : (HRESULT)P29_MISSING;
        g_p29_warmed = 0;
    } else {
        r->hr_ccie = (HRESULT)g_p29_wcode;
    }
    if (setjmp(g_p29_wjmp) == 0) {
        g_p29_warmed = 1;
        r->hr_grot = pGROT ? pGROT(0, NULL) : (HRESULT)P29_MISSING;
        g_p29_warmed = 0;
    } else {
        r->hr_grot = (HRESULT)g_p29_wcode;
    }
    if (wvh) RemoveVectoredExceptionHandler(wvh);
    g_p29_wtid = 0;
#endif
    return 0;
}

/* Valid 1x1 PNG (with tEXt chunk) and 1x1 GIF89a (with GCE) */
static const unsigned char p29_png_1x1[92] = {
    0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
    0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x08,0x02,0x00,0x00,0x00,0x90,0x77,0x53,
    0xDE,0x00,0x00,0x00,0x0B,0x74,0x45,0x58,0x74,0x43,0x6F,0x6D,0x6D,0x65,0x6E,0x74,
    0x00,0x70,0x32,0x39,0x62,0x0E,0x77,0xE7,0x00,0x00,0x00,0x0C,0x49,0x44,0x41,0x54,
    0x78,0x9C,0x63,0xF8,0xCF,0xC0,0x00,0x00,0x03,0x01,0x01,0x00,0xC9,0xFE,0x92,0xEF,
    0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82
};
static const unsigned char p29_gif_1x1[43] = {
    0x47,0x49,0x46,0x38,0x39,0x61,0x01,0x00,0x01,0x00,0x80,0x00,0x00,0xFF,0x00,0x00,
    0x00,0x00,0x00,0x21,0xF9,0x04,0x00,0x00,0x00,0x00,0x00,0x2C,0x00,0x00,0x00,0x00,
    0x01,0x00,0x01,0x00,0x00,0x02,0x02,0x44,0x01,0x00,0x3B
};

static const GUID p29_libid_stdole    = {0x00020430u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p29_iid_iclassfact  = {0x00000001u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p29_clsid_wic_fac   = {0xCACAF262u,0x9370u,0x4615u,{0xA1,0x3B,0x9F,0x55,0x39,0xDA,0x4C,0x0A}};
static const GUID p29_iid_wic_fac     = {0xEC5EC8A9u,0xC395u,0x4314u,{0x9C,0x77,0x54,0xD7,0xA9,0x35,0xFF,0x70}};
static const GUID p29_iid_wic_mbr     = {0xFEAA2A8Du,0xB3F3u,0x43E4u,{0xB2,0x5C,0xD1,0xDE,0x99,0x0A,0x1A,0xE1}};
static const GUID p29_clsid_wic_dds   = {0x9053699Fu,0xA341u,0x429Du,{0x9E,0x90,0xEE,0x43,0x7C,0xF8,0x0C,0x73}};
static const GUID p29_iid_wic_dec     = {0x9EDDE9E7u,0x8DEEu,0x47EAu,{0x99,0xDF,0xE6,0xFA,0xF2,0xED,0x44,0xBF}};

typedef struct _P29_UCRT_FILE {
    char *_ptr;
    char *_base;
    int   _cnt;
    int   _flag;
    int   _file;
    int   _charbuf;
    int   _bufsiz;
    char *_tmpfname;
    CRITICAL_SECTION _lock;
} P29_UCRT_FILE;

static void __cdecl p29_noop_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned int d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
}

static void probe_pass29_com_wic_crt_net(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_VarClear)(P29_VARIANT *);
    typedef void    (WINAPI *fn_SysFree)(WCHAR *);
    fn_CoInitEx pCI   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit pCU   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_VarClear pVClr = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");
    fn_SysFree  pSFr  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");

    PROBE_BEGIN("p29.com.dispcallfunc_vt_hresult");
        typedef HRESULT (WINAPI *fn_DCF)(void *, ULONG_PTR, DWORD, USHORT, UINT, USHORT *, P29_VARIANT **, P29_VARIANT *);
        fn_DCF pDCF = (fn_DCF)gpa("oleaut32.dll", "DispCallFunc");
        if (!pDCF) { _ret = P29_MISSING; }
        else {
            P29_VARIANT r1, r2;
            memset(&r1, 0, sizeof(r1)); memset(&r2, 0, sizeof(r2));
            HRESULT hr_hr  = pDCF(NULL, (ULONG_PTR)p29_disp_target, 4 /* CC_STDCALL */, 25 /* VT_HRESULT */, 0, NULL, NULL, &r1);
            HRESULT hr_err = pDCF(NULL, (ULONG_PTR)p29_disp_target, 4 /* CC_STDCALL */, 10 /* VT_ERROR */,   0, NULL, NULL, &r2);
            _ret = (uint32_t)hr_hr;
            snprintf(_extra, sizeof(_extra), "err_hr=0x%lx r2_vt=%u r2_v=0x%lx",
                     (unsigned long)(uint32_t)hr_err, (unsigned)r2.vt, (unsigned long)(uint32_t)r2.u.scode);
        }
    PROBE_END();

    PROBE_BEGIN("p29.com.variant_clear_preserves_union");
        if (!pVClr) { _ret = P29_MISSING; }
        else {
            P29_VARIANT v;
            memset(&v, 0, sizeof(v));
            v.vt = 3 /* VT_I4 */;
            v.u.llVal = 0x1122334455667788LL;
            HRESULT hr = pVClr(&v);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "vt=%u keep=%d",
                     (unsigned)v.vt, (v.u.llVal == 0x1122334455667788LL) ? 1 : 0);
        }
    PROBE_END();

    PROBE_BEGIN("p29.com.var_parse_num_dot_zeros");
        typedef HRESULT (WINAPI *fn_VPNFS)(LPCWSTR, LCID, ULONG, P29_NUMPARSE *, BYTE *);
        fn_VPNFS pVPN = (fn_VPNFS)gpa("oleaut32.dll", "VarParseNumFromStr");
        if (!pVPN) { _ret = P29_MISSING; }
        else {
            P29_NUMPARSE np;
            BYTE dig[32];
            memset(&np, 0, sizeof(np));
            memset(dig, 0xEE, sizeof(dig));
            np.cDig = 32;
            np.dwInFlags = 0x1FFFu; /* NUMPRS_STD */
            HRESULT hr = pVPN(L".000", 0x0409u, 0, &np, dig);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "cdig=%d out=0x%lx cch=%d pwr=%d d0=%u",
                     np.cDig, (unsigned long)np.dwOutFlags, np.cchUsed, np.nPwr10, (unsigned)dig[0]);
        }
    PROBE_END();

    PROBE_BEGIN("p29.com.query_path_reg_typelib_minor");
        typedef HRESULT (WINAPI *fn_QPRTL)(const GUID *, USHORT, USHORT, LCID, WCHAR **);
        fn_QPRTL pQPR = (fn_QPRTL)gpa("oleaut32.dll", "QueryPathOfRegTypeLib");
        if (!pQPR) { _ret = P29_MISSING; }
        else {
            WCHAR *b0 = NULL, *b1 = NULL, *bf = NULL;
            HRESULT h0 = pQPR(&p29_libid_stdole, 2, 0, 0, &b0);
            HRESULT h1 = pQPR(&p29_libid_stdole, 2, 1, 0, &b1);
            HRESULT hf = pQPR(&p29_libid_stdole, 2, 0xFFFFu, 0, &bf);
            if (b0 && pSFr) pSFr(b0);
            if (b1 && pSFr) pSFr(b1);
            if (bf && pSFr) pSFr(bf);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "m0=0x%lx m1=0x%lx mff=0x%lx",
                     (unsigned long)(uint32_t)h0, (unsigned long)(uint32_t)h1, (unsigned long)(uint32_t)hf);
        }
    PROBE_END();

    PROBE_BEGIN("p29.com.uninit_before_outptr");
        P29_UNINIT_COM_RES res = { (HRESULT)P29_MISSING, (HRESULT)P29_MISSING };
#ifndef _MSC_VER
        g_veh_armed = 0;
#endif
        HANDLE ht = CreateThread(NULL, 0, p29_uninit_com_thread, &res, 0, NULL);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
#ifndef _MSC_VER
        g_veh_armed = 1;
#endif
        _ret = (uint32_t)res.hr_ccie;
        snprintf(_extra, sizeof(_extra), "grot=0x%lx", (unsigned long)(uint32_t)res.hr_grot);
    PROBE_END();

    {
        HRESULT hr_ci = pCI ? pCI(NULL, 2u /* COINIT_APARTMENTTHREADED */) : E_FAIL;

        PROBE_BEGIN("p29.com.coreg_class_obj_order");
            typedef HRESULT (WINAPI *fn_CoRegCO)(const GUID *, void *, DWORD, DWORD, DWORD *);
            fn_CoRegCO pReg = (fn_CoRegCO)gpa("ole32.dll", "CoRegisterClassObject");
            if (!pReg) { _ret = P29_MISSING; }
            else {
                DWORD cookie = 0;
                HRESULT h_ctx = pReg(&p29_bhid_bad, NULL, 0, 0 /* REGCLS_SINGLEUSE */, &cookie);
                HRESULT h_flg = pReg(&p29_bhid_bad, NULL, 1u /* CLSCTX_INPROC_SERVER */, 0x9999u, &cookie);
                _ret = (uint32_t)h_ctx;
                snprintf(_extra, sizeof(_extra), "flg=0x%lx", (unsigned long)(uint32_t)h_flg);
            }
        PROBE_END();

        PROBE_BEGIN("p29.com.create_bind_ctx_reserved");
            typedef HRESULT (WINAPI *fn_CBC)(DWORD, void **);
            fn_CBC pCBC = (fn_CBC)gpa("ole32.dll", "CreateBindCtx");
            _ret = pCBC ? (uint32_t)pCBC(1, NULL) : P29_MISSING;
        PROBE_END();

        PROBE_BEGIN("p29.com.cogetclassobj_appcontainer");
            typedef HRESULT (WINAPI *fn_CGCO)(const GUID *, DWORD, void *, const GUID *, void **);
            fn_CGCO pCGCO = (fn_CGCO)gpa("ole32.dll", "CoGetClassObject");
            if (!pCGCO) { _ret = P29_MISSING; }
            else {
                void *out = NULL;
                _ret = (uint32_t)pCGCO(&p29_bhid_bad, 0x400000u /* CLSCTX_APPCONTAINER */, NULL, &p29_iid_iclassfact, &out);
                p29_rel(&out);
            }
        PROBE_END();

        PROBE_BEGIN("p29.com.ibindctx_enum_obj_param");
            typedef HRESULT (WINAPI *fn_CBC)(DWORD, void **);
            fn_CBC pCBC = (fn_CBC)gpa("ole32.dll", "CreateBindCtx");
            if (!pCBC) { _ret = P29_MISSING; }
            else {
                void *pbc = NULL, *penum = (void *)(uintptr_t)0xDEADu;
                HRESULT hr = pCBC(0, &pbc);
                if (SUCCEEDED(hr) && pbc) {
                    hr = P29_M(pbc, 11, HRESULT, (void *, void **))(pbc, &penum);
                    if (SUCCEEDED(hr) && penum) p29_rel(&penum);
                    p29_rel(&pbc);
                }
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "nul=%d dead=%d",
                         penum == NULL ? 1 : 0, penum == (void *)(uintptr_t)0xDEADu ? 1 : 0);
            }
        PROBE_END();

        {
            typedef ULONG          (WINAPI *fn_StgSz)(ULONG *, ULONG, P29_STGMEDIUM *);
            typedef unsigned char *(WINAPI *fn_StgM)(ULONG *, unsigned char *, P29_STGMEDIUM *);
            typedef unsigned char *(WINAPI *fn_StgU)(ULONG *, unsigned char *, P29_STGMEDIUM *);
            typedef void           (WINAPI *fn_StgF)(ULONG *, P29_STGMEDIUM *);
            fn_StgSz pSz = (fn_StgSz)gpa("ole32.dll", "STGMEDIUM_UserSize");
            fn_StgM  pM  = (fn_StgM)gpa("ole32.dll", "STGMEDIUM_UserMarshal");
            fn_StgU  pU  = (fn_StgU)gpa("ole32.dll", "STGMEDIUM_UserUnmarshal");
            fn_StgF  pF  = (fn_StgF)gpa("ole32.dll", "STGMEDIUM_UserFree");
#ifndef _MSC_VER
            PVOID vh = AddVectoredExceptionHandler(1, p29_extra_exc_veh);
#endif
            PROBE_BEGIN("p29.com.stgmedium_unmarshal_punk");
                if (!pSz || !pM || !pU || !pF) { _ret = P29_MISSING; }
                else {
                    ULONG flags_cb[16];
                    memset(flags_cb, 0, sizeof(flags_cb));
                    flags_cb[0] = 0x00100002u; /* MAKELONG(MSHCTX_DIFFERENTMACHINE, NDR_LOCAL_DATA_REPRESENTATION) */
                    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
                    if (hg) {
                        void *gp = GlobalLock(hg);
                        if (gp) { memcpy(gp, "p29data", 8); GlobalUnlock(hg); }
                    }
                    P29_STGMEDIUM src, dst;
                    memset(&src, 0, sizeof(src));
                    memset(&dst, 0, sizeof(dst));
                    src.tymed = 1u; /* TYMED_HGLOBAL */
                    src.hGlobal = hg;
                    src.pUnkForRelease = NULL;
                    ULONG need = pSz(flags_cb, 0, &src);
                    unsigned char *wire = (unsigned char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need + 64);
                    P29_DUMMY_UNK dunk = { p29_dunk_vtbl, 2, 0 };
                    int ok_um = 0, punk_same = -1, punk_nul = -1;
                    DWORD unm_tymed = 0;
                    void *unm_hg = NULL;
                    if (wire) {
                        unsigned char *end_m = pM(flags_cb, wire, &src);
                        dst.tymed = 0u; /* TYMED_NULL */
                        dst.pUnkForRelease = (void *)&dunk;
                        unsigned char *end_u = pU(flags_cb, wire, &dst);
                        ok_um = (end_m != NULL && end_u != NULL) ? 1 : 0;
                        unm_tymed = dst.tymed;
                        unm_hg = dst.hGlobal;
                        punk_same = (dst.pUnkForRelease == (void *)&dunk) ? 1 : 0;
                        punk_nul = (dst.pUnkForRelease == NULL) ? 1 : 0;
                        if (dst.pUnkForRelease == (void *)&dunk) dst.pUnkForRelease = NULL;
                        pF(flags_cb, &dst);
                        HeapFree(GetProcessHeap(), 0, wire);
                    }
                    if (hg && unm_hg != (void *)hg) GlobalFree(hg);
                    _ret = ok_um ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "same=%d nul=%d rels=%ld refs=%ld tym=%lu",
                             punk_same, punk_nul, (long)dunk.releases, (long)dunk.refs, (unsigned long)unm_tymed);
                }
            PROBE_END();
#ifndef _MSC_VER
            if (vh) RemoveVectoredExceptionHandler(vh);
#endif
        }

        /* WIC (5 probes) */
        {
            typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
            fn_CoCI pCoCI = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");

            PROBE_BEGIN("p29.wic.metadata_reader_cold_handler_info");
                DWORD ec = P29_MISSING;
                _ret = p29_run_self_exitcode(L"--p29-wic-cold", &ec) ? ec : P29_MISSING;
            PROBE_END();

            void *fac = NULL;
            if (pCoCI) pCoCI(&p29_clsid_wic_fac, NULL, 1u, &p29_iid_wic_fac, &fac);

            PROBE_BEGIN("p29.wic.block_reader_oob_gif_vs_png");
                if (!fac) { _ret = P29_MISSING; }
                else {
                    HRESULT hr_gif = (HRESULT)P29_MISSING, hr_png = (HRESULT)P29_MISSING;
                    const unsigned char *imgs[2] = { p29_gif_1x1, p29_png_1x1 };
                    DWORD sizes[2] = { (DWORD)sizeof(p29_gif_1x1), (DWORD)sizeof(p29_png_1x1) };
                    for (int k = 0; k < 2; k++) {
                        void *stm = NULL, *dec = NULL, *frm = NULL, *mbr = NULL, *rdr = NULL;
                        HRESULT hr = P29_M(fac, 14, HRESULT, (void *, void **))(fac, &stm);
                        if (SUCCEEDED(hr) && stm)
                            hr = P29_M(stm, 16, HRESULT, (void *, const unsigned char *, DWORD))(stm, imgs[k], sizes[k]);
                        if (SUCCEEDED(hr) && stm)
                            hr = P29_M(fac, 4, HRESULT, (void *, void *, const GUID *, DWORD, void **))(fac, stm, NULL, 0, &dec);
                        if (SUCCEEDED(hr) && dec)
                            hr = P29_M(dec, 13, HRESULT, (void *, UINT, void **))(dec, 0, &frm);
                        if (SUCCEEDED(hr) && frm)
                            hr = p29_qi(frm, &p29_iid_wic_mbr, &mbr);
                        if (SUCCEEDED(hr) && mbr)
                            hr = P29_M(mbr, 5, HRESULT, (void *, UINT, void **))(mbr, 99, &rdr);
                        if (k == 0) hr_gif = hr; else hr_png = hr;
                        p29_rel(&rdr); p29_rel(&mbr); p29_rel(&frm); p29_rel(&dec); p29_rel(&stm);
                    }
                    _ret = (uint32_t)hr_gif;
                    snprintf(_extra, sizeof(_extra), "png=0x%lx", (unsigned long)(uint32_t)hr_png);
                }
            PROBE_END();

            PROBE_BEGIN("p29.wic.query_reader_location_short_buf");
                if (!fac) { _ret = P29_MISSING; }
                else {
                    void *stm = NULL, *dec = NULL, *frm = NULL, *qr = NULL;
                    UINT act = 0xDEADu;
                    WCHAR wbuf[4] = { 0x5555, 0x5555, 0x5555, 0x5555 };
                    HRESULT hr = P29_M(fac, 14, HRESULT, (void *, void **))(fac, &stm);
                    if (SUCCEEDED(hr) && stm)
                        hr = P29_M(stm, 16, HRESULT, (void *, const unsigned char *, DWORD))(stm, p29_png_1x1, (DWORD)sizeof(p29_png_1x1));
                    if (SUCCEEDED(hr) && stm)
                        hr = P29_M(fac, 4, HRESULT, (void *, void *, const GUID *, DWORD, void **))(fac, stm, NULL, 0, &dec);
                    if (SUCCEEDED(hr) && dec)
                        hr = P29_M(dec, 13, HRESULT, (void *, UINT, void **))(dec, 0, &frm);
                    if (SUCCEEDED(hr) && frm)
                        hr = P29_M(frm, 8, HRESULT, (void *, void **))(frm, &qr);
                    if (SUCCEEDED(hr) && qr)
                        hr = P29_M(qr, 4, HRESULT, (void *, UINT, WCHAR *, UINT *))(qr, 1, wbuf, &act);
                    p29_rel(&qr); p29_rel(&frm); p29_rel(&dec); p29_rel(&stm);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "act=%u", (unsigned)act);
                }
            PROBE_END();

            PROBE_BEGIN("p29.wic.dds_decoder_preinit_framecount");
                if (!pCoCI) { _ret = P29_MISSING; }
                else {
                    void *dec = NULL;
                    UINT cnt = 0xDEADu;
                    HRESULT hr = pCoCI(&p29_clsid_wic_dds, NULL, 1u, &p29_iid_wic_dec, &dec);
                    if (SUCCEEDED(hr) && dec) {
                        hr = P29_M(dec, 12, HRESULT, (void *, UINT *))(dec, &cnt);
                        p29_rel(&dec);
                    }
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "cnt=0x%x", (unsigned)cnt);
                }
            PROBE_END();

            PROBE_BEGIN("p29.wic.scaler_preinit_methods");
                if (!fac) { _ret = P29_MISSING; }
                else {
                    void *sc = NULL, *pal = NULL;
                    HRESULT hr = P29_M(fac, 11, HRESULT, (void *, void **))(fac, &sc);
                    P29_M(fac, 9, HRESULT, (void *, void **))(fac, &pal);
                    if (SUCCEEDED(hr) && sc) {
                        UINT w = 0, h = 0;
                        GUID pf;
                        memset(&pf, 0, sizeof(pf));
                        HRESULT h_sn = P29_M(sc, 3, HRESULT, (void *, UINT *, UINT *))(sc, NULL, NULL);
                        HRESULT h_sv = P29_M(sc, 3, HRESULT, (void *, UINT *, UINT *))(sc, &w, &h);
                        HRESULT h_pf = P29_M(sc, 4, HRESULT, (void *, GUID *))(sc, &pf);
                        HRESULT h_cp = pal ? P29_M(sc, 6, HRESULT, (void *, void *))(sc, pal) : (HRESULT)P29_MISSING;
                        _ret = (uint32_t)h_sn;
                        snprintf(_extra, sizeof(_extra), "sv=0x%lx pf=0x%lx cp=0x%lx",
                                 (unsigned long)(uint32_t)h_sv, (unsigned long)(uint32_t)h_pf,
                                 (unsigned long)(uint32_t)h_cp);
                    } else {
                        _ret = (uint32_t)hr;
                    }
                    p29_rel(&pal);
                    p29_rel(&sc);
                }
            PROBE_END();

            p29_rel(&fac);
        }

        if (SUCCEEDED(hr_ci) && pCU) pCU();
    }

    /* CRT (4 probes) */
    PROBE_BEGIN("p29.crt.setlocale_msvcrt_vs_ucrt");
        typedef char *(__cdecl *fn_setloc)(int, const char *);
        fn_setloc m_sl = (fn_setloc)gpa("msvcrt.dll", "setlocale");
        fn_setloc u_sl = (fn_setloc)gpa("ucrtbase.dll", "setlocale");
        if (!m_sl || !u_sl) { _ret = P29_MISSING; }
        else {
            int m_en = m_sl(0, "en-US") != NULL ? 1 : 0;
            int m_u8 = m_sl(0, ".UTF8") != NULL ? 1 : 0;
            int m_uk = m_sl(0, "uk")    != NULL ? 1 : 0;
            m_sl(0, "C");
            int u_en = u_sl(0, "en-US") != NULL ? 1 : 0;
            int u_u8 = u_sl(0, ".UTF8") != NULL ? 1 : 0;
            int u_uk = u_sl(0, "uk")    != NULL ? 1 : 0;
            u_sl(0, "C");
            _ret = (uint32_t)((m_en) | (m_u8 << 1) | (m_uk << 2) | (u_en << 3) | (u_u8 << 4) | (u_uk << 5));
            snprintf(_extra, sizeof(_extra), "m=%d,%d,%d u=%d,%d,%d", m_en, m_u8, m_uk, u_en, u_u8, u_uk);
        }
    PROBE_END();

    PROBE_BEGIN("p29.crt.gcvt_s_msvcrt_vs_ucrt");
        typedef int (__cdecl *fn_gcvts)(char *, size_t, double, int);
        typedef void (__cdecl *fn_iph)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
        typedef fn_iph (__cdecl *fn_set_iph)(fn_iph);
        fn_gcvts m_g = (fn_gcvts)gpa("msvcrt.dll", "_gcvt_s");
        fn_gcvts u_g = (fn_gcvts)gpa("ucrtbase.dll", "_gcvt_s");
        fn_set_iph u_siph = (fn_set_iph)gpa("ucrtbase.dll", "_set_thread_local_invalid_parameter_handler");
        fn_set_iph m_siph = (fn_set_iph)gpa("msvcrt.dll", "_set_invalid_parameter_handler");
        if (!m_g || !u_g) { _ret = P29_MISSING; }
        else {
            fn_iph prev_u = u_siph ? u_siph(p29_noop_iph) : NULL;
            fn_iph prev_m = m_siph ? m_siph(p29_noop_iph) : NULL;
            char buf[32];
            int m_neg = m_g(buf, sizeof(buf), 1.5, -1);
            int m_eq  = m_g(buf, 16, 1.5, 16);
            int m_ok  = m_g(buf, sizeof(buf), 1.5, 3);
            int u_neg = u_g(buf, sizeof(buf), 1.5, -1);
            int u_eq  = u_g(buf, 16, 1.5, 16);
            int u_ok  = u_g(buf, sizeof(buf), 1.5, 3);
            if (u_siph) u_siph(prev_u);
            if (m_siph) m_siph(prev_m);
            _ret = (uint32_t)u_eq;
            snprintf(_extra, sizeof(_extra), "m=%d,%d,%d u=%d,%d,%d", m_neg, m_eq, m_ok, u_neg, u_eq, u_ok);
        }
    PROBE_END();

    PROBE_BEGIN("p29.crt.ucrt_iob_file_layout");
        typedef P29_UCRT_FILE *(__cdecl *fn_iob)(unsigned);
        fn_iob pIob = (fn_iob)gpa("ucrtbase.dll", "__acrt_iob_func");
        if (!pIob) { _ret = P29_MISSING; }
        else {
            P29_UCRT_FILE *f0 = pIob(0);
            size_t cs_off = offsetof(P29_UCRT_FILE, _lock);
            int ok = (f0 != NULL && f0->_file == 0 && f0->_flag != 0 &&
                      f0->_lock.RecursionCount == 0 && f0->_lock.OwningThread == NULL) ? 1 : 0;
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "csoff=%u fd=%d flg_nz=%d lc=%ld rc=%ld",
                     (unsigned)cs_off, f0 ? f0->_file : -99, (f0 && f0->_flag != 0) ? 1 : 0,
                     f0 ? (long)f0->_lock.LockCount : -99l, f0 ? (long)f0->_lock.RecursionCount : -99l);
        }
    PROBE_END();

    PROBE_BEGIN("p29.crt.msvcrt_mbrlen_split_dbcs");
        typedef char *(__cdecl *fn_setloc)(int, const char *);
        typedef size_t (__cdecl *fn_mbrlen)(const char *, size_t, void *);
        fn_setloc m_sl = (fn_setloc)gpa("msvcrt.dll", "setlocale");
        fn_mbrlen m_ml = (fn_mbrlen)gpa("msvcrt.dll", "mbrlen");
        if (!m_sl || !m_ml) { _ret = P29_MISSING; }
        else {
            char *loc = m_sl(0, ".932");
            if (!loc) loc = m_sl(0, "Japanese_Japan.932");
            uint64_t st = 0;
            const char lead[1] = { (char)0x81 };
            const char trail[1] = { (char)0x40 };
            size_t r1 = loc ? m_ml(lead, 1, &st) : 0;
            size_t r2 = loc ? m_ml(trail, 1, &st) : 0;
            m_sl(0, "C");
            _ret = (uint64_t)r1;
            snprintf(_extra, sizeof(_extra), "loc=%d r1_m2=%d r2=%llu",
                     loc != NULL ? 1 : 0, (r1 == (size_t)-2) ? 1 : 0, (unsigned long long)r2);
        }
    PROBE_END();

    /* WinInet / Urlmon (2 probes) */
    PROBE_BEGIN("p29.net.wininet_time_and_canon");
        typedef BOOL (WINAPI *fn_ITST)(LPCSTR, SYSTEMTIME *, DWORD);
        typedef BOOL (WINAPI *fn_ICanW)(LPCWSTR, LPWSTR, LPDWORD, DWORD);
        fn_ITST pITST = (fn_ITST)gpa("wininet.dll", "InternetTimeToSystemTimeA");
        fn_ICanW pICan = (fn_ICanW)gpa("wininet.dll", "InternetCanonicalizeUrlW");
        if (!pITST || !pICan) { _ret = P29_MISSING; }
        else {
            SYSTEMTIME st; memset(&st, 0, sizeof(st));
            SetLastError(0); BOOL b1 = pITST("Fr", &st, 0); DWORD e1 = GetLastError();
            DWORD clen = 0;
            SetLastError(0); BOOL b2 = pICan(L"http://example.com/a b", NULL, &clen, 0); DWORD e2 = GetLastError();
            _ret = (b1 ? 1u : 0u) | (b2 ? 2u : 0u);
            snprintf(_extra, sizeof(_extra), "e1=%lu e2=%lu clen=%lu",
                     (unsigned long)e1, (unsigned long)e2, (unsigned long)clen);
        }
    PROBE_END();

    PROBE_BEGIN("p29.net.urlmon_create_uri_dos");
        typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
        fn_CreateUri pCUri = (fn_CreateUri)gpa("urlmon.dll", "CreateUri");
        if (!pCUri) { _ret = P29_MISSING; }
        else {
            void *u1 = NULL, *u2 = NULL;
            HRESULT h1 = pCUri(L"C:\\foo\\bar", 0x80u /* Uri_CREATE_NO_DECODE_EXTRA_INFO */, 0, &u1);
            HRESULT h2 = pCUri(L"C:\\foo\\bar", 0x04u /* Uri_CREATE_ALLOW_IMPLICIT_FILE_SCHEME */, 0, &u2);
            HRESULT hz = (HRESULT)P29_MISSING;
            WCHAR *zb = NULL;
            void *u_use = u2 ? u2 : u1;
            if (u_use) {
                hz = P29_M(u_use, 3, HRESULT, (void *, DWORD, WCHAR **, DWORD))(u_use, 18 /* Uri_PROPERTY_ZONE */, &zb, 0);
                if (zb && pSFr) pSFr(zb);
            }
            p29_rel(&u1);
            p29_rel(&u2);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "h2=0x%lx hz=0x%lx",
                     (unsigned long)(uint32_t)h2, (unsigned long)(uint32_t)hz);
        }
    PROBE_END();
}

static void probe_pass29_all(void)
{
    probe_pass29_peb_nt_seh();
    probe_pass29_k32_sec();
    probe_pass29_gui_shell();
    probe_pass29_com_wic_crt_net();
}
