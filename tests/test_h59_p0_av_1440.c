/*
 * Focused dual-arch regression tests for Hunt 59 P0/P2 findings:
 *   - H59-AV-01: Core NT syscall post-probe raw memcpy/memset TOCTOU & handle leaks
 *                (NtDuplicateObject, NtOpenProcess, DuplicateTokenEx/DuplicateToken,
 *                 NtQuerySystemInformation, NtQueryInformationThread, NtQueryObject,
 *                 NtQuerySection, NtReadVirtualMemory, NtWriteVirtualMemory,
 *                 NtQueryLicenseValue, NtQuerySecurityPolicy, NtPowerInformation,
 *                 NtCancelIoFile/Ex, NtCreateDebugObject/NtSetInformationDebugObject,
 *                 NtGdiGetCharABCWidthsW/NtGdiGetCharWidthW, NtLock/UnlockVirtualMemory,
 *                 NtFree/ProtectVirtualMemory, NtRaiseHardError)
 *   - H59-AV-02: Zero-probe / post-alloc raw *out = obj/buf/cookie leaks & SIGSEGV
 *                (oleaut32 OleFontImpl, dwrite_text, GetThreadDescription,
 *                 combase CoRegister*, dnsapi DnsGetWellKnownServerProperty,
 *                 msctf TF_GetInputScope/TF_GetMlngHKL, adsldpc Schema*,
 *                 d2d1_svg to_w, ntprint PSetupEnumMonitor)
 *   - H59-LIM-01: Artificial depth < 32/64 caps removed
 *                (RoParseTypeName >32 deep, WindowFromPoint >64 deep WS_CHILD chain,
 *                 nested Job objects >64 deep via IsProcessInJob)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <oleidl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

/* ---- VEH helper for APIs that raise guest SEH AV on invalid *out (GetThreadDescription) ---- */
static jmp_buf g_veh_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK catch_av_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) DWORD call_get_td_expect_av(HRESULT (WINAPI *pGetTD)(HANDLE, PWSTR *), PWSTR *bad_out)
{
    void *vh = AddVectoredExceptionHandler(1, catch_av_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        pGetTD(GetCurrentThread(), bad_out);
        InterlockedExchange(&g_veh_armed, 0);
    }
    RemoveVectoredExceptionHandler(vh);
    return g_veh_code;
}

/* ---- Concurrent VirtualProtect flipper for TOCTOU races ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, PAGE_READONLY, &oldp);
        Sleep(0);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ---- 1. H59-AV-01: Core NT syscalls bad *out + handle-leak + TOCTOU race ---- */
static void test_h59_av01(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *nt_dup_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *nt_open_proc_t)(HANDLE *, DWORD, OA_ *, CID_ *);
    typedef NTSTATUS (WINAPI *nt_qsi_t)(int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nt_qit_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nt_qo_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nt_qs_t)(HANDLE, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *nt_rvm_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *nt_wvm_t)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *nt_qlv_t)(US_ *, ULONG *, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nt_qsp_t)(const US_ *, const US_ *, const US_ *, ULONG, void *, ULONG *);
    typedef NTSTATUS (WINAPI *nt_pwr_t)(int, void *, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *nt_cancel_t)(HANDLE, IOSB_ *);
    typedef NTSTATUS (WINAPI *nt_cancelex_t)(HANDLE, IOSB_ *, IOSB_ *);
    typedef NTSTATUS (WINAPI *nt_cdbg_t)(HANDLE *, DWORD, OA_ *, ULONG);
    typedef NTSTATUS (WINAPI *nt_sdbg_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nt_lvm_t)(HANDLE, void **, SIZE_T *, ULONG);
    typedef NTSTATUS (WINAPI *nt_uvm_t)(HANDLE, void **, SIZE_T *, ULONG);

    nt_dup_t pNtDup = (nt_dup_t)GetProcAddress(nt, "NtDuplicateObject");
    nt_open_proc_t pNtOpenProc = (nt_open_proc_t)GetProcAddress(nt, "NtOpenProcess");
    nt_qsi_t pNtQsi = (nt_qsi_t)GetProcAddress(nt, "NtQuerySystemInformation");
    nt_qit_t pNtQit = (nt_qit_t)GetProcAddress(nt, "NtQueryInformationThread");
    nt_qo_t pNtQo = (nt_qo_t)GetProcAddress(nt, "NtQueryObject");
    nt_qs_t pNtQs = (nt_qs_t)GetProcAddress(nt, "NtQuerySection");
    nt_rvm_t pNtRvm = (nt_rvm_t)GetProcAddress(nt, "NtReadVirtualMemory");
    nt_wvm_t pNtWvm = (nt_wvm_t)GetProcAddress(nt, "NtWriteVirtualMemory");
    nt_qlv_t pNtQlv = (nt_qlv_t)GetProcAddress(nt, "NtQueryLicenseValue");
    nt_qsp_t pNtQsp = (nt_qsp_t)GetProcAddress(nt, "NtQuerySecurityPolicy");
    nt_pwr_t pNtPwr = (nt_pwr_t)GetProcAddress(nt, "NtPowerInformation");
    nt_cancel_t pNtCancel = (nt_cancel_t)GetProcAddress(nt, "NtCancelIoFile");
    nt_cancelex_t pNtCancelEx = (nt_cancelex_t)GetProcAddress(nt, "NtCancelIoFileEx");
    nt_cdbg_t pNtCdbg = (nt_cdbg_t)GetProcAddress(nt, "NtCreateDebugObject");
    nt_sdbg_t pNtSdbg = (nt_sdbg_t)GetProcAddress(nt, "NtSetInformationDebugObject");
    nt_lvm_t pNtLvm = (nt_lvm_t)GetProcAddress(nt, "NtLockVirtualMemory");
    nt_uvm_t pNtUvm = (nt_uvm_t)GetProcAddress(nt, "NtUnlockVirtualMemory");

    CHECK(pNtDup && pNtOpenProc && pNtQsi && pNtQit && pNtQo && pNtQs, "core NT exports");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");

    /* Deterministic bad-pointer checks + handle count leak check */
    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &hc_before);
    for (int i = 0; i < 16; i++) {
        NTSTATUS st = pNtDup(GetCurrentProcess(), ev, GetCurrentProcess(), (HANDLE *)g_ro_page, 0, 0, DUPLICATE_SAME_ACCESS);
        CHECK(st == (NTSTATUS)0xC0000005, "NtDuplicateObject(ro) -> 0x%08lx", (unsigned long)st);

        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        CID_ cid = { (HANDLE)(uintptr_t)GetCurrentProcessId(), NULL };
        st = pNtOpenProc((HANDLE *)g_ro_page, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
        CHECK(st == (NTSTATUS)0xC0000005, "NtOpenProcess(ro) -> 0x%08lx", (unsigned long)st);

        SetLastError(0);
        BOOL ok = DuplicateTokenEx(ptok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, (HANDLE *)g_ro_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "DuplicateTokenEx(ro) ok=%d err=%lu", ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = DuplicateToken(ptok, SecurityImpersonation, (HANDLE *)g_na_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "DuplicateToken(na) ok=%d err=%lu", ok, (unsigned long)GetLastError());
    }
    GetProcessHandleCount(GetCurrentProcess(), &hc_after);
    CHECK(hc_after == hc_before, "no handle leak on bad *out (before=%lu after=%lu)", (unsigned long)hc_before, (unsigned long)hc_after);

    /* Concurrent VirtualProtect TOCTOU race across NT syscalls */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        FlipArg fa = { race_page, 0 };
        HANDLE flipper = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        CHECK(flipper != NULL, "CreateThread flipper");

        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        HANDLE dbg = NULL;
        if (pNtCdbg) {
            OA_ doa;
            memset(&doa, 0, sizeof doa);
            doa.Length = sizeof doa;
            pNtCdbg(&dbg, 0x001F000F, &doa, 0);
        }
        HANDLE htmp = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD src_val = 0x12345678u, dst_val = 0;

        DWORD rh_before = 0, rh_after = 0;
        GetProcessHandleCount(GetCurrentProcess(), &rh_before);
        for (int i = 0; i < 400; i++) {
            HANDLE *hp = (HANDLE *)race_page;
            NTSTATUS st;

            /* NtDuplicateObject race */
            st = pNtDup(GetCurrentProcess(), ev, GetCurrentProcess(), hp, 0, 0, DUPLICATE_SAME_ACCESS);
            if (st == 0) {
                HANDLE got = *(volatile HANDLE *)hp;
                if (got) CloseHandle(got);
            }

            /* NtOpenProcess race */
            OA_ oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            CID_ cid = { (HANDLE)(uintptr_t)GetCurrentProcessId(), NULL };
            st = pNtOpenProc(hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
            if (st == 0) {
                HANDLE got = *(volatile HANDLE *)hp;
                if (got) CloseHandle(got);
            }

            /* DuplicateTokenEx race */
            if (DuplicateTokenEx(ptok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, hp)) {
                HANDLE got = *(volatile HANDLE *)hp;
                if (got) CloseHandle(got);
            }

            /* NtQuerySystemInformation race */
            ULONG *rl = (ULONG *)((BYTE *)race_page + 2048);
            pNtQsi(0, race_page, 64, rl);
            pNtQsi(3, race_page, 48, rl);
            pNtQsi(8, race_page, 48, rl);
            pNtQsi(35, race_page, 2, rl);

            /* NtQueryInformationThread race */
            pNtQit(GetCurrentThread(), 0, race_page, sizeof(void *) == 8 ? 48 : 28, rl);
            pNtQit(GetCurrentThread(), 1, race_page, 32, rl);
            pNtQit(GetCurrentThread(), 9, race_page, sizeof(void *), rl);
            pNtQit(GetCurrentThread(), 12, race_page, 4, rl);
            pNtQit(GetCurrentThread(), 17, race_page, 1, rl);
            pNtQit(GetCurrentThread(), 20, race_page, 4, rl);
            pNtQit(GetCurrentThread(), 23, race_page, 16, rl);
            pNtQit(GetCurrentThread(), 38, race_page, 256, rl);

            /* NtQueryObject race */
            pNtQo(ev, 0, race_page, 56, rl);
            pNtQo(ev, 4, race_page, 2, rl);

            /* NtQuerySection race */
            if (sec) pNtQs(sec, 0, race_page, 24, (SIZE_T *)rl);

            /* NtReadVirtualMemory / NtWriteVirtualMemory race on done */
            if (pNtRvm) pNtRvm(GetCurrentProcess(), &src_val, &dst_val, sizeof dst_val, (SIZE_T *)race_page);
            if (pNtWvm) pNtWvm(GetCurrentProcess(), &dst_val, &src_val, sizeof dst_val, (SIZE_T *)race_page);

            /* NtQueryLicenseValue race */
            if (pNtQlv) {
                static WCHAR lname[] = L"Kernel-MUI-Number-Allowed";
                US_ lus = { (USHORT)(sizeof(lname) - sizeof(WCHAR)), (USHORT)sizeof(lname), lname };
                pNtQlv(&lus, (ULONG *)((BYTE *)race_page + 64), race_page, 4, rl);
            }

            /* NtQuerySecurityPolicy race */
            if (pNtQsp) {
                static WCHAR pol[] = L"Policy";
                static WCHAR key[] = L"Key";
                static WCHAR val[] = L"Val";
                US_ up = { (USHORT)(sizeof(pol) - 2), (USHORT)sizeof(pol), pol };
                US_ uk = { (USHORT)(sizeof(key) - 2), (USHORT)sizeof(key), key };
                US_ uv = { (USHORT)(sizeof(val) - 2), (USHORT)sizeof(val), val };
                pNtQsp(&up, &uk, &uv, 1, race_page, rl);
            }

            /* NtPowerInformation race (levels 16, 4, 5) */
            if (pNtPwr) {
                pNtPwr(16, NULL, 0, race_page, 4);
                pNtPwr(4, NULL, 0, race_page, 76);
                pNtPwr(5, NULL, 0, race_page, 32);
            }

            /* NtCancelIoFile / Ex race */
            if (htmp != INVALID_HANDLE_VALUE) {
                if (pNtCancel) pNtCancel(htmp, (IOSB_ *)race_page);
                if (pNtCancelEx) pNtCancelEx(htmp, NULL, (IOSB_ *)race_page);
            }

            /* NtSetInformationDebugObject race */
            if (dbg && pNtSdbg) {
                ULONG f = 0;
                pNtSdbg(dbg, 1, &f, sizeof f, rl);
            }
        }

        InterlockedExchange(&fa.stop, 1);
        if (flipper) { WaitForSingleObject(flipper, 5000); CloseHandle(flipper); }
        GetProcessHandleCount(GetCurrentProcess(), &rh_after);
        /* Note: flipper closed before measuring; allow small slack (+2) only for transient thread handles */
        CHECK(rh_after <= rh_before + 2, "handle count stable after TOCTOU race (before=%lu after=%lu)", (unsigned long)rh_before, (unsigned long)rh_after);

        /* NtLockVirtualMemory / NtUnlockVirtualMemory bad pointers */
        if (pNtLvm && pNtUvm) {
            NTSTATUS st = pNtLvm(GetCurrentProcess(), (void **)g_ro_page, (SIZE_T *)g_ro_page, 1);
            CHECK(st == (NTSTATUS)0xC0000005, "NtLockVirtualMemory(ro) -> 0x%08lx", (unsigned long)st);
            st = pNtUvm(GetCurrentProcess(), (void **)g_ro_page, (SIZE_T *)g_ro_page, 1);
            CHECK(st == (NTSTATUS)0xC0000005, "NtUnlockVirtualMemory(ro) -> 0x%08lx", (unsigned long)st);
        }

        if (htmp != INVALID_HANDLE_VALUE) CloseHandle(htmp);
        if (dbg) CloseHandle(dbg);
        if (sec) CloseHandle(sec);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    /* win32u NtGdiGetCharABCWidthsW / NtGdiGetCharWidthW with bad pointers */
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef BOOL (WINAPI *abc_t)(HDC, UINT, UINT, WCHAR *, ULONG, void *);
        typedef BOOL (WINAPI *cw_t)(HDC, UINT, UINT, WCHAR *, ULONG, void *);
        abc_t pAbc = (abc_t)GetProcAddress(w32u, "NtGdiGetCharABCWidthsW");
        cw_t pCw = (cw_t)GetProcAddress(w32u, "NtGdiGetCharWidthW");
        HDC hdc = CreateCompatibleDC(NULL);
        WCHAR chs[2] = { L'A', L'B' };
        if (hdc && pAbc) {
            SetLastError(0);
            BOOL ok = pAbc(hdc, 0, 2, chs, 1, g_ro_page);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "NtGdiGetCharABCWidthsW(ro) ok=%d err=%lu", ok, (unsigned long)GetLastError());
            ok = pAbc(hdc, 0, 2, (WCHAR *)g_na_page, 1, g_ro_page);
            CHECK(!ok, "NtGdiGetCharABCWidthsW(na chars)");
        }
        if (hdc && pCw) {
            SetLastError(0);
            BOOL ok = pCw(hdc, 0, 2, chs, 2, g_ro_page);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "NtGdiGetCharWidthW(ro) ok=%d err=%lu", ok, (unsigned long)GetLastError());
        }
        if (hdc) DeleteDC(hdc);
    }

    CloseHandle(ptok);
    CloseHandle(ev);
}

/* ---- 2. H59-AV-02: 9 uncovered subsystems ---- */
static void test_h59_av02(void)
{
    /* 2a. oleaut32 OleFontImpl::get_* + Clone */
    {
        HMODULE oa = LoadLibraryA("oleaut32.dll");
        typedef HRESULT (WINAPI *ocfi_t)(FONTDESC *, REFIID, void **);
        ocfi_t pOcfi = oa ? (ocfi_t)GetProcAddress(oa, "OleCreateFontIndirect") : NULL;
        CHECK(pOcfi != NULL, "OleCreateFontIndirect");
        if (pOcfi) {
            FONTDESC fd;
            memset(&fd, 0, sizeof fd);
            fd.cbSizeofstruct = sizeof fd;
            fd.lpstrName = L"Arial";
            fd.cySize.int64 = 120000;
            fd.sWeight = 400;
            IFont *font = NULL;
            HRESULT hr = pOcfi(&fd, &IID_IFont, (void **)&font);
            CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect -> 0x%08lx", (unsigned long)hr);
            if (font) {
                CHECK(IFont_get_Size(font, (CY *)g_ro_page) == E_POINTER, "IFont::get_Size(ro)");
                CHECK(IFont_get_Bold(font, (BOOL *)g_ro_page) == E_POINTER, "IFont::get_Bold(ro)");
                CHECK(IFont_get_Italic(font, (BOOL *)g_ro_page) == E_POINTER, "IFont::get_Italic(ro)");
                CHECK(IFont_get_Underline(font, (BOOL *)g_ro_page) == E_POINTER, "IFont::get_Underline(ro)");
                CHECK(IFont_get_Strikethrough(font, (BOOL *)g_ro_page) == E_POINTER, "IFont::get_Strikethrough(ro)");
                CHECK(IFont_get_Weight(font, (SHORT *)g_ro_page) == E_POINTER, "IFont::get_Weight(ro)");
                CHECK(IFont_get_Charset(font, (SHORT *)g_ro_page) == E_POINTER, "IFont::get_Charset(ro)");
                CHECK(IFont_get_hFont(font, (HFONT *)g_ro_page) == E_POINTER, "IFont::get_hFont(ro)");
                CHECK(IFont_Clone(font, (IFont **)g_ro_page) == E_POINTER, "IFont::Clone(ro)");
                CHECK(IFont_Clone(font, (IFont **)g_na_page) == E_POINTER, "IFont::Clone(na)");
                IFont_Release(font);
            }
        }
    }

    /* 2b. dwrite_text: CreateTextAnalyzer / CreateNumberSubstitution / CreateTypography */
    {
        HMODULE dw = LoadLibraryA("dwrite.dll");
        typedef HRESULT (WINAPI *dwcf_t)(int, REFIID, void **);
        dwcf_t pDwcf = dw ? (dwcf_t)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
        CHECK(pDwcf != NULL, "DWriteCreateFactory");
        if (pDwcf) {
            static const GUID iid_dwf = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
            void *fac = NULL;
            HRESULT hr = pDwcf(0 /* DWRITE_FACTORY_TYPE_SHARED */, &iid_dwf, &fac);
            CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory -> 0x%08lx", (unsigned long)hr);
            if (fac) {
                void **vt = *(void ***)fac;
                /* IDWriteFactory vtable:
                 * 0..2 IUnknown, 16 CreateTypography, 21 CreateTextAnalyzer, 22 CreateNumberSubstitution */
                typedef ULONG (WINAPI *rel_t)(void *);
                typedef HRESULT (WINAPI *ctypo_t)(void *, void **);
                typedef HRESULT (WINAPI *cta_t)(void *, void **);
                typedef HRESULT (WINAPI *cns_t)(void *, int, const WCHAR *, BOOL, void **);
                CHECK(((ctypo_t)vt[16])(fac, (void **)g_ro_page) == E_INVALIDARG, "DWrite CreateTypography(ro)");
                CHECK(((cta_t)vt[21])(fac, (void **)g_ro_page) == E_INVALIDARG, "DWrite CreateTextAnalyzer(ro)");
                CHECK(((cns_t)vt[22])(fac, 2 /* NONE */, L"en-US", FALSE, (void **)g_ro_page) == E_INVALIDARG, "DWrite CreateNumberSubstitution(ro)");
                CHECK(((cns_t)vt[22])(fac, 2 /* NONE */, L"en-US", FALSE, (void **)g_na_page) == E_INVALIDARG, "DWrite CreateNumberSubstitution(na)");
                ((rel_t)vt[2])(fac);
            }
        }
    }

    /* 2c. GetThreadDescription on bad *out (raises guest SEH AV, does not SIGSEGV host) + valid roundtrip */
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        typedef HRESULT (WINAPI *std_t)(HANDLE, PCWSTR);
        typedef HRESULT (WINAPI *gtd_t)(HANDLE, PWSTR *);
        std_t pSetTD = k32 ? (std_t)GetProcAddress(k32, "SetThreadDescription") : NULL;
        gtd_t pGetTD = k32 ? (gtd_t)GetProcAddress(k32, "GetThreadDescription") : NULL;
        CHECK(pSetTD && pGetTD, "Set/GetThreadDescription");
        if (pSetTD && pGetTD) {
            CHECK(SUCCEEDED(pSetTD(GetCurrentThread(), L"h59_desc")), "SetThreadDescription");
            PWSTR desc = NULL;
            CHECK(SUCCEEDED(pGetTD(GetCurrentThread(), &desc)) && desc && wcscmp(desc, L"h59_desc") == 0, "GetThreadDescription valid");
            if (desc) LocalFree(desc);

            DWORD code = call_get_td_expect_av(pGetTD, (PWSTR *)g_ro_page);
            CHECK(code == EXCEPTION_ACCESS_VIOLATION, "GetThreadDescription(ro) code=0x%08lx", (unsigned long)code);
        }
    }

    /* 2d. combase CoRegisterConsoleHandles / CoRegisterDeviceCatalog / CoRegisterRacActivationToken */
    {
        HMODULE cb = LoadLibraryA("combase.dll");
        if (cb) {
            typedef HRESULT (WINAPI *rc_t)(HANDLE, HANDLE, HANDLE, uint64_t *);
            typedef HRESULT (WINAPI *rvc_t)(uint64_t);
            typedef HRESULT (WINAPI *rdc_t)(const WCHAR *, void **);
            typedef HRESULT (WINAPI *rvdc_t)(void *);
            typedef HRESULT (WINAPI *rrac_t)(HANDLE, uint64_t *);
            typedef HRESULT (WINAPI *rvrac_t)(uint64_t);

            rc_t pRc = (rc_t)GetProcAddress(cb, "CoRegisterConsoleHandles");
            rvc_t pRvc = (rvc_t)GetProcAddress(cb, "CoRevokeConsoleHandles");
            rdc_t pRdc = (rdc_t)GetProcAddress(cb, "CoRegisterDeviceCatalog");
            rvdc_t pRvdc = (rvdc_t)GetProcAddress(cb, "CoRevokeDeviceCatalog");
            rrac_t pRrac = (rrac_t)GetProcAddress(cb, "CoRegisterRacActivationToken");
            rvrac_t pRvrac = (rvrac_t)GetProcAddress(cb, "CoRevokeRacActivationToken");

            if (pRc && pRvc) {
                CHECK(pRc(NULL, NULL, NULL, (uint64_t *)g_ro_page) == E_INVALIDARG, "CoRegisterConsoleHandles(ro)");
                uint64_t c = 0;
                CHECK(pRc(NULL, NULL, NULL, &c) == S_OK && c != 0, "CoRegisterConsoleHandles valid");
                CHECK(pRvc(c) == S_OK, "CoRevokeConsoleHandles");
            }
            if (pRdc && pRvdc) {
                CHECK(pRdc(L"USB\\VID_0001", (void **)g_ro_page) == E_INVALIDARG, "CoRegisterDeviceCatalog(ro)");
                void *c = NULL;
                CHECK(pRdc(L"USB\\VID_0001", &c) == S_OK && c != NULL, "CoRegisterDeviceCatalog valid");
                CHECK(pRvdc(c) == S_OK, "CoRevokeDeviceCatalog");
            }
            if (pRrac && pRvrac) {
                HANDLE tok = (HANDLE)(uintptr_t)0x1234;
                CHECK(pRrac(tok, (uint64_t *)g_ro_page) == E_INVALIDARG, "CoRegisterRacActivationToken(ro)");
                uint64_t c = 0;
                CHECK(pRrac(tok, &c) == S_OK && c != 0, "CoRegisterRacActivationToken valid");
                CHECK(pRvrac(c) == S_OK, "CoRevokeRacActivationToken");
            }
        }
    }

    /* 2e. dnsapi DnsGetWellKnownServerProperty */
    {
        HMODULE dns = LoadLibraryA("dnsapi.dll");
        if (dns) {
            typedef DWORD (WINAPI *set_t)(const WCHAR *, DWORD, const void *, DWORD);
            typedef DWORD (WINAPI *get_t)(const WCHAR *, DWORD, void **);
            typedef void (WINAPI *free_t)(void *);
            set_t pSet = (set_t)GetProcAddress(dns, "DnsSetWellKnownServerProperty");
            get_t pGet = (get_t)GetProcAddress(dns, "DnsGetWellKnownServerProperty");
            free_t pFree = (free_t)GetProcAddress(dns, "DnsApiFree");
            if (pSet && pGet) {
                DWORD val = 0xCAFEBABEu;
                CHECK(pSet(L"1.1.1.1", 1, &val, sizeof val) == 0, "DnsSetWellKnownServerProperty");
                CHECK(pGet(L"1.1.1.1", 1, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "DnsGetWellKnownServerProperty(ro)");
                CHECK(pGet(L"1.1.1.1", 1, (void **)g_na_page) == ERROR_INVALID_PARAMETER, "DnsGetWellKnownServerProperty(na)");
                void *out = NULL;
                CHECK(pGet(L"1.1.1.1", 1, &out) == 0 && out != NULL && *(DWORD *)out == val, "DnsGetWellKnownServerProperty valid");
                if (out && pFree) pFree(out);
            }
        }
    }

    /* 2f. msctf TF_GetInputScope & TF_GetMlngHKL */
    {
        HMODULE ctf = LoadLibraryA("msctf.dll");
        if (ctf) {
            typedef HRESULT (WINAPI *gis_t)(HWND, void **);
            typedef BOOL (WINAPI *gml_t)(UINT, HKL *, WCHAR *, UINT);
            gis_t pGis = (gis_t)GetProcAddress(ctf, "TF_GetInputScope");
            gml_t pGml = (gml_t)GetProcAddress(ctf, "TF_GetMlngHKL");
            HWND hw = CreateWindowExW(0, L"STATIC", L"ctf", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            if (pGis && hw) {
                CHECK(pGis(hw, (void **)g_ro_page) == E_INVALIDARG, "TF_GetInputScope(ro)");
                CHECK(pGis(hw, (void **)g_na_page) == E_INVALIDARG, "TF_GetInputScope(na)");
                void *is = NULL;
                CHECK(pGis(hw, &is) == S_OK && is != NULL, "TF_GetInputScope valid");
                if (is) {
                    typedef ULONG (WINAPI *rel_t)(void *);
                    ((rel_t)(*(void ***)is)[2])(is);
                }
            }
            if (pGml) {
                CHECK(!pGml(0, (HKL *)g_ro_page, NULL, 0), "TF_GetMlngHKL(ro hkl)");
                CHECK(!pGml(0, NULL, (WCHAR *)g_ro_page, 16), "TF_GetMlngHKL(ro desc)");
                HKL hkl = NULL;
                WCHAR desc[32] = { 0 };
                CHECK(pGml(0, &hkl, desc, 32), "TF_GetMlngHKL valid");
            }
            if (hw) DestroyWindow(hw);
        }
    }

    /* 2g. adsldpc SchemaGet* */
    {
        HMODULE ads = LoadLibraryA("adsldpc.dll");
        if (ads) {
            typedef HRESULT (WINAPI *so_t)(const WCHAR *, void **, void *, DWORD);
            typedef HRESULT (WINAPI *sc_t)(void *);
            typedef HRESULT (WINAPI *gci_t)(void *, const WCHAR *, void **);
            typedef HRESULT (WINAPI *gcii_t)(void *, DWORD, void **);
            typedef HRESULT (WINAPI *gpi_t)(void *, const WCHAR *, void **);
            typedef HRESULT (WINAPI *gpii_t)(void *, DWORD, void **);
            typedef HRESULT (WINAPI *gsyn_t)(void *, const WCHAR *, DWORD *);
            typedef HRESULT (WINAPI *isc_t)(void *, const WCHAR *, BOOL *);
            so_t pOpen = (so_t)GetProcAddress(ads, "SchemaOpen");
            sc_t pClose = (sc_t)GetProcAddress(ads, "SchemaClose");
            gci_t pGci = (gci_t)GetProcAddress(ads, "SchemaGetClassInfo");
            gcii_t pGcii = (gcii_t)GetProcAddress(ads, "SchemaGetClassInfoByIndex");
            gpi_t pGpi = (gpi_t)GetProcAddress(ads, "SchemaGetPropertyInfo");
            gpii_t pGpii = (gpii_t)GetProcAddress(ads, "SchemaGetPropertyInfoByIndex");
            gsyn_t pGsyn = (gsyn_t)GetProcAddress(ads, "SchemaGetSyntaxOfAttribute");
            isc_t pIsc = (isc_t)GetProcAddress(ads, "SchemaIsClassAContainer");
            if (pOpen && pClose) {
                void *hs = NULL;
                HRESULT hr = pOpen(L"localhost", &hs, NULL, 389);
                CHECK(hr == S_OK && hs != NULL, "SchemaOpen -> 0x%08lx", (unsigned long)hr);
                if (hs) {
                    if (pGci) CHECK(pGci(hs, L"user", (void **)g_ro_page) == E_POINTER, "SchemaGetClassInfo(ro)");
                    if (pGcii) CHECK(pGcii(hs, 0, (void **)g_ro_page) == E_POINTER, "SchemaGetClassInfoByIndex(ro)");
                    if (pGpi) CHECK(pGpi(hs, L"cn", (void **)g_ro_page) == E_POINTER, "SchemaGetPropertyInfo(ro)");
                    if (pGpii) CHECK(pGpii(hs, 0, (void **)g_ro_page) == E_POINTER, "SchemaGetPropertyInfoByIndex(ro)");
                    if (pGsyn) CHECK(pGsyn(hs, L"cn", (DWORD *)g_ro_page) == E_POINTER, "SchemaGetSyntaxOfAttribute(ro)");
                    if (pIsc) CHECK(pIsc(hs, L"user", (BOOL *)g_ro_page) == E_POINTER, "SchemaIsClassAContainer(ro)");
                    pClose(hs);
                }
            }
        }
    }

    /* 2h. ntprint PSetupEnumMonitor */
    {
        HMODULE ntp = LoadLibraryA("ntprint.dll");
        if (ntp) {
            typedef HANDLE (WINAPI *cmi_t)(DWORD, LPCWSTR);
            typedef void (WINAPI *dmi_t)(HANDLE);
            typedef BOOL (WINAPI *em_t)(HANDLE, DWORD, LPWSTR, DWORD *);
            cmi_t pCreate = (cmi_t)GetProcAddress(ntp, "PSetupCreateMonitorInfo");
            dmi_t pDestroy = (dmi_t)GetProcAddress(ntp, "PSetupDestroyMonitorInfo");
            em_t pEnum = (em_t)GetProcAddress(ntp, "PSetupEnumMonitor");
            if (pCreate && pDestroy && pEnum) {
                HANDLE mi = pCreate(0, NULL);
                if (mi) {
                    CHECK(!pEnum(mi, 0, NULL, (DWORD *)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "PSetupEnumMonitor(ro sz)");
                    DWORD sz = 256;
                    CHECK(!pEnum(mi, 0, (LPWSTR)g_ro_page, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "PSetupEnumMonitor(ro buf)");
                    WCHAR name[128] = { 0 };
                    sz = 128;
                    CHECK(pEnum(mi, 0, name, &sz) && name[0] != 0, "PSetupEnumMonitor valid");
                    pDestroy(mi);
                }
            }
        }
    }
}

/* ---- 3. H59-LIM-01: Artificial depth caps removed ---- */
static void test_h59_lim01(void)
{
    /* 3a. RoParseTypeName: 80-deep nested WinRT generic type (> old cap of 32) */
    {
        HMODULE cb = LoadLibraryA("combase.dll");
        HMODULE wt = LoadLibraryA("wintypes.dll");
        if (cb && wt) {
            typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
            typedef HRESULT (WINAPI *wds_t)(void *);
            typedef const WCHAR *(WINAPI *wgb_t)(void *, UINT32 *);
            typedef HRESULT (WINAPI *rptn_t)(void *, DWORD *, void ***);
            wcs_t pCreateStr = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
            wds_t pDelStr = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
            wgb_t pGetBuf = (wgb_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
            rptn_t pParse = (rptn_t)GetProcAddress(wt, "RoParseTypeName");
            CHECK(pCreateStr && pDelStr && pGetBuf && pParse, "wintypes RoParseTypeName exports");
            if (pCreateStr && pDelStr && pGetBuf && pParse) {
                const int DEPTH = 80;
                WCHAR buf[1024];
                int pos = 0;
                for (int i = 0; i < DEPTH; i++) {
                    buf[pos++] = L'T';
                    buf[pos++] = L'`';
                    buf[pos++] = L'1';
                    buf[pos++] = L'<';
                }
                const WCHAR leaf[] = L"Int32";
                for (int i = 0; leaf[i]; i++) buf[pos++] = leaf[i];
                for (int i = 0; i < DEPTH; i++) buf[pos++] = L'>';
                buf[pos] = 0;

                void *hstr = NULL;
                CHECK(pCreateStr(buf, (UINT32)pos, &hstr) == S_OK && hstr != NULL, "WindowsCreateString(80-deep)");
                if (hstr) {
                    DWORD cnt = 0;
                    void **parts = NULL;
                    HRESULT hr = pParse(hstr, &cnt, &parts);
                    CHECK(hr == S_OK && cnt == (DWORD)(DEPTH + 1) && parts != NULL,
                          "RoParseTypeName(80-deep) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
                    if (hr == S_OK && parts) {
                        UINT32 l0 = 0, llast = 0;
                        const WCHAR *s0 = pGetBuf(parts[0], &l0);
                        const WCHAR *sl = pGetBuf(parts[DEPTH], &llast);
                        CHECK(s0 && wcscmp(s0, L"T`1") == 0, "parts[0] == T`1");
                        CHECK(sl && wcscmp(sl, L"Int32") == 0, "parts[80] == Int32");
                        for (DWORD i = 0; i < cnt; i++) pDelStr(parts[i]);
                        CoTaskMemFree(parts);
                    }
                    /* Bad out pointer must not crash */
                    CHECK(pParse(hstr, (DWORD *)g_ro_page, &parts) == E_POINTER, "RoParseTypeName(ro cnt)");
                    CHECK(pParse(hstr, &cnt, (void ***)g_ro_page) == E_POINTER, "RoParseTypeName(ro parts)");
                    pDelStr(hstr);
                }
            }
        }
    }

    /* 3b. Deep nested WS_CHILD window chain (80 levels > old cap of 64) + WindowFromPoint */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"H59DeepWinCls";
        RegisterClassW(&wc);

        const int DEPTH = 80;
        HWND chain[81];
        memset(chain, 0, sizeof chain);
        chain[0] = CreateWindowExW(0, L"H59DeepWinCls", L"root", WS_POPUP | WS_VISIBLE,
                                   100, 100, 200, 200, NULL, NULL, wc.hInstance, NULL);
        CHECK(chain[0] != NULL, "CreateWindowExW root");
        if (chain[0]) {
            for (int i = 1; i <= DEPTH; i++) {
                chain[i] = CreateWindowExW(0, L"H59DeepWinCls", L"child", WS_CHILD | WS_VISIBLE,
                                           0, 0, 200, 200, chain[i - 1], NULL, wc.hInstance, NULL);
                if (!chain[i]) { CHECK(0, "CreateWindowExW child %d", i); break; }
            }
            if (chain[DEPTH]) {
                POINT pt = { 150, 150 };
                HWND hit = WindowFromPoint(pt);
                CHECK(hit == chain[DEPTH], "WindowFromPoint(80-deep) got=%p want=%p (depth64=%p)",
                      (void *)hit, (void *)chain[DEPTH], (void *)chain[64]);
            }
            DestroyWindow(chain[0]);
        }
    }

    /* 3c. Deep nested Job objects (75 levels > old cap of 64 in job_is_ancestor_locked) */
    {
        const int DEPTH = 75;
        HANDLE jobs[75];
        memset(jobs, 0, sizeof jobs);
        int ok_all = 1;
        for (int i = 0; i < DEPTH; i++) {
            jobs[i] = CreateJobObjectW(NULL, NULL);
            if (!jobs[i] || !AssignProcessToJobObject(jobs[i], GetCurrentProcess())) {
                CHECK(0, "nested job %d failed err=%lu", i, (unsigned long)GetLastError());
                ok_all = 0;
                break;
            }
        }
        if (ok_all) {
            BOOL in_root = FALSE, in_leaf = FALSE;
            CHECK(IsProcessInJob(GetCurrentProcess(), jobs[0], &in_root) && in_root,
                  "IsProcessInJob(75-deep root) in=%d", in_root);
            CHECK(IsProcessInJob(GetCurrentProcess(), jobs[DEPTH - 1], &in_leaf) && in_leaf,
                  "IsProcessInJob(75-deep leaf) in=%d", in_leaf);
        }
        for (int i = DEPTH - 1; i >= 0; i--) if (jobs[i]) CloseHandle(jobs[i]);
    }
}

int main(void)
{
    init_bad_pages();
    test_h59_av01();
    test_h59_av02();
    test_h59_lim01();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H59_P0_AV_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H59_P0_AV_1440 OK\n");
    return 0;
}
