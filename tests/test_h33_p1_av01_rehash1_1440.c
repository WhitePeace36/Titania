/*
 * Bug Hunt 33 P1 Wave 7 regression test (w1440-h33-p1-av01-rehash1):
 *   - H33-AV-01 [P1]: unordered_map / unordered_set rehash OOM probes across GCC prime boundaries
 *     (1 -> 13 -> 29 -> 59 -> 127) in wnf, session (LSA + WTS), imm, menu, orpc, kernel32_more,
 *     kernel32_console_vdm_ext, kernel32_nls_cal_ext, kernelbase_internal_ext, kernelbase_win10_sec,
 *     and file.
 *   - H33-PERF-06 [P2]: WinRT HSTRING lifecycle & comparison exports (0-XMM hot paths, NULL/RO/NOACCESS
 *     probes, multi-page >8 KiB slow-path probes, non-NUL-terminated refs, fake RO hstr refcount fault).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;
typedef void *HSTRING_T;

typedef struct {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
} HSTR_HDR_T;

typedef struct {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
    int refs;
} FAKE_HSTR_T;

typedef struct {
    ULONG_PTR TargetAddress;
    ULONG_PTR Flags;
} EH_TARGET_T;

/* 1. H33-PERF-06 + H33-AV-01: WinRT HSTRING lifecycle/compare + NULL/RO/NOACCESS/multi-page probes */
static void test_session_hstring(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;

    typedef HRESULT (WINAPI *pfn_create)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *pfn_ref)(const WCHAR *, UINT32, void *, HSTRING_T *);
    typedef HRESULT (WINAPI *pfn_del)(HSTRING_T);
    typedef HRESULT (WINAPI *pfn_dup)(HSTRING_T, HSTRING_T *);
    typedef HRESULT (WINAPI *pfn_cmp)(HSTRING_T, HSTRING_T, INT32 *);
    typedef HRESULT (WINAPI *pfn_cat)(HSTRING_T, HSTRING_T, HSTRING_T *);
    typedef const WCHAR *(WINAPI *pfn_raw)(HSTRING_T, UINT32 *);
    typedef UINT32 (WINAPI *pfn_len)(HSTRING_T);
    typedef BOOL (WINAPI *pfn_empty)(HSTRING_T);

    pfn_create fCreate = (pfn_create)GetProcAddress(combase, "WindowsCreateString");
    pfn_ref    fRef    = (pfn_ref)GetProcAddress(combase, "WindowsCreateStringReference");
    pfn_del    fDel    = (pfn_del)GetProcAddress(combase, "WindowsDeleteString");
    pfn_dup    fDup    = (pfn_dup)GetProcAddress(combase, "WindowsDuplicateString");
    pfn_cmp    fCmp    = (pfn_cmp)GetProcAddress(combase, "WindowsCompareStringOrdinal");
    pfn_cat    fCat    = (pfn_cat)GetProcAddress(combase, "WindowsConcatString");
    pfn_raw    fRaw    = (pfn_raw)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    pfn_len    fLen    = (pfn_len)GetProcAddress(combase, "WindowsGetStringLen");
    pfn_empty  fEmpty  = (pfn_empty)GetProcAddress(combase, "WindowsIsStringEmpty");
    CHECK(fCreate && fRef && fDel && fDup && fCmp && fCat && fRaw && fLen && fEmpty,
          "combase HSTRING exports resolved");
    if (!fCreate || !fRef || !fDel || !fDup || !fCmp || !fCat || !fRaw || !fLen || !fEmpty) return;

    /* Allocate 2 adjacent 4 KiB pages: page0 = RW (later RO), page1 = NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect page1 NOACCESS");

    /* Prepare a fake heap HSTRING (flags=0) on page0 before making page0 RO */
    FAKE_HSTR_T *ro_fake = (FAKE_HSTR_T *)(pages + 64);
    ro_fake->flags = 0;
    ro_fake->len = 3;
    ro_fake->reserved[0] = ro_fake->reserved[1] = 0;
    ro_fake->buf = L"abc";
    ro_fake->refs = 1;

    FAKE_HSTR_T *bad_buf_fake = (FAKE_HSTR_T *)(pages + 128);
    bad_buf_fake->flags = 1;
    bad_buf_fake->len = 4;
    bad_buf_fake->reserved[0] = bad_buf_fake->reserved[1] = 0;
    bad_buf_fake->buf = (const WCHAR *)(pages + 4096);

    /* Put a WCHAR string starting near end of page0 so it crosses into NOACCESS page1 */
    WCHAR *cross_s = (WCHAR *)(pages + 4096 - 4);
    cross_s[0] = L'x';
    cross_s[1] = L'y';

    CHECK(VirtualProtect(pages, 4096, PAGE_READONLY, &oldp), "VirtualProtect page0 READONLY");
    HSTRING_T *ro_out = (HSTRING_T *)pages;
    INT32 *ro_cmp = (INT32 *)(pages + 16);
    void *ro_hdr = (void *)(pages + 32);
    const WCHAR *noacc_w = (const WCHAR *)(pages + 4096);

    /* Basic lifecycle & error probes */
    HSTRING_T s1 = NULL, s2 = NULL, dup = NULL, cat = NULL, ref = NULL;
    HSTR_HDR_T hdr;
    UINT32 ulen = 99;
    INT32 cmp = 99;

    CHECK(fCreate(L"hello", 5, NULL) == E_INVALIDARG, "CreateString(NULL out)");
    CHECK(fCreate(L"hello", 5, ro_out) == E_POINTER, "CreateString(RO out)");
    CHECK(fCreate(NULL, 3, &s1) == E_POINTER && s1 == NULL, "CreateString(NULL s, n>0)");
    CHECK(fCreate(noacc_w, 3, &s1) == E_POINTER && s1 == NULL, "CreateString(NOACCESS s)");
    CHECK(fCreate(cross_s, 4, &s1) == E_POINTER && s1 == NULL, "CreateString(cross-page NOACCESS s)");
    CHECK(fCreate(NULL, 0, &s1) == S_OK && s1 == NULL, "CreateString(NULL, 0)");
    CHECK(fCreate(L"alpha", 5, &s1) == S_OK && s1 != NULL, "CreateString(alpha)");
    CHECK(fLen(s1) == 5 && !fEmpty(s1) && wcscmp(fRaw(s1, &ulen), L"alpha") == 0 && ulen == 5, "s1 props");

    CHECK(fRef(L"beta", 4, NULL, &ref) == E_INVALIDARG, "CreateStringReference(NULL hdr)");
    CHECK(fRef(L"beta", 4, &hdr, NULL) == E_INVALIDARG, "CreateStringReference(NULL out)");
    CHECK(fRef(L"beta", 4, &hdr, ro_out) == E_POINTER, "CreateStringReference(RO out)");
    CHECK(fRef(L"beta", 4, ro_hdr, &ref) == E_POINTER, "CreateStringReference(RO hdr)");
    CHECK(fRef(NULL, 2, &hdr, &ref) == E_POINTER && ref == NULL, "CreateStringReference(NULL s, 2)");
    CHECK(fRef(noacc_w, 2, &hdr, &ref) == E_POINTER && ref == NULL, "CreateStringReference(NOACCESS s)");
    CHECK(fRef(cross_s, 4, &hdr, &ref) == E_POINTER && ref == NULL, "CreateStringReference(cross-page NOACCESS)");
    CHECK(fRef(L"betaX", 4, &hdr, &ref) == (HRESULT)0x80000017, "CreateStringReference(not nul-terminated)");
    CHECK(fRef(L"X", 0, &hdr, &ref) == (HRESULT)0x80000017, "CreateStringReference(n=0 not nul-terminated)");
    CHECK(fRef(L"", 0, &hdr, &ref) == S_OK && ref == NULL, "CreateStringReference(empty)");
    CHECK(fRef(L"beta", 4, &hdr, &ref) == S_OK && ref == (HSTRING_T)&hdr, "CreateStringReference(beta)");

    CHECK(fDup(s1, NULL) == E_INVALIDARG, "DuplicateString(NULL out)");
    CHECK(fDup(s1, ro_out) == E_POINTER, "DuplicateString(RO out)");
    CHECK(fDup((HSTRING_T)ro_fake, &dup) == E_POINTER && dup == NULL, "DuplicateString(RO fake hstr refs fault)");
    CHECK(fDup((HSTRING_T)noacc_w, &dup) == E_POINTER && dup == NULL, "DuplicateString(NOACCESS hstr)");
    CHECK(fDup(NULL, &dup) == S_OK && dup == NULL, "DuplicateString(NULL)");
    CHECK(fDup(s1, &dup) == S_OK && dup == s1, "DuplicateString(heap -> refcount same ptr)");
    CHECK(fDel(dup) == S_OK, "DeleteString(dup)");
    CHECK(fDup(ref, &s2) == S_OK && s2 != NULL && s2 != ref, "DuplicateString(ref -> deep copy)");
    CHECK(wcscmp(fRaw(s2, &ulen), L"beta") == 0 && ulen == 4, "s2 == beta");

    CHECK(fCmp(s1, s2, NULL) == E_INVALIDARG, "CompareStringOrdinal(NULL out)");
    CHECK(fCmp(s1, s2, ro_cmp) == E_POINTER, "CompareStringOrdinal(RO out)");
    CHECK(fCmp((HSTRING_T)bad_buf_fake, s2, &cmp) == E_POINTER, "CompareStringOrdinal(NOACCESS buf)");
    CHECK(fCmp(s1, s1, &cmp) == S_OK && cmp == 0, "Compare(s1, s1) == 0");
    CHECK(fCmp(s1, s2, &cmp) == S_OK && cmp == -1, "Compare(alpha, beta) == -1");
    CHECK(fCmp(s2, s1, &cmp) == S_OK && cmp == 1, "Compare(beta, alpha) == 1");
    CHECK(fCmp(NULL, s1, &cmp) == S_OK && cmp == -1, "Compare(NULL, alpha) == -1");
    CHECK(fCmp(s1, NULL, &cmp) == S_OK && cmp == 1, "Compare(alpha, NULL) == 1");
    CHECK(fCmp(NULL, NULL, &cmp) == S_OK && cmp == 0, "Compare(NULL, NULL) == 0");

    CHECK(fCat(s1, s2, NULL) == E_INVALIDARG, "ConcatString(NULL out)");
    CHECK(fCat(s1, s2, ro_out) == E_POINTER, "ConcatString(RO out)");
    CHECK(fCat((HSTRING_T)bad_buf_fake, s2, &cat) == E_POINTER && cat == NULL, "ConcatString(NOACCESS buf)");
    CHECK(fCat(s1, ref, &cat) == S_OK && cat != NULL, "ConcatString(alpha + beta)");
    CHECK(wcscmp(fRaw(cat, &ulen), L"alphabeta") == 0 && ulen == 9, "cat == alphabeta");
    CHECK(fDel(cat) == S_OK, "DeleteString(cat)");
    CHECK(fCat(NULL, s1, &cat) == S_OK && cat == s1, "ConcatString(NULL, s1) -> dup s1");
    CHECK(fDel(cat) == S_OK, "DeleteString(cat2)");

    /* Multi-page (>8 KiB) HSTRING create/ref/compare/concat to exercise hstr_probe_read_slow */
    const UINT32 BIG_N = 5000;
    WCHAR *big_a = (WCHAR *)calloc(BIG_N + 1, sizeof(WCHAR));
    WCHAR *big_b = (WCHAR *)calloc(BIG_N + 1, sizeof(WCHAR));
    CHECK(big_a && big_b, "alloc multi-page test buffers");
    if (big_a && big_b) {
        for (UINT32 i = 0; i < BIG_N; i++) { big_a[i] = L'A'; big_b[i] = L'A'; }
        big_b[BIG_N - 1] = L'B';
        HSTRING_T ha = NULL, hb = NULL, hcat = NULL;
        HSTR_HDR_T hbh;
        CHECK(fCreate(big_a, BIG_N, &ha) == S_OK && ha != NULL, "CreateString(5000 WCHARs)");
        CHECK(fRef(big_b, BIG_N, &hbh, &hb) == S_OK && hb == (HSTRING_T)&hbh, "CreateStringReference(5000 WCHARs)");
        CHECK(fCmp(ha, hb, &cmp) == S_OK && cmp == -1, "Compare(big_a, big_b) == -1");
        CHECK(fCat(ha, hb, &hcat) == S_OK && hcat != NULL && fLen(hcat) == BIG_N * 2, "Concat(big_a, big_b)");
        CHECK(fDel(hcat) == S_OK && fDel(ha) == S_OK && fDel(hb) == S_OK, "Delete big HSTRINGs");
    }
    free(big_a);
    free(big_b);

    CHECK(fDel(ref) == S_OK && fDel(s1) == S_OK && fDel(s2) == S_OK && fDel(NULL) == S_OK, "DeleteString cleanup");
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* 2. H33-AV-01: WNF states across 1->13->29->59->127 prime rehash boundaries */
static void test_wnf_rehash(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll)");
    if (!ntdll) return;

    typedef NTSTATUS_T (WINAPI *pfn_create)(uint64_t *, ULONG, ULONG, BOOL, const void *, ULONG, const void *);
    typedef NTSTATUS_T (WINAPI *pfn_pub)(uint64_t, const void *, const void *, ULONG, const void *, ULONG, BOOL);
    typedef NTSTATUS_T (WINAPI *pfn_query)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS_T (WINAPI *pfn_del)(const uint64_t *);

    pfn_create fCreate = (pfn_create)GetProcAddress(ntdll, "NtCreateWnfStateName");
    pfn_pub    fPub    = (pfn_pub)GetProcAddress(ntdll, "RtlPublishWnfStateData");
    pfn_query  fQuery  = (pfn_query)GetProcAddress(ntdll, "NtQueryWnfStateData");
    pfn_del    fDel    = (pfn_del)GetProcAddress(ntdll, "NtDeleteWnfStateName");
    CHECK(fCreate && fPub && fQuery && fDel, "WNF exports resolved");
    if (!fCreate || !fPub || !fQuery || !fDel) return;

    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    const int N = 70;
    uint64_t names[70];
    memset(names, 0, sizeof(names));
    for (int i = 0; i < N; i++) {
        /* Lifetime=3 (Temporary), DataScope=2 (User); Win11 rejects Temporary+Process and NULL SD */
        NTSTATUS_T st = fCreate(&names[i], 3, 2, FALSE, NULL, 256, &sd);
        CHECK(st == 0 && names[i] != 0, "NtCreateWnfStateName[%d] st=0x%lx", i, (unsigned long)st);
        uint32_t payload = (uint32_t)(0xA5000000u + (uint32_t)i);
        st = fPub(names[i], NULL, &payload, sizeof(payload), NULL, 0, FALSE);
        CHECK(st == 0, "RtlPublishWnfStateData[%d] st=0x%lx", i, (unsigned long)st);
    }
    /* Also publish 70 distinct synthetic state names directly through tt_wnf_rtl_publish (insert path) */
    for (int i = 0; i < N; i++) {
        uint64_t synth = (1ull | (3ull << 4) | (3ull << 6) | ((uint64_t)(0x70000 + i) << 11)) ^ 0x41C64E6DA3BC0074ull;
        uint32_t payload = (uint32_t)(0x5A000000u + (uint32_t)i);
        NTSTATUS_T st = fPub(synth, NULL, &payload, sizeof(payload), NULL, 0, FALSE);
        CHECK(st == 0, "RtlPublishWnfStateData(synth %d) st=0x%lx", i, (unsigned long)st);
        uint32_t got = 0;
        ULONG stamp = 0, sz = sizeof(got);
        st = fQuery(&synth, NULL, NULL, &stamp, &got, &sz);
        CHECK(st == 0 && stamp >= 1 && sz == sizeof(got) && got == payload,
              "NtQueryWnfStateData(synth %d) st=0x%lx got=0x%x", i, (unsigned long)st, got);
        fDel(&synth);
    }
    for (int i = 0; i < N; i++) {
        if (names[i]) CHECK(fDel(&names[i]) == 0, "NtDeleteWnfStateName[%d]", i);
    }
}

/* 3. H33-AV-01: session.cpp LSA + WTS server handle maps across 1->13->29->59 */
static void test_session_maps_rehash(void)
{
    HMODULE secur32 = LoadLibraryA("secur32.dll");
    HMODULE wtsapi  = LoadLibraryA("wtsapi32.dll");
    CHECK(secur32 != NULL && wtsapi != NULL, "LoadLibrary secur32/wtsapi32");

    if (secur32) {
        typedef NTSTATUS_T (WINAPI *pfn_conn)(HANDLE *);
        typedef NTSTATUS_T (WINAPI *pfn_dereg)(HANDLE);
        pfn_conn fConn = (pfn_conn)GetProcAddress(secur32, "LsaConnectUntrusted");
        pfn_dereg fDereg = (pfn_dereg)GetProcAddress(secur32, "LsaDeregisterLogonProcess");
        CHECK(fConn && fDereg, "LSA exports resolved");
        if (fConn && fDereg) {
            HANDLE hs[70];
            memset(hs, 0, sizeof(hs));
            for (int i = 0; i < 70; i++) {
                NTSTATUS_T st = fConn(&hs[i]);
                CHECK(st == 0 && hs[i] != NULL, "LsaConnectUntrusted[%d] st=0x%lx", i, (unsigned long)st);
            }
            for (int i = 0; i < 70; i++) {
                if (hs[i]) CHECK(fDereg(hs[i]) == 0, "LsaDeregisterLogonProcess[%d]", i);
            }
        }
    }
    if (wtsapi) {
        typedef HANDLE (WINAPI *pfn_open)(LPWSTR);
        typedef void (WINAPI *pfn_close)(HANDLE);
        pfn_open fOpen = (pfn_open)GetProcAddress(wtsapi, "WTSOpenServerW");
        pfn_close fClose = (pfn_close)GetProcAddress(wtsapi, "WTSCloseServer");
        CHECK(fOpen && fClose, "WTS exports resolved");
        if (fOpen && fClose) {
            HANDLE hs[70];
            memset(hs, 0, sizeof(hs));
            WCHAR local_srv[] = L".";
            for (int i = 0; i < 70; i++) {
                hs[i] = fOpen(local_srv);
                CHECK(hs[i] != NULL, "WTSOpenServerW[%d]", i);
            }
            for (int i = 0; i < 70; i++) {
                if (hs[i]) fClose(hs[i]);
            }
        }
    }
}

/* 4. H33-AV-01: imm.cpp + menu.cpp descendant sets & IMM tables across 1->13->29->59 */
static void CALLBACK cancel_menu_timer(HWND hwnd, UINT msg, UINT_PTR id, DWORD t)
{
    (void)msg; (void)t;
    KillTimer(hwnd, id);
    EndMenu();
    PostMessageW(hwnd, WM_CANCELMODE, 0, 0);
}

static void test_imm_and_menu_rehash(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H33RehashTestWnd";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"P", WS_OVERLAPPEDWINDOW,
                                  0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    if (!parent) return;

    HWND children[70];
    memset(children, 0, sizeof(children));
    for (int i = 0; i < 70; i++) {
        children[i] = CreateWindowExW(0, wc.lpszClassName, L"C", WS_CHILD,
                                      0, 0, 10, 10, parent, NULL, wc.hInstance, NULL);
        CHECK(children[i] != NULL, "CreateWindowExW child[%d]", i);
    }

    HMODULE imm32 = LoadLibraryA("imm32.dll");
    CHECK(imm32 != NULL, "LoadLibrary(imm32)");
    if (imm32) {
        typedef HANDLE (WINAPI *pfn_create)(void);
        typedef BOOL (WINAPI *pfn_destroy)(HANDLE);
        typedef BOOL (WINAPI *pfn_assoc_ex)(HWND, HANDLE, DWORD);
        typedef BOOL (WINAPI *pfn_reg_cli)(void *, HINSTANCE);
        typedef BOOL (WINAPI *pfn_con_ime)(HWND, BOOL);
        pfn_create fCreate = (pfn_create)GetProcAddress(imm32, "ImmCreateContext");
        pfn_destroy fDestroy = (pfn_destroy)GetProcAddress(imm32, "ImmDestroyContext");
        pfn_assoc_ex fAssocEx = (pfn_assoc_ex)GetProcAddress(imm32, "ImmAssociateContextEx");
        pfn_reg_cli fRegCli = (pfn_reg_cli)GetProcAddress(imm32, "ImmRegisterClient");
        pfn_con_ime fConIme = (pfn_con_ime)GetProcAddress(imm32, "ImmSetActiveContextConsoleIME");
        if (fCreate && fDestroy && fAssocEx) {
            HANDLE himc = fCreate();
            CHECK(himc != NULL, "ImmCreateContext");
            if (himc) {
                CHECK(fAssocEx(parent, himc, 0x0001 /* IACE_CHILDREN */), "ImmAssociateContextEx(70 children)");
                CHECK(fAssocEx(parent, NULL, 0x0010 | 0x0001 /* IACE_DEFAULT|IACE_CHILDREN */), "ImmAssociateContextEx(restore)");
                CHECK(fDestroy(himc), "ImmDestroyContext");
            }
        }
        if (fRegCli) {
            void *dummy_shared = (void *)&children[0];
            for (int i = 0; i < 70; i++) {
                CHECK(fRegCli(dummy_shared, (HINSTANCE)(uintptr_t)(0x100000u + (uintptr_t)i * 0x1000u)),
                      "ImmRegisterClient[%d]", i);
            }
        }
        if (fConIme) {
            for (int i = 0; i < 70; i++) {
                if (children[i]) CHECK(fConIme(children[i], (i & 1) ? TRUE : FALSE),
                                       "ImmSetActiveContextConsoleIME[%d]", i);
            }
        }
    }

    /* Exercise menu.cpp repaint_under() over 70 child windows */
    HMENU hmenu = CreatePopupMenu();
    CHECK(hmenu != NULL, "CreatePopupMenu");
    if (hmenu) {
        AppendMenuW(hmenu, MF_STRING, 1, L"Item");
        SetTimer(parent, 1, 20, cancel_menu_timer);
        TrackPopupMenuEx(hmenu, TPM_NONOTIFY | TPM_RETURNCMD, 0, 0, parent, NULL);
        KillTimer(parent, 1);
        DestroyMenu(hmenu);
    }

    DestroyWindow(parent);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* 5. H33-AV-01: kernel32_more, kernel32_console_vdm_ext, kernel32_nls_cal_ext,
 *    kernelbase_internal_ext, kernelbase_win10_sec across 1->13->29->59 */
static void test_kernel_maps_rehash(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    CHECK(k32 != NULL && kb != NULL, "GetModuleHandle kernel32/kernelbase");

    /* kernel32_more: g_vol_iters (70 live FindFirstVolumeW handles) + vdl_map (70 extended files) */
    HANDLE vhs[70];
    memset(vhs, 0, sizeof(vhs));
    for (int i = 0; i < 70; i++) {
        WCHAR vbuf[128];
        vhs[i] = FindFirstVolumeW(vbuf, 128);
        CHECK(vhs[i] != INVALID_HANDLE_VALUE, "FindFirstVolumeW[%d] err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 70; i++) {
        if (vhs[i] && vhs[i] != INVALID_HANDLE_VALUE)
            CHECK(FindVolumeClose(vhs[i]), "FindVolumeClose[%d]", i);
    }

    WCHAR tmp_dir[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        WCHAR fpath[MAX_PATH];
        for (int i = 0; i < 70; i++) {
            swprintf(fpath, MAX_PATH, L"%sh33_vdl_%lu_%d.tmp", tmp_dir, (unsigned long)GetCurrentProcessId(), i);
            HANDLE fh = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW vdl[%d]", i);
            if (fh != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER li;
                li.QuadPart = 4096;
                CHECK(SetFilePointerEx(fh, li, NULL, FILE_BEGIN) && SetEndOfFile(fh), "SetEndOfFile vdl[%d]", i);
                CloseHandle(fh);
                DeleteFileW(fpath);
            }
        }
    }

    /* kernel32_console_vdm_ext: SetConsoleNumberOfCommandsW (70 distinct exe names) */
    if (k32) {
        typedef BOOL (WINAPI *pfn_snc)(DWORD, LPCWSTR);
        pfn_snc fSnc = (pfn_snc)GetProcAddress(k32, "SetConsoleNumberOfCommandsW");
        if (fSnc) {
            WCHAR ename[64];
            for (int i = 0; i < 70; i++) {
                swprintf(ename, 64, L"h33_exe_%d.exe", i);
                CHECK(fSnc((DWORD)(10 + i), ename), "SetConsoleNumberOfCommandsW[%d]", i);
            }
        }
        /* kernel32_nls_cal_ext: HeapSetFlags (70 distinct private heaps) */
        typedef BOOL (WINAPI *pfn_hsf)(HANDLE, DWORD);
        pfn_hsf fHsf = (pfn_hsf)GetProcAddress(k32, "HeapSetFlags");
        if (fHsf) {
            HANDLE heaps[70];
            memset(heaps, 0, sizeof(heaps));
            for (int i = 0; i < 70; i++) {
                heaps[i] = HeapCreate(0, 4096, 0);
                CHECK(heaps[i] != NULL, "HeapCreate[%d]", i);
                if (heaps[i]) CHECK(fHsf(heaps[i], 0), "HeapSetFlags[%d]", i);
            }
            for (int i = 0; i < 70; i++) {
                if (heaps[i]) HeapDestroy(heaps[i]);
            }
        }
    }

    /* kernelbase_internal_ext: BaseUpdateAppcompatCache (70 distinct names) */
    if (kb) {
        typedef BOOL (WINAPI *pfn_ac)(LPCWSTR, HANDLE, BOOL);
        pfn_ac fAc = (pfn_ac)GetProcAddress(kb, "BaseUpdateAppcompatCache");
        if (fAc) {
            WCHAR aname[64];
            for (int i = 0; i < 70; i++) {
                swprintf(aname, 64, L"C:\\h33_ac_%d.exe", i);
                CHECK(fAc(aname, NULL, FALSE), "BaseUpdateAppcompatCache(add %d)", i);
            }
            for (int i = 0; i < 70; i++) {
                swprintf(aname, 64, L"C:\\h33_ac_%d.exe", i);
                CHECK(fAc(aname, NULL, TRUE), "BaseUpdateAppcompatCache(rm %d)", i);
            }
        }

        /* kernelbase_win10_sec: SetProcessDynamicEHContinuationTargets (70 batch add + remove) + SetProtectedPolicy (70 GUIDs) */
        typedef BOOL (WINAPI *pfn_eh)(HANDLE, USHORT, EH_TARGET_T *);
        pfn_eh fEh = (pfn_eh)GetProcAddress(kb, "SetProcessDynamicEHContinuationTargets");
        if (fEh) {
            EH_TARGET_T targets[70];
            for (int i = 0; i < 70; i++) {
                targets[i].TargetAddress = (ULONG_PTR)(0x100000u + (uintptr_t)i * 16u);
                targets[i].Flags = 1u; /* ADD */
            }
            CHECK(fEh(GetCurrentProcess(), 70, targets), "SetProcessDynamicEHContinuationTargets(add 70)");
            for (int i = 0; i < 70; i++) targets[i].Flags = 0u; /* REMOVE */
            CHECK(fEh(GetCurrentProcess(), 70, targets), "SetProcessDynamicEHContinuationTargets(rm 70)");
        }

        typedef BOOL (WINAPI *pfn_spp)(const GUID *, ULONG_PTR, ULONG_PTR *);
        pfn_spp fSpp = (pfn_spp)GetProcAddress(kb, "SetProtectedPolicy");
        if (fSpp) {
            for (int i = 0; i < 70; i++) {
                GUID g = { (DWORD)(0x33000000u + (DWORD)i), 0x1440, 0x4333, { 1, 2, 3, 4, 5, 6, 7, (BYTE)i } };
                ULONG_PTR oldv = 0;
                CHECK(fSpp(&g, (ULONG_PTR)(i + 1), &oldv), "SetProtectedPolicy[%d]", i);
            }
        }
    }
}

/* 6. H33-AV-01: orpc.cpp exports/by_identity map growth across 1->13->29->59 */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyObj;

static HRESULT STDMETHODCALLTYPE dummy_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dummy_addref(IUnknown *This)
{
    return (ULONG)InterlockedIncrement(&((DummyObj *)This)->refs);
}
static ULONG STDMETHODCALLTYPE dummy_release(IUnknown *This)
{
    LONG r = InterlockedDecrement(&((DummyObj *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_orpc_rehash(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IStream *stms[70];
    DummyObj *objs[70];
    memset(stms, 0, sizeof(stms));
    memset(objs, 0, sizeof(objs));
    for (int i = 0; i < 70; i++) {
        objs[i] = (DummyObj *)calloc(1, sizeof(DummyObj));
        objs[i]->lpVtbl = &g_dummy_vtbl;
        objs[i]->refs = 1;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stms[i]);
        CHECK(SUCCEEDED(hr) && stms[i] != NULL, "CreateStreamOnHGlobal[%d]", i);
        if (SUCCEEDED(hr) && stms[i]) {
            hr = CoMarshalInterface(stms[i], &IID_IUnknown, (IUnknown *)objs[i], MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            CHECK(SUCCEEDED(hr), "CoMarshalInterface[%d] hr=0x%lx", i, (unsigned long)hr);
        }
    }
    for (int i = 0; i < 70; i++) {
        if (stms[i]) {
            LARGE_INTEGER z;
            z.QuadPart = 0;
            stms[i]->lpVtbl->Seek(stms[i], z, STREAM_SEEK_SET, NULL);
            CoReleaseMarshalData(stms[i]);
            stms[i]->lpVtbl->Release(stms[i]);
        }
        if (objs[i]) objs[i]->lpVtbl->Release((IUnknown *)objs[i]);
    }
    CoUninitialize();
}

int main(void)
{
    test_session_hstring();
    test_wnf_rehash();
    test_session_maps_rehash();
    test_imm_and_menu_rehash();
    test_kernel_maps_rehash();
    test_orpc_rehash();

    if (g_fails == 0) {
        printf("TEST_H33_P1_AV01_REHASH1_1440 OK\n");
        return 0;
    }
    printf("TEST_H33_P1_AV01_REHASH1_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
