/*
 * Regression tests for Hunt 53+54 P0/P1 Core/Loader/User32/D3DRM/Spawn closure wave:
 *   - gdi.cpp (H54-AV-02): CreatePalette single-snapshot tt_probe_peek_copy (header & partial-unmapped entries)
 *   - gdi_opm_icm_dpi.cpp (H54-PRF-08): CheckColorsInGamut shared GDI lock & invalid DC handling
 *   - user32_window.cpp (H54-UNI-04, H54-PRF-05, H54-PRF-10): >64 deep child tree EnumChildWindows/RedrawWindow,
 *     >32 deep owned topmost propagation, ShowWindow/DestroyWindow
 *   - user32.cpp (H54-PRF-05): RegisterClassExW / SetClassLongPtrW / UnregisterClassW
 *   - ntdll_obj.cpp (H54-UNI-04, H54-UNI-05): >8 NT symlink chain (15 hops), 2-hop symlink cycle rejection,
 *     KeepLastError preservation
 *   - kernel32_heap.cpp (H54-UNI-03, H54-UNI-05): GlobalMemoryStatusEx, RtlGetProcessHeaps/RtlValidateHeap KeepLastError
 *   - kernel32_vm.cpp (H54-UNI-03): VirtualQuery
 *   - spawn.cpp (H54-PRF-07): Job object assign/contains/set/query
 *   - process_env.cpp (H54-PRF-05): ExpandEnvironmentStringsW
 *   - security_objects.cpp (H54-UNI-04): >64 deep directory tree GetFileSecurityW
 *   - d3drm.cpp (H54-UNI-04, H54-AV-01): >32 nested .x Frame load + bad COM vtable InitFromSurface
 *   - dwrite_fontset.cpp (H54-COM-02): FontFaceReference Release invokes guest IDWriteFontFile::Release cleanly
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (err=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        failures++; \
    } \
} while (0)

/* ---- 1. GDI CreatePalette & CheckColorsInGamut ---- */
static void test_gdi(void)
{
    /* Valid palette */
    BYTE pal_buf[sizeof(LOGPALETTE) + 3 * sizeof(PALETTEENTRY)];
    LOGPALETTE *lp = (LOGPALETTE *)pal_buf;
    lp->palVersion = 0x0300;
    lp->palNumEntries = 4;
    for (int i = 0; i < 4; i++) {
        lp->palPalEntry[i].peRed = (BYTE)(i * 40);
        lp->palPalEntry[i].peGreen = (BYTE)(i * 20);
        lp->palPalEntry[i].peBlue = (BYTE)(i * 10);
        lp->palPalEntry[i].peFlags = 0;
    }
    HPALETTE hpal = CreatePalette(lp);
    CHECK(hpal != NULL, "CreatePalette valid");
    if (hpal) {
        PALETTEENTRY out[4] = {};
        UINT got = GetPaletteEntries(hpal, 0, 4, out);
        CHECK(got == 4 && out[2].peRed == 80 && out[3].peBlue == 30, "GetPaletteEntries match");
        DeleteObject(hpal);
    }

    /* Header readable at page end, entries cross into PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        LOGPALETTE *edge = (LOGPALETTE *)(pages + 4096 - 4);
        edge->palVersion = 0x0300;
        edge->palNumEntries = 4;
        HPALETTE bad = CreatePalette(edge);
        CHECK(bad == NULL, "CreatePalette rejects unreadable entries without crash");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* CheckColorsInGamut (gdi_opm_icm_dpi.cpp shared lock) */
    typedef BOOL (WINAPI *ccig_t)(HDC, void *, void *, DWORD);
    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    ccig_t pCCIG = gdi32 ? (ccig_t)GetProcAddress(gdi32, "CheckColorsInGamut") : NULL;
    CHECK(pCCIG != NULL, "GetProcAddress CheckColorsInGamut");
    if (pCCIG) {
        BYTE rgb[6] = { 10, 20, 30, 200, 150, 100 };
        BYTE res[2] = { 0xFF, 0xFF };
        SetLastError(0);
        CHECK(!pCCIG((HDC)(uintptr_t)0xDEAD, rgb, res, 2) && GetLastError() == ERROR_INVALID_HANDLE,
              "CheckColorsInGamut rejects invalid HDC");
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL, "CreateCompatibleDC");
        if (hdc) {
            CHECK(pCCIG(hdc, rgb, res, 2), "CheckColorsInGamut valid DC");
            DeleteDC(hdc);
        }
    }
}

/* ---- 2. User32 >64 deep child tree + >32 deep owned topmost + class/window WINAPI ---- */
static int g_enum_count = 0;
static BOOL CALLBACK enum_child_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd;
    (void)lp;
    g_enum_count++;
    return TRUE;
}

static void test_user32_deep(void)
{
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H54DeepCls1440";
    ATOM a = RegisterClassExW(&wc);
    CHECK(a != 0, "RegisterClassExW");

    /* 75-level deep child window hierarchy (> 64!) */
    enum { CHILD_DEPTH = 75 };
    HWND chain[CHILD_DEPTH] = {};
    chain[0] = CreateWindowExW(0, L"H54DeepCls1440", L"root", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(chain[0] != NULL, "CreateWindowExW root");
    SetClassLongPtrW(chain[0], GCLP_HBRBACKGROUND, (LONG_PTR)(uintptr_t)GetStockObject(WHITE_BRUSH));
    ShowWindow(chain[0], SW_SHOW);
    for (int i = 1; i < CHILD_DEPTH && chain[i - 1]; i++) {
        chain[i] = CreateWindowExW(0, L"H54DeepCls1440", L"c", WS_CHILD | WS_VISIBLE,
                                   0, 0, 100, 100, chain[i - 1], NULL, wc.hInstance, NULL);
    }
    CHECK(chain[CHILD_DEPTH - 1] != NULL, "75-level nested child created");

    g_enum_count = 0;
    CHECK(EnumChildWindows(chain[0], enum_child_cb, 0), "EnumChildWindows returns TRUE");
    CHECK(g_enum_count == CHILD_DEPTH - 1, "EnumChildWindows visits all 74 nested descendants (>64)");

    /* Validate all, then invalidate root with RDW_ALLCHILDREN and verify deepest child gets dirty */
    RedrawWindow(chain[0], NULL, NULL, RDW_VALIDATE | RDW_ALLCHILDREN);
    RedrawWindow(chain[0], NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN);
    RECT ur = {};
    CHECK(GetUpdateRect(chain[CHILD_DEPTH - 1], &ur, FALSE), "RedrawWindow reaches depth 75 (>64)");

    CHECK(DestroyWindow(chain[0]), "DestroyWindow root");

    /* 36-level deep owned popup chain (> 32!) for topmost flag propagation */
    enum { OWN_DEPTH = 36 };
    HWND owned[OWN_DEPTH] = {};
    owned[0] = CreateWindowExW(0, L"H54DeepCls1440", L"o0", WS_OVERLAPPEDWINDOW,
                               10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    for (int i = 1; i < OWN_DEPTH && owned[i - 1]; i++) {
        owned[i] = CreateWindowExW(0, L"H54DeepCls1440", L"op", WS_POPUP,
                                   10, 10, 50, 50, owned[i - 1], NULL, wc.hInstance, NULL);
    }
    CHECK(owned[OWN_DEPTH - 1] != NULL, "36-level owned popup chain created");
    SetWindowPos(owned[0], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    LONG_PTR ex_deep = GetWindowLongPtrW(owned[OWN_DEPTH - 1], GWL_EXSTYLE);
    CHECK((ex_deep & WS_EX_TOPMOST) != 0, "WS_EX_TOPMOST propagates past depth 32 to level 36");
    CHECK(DestroyWindow(owned[0]), "DestroyWindow owned root");
    CHECK(UnregisterClassW(L"H54DeepCls1440", wc.hInstance), "UnregisterClassW");
}

/* ---- 3. NTDLL Object Namespace: 15-hop symlink chain + cycle detection + KeepLastError ---- */
typedef struct _UNICODE_STRING_T { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_T;
typedef struct _OBJECT_ATTRIBUTES_T {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_T *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;
typedef LONG NTSTATUS_T;

static void init_us(UNICODE_STRING_T *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}
static void init_oa(OBJECT_ATTRIBUTES_T *oa, HANDLE root, UNICODE_STRING_T *us)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

static void test_ntdll_symlinks(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_T (WINAPI *nt_cdir_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
    typedef NTSTATUS_T (WINAPI *nt_odir_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
    typedef NTSTATUS_T (WINAPI *nt_csym_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, UNICODE_STRING_T *);
    typedef NTSTATUS_T (WINAPI *nt_qev_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nt_cdir_t pCreateDir = (nt_cdir_t)GetProcAddress(nt, "NtCreateDirectoryObject");
    nt_odir_t pOpenDir = (nt_odir_t)GetProcAddress(nt, "NtOpenDirectoryObject");
    nt_csym_t pCreateSym = (nt_csym_t)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    nt_qev_t pQueryEv = (nt_qev_t)GetProcAddress(nt, "NtQueryEvent");
    CHECK(pCreateDir && pOpenDir && pCreateSym && pQueryEv, "ntdll obj exports resolved");
    if (!pCreateDir || !pOpenDir || !pCreateSym || !pQueryEv) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR base_name[128], tgt_name[160];
    swprintf(base_name, 128, L"\\BaseNamedObjects\\H54SymDir_%lu", (unsigned long)pid);
    UNICODE_STRING_T us;
    OBJECT_ATTRIBUTES_T oa;
    init_us(&us, base_name);
    init_oa(&oa, NULL, &us);
    HANDLE hBase = NULL;
    NTSTATUS_T st = pCreateDir(&hBase, 0xF000F /* DIRECTORY_ALL_ACCESS */, &oa);
    CHECK(st == 0 && hBase != NULL, "NtCreateDirectoryObject base");
    if (!hBase) return;

    /* Create target leaf directory inside hBase */
    WCHAR leaf_full[192];
    swprintf(leaf_full, 192, L"%ls\\TargetDir", base_name);
    init_us(&us, L"TargetDir");
    init_oa(&oa, hBase, &us);
    HANDLE hLeaf = NULL;
    st = pCreateDir(&hLeaf, 0xF000F, &oa);
    CHECK(st == 0 && hLeaf != NULL, "NtCreateDirectoryObject TargetDir");

    /* Chain 15 symlinks (> old cap 8, <= Win11 limit 32): L15 -> L14 -> ... -> L1 -> TargetDir */
    HANDLE syms[15] = {};
    for (int i = 0; i < 15; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"L%d", i + 1);
        if (i == 0) swprintf(tgt_name, 160, L"%ls\\TargetDir", base_name);
        else swprintf(tgt_name, 160, L"%ls\\L%d", base_name, i);
        UNICODE_STRING_T usn, ust;
        init_us(&usn, nm);
        init_us(&ust, tgt_name);
        init_oa(&oa, hBase, &usn);
        st = pCreateSym(&syms[i], 0xF0001, &oa, &ust);
        CHECK(st == 0 && syms[i] != NULL, "NtCreateSymbolicLinkObject chain link");
    }
    HANDLE hOpened = NULL;
    init_us(&us, L"L15");
    init_oa(&oa, hBase, &us);
    st = pOpenDir(&hOpened, 0x0001 /* DIRECTORY_QUERY */, &oa);
    CHECK(st == 0 && hOpened != NULL, "NtOpenDirectoryObject resolves 15-hop symlink chain (>8)");
    if (hOpened) CloseHandle(hOpened);

    /* Create 2-hop cycle CycA -> CycB -> CycA and verify fast ST_OBJECT_PATH_NOT_FOUND */
    HANDLE hCycA = NULL, hCycB = NULL;
    WCHAR tgtA[160], tgtB[160];
    swprintf(tgtA, 160, L"%ls\\CycB", base_name);
    swprintf(tgtB, 160, L"%ls\\CycA", base_name);
    UNICODE_STRING_T usA, usB, ustA, ustB;
    init_us(&usA, L"CycA"); init_us(&ustA, tgtA); init_oa(&oa, hBase, &usA);
    CHECK(pCreateSym(&hCycA, 0xF0001, &oa, &ustA) == 0, "create CycA");
    init_us(&usB, L"CycB"); init_us(&ustB, tgtB); init_oa(&oa, hBase, &usB);
    CHECK(pCreateSym(&hCycB, 0xF0001, &oa, &ustB) == 0, "create CycB");
    HANDLE hBad = NULL;
    init_oa(&oa, hBase, &usA);
    st = pOpenDir(&hBad, 0x0001, &oa);
    CHECK(st == (NTSTATUS_T)0xC000003A && hBad == NULL, "NtOpenDirectoryObject rejects symlink cycle");

    if (hCycA) CloseHandle(hCycA);
    if (hCycB) CloseHandle(hCycB);
    for (int i = 0; i < 15; i++) if (syms[i]) CloseHandle(syms[i]);
    if (hLeaf) CloseHandle(hLeaf);
    CloseHandle(hBase);

    /* KeepLastError on NtQueryEvent */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (ev) {
        DWORD info[2] = {};
        ULONG ret = 0;
        SetLastError(12345);
        CHECK(pQueryEv(ev, 0, info, sizeof(info), &ret) == 0, "NtQueryEvent succeeds");
        CHECK(GetLastError() == 12345, "NtQueryEvent preserves LastError (tt::KeepLastError)");
        CloseHandle(ev);
    }
}

/* ---- 4. Heap / VM / Spawn / Env ---- */
static void test_heap_vm_spawn_env(void)
{
    /* HeapKeepLastError -> tt::KeepLastError + GlobalMemoryStatusEx (/proc/self/maps tt_getline_str) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef DWORD (WINAPI *rgh_t)(DWORD, HANDLE *);
    rgh_t pRtlGetHeaps = (rgh_t)GetProcAddress(nt, "RtlGetProcessHeaps");
    CHECK(pRtlGetHeaps != NULL, "RtlGetProcessHeaps resolved");
    if (pRtlGetHeaps) {
        SetLastError(54321);
        DWORD n = pRtlGetHeaps(0, NULL);
        CHECK(n >= 1 && GetLastError() == 54321, "RtlGetProcessHeaps preserves LastError");
    }
    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    CHECK(GlobalMemoryStatusEx(&ms) && ms.ullTotalVirtual > 0, "GlobalMemoryStatusEx");

    MEMORY_BASIC_INFORMATION mbi = {};
    CHECK(VirtualQuery(&ms, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.RegionSize > 0, "VirtualQuery");

    /* Spawn job object (WINAPI job_*) */
    HANDLE hJob = CreateJobObjectW(NULL, NULL);
    CHECK(hJob != NULL, "CreateJobObjectW");
    if (hJob) {
        BOOL in_job = TRUE;
        CHECK(IsProcessInJob(GetCurrentProcess(), hJob, &in_job) && !in_job, "IsProcessInJob before assign");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION eli = {};
        eli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &eli, sizeof(eli)), "SetInformationJobObject");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION qli = {};
        DWORD rlen = 0;
        CHECK(QueryInformationJobObject(hJob, JobObjectExtendedLimitInformation, &qli, sizeof(qli), &rlen) &&
              (qli.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), "QueryInformationJobObject");
        CloseHandle(hJob);
    }

    /* ExpandEnvironmentStringsW (WINAPI expand_env) */
    CHECK(SetEnvironmentVariableW(L"TT_H54_ENV_VAR", L"hello_h54"), "SetEnvironmentVariableW");
    WCHAR ebuf[128] = {};
    DWORD elen = ExpandEnvironmentStringsW(L"pre_%TT_H54_ENV_VAR%_%TT_NO_SUCH_H54%_post", ebuf, 128);
    CHECK(elen > 0 && wcscmp(ebuf, L"pre_hello_h54_%TT_NO_SUCH_H54%_post") == 0, "ExpandEnvironmentStringsW parity");
    SetEnvironmentVariableW(L"TT_H54_ENV_VAR", NULL);
}

/* ---- 5. Security objects >64 deep directory tree ---- */
static void test_security_deep(void)
{
    WCHAR tmp[MAX_PATH] = {};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;
    WCHAR path[4096];
    swprintf(path, 4096, L"\\\\?\\%lsh54_sec_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "create root temp dir");
    size_t lens[72];
    int created = 0;
    for (int i = 0; i < 70; i++) {
        lens[i] = wcslen(path);
        wcscat(path, L"\\d");
        if (!CreateDirectoryW(path, NULL)) break;
        created++;
    }
    CHECK(created == 70, "created 70 nested directories (>64)");
    if (created == 70) {
        BYTE sd_buf[4096];
        DWORD need = 0;
        BOOL ok = GetFileSecurityW(path, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &need);
        CHECK(ok && need > 0, "GetFileSecurityW succeeds at depth 70 (>64)");
    }
    for (int i = created - 1; i >= 0; i--) {
        RemoveDirectoryW(path);
        path[lens[i]] = 0;
    }
    RemoveDirectoryW(path);
}

/* ---- 6. D3DRM: >32 nested .x Frame load + bad COM vtable InitFromSurface ---- */
typedef struct {
    void **lpVtbl;
} RawCom;

static void test_d3drm(void)
{
    HMODULE hmod = LoadLibraryA("d3drm.dll");
    if (!hmod) {
        CHECK(0, "LoadLibraryA d3drm.dll");
        return;
    }
    typedef HRESULT (WINAPI *d3drm_create_t)(void **);
    d3drm_create_t pCreate = (d3drm_create_t)GetProcAddress(hmod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate resolved");
    if (!pCreate) { FreeLibrary(hmod); return; }

    RawCom *drm = NULL;
    HRESULT hr = pCreate((void **)&drm);
    CHECK(SUCCEEDED(hr) && drm != NULL, "Direct3DRMCreate");
    if (drm) {
        /* IDirect3DRM::CreateFrame is slot 4: (this, parent, out) */
        typedef HRESULT (WINAPI *cf_t)(void *, void *, void **);
        typedef ULONG (WINAPI *rel_t)(void *);
        RawCom *frame = NULL;
        hr = ((cf_t)drm->lpVtbl[4])(drm, NULL, (void **)&frame);
        CHECK(SUCCEEDED(hr) && frame != NULL, "IDirect3DRM::CreateFrame");
        if (frame) {
            /* Build a 40-deep nested Frame .x file (> old cap 32!) */
            char xbuf[2048];
            int pos = sprintf(xbuf, "xof 0302txt 0032\n");
            for (int i = 0; i < 40; i++) pos += sprintf(xbuf + pos, "Frame F%d { ", i);
            for (int i = 0; i < 40; i++) pos += sprintf(xbuf + pos, "} ");
            struct { void *lpMemory; DWORD dSize; } mem = { xbuf, (DWORD)pos };
            /* IDirect3DRMFrame::Load is slot 35: (this, src, obj_id, flags, cb, ctx) */
            typedef HRESULT (WINAPI *load_t)(void *, void *, void *, DWORD, void *, void *);
            hr = ((load_t)frame->lpVtbl[35])(frame, &mem, NULL, 0x02 /* D3DRMLOAD_FROMMEMORY */, NULL, NULL);
            CHECK(SUCCEEDED(hr), "IDirect3DRMFrame::Load handles 40-deep nested Frame (>32)");
            ((rel_t)frame->lpVtbl[2])(frame);
        }
        /* IDirect3DRM::CreateDeviceFromSurface is slot 15: test bogus unmapped COM pointer */
        typedef HRESULT (WINAPI *cds_t)(void *, void *, void *, void *, void **);
        void *bad_dev = NULL;
        hr = ((cds_t)drm->lpVtbl[15])(drm, NULL, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678, &bad_dev);
        CHECK(FAILED(hr) && bad_dev == NULL, "CreateDeviceFromSurface rejects bogus COM ptr safely");
        ((rel_t)drm->lpVtbl[2])(drm);
    }
    FreeLibrary(hmod);
}

/* ---- 7. DWrite FontFaceReference Release invokes guest IDWriteFontFile::Release cleanly ---- */
static LONG g_ff_refs = 0;
static int g_ff_released_to_zero = 0;
static HRESULT WINAPI fake_ff_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fake_ff_addref(void *self) { (void)self; return (ULONG)InterlockedIncrement(&g_ff_refs); }
static ULONG WINAPI fake_ff_release(void *self)
{
    (void)self;
    LONG r = InterlockedDecrement(&g_ff_refs);
    if (r == 0) g_ff_released_to_zero++;
    return (ULONG)r;
}
static HRESULT WINAPI fake_ff_getkey(void *self, const void **k, UINT32 *ks) { (void)self; if (k) *k = NULL; if (ks) *ks = 0; return E_NOTIMPL; }
static HRESULT WINAPI fake_ff_getloader(void *self, void **l) { (void)self; if (l) *l = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_ff_analyze(void *self, BOOL *s, UINT32 *ft, UINT32 *fft, UINT32 *n)
{ (void)self; if (s) *s = FALSE; if (ft) *ft = 0; if (fft) *fft = 0; if (n) *n = 0; return S_OK; }

static void *g_fake_ff_vtbl[6] = {
    (void *)fake_ff_qi, (void *)fake_ff_addref, (void *)fake_ff_release,
    (void *)fake_ff_getkey, (void *)fake_ff_getloader, (void *)fake_ff_analyze
};

static void test_dwrite_fontfaceref(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (!dw) { CHECK(0, "LoadLibraryA dwrite.dll"); return; }
    typedef HRESULT (WINAPI *dwcf_t)(UINT32, const GUID *, void **);
    dwcf_t pCreate = (dwcf_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory resolved");
    if (!pCreate) { FreeLibrary(dw); return; }

    /* IID_IDWriteFactory3 = 9a1b41c3-d3bb-466a-87fc-fe67556a3b65 */
    static const GUID iid_f3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87,0xfc,0xfe,0x67,0x55,0x6a,0x3b,0x65 } };
    RawCom *fac3 = NULL;
    HRESULT hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &iid_f3, (void **)&fac3);
    CHECK(SUCCEEDED(hr) && fac3 != NULL, "DWriteCreateFactory(IDWriteFactory3)");
    if (fac3) {
        g_ff_refs = 1;
        g_ff_released_to_zero = 0;
        RawCom fake_ff = { g_fake_ff_vtbl };
        /* IDWriteFactory3::CreateFontFaceReference(IDWriteFontFile*, UINT32, DWRITE_FONT_SIMULATIONS, IDWriteFontFaceReference**) is slot 33 */
        typedef HRESULT (WINAPI *cffr_t)(void *, void *, UINT32, UINT32, void **);
        typedef ULONG (WINAPI *rel_t)(void *);
        RawCom *ffr = NULL;
        hr = ((cffr_t)fac3->lpVtbl[33])(fac3, &fake_ff, 0, 0, (void **)&ffr);
        CHECK(SUCCEEDED(hr) && ffr != NULL, "CreateFontFaceReference with custom IDWriteFontFile");
        if (ffr) {
            CHECK(g_ff_refs == 2, "FontFaceReference AddRef'd custom IDWriteFontFile");
            ((rel_t)ffr->lpVtbl[2])(ffr);
            CHECK(g_ff_refs == 1, "FontFaceReference::Release dropped custom IDWriteFontFile via destroy()");
        }
        fake_ff_release(&fake_ff);
        CHECK(g_ff_released_to_zero == 1, "custom IDWriteFontFile refcount returned cleanly to 0");
        ((rel_t)fac3->lpVtbl[2])(fac3);
    }
    FreeLibrary(dw);
}

int main(void)
{
    test_gdi();
    test_user32_deep();
    test_ntdll_symlinks();
    test_heap_vm_spawn_env();
    test_security_deep();
    test_d3drm();
    test_dwrite_fontfaceref();
    if (failures) {
        fprintf(stderr, "TEST_H54_P1_SPAWN_VM_UNI_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H54_P1_SPAWN_VM_UNI_1440 OK\n");
    return 0;
}
