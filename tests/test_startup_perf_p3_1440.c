/* Regression tests for STARTUP-PERF-ANTICHEAT-UNIFY-P2P3 (ST2-3, EGP-1, WW7A-1, UNF-8, UNF-12, UNF-18, UNF-19).
 * Modes:
 *   core        WW7A-1 process order & services.exe priority, UNF-8 range probers, UNF-18 RtlQueryProcessDebugInformation,
 *               ST2-3 lazy hostlibs (fontconfig/freetype/pixman/png/zlib) smoke, UNF-12 loadperf safe reader
 *   child EV    short-lived helper child waiting on named events <EV>_r / <EV>_q
 *   egp1        EGP-1 old/incomplete Vulkan driver: Direct3D 8..12 & DXGI fail cleanly without abort/crash
 */
#define COBJMACROS
#define INITGUID
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <d3d9.h>
#include <d3d11.h>
#include <d3d12.h>
#include <ddraw.h>
#include <dxgi1_6.h>
#include <objbase.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *sd, *qos; } OA_;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS_ (WINAPI *ntqsi_t)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *ntaddatom_t)(const WCHAR *, ULONG, USHORT *);
typedef NTSTATUS_ (WINAPI *ntfindatom_t)(const WCHAR *, ULONG, USHORT *);
typedef NTSTATUS_ (WINAPI *ntreadfile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_ (WINAPI *ntopenevent_t)(HANDLE *, ACCESS_MASK, OA_ *);
typedef void * (WINAPI *rtl_create_dbg_t)(ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *rtl_destroy_dbg_t)(void *);
typedef NTSTATUS_ (WINAPI *rtl_query_dbg_t)(ULONG_PTR, ULONG, void *);

/* ---- WW7A-1: SystemProcessInformation (5/57/148) oldest-first ordering & services.exe BasePriority == 9 ---- */
static void test_ww7a1(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntqsi_t pNtQSI = (ntqsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pNtQSI != NULL);
    if (!pNtQSI) return;

    char ev_base[64], ev_ready[80], ev_quit[80];
    snprintf(ev_base, sizeof ev_base, "Local\\tt_ww7a1_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    snprintf(ev_ready, sizeof ev_ready, "%s_r", ev_base);
    snprintf(ev_quit, sizeof ev_quit, "%s_q", ev_base);
    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, ev_ready);
    HANDLE hQuit = CreateEventA(NULL, TRUE, FALSE, ev_quit);
    CHECK(hReady != NULL && hQuit != NULL);

    char exe[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %lu", exe, ev_base, (unsigned long)GetCurrentProcessId());
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    /* Sleep 2ms so child's CreateTime is strictly >= parent's even on coarse clocks */
    Sleep(2);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) CHECK(WaitForSingleObject(hReady, 4000) == WAIT_OBJECT_0);

    DWORD self_pid = GetCurrentProcessId();
    DWORD child_pid = ok ? pi.dwProcessId : 0;

    static const ULONG classes[] = { 5, 57,
#ifdef _WIN64
        148
#endif
    };
    const size_t ct_off = 0x20;
    const size_t name_off = 0x38;
    const size_t prio_off = sizeof(void *) == 8 ? 0x48 : 0x40;
    const size_t pid_off = sizeof(void *) == 8 ? 0x50 : 0x44;

    static BYTE buf[1 << 20];
    for (size_t ci = 0; ci < sizeof classes / sizeof *classes; ci++) {
        ULONG ret = 0;
        NTSTATUS_ st = pNtQSI(classes[ci], buf, sizeof buf, &ret);
        CHECK(st == 0 && ret > 0);
        if (st != 0) continue;

        int idx = 0, self_idx = -1, child_idx = -1, svc_idx = -1;
        LONGLONG prev_ct = 0;
        int order_ok = 1;
        for (BYTE *p = buf;;) {
            ULONG next = 0;
            LONGLONG ct = 0;
            LONG prio = 0;
            ULONG_PTR pid = 0;
            US_ name;
            memcpy(&next, p, 4);
            memcpy(&ct, p + ct_off, 8);
            memcpy(&name, p + name_off, sizeof name);
            memcpy(&prio, p + prio_off, 4);
            memcpy(&pid, p + pid_off, sizeof pid);

            if (idx == 0) CHECK(pid == 0);
            else if (idx == 1) CHECK(pid == 4);
            else {
                if (prev_ct && ct && ct < prev_ct) order_ok = 0;
                if (ct > prev_ct) prev_ct = ct;
                if ((DWORD)pid == self_pid) self_idx = idx;
                if (child_pid && (DWORD)pid == child_pid) child_idx = idx;
                if (name.Buffer && name.Length >= 24) {
                    /* match base name services.exe (or ...\services.exe in class 148) */
                    size_t nch = name.Length / 2;
                    const WCHAR *w = name.Buffer;
                    if (nch >= 12 && _wcsnicmp(w + nch - 12, L"services.exe", 12) == 0 &&
                        (nch == 12 || w[nch - 13] == L'\\')) {
                        svc_idx = idx;
                        CHECK(prio == 9);
                    }
                }
            }
            idx++;
            if (!next) break;
            p += next;
        }
        CHECK(order_ok);
        CHECK(self_idx >= 2);
        if (child_pid) CHECK(child_idx > self_idx);
        if (svc_idx >= 0) CHECK(svc_idx < self_idx);
    }

    if (hQuit) SetEvent(hQuit);
    if (ok) {
        WaitForSingleObject(pi.hProcess, 4000);
        DWORD ccode = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ccode) && ccode == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (hReady) CloseHandle(hReady);
    if (hQuit) CloseHandle(hQuit);
}

/* ---- UNF-8: unified range probers (atom, file, ntdll_obj, combase) & UNF-18: dbg_buf_alloc ---- */
static void test_unf8_unf18(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntaddatom_t pAddAtom = (ntaddatom_t)(void *)GetProcAddress(nt, "NtAddAtom");
    ntfindatom_t pFindAtom = (ntfindatom_t)(void *)GetProcAddress(nt, "NtFindAtom");
    ntreadfile_t pReadFile = (ntreadfile_t)(void *)GetProcAddress(nt, "NtReadFile");
    ntopenevent_t pOpenEvent = (ntopenevent_t)(void *)GetProcAddress(nt, "NtOpenEvent");
    CHECK(pAddAtom && pFindAtom && pReadFile && pOpenEvent);

    /* Kernel-space/high unmapped address */
#ifdef _WIN64
    void *bad_hi = (void *)(uintptr_t)0xFFFFF00000001000ULL;
#else
    void *bad_hi = (void *)(uintptr_t)0xFFFF1000u;
#endif
    USHORT atom = 0;
    CHECK(pAddAtom((const WCHAR *)bad_hi, 8, &atom) == (NTSTATUS_)0xC0000005);
    CHECK(pFindAtom((const WCHAR *)bad_hi, 8, &atom) == (NTSTATUS_)0xC0000005);

    /* PAGE_GUARD read probe on NtAddAtom -> STATUS_GUARD_PAGE_VIOLATION (0x80000001) */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL);
    if (pg) {
        memcpy(pg, L"test", 10);
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
        NTSTATUS_ st = pAddAtom((const WCHAR *)pg, 8, &atom);
        CHECK(st == (NTSTATUS_)0x80000001);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* NtReadFile with bad Key pointer -> STATUS_ACCESS_VIOLATION */
    HANDLE hNul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hNul != INVALID_HANDLE_VALUE) {
        IOSB_ iosb = { { 0 }, 0 };
        char rbuf[16];
        CHECK(pReadFile(hNul, NULL, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, (ULONG *)bad_hi) == (NTSTATUS_)0xC0000005);
        CloseHandle(hNul);
    }

    /* NtOpenEvent with bad OA -> STATUS_ACCESS_VIOLATION */
    HANDLE hev = NULL;
    CHECK(pOpenEvent(&hev, EVENT_ALL_ACCESS, (OA_ *)bad_hi) == (NTSTATUS_)0xC0000005);

    /* combase InternalCreateCAggId / CoGetStdMarshalEx with invalid/high IID pointer */
    HMODULE cb = LoadLibraryA("combase.dll");
    if (cb) {
        typedef HRESULT (WINAPI *cagg_t)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
        cagg_t pAgg = (cagg_t)(void *)GetProcAddress(cb, "InternalCreateCAggId");
        if (pAgg) {
            void *out = (void *)1;
            HRESULT hr = pAgg((const GUID *)bad_hi, 0, NULL, &IID_IUnknown, &out);
            CHECK(FAILED(hr));
        }
        IUnknown *u = NULL;
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr) || hr == S_FALSE) {
            typedef HRESULT (WINAPI *stdm_t)(IUnknown *, DWORD, IUnknown **);
            stdm_t pStdm = (stdm_t)(void *)GetProcAddress(cb, "CoGetStdMarshalEx");
            if (pStdm) {
                /* verify safe_read_range / safe_write_range replacement rejects bad pointers cleanly */
                CHECK(pStdm((IUnknown *)bad_hi, 1, &u) == E_INVALIDARG);
            }
            CoUninitialize();
        }
    }

    /* UNF-18: RtlCreateQueryDebugBuffer / RtlQueryProcessDebugInformation (modules + heaps + locks + backtraces) */
    rtl_create_dbg_t pCreateDbg = (rtl_create_dbg_t)(void *)GetProcAddress(nt, "RtlCreateQueryDebugBuffer");
    rtl_destroy_dbg_t pDestroyDbg = (rtl_destroy_dbg_t)(void *)GetProcAddress(nt, "RtlDestroyQueryDebugBuffer");
    rtl_query_dbg_t pQueryDbg = (rtl_query_dbg_t)(void *)GetProcAddress(nt, "RtlQueryProcessDebugInformation");
    CHECK(pCreateDbg && pDestroyDbg && pQueryDbg);
    if (pCreateDbg && pDestroyDbg && pQueryDbg) {
        void *db = pCreateDbg(0, FALSE);
        CHECK(db != NULL);
        if (db) {
            /* 0x1F = Modules | BackTraces | Heaps | HeapTags | Locks */
            NTSTATUS_ st = pQueryDbg((ULONG_PTR)GetCurrentProcessId(), 0x1Fu, db);
            CHECK(st == 0);
            CHECK(pDestroyDbg(db) == 0);
        }
    }
}

/* ---- ST2-3 lazy hostlibs smoke (fontconfig, freetype, pixman) + UNF-12 loadperf ---- */
static void test_hostlibs_and_loadperf(void)
{
    /* Exercise libfontconfig + libfreetype + libpixman-1 via GDI */
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL);
    if (hdc) {
        HBITMAP bm = CreateCompatibleBitmap(hdc, 64, 32);
        CHECK(bm != NULL);
        HGDIOBJ oldb = bm ? SelectObject(hdc, bm) : NULL;
        HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Arial");
        CHECK(hf != NULL);
        HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;
        SIZE sz = { 0, 0 };
        CHECK(GetTextExtentPoint32W(hdc, L"Titania", 7, &sz) && sz.cx > 0 && sz.cy > 0);
        HRGN r1 = CreateRectRgn(0, 0, 32, 32);
        HRGN r2 = CreateRectRgn(16, 0, 48, 32);
        HRGN r3 = CreateRectRgn(0, 0, 0, 0);
        CHECK(r1 && r2 && r3 && CombineRgn(r3, r1, r2, RGN_AND) == SIMPLEREGION);
        RECT rc = { 20, 4, 28, 12 };
        CHECK(RectInRegion(r3, &rc));
        if (r1) DeleteObject(r1);
        if (r2) DeleteObject(r2);
        if (r3) DeleteObject(r3);
        if (oldf) SelectObject(hdc, oldf);
        if (hf) DeleteObject(hf);
        if (oldb) SelectObject(hdc, oldb);
        if (bm) DeleteObject(bm);
        DeleteDC(hdc);
    }

    /* UNF-12: loadperf LoadPerfCounterTextStringsW on missing file returns error cleanly */
    HMODULE lp = LoadLibraryA("loadperf.dll");
    CHECK(lp != NULL);
    if (lp) {
        typedef DWORD (WINAPI *lpc_t)(LPCWSTR, BOOL);
        lpc_t fn = (lpc_t)(void *)GetProcAddress(lp, "LoadPerfCounterTextStringsW");
        CHECK(fn != NULL);
        if (fn) {
            DWORD e = fn(L"x C:\\nonexistent_unf12_1440.ini", TRUE);
            CHECK(e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND);
        }
    }
#ifdef _WIN64
    /* #633: amdxc64 AmdExtD3DCreateInterface unknown GUID returns E_NOINTERFACE cleanly */
    HMODULE ax = LoadLibraryA("amdxc64.dll");
    if (ax) {
        typedef HRESULT (__cdecl *amdext_t)(void *, const GUID *, void **);
        amdext_t pExt = (amdext_t)(void *)GetProcAddress(ax, "AmdExtD3DCreateInterface");
        CHECK(pExt != NULL);
        if (pExt) {
            static const GUID kUnk = { 0xc4200955u, 0xfd57u, 0x481au, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
            void *out = (void *)1;
            CHECK(pExt(NULL, &kUnk, &out) == E_NOINTERFACE && out == NULL);
        }
    }
#endif
}

/* ---- EGP-1: old/incompatible Vulkan driver -> D3D8/9/DXGI/11/12 fail cleanly without abort/crash ---- */
static void *load_fn(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    void *p = m ? (void *)(uintptr_t)GetProcAddress(m, name) : NULL;
    CHECK(p != NULL);
    return p;
}

static void test_egp1(void)
{
    IDirect3D9 *(WINAPI *d9)(UINT) = load_fn("d3d9.dll", "Direct3DCreate9");
    HRESULT (WINAPI *d9ex)(UINT, IDirect3D9Ex **) = load_fn("d3d9.dll", "Direct3DCreate9Ex");
    void *(WINAPI *d8)(UINT) = load_fn("d3d8.dll", "Direct3DCreate8");
    for (int i = 0; i < 2 && d9 && d9ex && d8; i++) {
        IDirect3D9 *o = d9(D3D_SDK_VERSION);
        CHECK(o == NULL);
        if (o) IDirect3D9_Release(o);
        IDirect3D9Ex *ox = (IDirect3D9Ex *)(uintptr_t)1;
        HRESULT h = d9ex(D3D_SDK_VERSION, &ox);
        CHECK(h == D3DERR_NOTAVAILABLE && ox == NULL);
        void *o8 = d8(220);
        CHECK(o8 == NULL);
    }

    HRESULT (WINAPI *f0)(REFIID, void **) = load_fn("dxgi.dll", "CreateDXGIFactory");
    HRESULT (WINAPI *f1)(REFIID, void **) = load_fn("dxgi.dll", "CreateDXGIFactory1");
    HRESULT (WINAPI *f2)(UINT, REFIID, void **) = load_fn("dxgi.dll", "CreateDXGIFactory2");
    for (int i = 0; i < 4 && f0 && f1 && f2; i++) {
        void *f = (void *)1;
        HRESULT h = i % 3 == 0 ? f0(&IID_IDXGIFactory, &f) : i % 3 == 1 ? f1(&IID_IDXGIFactory1, &f) : f2(0, &IID_IDXGIFactory2, &f);
        CHECK(FAILED(h) && f == NULL);
    }

    PFN_D3D11_CREATE_DEVICE d11 = load_fn("d3d11.dll", "D3D11CreateDevice");
    PFN_D3D12_CREATE_DEVICE d12 = load_fn("d3d12.dll", "D3D12CreateDevice");
    if (d11 && d12) {
        ID3D11Device *dev11 = NULL;
        ID3D12Device *dev12 = NULL;
        HRESULT h11 = d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &dev11, NULL, NULL);
        HRESULT h12 = d12(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev12);
        CHECK(FAILED(h11) && dev11 == NULL);
        CHECK(FAILED(h12) && dev12 == NULL);
    }

    HRESULT (WINAPI *dd)(GUID *, void **, REFIID, IUnknown *) = load_fn("ddraw.dll", "DirectDrawCreateEx");
    if (dd) {
        IDirectDraw7 *o = NULL;
        HRESULT h = dd(NULL, (void **)&o, &IID_IDirectDraw7, NULL);
        CHECK(SUCCEEDED(h) == (o != NULL));
        if (o) IDirectDraw7_Release(o);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 4 && !strcmp(argv[1], "child")) {
        char ev_ready[80], ev_quit[80];
        DWORD parent_pid = (DWORD)strtoul(argv[3], NULL, 10);
        DWORD self_pid = GetCurrentProcessId();
        int rc = 0;
        /* WW7A-1: child must see its older parent BEFORE itself in SystemProcessInformation (5) */
        ntqsi_t pNtQSI = (ntqsi_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
        if (pNtQSI) {
            static BYTE cbuf[1 << 20];
            ULONG ret = 0;
            if (pNtQSI(5, cbuf, sizeof cbuf, &ret) == 0) {
                const size_t pid_off = sizeof(void *) == 8 ? 0x50 : 0x44;
                int idx = 0, pidx = -1, sidx = -1;
                for (BYTE *p = cbuf;;) {
                    ULONG next = 0; ULONG_PTR pid = 0;
                    memcpy(&next, p, 4); memcpy(&pid, p + pid_off, sizeof pid);
                    if ((DWORD)pid == parent_pid) pidx = idx;
                    if ((DWORD)pid == self_pid) sidx = idx;
                    idx++;
                    if (!next) break;
                    p += next;
                }
                if (pidx < 2 || sidx <= pidx) rc = 2;
            } else rc = 3;
        }
        snprintf(ev_ready, sizeof ev_ready, "%s_r", argv[2]);
        snprintf(ev_quit, sizeof ev_quit, "%s_q", argv[2]);
        HANDLE hReady = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready);
        HANDLE hQuit = OpenEventA(SYNCHRONIZE, FALSE, ev_quit);
        if (hReady) { SetEvent(hReady); CloseHandle(hReady); }
        if (hQuit) { WaitForSingleObject(hQuit, 4000); CloseHandle(hQuit); }
        return rc;
    }
    if (argc >= 2 && !strcmp(argv[1], "egp1")) {
        test_egp1();
        printf(fails ? "STARTUP_PERF_P3 EGP1 FAILED: %d\n" : "STARTUP_PERF_P3 EGP1 OK\n", fails);
        return fails != 0;
    }
    test_ww7a1();
    test_unf8_unf18();
    test_hostlibs_and_loadperf();
    printf(fails ? "STARTUP_PERF_P3 CORE FAILED: %d\n" : "STARTUP_PERF_P3 CORE OK\n", fails);
    return fails != 0;
}
