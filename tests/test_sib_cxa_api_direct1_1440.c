/*
 * Regression test for w1440-sib-cxa-api-direct1:
 * Exercises hot & multi-call cached builtin lookup slots across all 10 converted files:
 *   1. src/p2_launcher_ui_classes.cpp (CLSID_AutoComplete W+A subclass ternaries)
 *   2. src/dde.cpp (DDEML W+A init, strings, pack/unpack, connect/disconnect)
 *   3. src/shell_ext.cpp (OleDuplicateData, StringFromCLSID, DragAcceptFiles, SHTestTokenMembership)
 *   4. src/user32_input.cpp (GetKeyNameTextW CharUpperW, CopyImage BitBlt/StretchBlt)
 *   5. src/wmi.cpp (Win32_OperatingSystem, Win32_LogicalDisk)
 *   6. src/apphelp.cpp (SdbLoadString, SdbInitDatabase/SdbReleaseDatabase)
 *   7. src/dbgeng.cpp (DebugCreate, GetRunningProcessSystemIds, SymbolOptions, CurrentThreadSystemId)
 *   8. src/p3_zero_empty.cpp (inseng PurgeDownloadDirectory, d3d8thk OsThunkDd* GetDC/ReleaseDC)
 *   9. src/user32_display.cpp (SPI_GETNONCLIENTMETRICS, EnumDisplayMonitors on mem DC)
 *  10. src/builtin_programs.cpp (hostname.exe child process)
 * Plus a multi-threaded burst exercising concurrent tt_cached_builtin slot reads/fills.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <ddeml.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <wbemidl.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&g_fails); } } while (0)

/* ---- 1. user32_input.cpp ---- */
static void test_user32_input(void)
{
    for (int i = 0; i < 4; i++) {
        WCHAR buf[32] = {0};
        /* Scan code 0x1E = 'A' -> hits cached user32!CharUpperW (previously guarded static) */
        int n = GetKeyNameTextW(0x001E0000L, buf, 32);
        CHECK(n > 0 && buf[0] != 0);
    }

    HDC sc = GetDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(sc, 16, 16);
    ReleaseDC(NULL, sc);
    CHECK(bmp != NULL);
    if (bmp) {
        for (int i = 0; i < 4; i++) {
            HANDLE c1 = CopyImage(bmp, IMAGE_BITMAP, 16, 16, 0);
            CHECK(c1 != NULL);
            if (c1) DeleteObject(c1);
            HANDLE c2 = CopyImage(bmp, IMAGE_BITMAP, 32, 32, 0);
            CHECK(c2 != NULL);
            if (c2) DeleteObject(c2);
        }
        DeleteObject(bmp);
    }
}

/* ---- 2. user32_display.cpp ---- */
static BOOL CALLBACK mon_enum_cb(HMONITOR hm, HDC dc, LPRECT rc, LPARAM lp)
{
    (void)hm; (void)dc; (void)rc;
    int *cnt = (int *)lp;
    (*cnt)++;
    return TRUE;
}

static void test_user32_display(void)
{
    for (int i = 0; i < 4; i++) {
        NONCLIENTMETRICSW ncm;
        memset(&ncm, 0, sizeof(ncm));
        ncm.cbSize = sizeof(ncm);
        BOOL ok = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
        CHECK(ok != FALSE);
    }

    HDC mem = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(64, 64, 1, 32, NULL);
    HGDIOBJ old = (mem && bm) ? SelectObject(mem, bm) : NULL;
    CHECK(mem != NULL && bm != NULL);
    if (mem && bm) {
        for (int i = 0; i < 4; i++) {
            int cnt = 0;
            BOOL ok = EnumDisplayMonitors(mem, NULL, mon_enum_cb, (LPARAM)&cnt);
            CHECK(ok != FALSE);
        }
        SelectObject(mem, old);
    }
    if (bm) DeleteObject(bm);
    if (mem) DeleteDC(mem);
}

/* ---- 3. dde.cpp ---- */
static HDDEDATA CALLBACK dde_cb(UINT type, UINT fmt, HCONV conv, HSZ hsz1, HSZ hsz2,
                                HDDEDATA data, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)fmt; (void)conv; (void)hsz1; (void)hsz2; (void)data; (void)d1; (void)d2;
    if (type == XTYP_CONNECT) return (HDDEDATA)TRUE;
    return NULL;
}

static void test_dde(void)
{
    for (int i = 0; i < 3; i++) {
        DWORD idW = 0;
        UINT rW = DdeInitializeW(&idW, dde_cb, APPCMD_FILTERINITS, 0);
        CHECK(rW == DMLERR_NO_ERROR && idW != 0);
        if (rW == DMLERR_NO_ERROR) {
            HSZ svc = DdeCreateStringHandleW(idW, L"TitaniaDirect1Svc", CP_WINUNICODE);
            HSZ top = DdeCreateStringHandleW(idW, L"Topic1", CP_WINUNICODE);
            CHECK(svc != NULL && top != NULL);
            WCHAR q[64] = {0};
            DWORD ql = DdeQueryStringW(idW, svc, q, 64, CP_WINUNICODE);
            CHECK(ql > 0 && wcscmp(q, L"TitaniaDirect1Svc") == 0);
            DdeNameService(idW, svc, NULL, DNS_REGISTER);
            HCONV c = DdeConnect(idW, svc, top, NULL);
            if (c) DdeDisconnect(c);
            DdeNameService(idW, svc, NULL, DNS_UNREGISTER);
            if (top) DdeFreeStringHandle(idW, top);
            if (svc) DdeFreeStringHandle(idW, svc);
            DdeUninitialize(idW);
        }

        DWORD idA = 0;
        UINT rA = DdeInitializeA(&idA, dde_cb, APPCMD_FILTERINITS, 0);
        CHECK(rA == DMLERR_NO_ERROR && idA != 0);
        if (rA == DMLERR_NO_ERROR) {
            HSZ sA = DdeCreateStringHandleA(idA, "TitaniaDirect1A", CP_WINANSI);
            CHECK(sA != NULL);
            if (sA) DdeFreeStringHandle(idA, sA);
            DdeUninitialize(idA);
        }

        LPARAM lp = PackDDElParam(WM_DDE_ACK, 0x1111, 0x2222);
        UINT_PTR lo = 0, hi = 0;
        CHECK(UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi) != FALSE);
        CHECK(lo == 0x1111 && hi == 0x2222);
        CHECK(FreeDDElParam(WM_DDE_ACK, lp) != FALSE);
    }
}

/* ---- 4. shell_ext.cpp ---- */
static void test_shell_ext(void)
{
    for (int i = 0; i < 3; i++) {
        /* OleDuplicateData CF_TEXT (GMEM_MOVEABLE) */
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        CHECK(hg != NULL);
        if (hg) {
            char *p = (char *)GlobalLock(hg);
            if (p) { strcpy(p, "direct1_test"); GlobalUnlock(hg); }
            HANDLE dup = OleDuplicateData(hg, CF_TEXT, GMEM_MOVEABLE);
            CHECK(dup != NULL);
            if (dup) {
                char *q = (char *)GlobalLock(dup);
                CHECK(q && strcmp(q, "direct1_test") == 0);
                if (q) GlobalUnlock(dup);
                GlobalFree(dup);
            }
            GlobalFree(hg);
        }

        /* OleDuplicateData CF_BITMAP */
        HBITMAP bm = CreateBitmap(8, 8, 1, 32, NULL);
        CHECK(bm != NULL);
        if (bm) {
            HANDLE dup = OleDuplicateData(bm, CF_BITMAP, 0);
            CHECK(dup != NULL);
            if (dup) DeleteObject(dup);
            DeleteObject(bm);
        }

        /* OleDuplicateData CF_PALETTE */
        struct { WORD ver, num; PALETTEENTRY ent[2]; } lp = {
            0x300, 2, { { 255, 0, 0, 0 }, { 0, 255, 0, 0 } }
        };
        HPALETTE pal = CreatePalette((const LOGPALETTE *)&lp);
        CHECK(pal != NULL);
        if (pal) {
            HANDLE dup = OleDuplicateData(pal, CF_PALETTE, 0);
            CHECK(dup != NULL);
            if (dup) DeleteObject(dup);
            DeleteObject(pal);
        }

        /* StringFromCLSID (ole32!StringFromGUID2) */
        LPOLESTR s = NULL;
        GUID g = { 0x12345678, 0x1234, 0x5678, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
        CHECK(StringFromCLSID(&g, &s) == S_OK && s != NULL);
        if (s) CoTaskMemFree(s);
    }

    HWND w = CreateWindowExW(0, L"STATIC", L"d1", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w != NULL);
    if (w) {
        DragAcceptFiles(w, TRUE);
        DragAcceptFiles(w, FALSE);
        DestroyWindow(w);
    }

    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    CHECK(sh32 != NULL);
    if (sh32) {
        typedef BOOL (WINAPI *tm_t)(HANDLE, ULONG);
        tm_t pTm = (tm_t)GetProcAddress(sh32, "SHTestTokenMembership");
        if (pTm) {
            (void)pTm(NULL, 544);
            (void)pTm(NULL, 544);
        }
        FreeLibrary(sh32);
    }
}

/* ---- 5. p2_launcher_ui_classes.cpp (AutoComplete W+A split ternaries) ---- */
static const CLSID CLSID_AutoComplete_t = { 0x00bb2763, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const IID IID_IAutoComplete_t    = { 0x00bb2762, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };

typedef struct IAutoCompleteVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, HWND, IUnknown *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *Enable)(void *, BOOL);
} IAutoCompleteVtbl_t;

typedef struct { const IAutoCompleteVtbl_t *lpVtbl; } IAutoComplete_t;

typedef struct {
    const IEnumStringVtbl *lpVtbl;
    LONG refs;
    int idx;
} SimpleEnum;

static HRESULT WINAPI se_qi(IEnumString *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumString)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI se_addref(IEnumString *self) { return (ULONG)InterlockedIncrement(&((SimpleEnum *)self)->refs); }
static ULONG WINAPI se_release(IEnumString *self) { return (ULONG)InterlockedDecrement(&((SimpleEnum *)self)->refs); }
static HRESULT WINAPI se_next(IEnumString *self, ULONG celt, LPOLESTR *rgelt, ULONG *fetched)
{
    SimpleEnum *e = (SimpleEnum *)self;
    if (fetched) *fetched = 0;
    if (celt == 0 || e->idx > 0) return S_FALSE;
    LPOLESTR s = (LPOLESTR)CoTaskMemAlloc(16 * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY;
    wcscpy(s, L"alpha_item");
    rgelt[0] = s;
    e->idx = 1;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI se_skip(IEnumString *self, ULONG celt) { (void)self; (void)celt; return S_FALSE; }
static HRESULT WINAPI se_reset(IEnumString *self) { ((SimpleEnum *)self)->idx = 0; return S_OK; }
static HRESULT WINAPI se_clone(IEnumString *self, IEnumString **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IEnumStringVtbl g_se_vtbl = { se_qi, se_addref, se_release, se_next, se_skip, se_reset, se_clone };

static void test_p2_launcher_ui(void)
{
    SimpleEnum se = { &g_se_vtbl, 1, 0 };
    for (int pass = 0; pass < 2; pass++) {
        /* Pass 0: Unicode Edit window; Pass 1: ANSI Edit window (hits both W & A ternary slots!) */
        HWND ed = (pass == 0)
            ? CreateWindowExW(0, L"EDIT", L"", 0, 0, 0, 100, 20, NULL, NULL, NULL, NULL)
            : CreateWindowExA(0, "EDIT", "", 0, 0, 0, 100, 20, NULL, NULL, NULL, NULL);
        CHECK(ed != NULL);
        IAutoComplete_t *ac = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_AutoComplete_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAutoComplete_t, (void **)&ac);
        CHECK(SUCCEEDED(hr) && ac != NULL);
        if (SUCCEEDED(hr) && ac && ed) {
            hr = ac->lpVtbl->Init(ac, ed, (IUnknown *)&se, NULL, NULL);
            CHECK(SUCCEEDED(hr));
            SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)L"alp");
            SendMessageW(ed, WM_CHAR, (WPARAM)'h', 0);
            ac->lpVtbl->Release(ac);
        } else if (ac) {
            ac->lpVtbl->Release(ac);
        }
        if (ed) DestroyWindow(ed);
    }
}

/* ---- 6. wmi.cpp ---- */
static void test_wmi(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL);
    if (svc) {
        const WCHAR *queries[2] = {
            L"SELECT Caption FROM Win32_OperatingSystem",
            L"SELECT DeviceID FROM Win32_LogicalDisk"
        };
        BSTR wql = SysAllocString(L"WQL");
        for (int iter = 0; iter < 2; iter++) {
            for (int q = 0; q < 2; q++) {
                BSTR qs = SysAllocString(queries[q]);
                IEnumWbemClassObject *en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, qs, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
                SysFreeString(qs);
                CHECK(SUCCEEDED(hr) && en != NULL);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG ret = 0;
                    hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret);
                    CHECK(hr == S_OK && ret == 1 && obj != NULL);
                    if (obj) IWbemClassObject_Release(obj);
                    IEnumWbemClassObject_Release(en);
                }
            }
        }
        SysFreeString(wql);
        IWbemServices_Release(svc);
    }
    IWbemLocator_Release(loc);
}

/* ---- 7. apphelp.cpp ---- */
static void test_apphelp(void)
{
    HMODULE ah = LoadLibraryW(L"apphelp.dll");
    CHECK(ah != NULL);
    if (!ah) return;

    typedef int (WINAPI *sdb_loadstr_t)(HINSTANCE, UINT, LPWSTR, int);
    typedef void *(WINAPI *sdb_init_t)(DWORD, LPCWSTR);
    typedef void (WINAPI *sdb_rel_t)(void *);

    sdb_loadstr_t pLoadStr = (sdb_loadstr_t)GetProcAddress(ah, "SdbLoadString");
    sdb_init_t pInit = (sdb_init_t)GetProcAddress(ah, "SdbInitDatabase");
    sdb_rel_t pRel = (sdb_rel_t)GetProcAddress(ah, "SdbReleaseDatabase");
    CHECK(pLoadStr != NULL && pInit != NULL && pRel != NULL);

    for (int i = 0; i < 3; i++) {
        if (pLoadStr) {
            WCHAR buf[32] = {0};
            (void)pLoadStr(NULL, 1, buf, 32);
        }
        if (pInit && pRel) {
            void *hsdb = pInit(0x80000001u /* HID_DOS_PATHS | SDB_DATABASE_MAIN_SHIM */, NULL);
            if (hsdb) pRel(hsdb);
        }
    }
    FreeLibrary(ah);
}

/* ---- 8. dbgeng.cpp ---- */
static const IID IID_IDebugClient_t        = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const IID IID_IDebugSymbols_t       = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };
static const IID IID_IDebugSystemObjects_t = { 0x6b86fe2c, 0x2c4f, 0x4f0c, { 0x9d,0xa2,0x17,0x43,0x11,0xac,0xc3,0x27 } };

static void test_dbgeng(void)
{
    HMODULE de = LoadLibraryW(L"dbgeng.dll");
    CHECK(de != NULL);
    if (!de) return;

    typedef HRESULT (WINAPI *dc_t)(REFIID, void **);
    dc_t pDebugCreate = (dc_t)GetProcAddress(de, "DebugCreate");
    CHECK(pDebugCreate != NULL);
    if (pDebugCreate) {
        void *cli = NULL;
        HRESULT hr = pDebugCreate(&IID_IDebugClient_t, &cli);
        CHECK(SUCCEEDED(hr) && cli != NULL);
        if (cli) {
            void **vt = *(void ***)cli;
            typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *grpsi_t)(void *, ULONG64, ULONG *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *ap_t)(void *, ULONG64, ULONG, ULONG);
            typedef HRESULT (WINAPI *dp_t)(void *);

            for (int i = 0; i < 3; i++) {
                ULONG ids[32] = {0}, actual = 0;
                hr = ((grpsi_t)vt[9])(cli, 0, ids, 32, &actual);
                CHECK(SUCCEEDED(hr) && actual > 0);
            }
            CHECK(SUCCEEDED(((ap_t)vt[12])(cli, 0, GetCurrentProcessId(), 1)));

            void *syms = NULL;
            if (SUCCEEDED(((qi_t)vt[0])(cli, &IID_IDebugSymbols_t, &syms)) && syms) {
                void **svt = *(void ***)syms;
                typedef HRESULT (WINAPI *gso_t)(void *, ULONG *);
                typedef HRESULT (WINAPI *sso_t)(void *, ULONG);
                ULONG opts = 0;
                for (int i = 0; i < 3; i++) {
                    CHECK(SUCCEEDED(((gso_t)svt[3])(syms, &opts)));
                    CHECK(SUCCEEDED(((sso_t)svt[6])(syms, opts)));
                }
                ((rel_t)svt[2])(syms);
            }

            void *so = NULL;
            if (SUCCEEDED(((qi_t)vt[0])(cli, &IID_IDebugSystemObjects_t, &so)) && so) {
                void **sovt = *(void ***)so;
                typedef HRESULT (WINAPI *gctsid_t)(void *, ULONG *);
                ULONG tid = 0;
                for (int i = 0; i < 3; i++) {
                    CHECK(SUCCEEDED(((gctsid_t)sovt[17])(so, &tid)));
                    CHECK(tid == GetCurrentThreadId());
                }
                ((rel_t)sovt[2])(so);
            }
            CHECK(SUCCEEDED(((dp_t)vt[25])(cli)));
            ((rel_t)vt[2])(cli);
        }
    }
    FreeLibrary(de);
}

/* ---- 9. p3_zero_empty.cpp ---- */
static void test_p3_zero_empty(void)
{
    HMODULE ins = LoadLibraryW(L"inseng.dll");
    CHECK(ins != NULL);
    if (ins) {
        typedef HRESULT (WINAPI *pdd_t)(const char *);
        pdd_t pPurge = (pdd_t)GetProcAddress(ins, "PurgeDownloadDirectory");
        CHECK(pPurge != NULL);
        if (pPurge) {
            for (int i = 0; i < 3; i++) {
                CHECK(pPurge("C:\\") == S_OK);
            }
        }
        FreeLibrary(ins);
    }

    HMODULE d3d = LoadLibraryW(L"d3d8thk.dll");
    CHECK(d3d != NULL);
    if (d3d) {
        typedef HANDLE (WINAPI *cdd_t)(HDC);
        typedef BOOL   (WINAPI *ddd_t)(HANDLE);
        typedef HANDLE (WINAPI *cs_t)(HANDLE, HANDLE, void *, void *, void *, BOOL);
        typedef BOOL   (WINAPI *ds_t)(HANDLE);
        typedef HDC    (WINAPI *gdc_t)(HANDLE, void *);
        typedef BOOL   (WINAPI *rdc_t)(HANDLE);
        cdd_t pCdd = (cdd_t)GetProcAddress(d3d, "OsThunkDdCreateDirectDrawObject");
        ddd_t pDdd = (ddd_t)GetProcAddress(d3d, "OsThunkDdDeleteDirectDrawObject");
        cs_t  pCs  = (cs_t)GetProcAddress(d3d, "OsThunkDdCreateSurfaceObject");
        ds_t  pDs  = (ds_t)GetProcAddress(d3d, "OsThunkDdDeleteSurfaceObject");
        gdc_t pGdc = (gdc_t)GetProcAddress(d3d, "OsThunkDdGetDC");
        rdc_t pRdc = (rdc_t)GetProcAddress(d3d, "OsThunkDdReleaseDC");
        CHECK(pCdd && pDdd && pCs && pDs && pGdc && pRdc);
        if (pCdd && pDdd && pCs && pDs && pGdc && pRdc) {
            HDC sc = GetDC(NULL);
            for (int i = 0; i < 2; i++) {
                HANDLE dd = pCdd(sc);
                CHECK(dd != NULL);
                if (dd) {
                    HANDLE sf = pCs(dd, NULL, NULL, NULL, NULL, TRUE);
                    CHECK(sf != NULL);
                    if (sf) {
                        HDC sdc = pGdc(sf, NULL);
                        CHECK(sdc != NULL);
                        if (sdc) CHECK(pRdc(sf) != FALSE);
                        CHECK(pDs(sf) != FALSE);
                    }
                    CHECK(pDdd(dd) != FALSE);
                }
            }
            ReleaseDC(NULL, sc);
        }
        FreeLibrary(d3d);
    }
}

/* ---- 10. builtin_programs.cpp ---- */
static void test_builtin_programs(void)
{
    for (int i = 0; i < 2; i++) {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa, 0) != FALSE);
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError = wr;

        WCHAR cmd[] = L"hostname.exe";
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wr);
        CHECK(ok != FALSE);
        if (ok) {
            char buf[256] = {0};
            DWORD got = 0;
            ReadFile(rd, buf, sizeof(buf) - 1, &got, NULL);
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0 && got > 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(rd);
    }
}

/* ---- 11. Multi-threaded cached-slot burst ---- */
static DWORD WINAPI mt_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        WCHAR kbuf[32] = {0};
        CHECK(GetKeyNameTextW(0x001E0000L, kbuf, 32) > 0);

        NONCLIENTMETRICSW ncm;
        memset(&ncm, 0, sizeof(ncm));
        ncm.cbSize = sizeof(ncm);
        CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0) != FALSE);

        LPOLESTR s = NULL;
        GUID g = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
        CHECK(StringFromCLSID(&g, &s) == S_OK && s != NULL);
        if (s) CoTaskMemFree(s);
    }
    return 0;
}

static void test_mt_burst(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));
    test_user32_input();
    test_user32_display();
    test_dde();
    test_shell_ext();
    test_p2_launcher_ui();
    test_wmi();
    test_apphelp();
    test_dbgeng();
    test_p3_zero_empty();
    test_builtin_programs();
    test_mt_burst();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_SIB_CXA_API_DIRECT1_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_CXA_API_DIRECT1_1440 FAILED (%ld)\n", (long)g_fails);
    return 1;
}
