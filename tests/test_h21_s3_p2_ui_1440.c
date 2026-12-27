/*
 * Regression test for Bug Hunt 21 Slice 3 Remaining P2 UI/Shell/Input fixes (w1440-h21-s3-p2-ui):
 *   1. H21-S3-33 (shell32_pidl.cpp): SHCreateItemFromRelativeName SEH-unwind leak + post-callback *riid TOCTOU.
 *   2. H21-S3-34 (combobox.cpp): GetComboBoxInfo / CB_GETCOMBOBOXINFO unprobed COMBOBOXINFO* read/write.
 *   3. H21-S3-35 (wgi.cpp): WGI COM out-pointer bad-memory probe (no AV/leak on read-only out ptr).
 *   4. H21-S3-36 (clipboard.cpp): GetPriorityClipboardFormat uncapped (> 65536) + bad-pointer probe.
 *   5. H21-S3-37 (user32_misc.cpp): EvaluateProximityToPolygon uncapped (> 4096 vertices) + RO out probe.
 *   6. H21-S3-38 (user32_xproc.cpp): Cross-process WM_DEVICECHANGE (MK_DEVBCAST) uncapped (> 65536 bytes).
 *   7. H21-S3-40 (shell_ext.cpp): SHChangeNotifyRegister uncapped (> 4096 entries) + DragQueryFileW/A & DragQueryPoint RO probe.
 *   8. H21-S3-41 (shlwapi_misc.cpp): GetShellSecurityDescriptor (#475) uncapped count (hits real ACL 64 KiB wire limit + overflow check).
 *   9. H21-S3-42 (shlwapi_ext.cpp): reg_query_wstr (> 511 chars via SHAboutInfoW) + expand_env_w (> 32768 chars via SHLoadRegUIStringW).
 *  10. H21-S3-43 (shell32_ui.cpp): Progman DDE XTYP_EXECUTE uncapped (> 65536 bytes).
 *  11. H21-S3-44 (security_access.cpp): NtCreateLowBoxToken uncapped (> 4096 capabilities) + cross-process token_unblob (> 4096 caps).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <ddeml.h>
#include <objbase.h>
#include <psapi.h>
#include <setjmp.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#define EXC_H21_UNWIND 0xE0002133u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_mode = 0; /* 0=off, 1=unwind, 2=catch_av */
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK h21_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() == g_veh_tid) {
        if (g_veh_mode == 1 && code == EXC_H21_UNWIND) {
            g_veh_mode = 0;
            g_veh_code = code;
            longjmp(g_veh_jmp, 1);
        }
        if (g_veh_mode == 2 && code == EXCEPTION_ACCESS_VIOLATION) {
            g_veh_mode = 0;
            g_veh_code = code;
            longjmp(g_veh_jmp, 2);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static SIZE_T current_ws_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return 0;
    return pmc.WorkingSetSize;
}

/* =========================================================================
 * 1. H21-S3-33 (shell32_pidl.cpp): SHCreateItemFromRelativeName
 *    - Post-callback *riid TOCTOU (free riid page inside GetDisplayName)
 *    - SEH-unwind leak of `rel` across GetDisplayName
 * ========================================================================= */
typedef struct FakeShellItem FakeShellItem;
typedef struct FakeShellItemVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeShellItem *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeShellItem *);
    ULONG   (WINAPI *Release)(FakeShellItem *);
    HRESULT (WINAPI *BindToHandler)(FakeShellItem *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(FakeShellItem *, FakeShellItem **);
    HRESULT (WINAPI *GetDisplayName)(FakeShellItem *, DWORD, LPWSTR *);
    HRESULT (WINAPI *GetAttributes)(FakeShellItem *, DWORD, DWORD *);
    HRESULT (WINAPI *Compare)(FakeShellItem *, FakeShellItem *, DWORD, int *);
} FakeShellItemVtbl;

struct FakeShellItem {
    const FakeShellItemVtbl *lpVtbl;
    int mode; /* 1=unmap riid_page and return dir_path, 2=raise SEH unwind */
    void *riid_page;
    WCHAR dir_path[MAX_PATH];
};

static HRESULT WINAPI fake_si_qi(FakeShellItem *self, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI fake_si_addref(FakeShellItem *self) { (void)self; return 2; }
static ULONG WINAPI fake_si_release(FakeShellItem *self) { (void)self; return 1; }
static HRESULT WINAPI fake_si_bind(FakeShellItem *self, void *pbc, REFGUID b, REFIID r, void **p)
{
    (void)self; (void)pbc; (void)b; (void)r; if (p) *p = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI fake_si_parent(FakeShellItem *self, FakeShellItem **p)
{
    (void)self; if (p) *p = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI fake_si_getname(FakeShellItem *self, DWORD sigdn, LPWSTR *ppsz)
{
    (void)sigdn;
    if (self->mode == 2) {
        RaiseException(EXC_H21_UNWIND, 0, 0, NULL);
        return E_FAIL;
    }
    if (self->mode == 1 && self->riid_page) {
        VirtualFree(self->riid_page, 0, MEM_RELEASE);
        self->riid_page = NULL;
    }
    size_t len = wcslen(self->dir_path) + 1;
    WCHAR *out = (WCHAR *)CoTaskMemAlloc(len * sizeof(WCHAR));
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, self->dir_path, len * sizeof(WCHAR));
    *ppsz = out;
    return S_OK;
}
static HRESULT WINAPI fake_si_attrs(FakeShellItem *self, DWORD m, DWORD *o)
{
    (void)self; (void)m; if (o) *o = 0; return S_OK;
}
static HRESULT WINAPI fake_si_cmp(FakeShellItem *self, FakeShellItem *other, DWORD h, int *o)
{
    (void)self; (void)other; (void)h; if (o) *o = 0; return S_OK;
}

static const FakeShellItemVtbl g_fake_si_vtbl = {
    fake_si_qi, fake_si_addref, fake_si_release,
    fake_si_bind, fake_si_parent, fake_si_getname, fake_si_attrs, fake_si_cmp
};

static const GUID kIID_IShellItem = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };

static void test_sec21_shell32_pidl(void)
{
    typedef HRESULT (WINAPI *pfn_t)(void *, LPCWSTR, void *, REFIID, void **);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    pfn_t fn = sh32 ? (pfn_t)GetProcAddress(sh32, "SHCreateItemFromRelativeName") : NULL;
    CHECK(fn != NULL, "SHCreateItemFromRelativeName missing");
    if (!fn) return;

    WCHAR tmpdir[MAX_PATH] = {0}, tmpfile[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tmpfile, L"%sh21_s3_rel_test.txt", tmpdir);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file failed: %lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* Case A: unmap riid page inside GetDisplayName -> must use snapshotted iid, no AV */
    GUID *riid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(riid_page != NULL, "VirtualAlloc riid_page failed");
    if (riid_page) {
        *riid_page = kIID_IShellItem;
        FakeShellItem fsi = { &g_fake_si_vtbl, 1, riid_page, {0} };
        wcscpy(fsi.dir_path, tmpdir);
        void *out = NULL;
        HRESULT hr = E_FAIL;
        g_veh_mode = 2;
        if (setjmp(g_veh_jmp) == 0) {
            hr = fn(&fsi, L"h21_s3_rel_test.txt", NULL, riid_page, &out);
            g_veh_mode = 0;
        } else {
            hr = (HRESULT)0x8000FFFF;
        }
        CHECK(hr == S_OK && out != NULL, "SHCreateItemFromRelativeName post-callback riid unmap failed: hr=%#lx out=%p", (unsigned long)hr, out);
        if (out) {
            IUnknown *u = (IUnknown *)out;
            IUnknown_Release(u);
        }
        if (fsi.riid_page) VirtualFree(fsi.riid_page, 0, MEM_RELEASE);
    }

    /* Case B: SEH unwind across GetDisplayName must not leak 16 KiB `rel` string (256 iterations) */
    WCHAR *big_rel = (WCHAR *)malloc(16385 * sizeof(WCHAR));
    CHECK(big_rel != NULL, "malloc big_rel");
    if (big_rel) {
        for (int i = 0; i < 16384; i++) big_rel[i] = L'a';
        big_rel[16384] = 0;
        FakeShellItem fsi = { &g_fake_si_vtbl, 2, NULL, {0} };
        /* warm-up */
        for (int i = 0; i < 8; i++) {
            void *out = NULL;
            g_veh_mode = 1;
            if (setjmp(g_veh_jmp) == 0) {
                fn(&fsi, big_rel, NULL, &kIID_IShellItem, &out);
                g_veh_mode = 0;
            }
        }
        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int i = 0; i < 256; i++) {
            void *out = NULL;
            g_veh_mode = 1;
            if (setjmp(g_veh_jmp) == 0) {
                fn(&fsi, big_rel, NULL, &kIID_IShellItem, &out);
                g_veh_mode = 0;
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T growth = ws1 > ws0 ? ws1 - ws0 : 0;
        /* 256 * 32 KiB = 8 MiB if leaked; expect < 2 MiB growth */
        CHECK(caught == 256, "SEH unwind caught=%d expected 256", caught);
        CHECK(growth < (2u << 20), "SHCreateItemFromRelativeName SEH unwind leaked %lu bytes", (unsigned long)growth);
        free(big_rel);
    }

    DeleteFileW(tmpfile);
}

/* =========================================================================
 * 2. H21-S3-34 (combobox.cpp): GetComboBoxInfo / CB_GETCOMBOBOXINFO probing
 * ========================================================================= */
static void test_sec22_combobox(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWN, 10, 10, 150, 100, parent, NULL, NULL, NULL);
    CHECK(cb != NULL, "CreateWindowExW COMBOBOX failed: %lu", GetLastError());
    if (!cb) { if (parent) DestroyWindow(parent); return; }

    /* Valid call */
    COMBOBOXINFO cbi;
    memset(&cbi, 0, sizeof(cbi));
    cbi.cbSize = sizeof(cbi);
    BOOL ok = GetComboBoxInfo(cb, &cbi);
    CHECK(ok && cbi.hwndCombo == cb && cbi.hwndList != NULL, "valid GetComboBoxInfo failed: ok=%d", ok);

    /* Unmapped pointer -> FALSE + ERROR_NOACCESS, no AV */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    BOOL res = TRUE;
    DWORD err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        res = GetComboBoxInfo(cb, (COMBOBOXINFO *)unmapped);
        err = GetLastError();
        g_veh_mode = 0;
    } else {
        res = TRUE; err = 0xDEADBEEF;
    }
    CHECK(!res && err == ERROR_NOACCESS, "GetComboBoxInfo(NOACCESS): res=%d err=%lu", res, (unsigned long)err);
    VirtualFree(unmapped, 0, MEM_RELEASE);

    /* Read-only page with valid cbSize -> FALSE + ERROR_NOACCESS, no AV */
    COMBOBOXINFO *ro = (COMBOBOXINFO *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ro->cbSize = sizeof(COMBOBOXINFO);
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

    res = TRUE; err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        res = GetComboBoxInfo(cb, ro);
        err = GetLastError();
        g_veh_mode = 0;
    } else {
        res = TRUE; err = 0xDEADBEEF;
    }
    CHECK(!res && err == ERROR_NOACCESS, "GetComboBoxInfo(RO): res=%d err=%lu", res, (unsigned long)err);

    /* Also via CB_GETCOMBOBOXINFO directly */
    LRESULT lr = 1;
    err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        lr = SendMessageW(cb, CB_GETCOMBOBOXINFO, 0, (LPARAM)ro);
        err = GetLastError();
        g_veh_mode = 0;
    } else {
        lr = 1; err = 0xDEADBEEF;
    }
    CHECK(lr == 0 && err == ERROR_NOACCESS, "CB_GETCOMBOBOXINFO(RO): lr=%ld err=%lu", (long)lr, (unsigned long)err);

    VirtualFree(ro, 0, MEM_RELEASE);
    DestroyWindow(cb);
    DestroyWindow(parent);
}

/* =========================================================================
 * 3. H21-S3-35 (wgi.cpp): WGI COM out-pointer bad-memory probe (no AV/leak)
 * ========================================================================= */
typedef struct WgiStaticsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, void *);
    HRESULT (WINAPI *remove_Added)(void *, uint64_t);
    HRESULT (WINAPI *add_Removed)(void *, void *, void *);
    HRESULT (WINAPI *remove_Removed)(void *, uint64_t);
    HRESULT (WINAPI *get_List)(void *, void **);
} WgiStaticsVtbl;

typedef struct WgiIterableVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *First)(void *, void **);
} WgiIterableVtbl;

typedef struct WgiVectorViewVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, UINT32, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
} WgiVectorViewVtbl;

typedef struct WgiIteratorVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Current)(void *, void **);
} WgiIteratorVtbl;

typedef struct { const WgiStaticsVtbl *lpVtbl; } WgiStaticsObj;
typedef struct { const WgiIterableVtbl *lpVtbl; } WgiIterableObj;
typedef struct { const WgiVectorViewVtbl *lpVtbl; } WgiVectorViewObj;
typedef struct { const WgiIteratorVtbl *lpVtbl; } WgiIteratorObj;

static const GUID kIID_IRawGameControllerStatics = { 0xEB8D0792, 0xE95A, 0x4B19, { 0xAF, 0xC7, 0x0A, 0x59, 0xF8, 0xBF, 0x75, 0x9E } };
static const GUID kIID_IT_Raw = { 0x8F2F08CC, 0xF4F4, 0x5539, { 0x93, 0x57, 0x1F, 0x07, 0x33, 0x4D, 0x38, 0x1F } };

static void test_sec23_wgi(void)
{
    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef HRESULT (WINAPI *ro_fact_t)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *wcreate_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *wdel_t)(void *);

    HMODULE cb = LoadLibraryA("combase.dll");
    ro_init_t ro_init = cb ? (ro_init_t)GetProcAddress(cb, "RoInitialize") : NULL;
    ro_fact_t ro_fact = cb ? (ro_fact_t)GetProcAddress(cb, "RoGetActivationFactory") : NULL;
    wcreate_t wcreate = cb ? (wcreate_t)GetProcAddress(cb, "WindowsCreateString") : NULL;
    wdel_t wdel = cb ? (wdel_t)GetProcAddress(cb, "WindowsDeleteString") : NULL;
    CHECK(ro_init && ro_fact && wcreate && wdel, "combase Ro* exports missing");
    if (!ro_init || !ro_fact || !wcreate || !wdel) return;

    ro_init(1 /* RO_INIT_MULTITHREADED */);
    void *hs = NULL;
    const WCHAR *cls = L"Windows.Gaming.Input.RawGameController";
    CHECK(wcreate(cls, (UINT32)wcslen(cls), &hs) == S_OK, "WindowsCreateString failed");
    WgiStaticsObj *stat = NULL;
    HRESULT hr = ro_fact(hs, &kIID_IRawGameControllerStatics, (void **)&stat);
    wdel(hs);
    CHECK(hr == S_OK && stat != NULL, "RoGetActivationFactory RawGameController failed: %#lx", (unsigned long)hr);
    if (hr != S_OK || !stat) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    HRESULT lhr = S_OK;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        lhr = stat->lpVtbl->get_List(stat, (void **)ro);
        g_veh_mode = 0;
    } else {
        lhr = (HRESULT)0x8000FFFF;
    }
    CHECK(lhr == E_POINTER, "WGI get_List(RO) expected E_POINTER, got %#lx", (unsigned long)lhr);

    WgiVectorViewObj *vv = NULL;
    hr = stat->lpVtbl->get_List(stat, (void **)&vv);
    CHECK(hr == S_OK && vv != NULL, "get_RawGameControllers failed: %#lx", (unsigned long)hr);
    if (vv) {
        HRESULT ghr = S_OK;
        g_veh_mode = 2;
        if (setjmp(g_veh_jmp) == 0) {
            ghr = vv->lpVtbl->GetAt(vv, 0, (void **)ro);
            g_veh_mode = 0;
        } else {
            ghr = (HRESULT)0x8000FFFF;
        }
        CHECK(ghr == E_POINTER, "WGI View::GetAt(RO) expected E_POINTER, got %#lx", (unsigned long)ghr);

        WgiIterableObj *it = NULL;
        hr = vv->lpVtbl->QueryInterface(vv, &kIID_IT_Raw, (void **)&it);
        CHECK(hr == S_OK && it != NULL, "QI IIterable<RawGameController> failed: %#lx", (unsigned long)hr);
        if (it) {
            HRESULT fhr = S_OK;
            g_veh_mode = 2;
            if (setjmp(g_veh_jmp) == 0) {
                fhr = it->lpVtbl->First(it, (void **)ro);
                g_veh_mode = 0;
            } else {
                fhr = (HRESULT)0x8000FFFF;
            }
            CHECK(fhr == E_POINTER, "WGI IIterable::First(RO) expected E_POINTER, got %#lx", (unsigned long)fhr);

            WgiIteratorObj *iter = NULL;
            if (it->lpVtbl->First(it, (void **)&iter) == S_OK && iter) {
                HRESULT chr = S_OK;
                g_veh_mode = 2;
                if (setjmp(g_veh_jmp) == 0) {
                    chr = iter->lpVtbl->get_Current(iter, (void **)ro);
                    g_veh_mode = 0;
                } else {
                    chr = (HRESULT)0x8000FFFF;
                }
                CHECK(chr == E_POINTER, "WGI Iterator::get_Current(RO) expected E_POINTER, got %#lx", (unsigned long)chr);
                iter->lpVtbl->Release(iter);
            }
            it->lpVtbl->Release(it);
        }
        vv->lpVtbl->Release(vv);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
    stat->lpVtbl->Release(stat);
}

/* =========================================================================
 * 4. H21-S3-36 (clipboard.cpp): GetPriorityClipboardFormat uncapped (> 65536)
 * ========================================================================= */
static void test_sec24_clipboard(void)
{
    CHECK(OpenClipboard(NULL), "OpenClipboard failed: %lu", GetLastError());
    EmptyClipboard();
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    if (hg) {
        WCHAR *p = (WCHAR *)GlobalLock(hg);
        wcscpy(p, L"hi");
        GlobalUnlock(hg);
        SetClipboardData(CF_UNICODETEXT, hg);
    }
    CloseClipboard();

    const int n = 70000;
    UINT *list = (UINT *)malloc((size_t)n * sizeof(UINT));
    CHECK(list != NULL, "malloc priority list");
    if (list) {
        for (int i = 0; i < n - 1; i++) list[i] = 0xC999;
        list[n - 1] = CF_UNICODETEXT;
        SetLastError(0);
        int got = GetPriorityClipboardFormat(list, n);
        CHECK(got == CF_UNICODETEXT, "GetPriorityClipboardFormat(70000) got=%d err=%lu", got, (unsigned long)GetLastError());
        free(list);
    }

    /* Unmapped list -> -1 + ERROR_NOACCESS */
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    SetLastError(0);
    int got = GetPriorityClipboardFormat((UINT *)bad, 16);
    CHECK(got == -1 && GetLastError() == ERROR_NOACCESS, "GetPriorityClipboardFormat(NOACCESS) got=%d err=%lu", got, (unsigned long)GetLastError());
    VirtualFree(bad, 0, MEM_RELEASE);
}

/* =========================================================================
 * 5. H21-S3-37 (user32_misc.cpp): EvaluateProximityToPolygon uncapped (> 4096)
 * ========================================================================= */
typedef struct {
    UINT32 pointerId;
    POINT  point;
    RECT   boundingBox;
    RECT   nonOccludedBoundingBox;
    UINT32 orientation;
} THT_INPUT_;

typedef struct {
    UINT16 score;
    POINT  adjustedPoint;
} THT_EVAL_;

static void test_sec25_user32_misc(void)
{
    typedef BOOL (WINAPI *pfn_t)(UINT32, const POINT *, const THT_INPUT_ *, THT_EVAL_ *);
    pfn_t fn = (pfn_t)GetProcAddress(GetModuleHandleA("user32.dll"), "EvaluateProximityToPolygon");
    CHECK(fn != NULL, "EvaluateProximityToPolygon missing");
    if (!fn) return;

    const UINT32 n = 5000;
    POINT *pts = (POINT *)malloc((size_t)n * sizeof(POINT));
    CHECK(pts != NULL, "malloc polygon");
    if (!pts) return;
    /* Simple square (0,0)-(200,0)-(200,200)-(0,200) subdivided to 5000 vertices */
    pts[0].x = 0; pts[0].y = 0;
    pts[1].x = 200; pts[1].y = 0;
    pts[2].x = 200; pts[2].y = 200;
    for (UINT32 i = 3; i < n; i++) {
        pts[i].x = (LONG)(200 - ((i - 3) * 200) / (n - 3));
        pts[i].y = 200;
    }
    THT_INPUT_ in;
    memset(&in, 0, sizeof(in));
    in.point.x = 100; in.point.y = 100;
    in.boundingBox.left = 90; in.boundingBox.top = 90;
    in.boundingBox.right = 110; in.boundingBox.bottom = 110;
    in.nonOccludedBoundingBox = in.boundingBox;

    THT_EVAL_ eval;
    memset(&eval, 0xFF, sizeof(eval));
    SetLastError(0);
    BOOL ok = fn(n, pts, &in, &eval);
    CHECK(ok && eval.score == 0, "EvaluateProximityToPolygon(5000) ok=%d score=%u err=%lu", ok, (unsigned)eval.score, (unsigned long)GetLastError());

    /* Read-only out -> FALSE + ERROR_NOACCESS */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    SetLastError(0);
    ok = fn(n, pts, &in, (THT_EVAL_ *)ro);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "EvaluateProximityToPolygon(RO out) ok=%d err=%lu", ok, (unsigned long)GetLastError());
    VirtualFree(ro, 0, MEM_RELEASE);
    free(pts);
}

/* =========================================================================
 * 6. H21-S3-38 (user32_xproc.cpp): Cross-process WM_DEVICECHANGE > 64 KiB
 * ========================================================================= */
#define DEV_BCAST_SIZE 70000u

static LRESULT CALLBACK xproc_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DEVICECHANGE && wp == 0x8000 && lp) {
        const uint8_t *p = (const uint8_t *)lp;
        uint32_t sz = 0;
        memcpy(&sz, p, 4);
        if (sz == DEV_BCAST_SIZE && p[12] == 0x5A && p[DEV_BCAST_SIZE - 1] == 0xA5)
            return (LRESULT)sz;
        return -1;
    }
    if (m == WM_USER + 77) {
        PostQuitMessage(0);
        return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(const char *ev_name)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = xproc_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H21S3XProcCls";
    RegisterClassW(&wc);
    WCHAR title[128];
    MultiByteToWideChar(CP_ACP, 0, ev_name, -1, title, 128);
    HWND h = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (h) DestroyWindow(h);
    return 0;
}

static void test_sec26_user32_xproc(void)
{
    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "H21S3XProcEv_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEvent xproc failed");
    if (!ev) return;

    WCHAR exe[MAX_PATH] = {0}, cmd[MAX_PATH + 128] = {0}, evw[64] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, ev_name, -1, evw, 64);
    wsprintfW(cmd, L"\"%s\" --xproc-child %s", exe, evw);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL created = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(created, "CreateProcessW xproc child failed: %lu", GetLastError());
    if (!created) { CloseHandle(ev); return; }

    DWORD wr = WaitForSingleObject(ev, 4000);
    CHECK(wr == WAIT_OBJECT_0, "xproc child ready wait failed: %lu", (unsigned long)wr);
    HWND child_hwnd = FindWindowW(L"H21S3XProcCls", evw);
    CHECK(child_hwnd != NULL, "FindWindowW xproc child failed");
    if (child_hwnd) {
        uint8_t *buf = (uint8_t *)calloc(1, DEV_BCAST_SIZE);
        uint32_t sz = DEV_BCAST_SIZE, devtype = 5;
        memcpy(buf, &sz, 4);
        memcpy(buf + 4, &devtype, 4);
        buf[12] = 0x5A;
        buf[DEV_BCAST_SIZE - 1] = 0xA5;
        SetLastError(0);
        LRESULT lr = SendMessageW(child_hwnd, WM_DEVICECHANGE, 0x8000, (LPARAM)buf);
        CHECK(lr == (LRESULT)DEV_BCAST_SIZE, "xproc WM_DEVICECHANGE(70000) lr=%ld err=%lu", (long)lr, (unsigned long)GetLastError());
        free(buf);
        PostMessageW(child_hwnd, WM_USER + 77, 0, 0);
    }
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

/* =========================================================================
 * 7. H21-S3-40 (shell_ext.cpp): SHChangeNotifyRegister > 4096 + DragQuery* RO
 * ========================================================================= */
static void test_sec28_shell_ext(void)
{
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"s", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "create window for SHChangeNotifyRegister");
    if (hwnd) {
        const int n = 5000;
        SHChangeNotifyEntry *ents = (SHChangeNotifyEntry *)calloc((size_t)n, sizeof(SHChangeNotifyEntry));
        CHECK(ents != NULL, "calloc SHChangeNotifyEntry");
        if (ents) {
            ULONG id = SHChangeNotifyRegister(hwnd, SHCNRF_ShellLevel, SHCNE_ALLEVENTS, WM_USER + 5, n, ents);
            CHECK(id != 0, "SHChangeNotifyRegister(5000) returned 0");
            if (id) CHECK(SHChangeNotifyDeregister(id), "SHChangeNotifyDeregister failed");
            free(ents);
        }
        DestroyWindow(hwnd);
    }

    /* Build a valid wide HDROP */
    const WCHAR *sample = L"C:\\test.txt";
    size_t slen = wcslen(sample);
    size_t hsz = sizeof(DROPFILES) + (slen + 2) * sizeof(WCHAR);
    HGLOBAL hdrop = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, hsz);
    DROPFILES *df = (DROPFILES *)GlobalLock(hdrop);
    df->pFiles = sizeof(DROPFILES);
    df->pt.x = 12; df->pt.y = 34;
    df->fNC = FALSE;
    df->fWide = TRUE;
    memcpy((BYTE *)df + sizeof(DROPFILES), sample, (slen + 1) * sizeof(WCHAR));
    GlobalUnlock(hdrop);

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    UINT r = 1;
    DWORD err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        r = DragQueryFileW((HDROP)hdrop, 0, (LPWSTR)ro, 64);
        err = GetLastError();
        g_veh_mode = 0;
    } else { r = 1; err = 0xDEADBEEF; }
    CHECK(r == 0 && err == ERROR_NOACCESS, "DragQueryFileW(RO): r=%u err=%lu", r, (unsigned long)err);

    r = 1; err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        r = DragQueryFileA((HDROP)hdrop, 0, (LPSTR)ro, 64);
        err = GetLastError();
        g_veh_mode = 0;
    } else { r = 1; err = 0xDEADBEEF; }
    CHECK(r == 0 && err == ERROR_NOACCESS, "DragQueryFileA(RO): r=%u err=%lu", r, (unsigned long)err);

    BOOL pr = TRUE; err = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jmp) == 0) {
        SetLastError(0);
        pr = DragQueryPoint((HDROP)hdrop, (POINT *)ro);
        err = GetLastError();
        g_veh_mode = 0;
    } else { pr = TRUE; err = 0xDEADBEEF; }
    CHECK(!pr && err == ERROR_NOACCESS, "DragQueryPoint(RO): pr=%d err=%lu", pr, (unsigned long)err);

    /* Sanity: valid writable calls still work */
    WCHAR wout[64] = {0};
    char aout[64] = {0};
    POINT pt = {0, 0};
    CHECK(DragQueryFileW((HDROP)hdrop, 0, wout, 64) == slen && wcscmp(wout, sample) == 0, "DragQueryFileW valid failed");
    CHECK(DragQueryFileA((HDROP)hdrop, 0, aout, 64) == slen && strcmp(aout, "C:\\test.txt") == 0, "DragQueryFileA valid failed");
    CHECK(DragQueryPoint((HDROP)hdrop, &pt) && pt.x == 12 && pt.y == 34, "DragQueryPoint valid failed");

    VirtualFree(ro, 0, MEM_RELEASE);
    DragFinish((HDROP)hdrop);
}

/* =========================================================================
 * 8. H21-S3-41 (shlwapi_misc.cpp): GetShellSecurityDescriptor (#475)
 * ========================================================================= */
typedef struct { BYTE auth[6]; DWORD group_id, user_id; } SUP_SID_;
typedef struct {
    SUP_SID_ sid;
    DWORD access_type;
    BOOL inherit;
    DWORD access_mask, inherit_mask, inherit_access_mask;
} SUP_;

static void test_sec29_shlwapi_misc(void)
{
    typedef void *(WINAPI *pfn_t)(const SUP_ *const *, int);
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    pfn_t fn = shl ? (pfn_t)GetProcAddress(shl, (LPCSTR)(uintptr_t)475) : NULL;
    CHECK(fn != NULL, "shlwapi #475 GetShellSecurityDescriptor missing");
    if (!fn) return;

    SUP_ perm;
    memset(&perm, 0, sizeof(perm));
    perm.sid.auth[5] = 5; /* SECURITY_NT_AUTHORITY */
    perm.sid.group_id = 18; /* SYSTEM */
    perm.access_mask = GENERIC_ALL;
    const SUP_ *one[1] = { &perm };
    void *sd = fn(one, 1);
    CHECK(sd != NULL, "GetShellSecurityDescriptor(1) returned NULL");
    if (sd) LocalFree(sd);

    /* count = 4097: must not be rejected by artificial 4096 cap (should run loop & fail cleanly on 64KiB ACL limit).
     * Also verify overflow count (0x40000001) fails cleanly without AV/overflow. */
    const int big_n = 4097;
    const SUP_ **arr = (const SUP_ **)malloc((size_t)big_n * sizeof(const SUP_ *));
    for (int i = 0; i < big_n; i++) arr[i] = &perm;
    void *sd_big = fn(arr, big_n);
    CHECK(sd_big == NULL, "GetShellSecurityDescriptor(4097) should exceed 64KiB ACL wire limit");
    free(arr);

    void *sd_ovf = fn(one, 0x40000001);
    CHECK(sd_ovf == NULL, "GetShellSecurityDescriptor(overflow) should fail cleanly");
}

/* =========================================================================
 * 9. H21-S3-42 (shlwapi_ext.cpp): reg_query_wstr (> 511) & expand_env_w (> 32768)
 * ========================================================================= */
static void test_sec30_shlwapi_ext(void)
{
    /* Part A: expand_env_w > 32768 chars via SHLoadRegUIStringW */
    typedef HRESULT (WINAPI *load_ui_t)(HKEY, LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *about_w_t)(LPWSTR, DWORD);
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    load_ui_t load_ui = shl ? (load_ui_t)GetProcAddress(shl, "SHLoadRegUIStringW") : NULL;
    about_w_t about_w = shl ? (about_w_t)GetProcAddress(shl, "SHAboutInfoW") : NULL;
    CHECK(load_ui != NULL && about_w != NULL, "SHLoadRegUIStringW/SHAboutInfoW missing");
    if (!load_ui || !about_w) return;

    const size_t big_env_len = 34000;
    WCHAR *big_env = (WCHAR *)malloc((big_env_len + 1) * sizeof(WCHAR));
    for (size_t i = 0; i < big_env_len; i++) big_env[i] = L'X';
    big_env[big_env_len] = 0;
    CHECK(SetEnvironmentVariableW(L"TT_H21_S3_BIGENV", big_env), "SetEnvironmentVariableW failed");

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH21S3ExtTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW failed: %ld", rc);
    if (hk) {
        const WCHAR *val = L"%TT_H21_S3_BIGENV%";
        rc = RegSetValueExW(hk, L"BigExpand", 0, REG_EXPAND_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW BigExpand failed: %ld", rc);
        WCHAR *out = (WCHAR *)calloc(35000, sizeof(WCHAR));
        HRESULT hr = load_ui(hk, L"BigExpand", out, 35000);
        CHECK(hr == S_OK && wcslen(out) == big_env_len && out[0] == L'X' && out[big_env_len - 1] == L'X',
              "SHLoadRegUIStringW(>32768 expand) hr=%#lx len=%lu", (unsigned long)hr, (unsigned long)wcslen(out));
        free(out);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH21S3ExtTest");
    }
    SetEnvironmentVariableW(L"TT_H21_S3_BIGENV", NULL);
    free(big_env);

    /* Part B: reg_query_wstr > 511 chars via SHAboutInfoW (RegisteredOwner) */
    HKEY hklm_cv = NULL;
    rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hklm_cv, NULL);
    CHECK(rc == ERROR_SUCCESS && hklm_cv != NULL, "open CurrentVersion failed: %ld", rc);
    if (hklm_cv) {
        WCHAR orig[256] = {0};
        DWORD orig_type = 0, orig_cb = sizeof(orig);
        BOOL had_orig = (RegQueryValueExW(hklm_cv, L"RegisteredOwner", NULL, &orig_type, (BYTE *)orig, &orig_cb) == ERROR_SUCCESS);

        WCHAR long_owner[701];
        for (int i = 0; i < 700; i++) long_owner[i] = L'O';
        long_owner[700] = 0;
        rc = RegSetValueExW(hklm_cv, L"RegisteredOwner", 0, REG_SZ, (const BYTE *)long_owner, sizeof(long_owner));
        CHECK(rc == ERROR_SUCCESS, "set long RegisteredOwner failed: %ld", rc);

        WCHAR info[1024] = {0};
        BOOL ok = about_w(info, 1024);
        CHECK(ok && wcsstr(info, long_owner) != NULL, "SHAboutInfoW(>511 RegisteredOwner) ok=%d len=%lu", ok, (unsigned long)wcslen(info));

        if (had_orig)
            RegSetValueExW(hklm_cv, L"RegisteredOwner", 0, orig_type, (const BYTE *)orig, orig_cb);
        else
            RegDeleteValueW(hklm_cv, L"RegisteredOwner");
        RegCloseKey(hklm_cv);
    }
}

/* =========================================================================
 * 10. H21-S3-43 (shell32_ui.cpp): Progman DDE XTYP_EXECUTE > 65536 bytes
 * ========================================================================= */
static HDDEDATA CALLBACK dde_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uType; (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)d1; (void)d2;
    return NULL;
}

static void test_sec31_shell32_ui(void)
{
    char progs[MAX_PATH] = {0};
    SHGetSpecialFolderPathA(NULL, progs, CSIDL_PROGRAMS, FALSE);
    DWORD inst = 0;
    CHECK(DdeInitializeA(&inst, dde_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitializeA failed");
    HSZ hsz = DdeCreateStringHandleA(inst, "PROGMAN", CP_WINANSI);
    HCONV conv = DdeConnect(inst, hsz, hsz, NULL);
    DdeFreeStringHandle(inst, hsz);
    CHECK(conv != NULL, "DdeConnect(PROGMAN) failed");
    if (conv) {
        const size_t total = 70000;
        const char *tail = "CreateGroup(H21Big70k)]";
        size_t tlen = strlen(tail);
        char *cmd = (char *)malloc(total + 1);
        cmd[0] = '[';
        memset(cmd + 1, ' ', total - 1 - tlen);
        memcpy(cmd + total - tlen, tail, tlen);
        cmd[total] = '\0';

        HDDEDATA h = DdeCreateDataHandle(inst, (BYTE *)cmd, (DWORD)(total + 1), 0, 0, CF_TEXT, 0);
        DWORD res = 0;
        HDDEDATA ret = DdeClientTransaction((BYTE *)h, (DWORD)-1, conv, 0, 0, XTYP_EXECUTE, 3000, &res);
        UINT err = DdeGetLastError(inst);
        CHECK(ret != NULL && err == DMLERR_NO_ERROR, "Progman DDE XTYP_EXECUTE(70000) ret=%p err=%u", ret, err);

        char grp[MAX_PATH] = {0};
        snprintf(grp, sizeof(grp), "%s\\H21Big70k", progs);
        CHECK(GetFileAttributesA(grp) != INVALID_FILE_ATTRIBUTES, "Progman >64KiB CreateGroup dir missing");
        RemoveDirectoryA(grp);
        free(cmd);
        DdeDisconnect(conv);
    }
    DdeUninitialize(inst);
}

/* =========================================================================
 * 11. H21-S3-44 (security_access.cpp): NtCreateLowBoxToken > 4096 caps
 * ========================================================================= */
typedef LONG NTSTATUS_T;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_T;

static void test_sec32_security_access(void)
{
    typedef NTSTATUS_T (WINAPI *lowbox_t)(HANDLE *, HANDLE, ACCESS_MASK, OA_T *, PSID, ULONG, PSID_AND_ATTRIBUTES, ULONG, HANDLE *);
    lowbox_t pLowBox = (lowbox_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateLowBoxToken");
    CHECK(pLowBox != NULL, "NtCreateLowBoxToken missing");
    if (!pLowBox) return;

    HANDLE base_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &base_tok), "OpenProcessToken failed: %lu", GetLastError());
    if (!base_tok) return;

    SID_IDENTIFIER_AUTHORITY app_auth = { { 0, 0, 0, 0, 0, 15 } }; /* SECURITY_APP_PACKAGE_AUTHORITY */
    PSID pkg_sid = NULL;
    CHECK(AllocateAndInitializeSid(&app_auth, 2, 2, 1001, 0, 0, 0, 0, 0, 0, &pkg_sid), "alloc pkg_sid failed");

    const ULONG ncaps = 4100;
    SID_AND_ATTRIBUTES *caps = (SID_AND_ATTRIBUTES *)calloc(ncaps, sizeof(SID_AND_ATTRIBUTES));
    /* Build 4100 valid capability SIDs (S-1-15-3-<i>) in one contiguous buffer (16 bytes each) */
    BYTE *sid_pool = (BYTE *)calloc(ncaps, 16);
    for (ULONG i = 0; i < ncaps; i++) {
        BYTE *s = sid_pool + i * 16;
        s[0] = 1; /* Revision */
        s[1] = 2; /* SubAuthorityCount */
        s[7] = 15; /* IdentifierAuthority = 15 */
        DWORD sub0 = 3, sub1 = i + 1;
        memcpy(s + 8, &sub0, 4);
        memcpy(s + 12, &sub1, 4);
        caps[i].Sid = s;
        caps[i].Attributes = SE_GROUP_ENABLED;
    }

    HANDLE lb_tok = NULL;
    NTSTATUS_T st = pLowBox(&lb_tok, base_tok, TOKEN_ALL_ACCESS, NULL, pkg_sid, ncaps, caps, 0, NULL);
    CHECK(st == 0 && lb_tok != NULL, "NtCreateLowBoxToken(4100 caps) failed: st=%#lx", (unsigned long)st);
    if (st == 0 && lb_tok) {
        DWORD need = 0;
        GetTokenInformation(lb_tok, TokenCapabilities, NULL, 0, &need);
        CHECK(need > 0, "GetTokenInformation(TokenCapabilities) need=0");
        if (need > 0) {
            TOKEN_GROUPS *tg = (TOKEN_GROUPS *)malloc(need);
            BOOL ok = GetTokenInformation(lb_tok, TokenCapabilities, tg, need, &need);
            CHECK(ok && tg->GroupCount == ncaps, "TokenCapabilities GroupCount=%lu expected %lu",
                  ok ? (unsigned long)tg->GroupCount : 0ul, (unsigned long)ncaps);
            free(tg);
        }
        /* Duplicate & round-trip via CreateProcessAsUserW -> token_blob + token_unblob (>4096 caps) */
        WCHAR exe[MAX_PATH] = {0}, cmd[MAX_PATH + 64] = {0};
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        wsprintfW(cmd, L"\"%s\" --lowbox-child", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL cpok = CreateProcessAsUserW(lb_tok, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(cpok, "CreateProcessAsUserW(4100-cap lowbox) failed: %lu", GetLastError());
        if (cpok) {
            WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "lowbox child token_unblob(4100 caps) failed: exit=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        /* Inheritable handle passing (>256 KiB blob via tt_token_export_fd / tt_token_import_fd) */
        HANDLE inh_tok = NULL;
        BOOL dok = DuplicateHandle(GetCurrentProcess(), lb_tok, GetCurrentProcess(), &inh_tok, 0, TRUE, DUPLICATE_SAME_ACCESS);
        CHECK(dok && inh_tok != NULL, "DuplicateHandle inheritable lowbox failed: %lu", GetLastError());
        if (dok && inh_tok) {
            WCHAR icmd[MAX_PATH + 96] = {0};
            swprintf(icmd, MAX_PATH + 96, L"\"%ls\" --lowbox-inherit %llu", exe, (unsigned long long)(uintptr_t)inh_tok);
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            BOOL iok = CreateProcessW(NULL, icmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CHECK(iok, "CreateProcessW(inherit 4100-cap lowbox) failed: %lu", GetLastError());
            if (iok) {
                WaitForSingleObject(pi.hProcess, 4000);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "lowbox inherit child tt_token_import_fd(4100 caps) failed: exit=%lu", (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            CloseHandle(inh_tok);
        }
        CloseHandle(lb_tok);
    }

    FreeSid(pkg_sid);
    free(sid_pool);
    free(caps);
    CloseHandle(base_tok);
}

static int run_lowbox_child(void)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 10;
    DWORD need = 0;
    GetTokenInformation(tok, TokenCapabilities, NULL, 0, &need);
    if (!need) { CloseHandle(tok); return 11; }
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)malloc(need);
    BOOL ok = GetTokenInformation(tok, TokenCapabilities, tg, need, &need);
    DWORD count = ok ? tg->GroupCount : 0;
    free(tg);
    CloseHandle(tok);
    return (count == 4100) ? 0 : 12;
}

static int run_lowbox_inherit_child(const char *hstr)
{
    HANDLE tok = (HANDLE)(uintptr_t)strtoull(hstr, NULL, 10);
    if (!tok) return 20;
    DWORD need = 0;
    GetTokenInformation(tok, TokenCapabilities, NULL, 0, &need);
    if (!need) return 21;
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)malloc(need);
    BOOL ok = GetTokenInformation(tok, TokenCapabilities, tg, need, &need);
    DWORD count = ok ? tg->GroupCount : 0;
    free(tg);
    return (count == 4100) ? 0 : 22;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--xproc-child") == 0)
        return run_xproc_child(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "--lowbox-child") == 0)
        return run_lowbox_child();
    if (argc >= 3 && strcmp(argv[1], "--lowbox-inherit") == 0)
        return run_lowbox_inherit_child(argv[2]);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, h21_veh);

    test_sec21_shell32_pidl();
    test_sec22_combobox();
    test_sec23_wgi();
    test_sec24_clipboard();
    test_sec25_user32_misc();
    test_sec26_user32_xproc();
    test_sec28_shell_ext();
    test_sec29_shlwapi_misc();
    test_sec30_shlwapi_ext();
    test_sec31_shell32_ui();
    test_sec32_security_access();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H21_S3_P2_UI_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H21_S3_P2_UI_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
