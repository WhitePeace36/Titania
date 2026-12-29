/*
 * Regression test for Bug Hunt 34 + 35 P2 global teardown lock contention & leak batch:
 *   - src/ntdll_vm.cpp:     Bloom+count gated forget_known_sec / forget_image_view_meta (H34-CONT-06)
 *   - src/imm.cpp:          Bloom+count gated tt_imm_thread_exit + drop write-only g_imm_clients leak (H34-CONT-06, H35-SC-10)
 *   - src/clipboard.cpp:    Atomic/Bloom gated tt_clip_owner_destroying, tt_clip_window_destroyed,
 *                           and tt_clip_thread_exit foreign_read_lock (H34-CONT-06, H35-CONT-06)
 *   - src/oledrag.cpp:      Atomic/OwnedCalls gated tt_ole_thread_exit (H35-CONT-06)
 *   - src/user32_xlate.cpp: Bloom+count gated proc_subclass_clear (H35-CONT-06)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <ole2.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. ntdll_vm: concurrent data view unmap + SEC_IMAGE view meta record/forget ---- */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} USTR_T;

typedef struct {
    ULONG   Length;
    HANDLE  RootDirectory;
    USTR_T *ObjectName;
    ULONG   Attributes;
    PVOID   SecurityDescriptor;
    PVOID   SecurityQualityOfService;
} OA_T;

typedef LONG (WINAPI *pfn_NtCreateSection)(HANDLE *, ACCESS_MASK, OA_T *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef LONG (WINAPI *pfn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *pfn_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef LONG (WINAPI *pfn_NtOpenSection)(HANDLE *, ACCESS_MASK, OA_T *);

static DWORD WINAPI vm_data_view_worker(LPVOID arg)
{
    int iters = (int)(intptr_t)arg;
    for (int i = 0; i < iters; i++) {
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (!hm) return 1;
        void *p = MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 4096);
        if (!p) { CloseHandle(hm); return 2; }
        *(volatile DWORD *)p = (DWORD)i;
        if (!UnmapViewOfFile(p)) { CloseHandle(hm); return 3; }
        if (!CloseHandle(hm)) return 4;
    }
    return 0;
}

static void test_ntdll_vm_teardown(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll)");
    if (!ntdll) return;

    pfn_NtCreateSection pCreateSec = (pfn_NtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    pfn_NtMapViewOfSection pMapSec = (pfn_NtMapViewOfSection)GetProcAddress(ntdll, "NtMapViewOfSection");
    pfn_NtUnmapViewOfSection pUnmapSec = (pfn_NtUnmapViewOfSection)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    pfn_NtOpenSection pOpenSec = (pfn_NtOpenSection)GetProcAddress(ntdll, "NtOpenSection");
    CHECK(pCreateSec && pMapSec && pUnmapSec && pOpenSec, "ntdll section exports");

    /* Map and unmap a real SEC_IMAGE view twice to verify image_views_meta_bloom add/remove symmetry */
    WCHAR exe_path[MAX_PATH] = {0};
    DWORD nlen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(nlen > 0 && nlen < MAX_PATH, "GetModuleFileNameW");
    if (nlen > 0 && pCreateSec && pMapSec && pUnmapSec) {
        HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open own exe for SEC_IMAGE");
        if (hf != INVALID_HANDLE_VALUE) {
            for (int round = 0; round < 3; round++) {
                HANDLE hsec = NULL;
                LONG st = pCreateSec(&hsec, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, 0x01000000 /* SEC_IMAGE */, hf);
                CHECK(st == 0 && hsec != NULL, "NtCreateSection(SEC_IMAGE) round %d st=0x%lx", round, (unsigned long)st);
                if (st == 0 && hsec) {
                    PVOID base = NULL;
                    SIZE_T vsz = 0;
                    st = pMapSec(hsec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
                    CHECK(st >= 0 && base != NULL, "NtMapViewOfSection(SEC_IMAGE) round %d st=0x%lx", round, (unsigned long)st);
                    if (st >= 0 && base) {
                        WCHAR mapped_name[MAX_PATH] = {0};
                        DWORD mn = GetMappedFileNameW(GetCurrentProcess(), base, mapped_name, MAX_PATH);
                        CHECK(mn > 0, "GetMappedFileNameW on SEC_IMAGE round %d", round);
                        CHECK(pUnmapSec(GetCurrentProcess(), base) == 0, "NtUnmapViewOfSection round %d", round);
                    }
                    CloseHandle(hsec);
                }
            }
            CloseHandle(hf);
        }
    }

    /* Exercise \KnownDlls section open/close (known_secs_bloom) */
    if (pOpenSec) {
        WCHAR kname[] = L"\\KnownDlls\\kernel32.dll";
        USTR_T us = { (USHORT)(wcslen(kname) * 2), (USHORT)((wcslen(kname) + 1) * 2), kname };
        OA_T oa = { sizeof(OA_T), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE hks = NULL;
        if (pOpenSec(&hks, SECTION_MAP_READ | SECTION_QUERY, &oa) == 0 && hks) {
            CloseHandle(hks);
        }
    }

    /* 4 threads x 300 data views concurrently exercising Bloom-gated forget paths */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, vm_data_view_worker, (LPVOID)(intptr_t)300, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread vm worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "join vm worker %d", i);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "vm worker %d exit=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

/* ---- 2. imm.cpp: gated tt_imm_thread_exit + ImmRegisterClient leak removal ---- */

static DWORD WINAPI plain_exit_worker(LPVOID arg)
{
    (void)arg;
    return 0;
}

typedef struct {
    HIMC leaked_himc;
    HIMC def_himc;
    DWORD tid;
    BOOL disable_tsf_ok;
} imm_worker_res_t;

static DWORD WINAPI imm_stateful_worker(LPVOID arg)
{
    imm_worker_res_t *r = (imm_worker_res_t *)arg;
    r->tid = GetCurrentThreadId();
    HWND hw = CreateWindowExW(0, L"STATIC", L"imm_thr", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!hw) return 1;
    r->def_himc = ImmGetContext(hw);
    if (r->def_himc) ImmReleaseContext(hw, r->def_himc);
    /* Intentionally leak an IMC created on this thread and rely on tt_imm_thread_exit to reap it */
    r->leaked_himc = ImmCreateContext();
    ImmAssociateContext(hw, r->leaked_himc);
    HMODULE imm = GetModuleHandleA("imm32.dll");
    if (imm) {
        typedef BOOL (WINAPI *pfn_dtsf)(DWORD);
        pfn_dtsf pDtsf = (pfn_dtsf)GetProcAddress(imm, "ImmDisableTextFrameService");
        if (pDtsf) r->disable_tsf_ok = pDtsf(0);
    }
    ImmDisableIME(0);
    DestroyWindow(hw);
    return 0;
}

static void test_imm_teardown_and_register(void)
{
    /* Burst of non-GUI worker exits (must skip imm_lock fast path cleanly) */
    for (int batch = 0; batch < 4; batch++) {
        HANDLE th[8];
        for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, plain_exit_worker, NULL, 0, NULL);
        WaitForMultipleObjects(8, th, TRUE, 15000);
        for (int i = 0; i < 8; i++) CloseHandle(th[i]);
    }

    /* Stateful IMM threads: verify tt_imm_thread_exit still cleans up all thread state via Bloom */
    for (int round = 0; round < 6; round++) {
        imm_worker_res_t res;
        memset(&res, 0, sizeof res);
        HANDLE th = CreateThread(NULL, 0, imm_stateful_worker, &res, 0, NULL);
        CHECK(th != NULL, "CreateThread imm worker %d", round);
        if (th) {
            CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "join imm worker %d", round);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(ec == 0, "imm worker %d exit=%lu", round, (unsigned long)ec);
            CloseHandle(th);
        }
        CHECK(res.leaked_himc != NULL, "imm worker %d created HIMC", round);
        /* After thread exit, leaked_himc must have been reaped by tt_imm_thread_exit */
        if (res.leaked_himc) {
            SetLastError(0);
            BOOL ok = ImmSetOpenStatus(res.leaked_himc, TRUE);
            CHECK(!ok, "reaped HIMC must not remain live after thread exit (round %d)", round);
        }
    }

    /* ImmRegisterClient: validate args and ensure large churn succeeds without unbounded growth */
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary(imm32.dll)");
    if (imm) {
        typedef BOOL (WINAPI *pfn_reg_cli)(void *, HINSTANCE);
        pfn_reg_cli pReg = (pfn_reg_cli)GetProcAddress(imm, "ImmRegisterClient");
        CHECK(pReg != NULL, "GetProcAddress(ImmRegisterClient)");
        if (pReg) {
            void *dummy_shared = (void *)&imm;
            SetLastError(0);
            CHECK(!pReg(NULL, (HINSTANCE)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "ImmRegisterClient(NULL, h) rejects");
            SetLastError(0);
            CHECK(!pReg(dummy_shared, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "ImmRegisterClient(p, NULL) rejects");
            int ok_cnt = 0;
            for (uintptr_t i = 1; i <= 2000; i++) {
                if (pReg(dummy_shared, (HINSTANCE)(i * 0x1000u))) ok_cnt++;
            }
            CHECK(ok_cnt == 2000, "ImmRegisterClient 2000 unique HINSTANCEs: %d/2000", ok_cnt);
            CHECK(pReg(dummy_shared, (HINSTANCE)0x1000u) == TRUE, "ImmRegisterClient duplicate HINSTANCE");
        }
        FreeLibrary(imm);
    }
}

/* ---- 3. clipboard.cpp: gated window destroy + thread exit ---- */

static DWORD WINAPI clip_open_exit_worker(LPVOID arg)
{
    (void)arg;
    if (!OpenClipboard(NULL)) return 1;
    /* Leave clipboard open on thread exit: tt_clip_thread_exit must close it */
    return 0;
}

static void test_clipboard_teardown(void)
{
    /* Burst of plain window create/destroy (hits fast path in tt_clip_owner_destroying & tt_clip_window_destroyed) */
    for (int i = 0; i < 200; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"plain", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(w != NULL, "create plain clip window %d", i);
        if (w) DestroyWindow(w);
    }

    /* 3a. Owner window destroy clears GetClipboardOwner() */
    HWND w_own = CreateWindowExW(0, L"STATIC", L"c_own", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w_own != NULL, "create clip owner window");
    if (w_own) {
        CHECK(OpenClipboard(w_own), "OpenClipboard(w_own)");
        CHECK(EmptyClipboard(), "EmptyClipboard");
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (hg) {
            WCHAR *p = (WCHAR *)GlobalLock(hg);
            if (p) { wcscpy(p, L"ok"); GlobalUnlock(hg); }
            CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData");
        }
        CHECK(CloseClipboard(), "CloseClipboard");
        CHECK(GetClipboardOwner() == w_own, "GetClipboardOwner == w_own");
        /* Destroy an unrelated window while w_own owns clipboard (Bloom/atomic miss fast path) */
        HWND w_other = CreateWindowExW(0, L"STATIC", L"c_other", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (w_other) DestroyWindow(w_other);
        CHECK(GetClipboardOwner() == w_own, "GetClipboardOwner intact after unrelated destroy");
        DestroyWindow(w_own);
        CHECK(GetClipboardOwner() == NULL, "GetClipboardOwner cleared after owner destroy");
    }

    /* 3b. Open clipboard window destroy clears open state */
    HWND w_open = CreateWindowExW(0, L"STATIC", L"c_open", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w_open != NULL, "create clip open window");
    if (w_open) {
        CHECK(OpenClipboard(w_open), "OpenClipboard(w_open)");
        CHECK(GetOpenClipboardWindow() == w_open, "GetOpenClipboardWindow == w_open");
        DestroyWindow(w_open);
        CHECK(GetOpenClipboardWindow() == NULL, "GetOpenClipboardWindow cleared after destroy");
        CHECK(OpenClipboard(NULL), "OpenClipboard(NULL) succeeds after open window destroyed");
        CloseClipboard();
    }

    /* 3c. Viewer window destroy clears GetClipboardViewer() */
    HWND w_view = CreateWindowExW(0, L"STATIC", L"c_view", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w_view != NULL, "create clip viewer window");
    if (w_view) {
        SetClipboardViewer(w_view);
        CHECK(GetClipboardViewer() == w_view, "GetClipboardViewer == w_view");
        DestroyWindow(w_view);
        CHECK(GetClipboardViewer() == NULL, "GetClipboardViewer cleared after destroy");
    }

    /* 3d. Format listener add/destroy/remove via Bloom */
    HWND w_lst = CreateWindowExW(0, L"STATIC", L"c_lst", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w_lst != NULL, "create clip listener window");
    if (w_lst) {
        CHECK(AddClipboardFormatListener(w_lst), "AddClipboardFormatListener");
        /* Unrelated window destroy while listener is active */
        HWND w_unrel = CreateWindowExW(0, L"STATIC", L"c_unrel", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (w_unrel) DestroyWindow(w_unrel);
        DestroyWindow(w_lst);
        CHECK(!RemoveClipboardFormatListener(w_lst), "RemoveClipboardFormatListener after destroy fails");
    }

    /* 3e. Thread exit closes open clipboard */
    HANDLE th = CreateThread(NULL, 0, clip_open_exit_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread clip_open_exit_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "join clip_open_exit_worker");
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0, "clip_open_exit_worker exit=%lu", (unsigned long)ec);
        CloseHandle(th);
    }
    CHECK(OpenClipboard(NULL), "OpenClipboard succeeds after exiting thread left it open");
    CloseClipboard();
}

/* ---- 4. oledrag.cpp: gated tt_ole_thread_exit ---- */

typedef struct {
    IDropTargetVtbl *lpVtbl;
    LONG refs;
} dummy_drop_target_t;

static HRESULT STDMETHODCALLTYPE dt_qi(IDropTarget *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dt_addref(IDropTarget *self) { return (ULONG)InterlockedIncrement(&((dummy_drop_target_t *)self)->refs); }
static ULONG STDMETHODCALLTYPE dt_release(IDropTarget *self) { return (ULONG)InterlockedDecrement(&((dummy_drop_target_t *)self)->refs); }
static HRESULT STDMETHODCALLTYPE dt_enter(IDropTarget *self, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)self; (void)d; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_over(IDropTarget *self, DWORD k, POINTL p, DWORD *e) { (void)self; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(IDropTarget *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(IDropTarget *self, IDataObject *d, DWORD k, POINTL p, DWORD *e) { (void)self; (void)d; (void)k; (void)p; if (e) *e = DROPEFFECT_NONE; return S_OK; }

static IDropTargetVtbl g_dt_vtbl = { dt_qi, dt_addref, dt_release, dt_enter, dt_over, dt_leave, dt_drop };

static void test_oledrag_teardown(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%lx", (unsigned long)hr);
    HWND hw = CreateWindowExW(0, L"STATIC", L"ole_dt", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "create oledrag window");
    if (hw) {
        dummy_drop_target_t dt = { &g_dt_vtbl, 1 };
        hr = RegisterDragDrop(hw, (IDropTarget *)&dt);
        CHECK(hr == S_OK, "RegisterDragDrop hr=0x%lx", (unsigned long)hr);
        /* Burst of exiting worker threads while a drop target is registered */
        HANDLE th[8];
        for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, plain_exit_worker, NULL, 0, NULL);
        WaitForMultipleObjects(8, th, TRUE, 15000);
        for (int i = 0; i < 8; i++) CloseHandle(th[i]);
        hr = RevokeDragDrop(hw);
        CHECK(hr == S_OK, "RevokeDragDrop hr=0x%lx", (unsigned long)hr);
        CHECK(dt.refs == 1, "DropTarget refcount restored: %ld", (long)dt.refs);
        DestroyWindow(hw);
    }
    OleUninitialize();
}

/* ---- 5. user32_xlate.cpp: Bloom-gated proc_subclass_clear ---- */

static WNDPROC g_orig_proc_a = NULL;
static int g_sub_calls = 0;

static LRESULT CALLBACK test_ansi_subproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 77) {
        g_sub_calls++;
        return 0x1234;
    }
    return CallWindowProcA(g_orig_proc_a, h, msg, wp, lp);
}

static void test_xlate_subclass_teardown(void)
{
    /* Plain windows without subclassing (must skip proc_lock on DestroyWindow) */
    for (int i = 0; i < 100; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"nosub", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (w) DestroyWindow(w);
    }

    /* Subclass a Unicode window with an ANSI WNDPROC so proc_subclass_note + proc_subclass_clear run */
    for (int round = 0; round < 5; round++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"sub_u", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(w != NULL, "create subclassed window %d", round);
        if (!w) continue;
        g_sub_calls = 0;
        g_orig_proc_a = (WNDPROC)SetWindowLongPtrA(w, GWLP_WNDPROC, (LONG_PTR)test_ansi_subproc);
        CHECK(g_orig_proc_a != NULL, "SetWindowLongPtrA returned orig proc (round %d)", round);
        WNDPROC w_handle = (WNDPROC)GetWindowLongPtrW(w, GWLP_WNDPROC);
        CHECK(((uintptr_t)w_handle & 0xFFFF0000u) == 0xFFFF0000u,
              "GetWindowLongPtrW on ANSI-subclassed window returns handle (got %p)", (void *)w_handle);
        LRESULT lr = SendMessageW(w, WM_APP + 77, 0, 0);
        CHECK(lr == 0x1234 && g_sub_calls == 1, "SendMessageW hit ANSI subclass proc (lr=%ld calls=%d)", (long)lr, g_sub_calls);
        /* Destroy an unrelated non-subclassed window while subclassed window is live */
        HWND other = CreateWindowExW(0, L"STATIC", L"unsub", WS_POPUP, 0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (other) DestroyWindow(other);
        DestroyWindow(w);
    }
}

int main(void)
{
    test_ntdll_vm_teardown();
    test_imm_teardown_and_register();
    test_clipboard_teardown();
    test_oledrag_teardown();
    test_xlate_subclass_teardown();

    if (g_fails) {
        printf("TEST_H35_P2_CONT06_A_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P2_CONT06_A_1440 OK\n");
    return 0;
}
