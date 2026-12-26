/*
 * Regression test for Hunt-14 sibling scan Class A/B/D (h14-sib-class-b):
 *   - SIB-H14A-2: rtworkq drain_queue/serial_done host_ended must not call QueueUserWorkItem (no terminator ActCtx leak)
 *   - SIB-H14B-1: non-LAA i386 DispatchMessageW in atl, dde, rtworkq, winmm_driver (GuestScratch + UnwindUndo)
 *   - SIB-H14B-2: non-LAA i386 keybd_event / mouse_event -> unclamped send_input_impl
 *   - SIB-H14B-3: non-LAA i386 GetKeyNameTextA -> GuestScratch -> GetKeyNameTextW
 *   - SIB-H14B-4: non-LAA i386 VirtualProtectFromApp -> GuestScratch -> NtProtectVirtualMemory
 *   - SIB-H14B-5: non-LAA i386 msvcrt _heapwalk / _heapset / _heapused -> unclamped tt_heap_walk_internal
 *   - SIB-H14B-9: non-LAA i386 winspool SetPortA -> unclamped port_name path
 *   - SIB-H14D-2..7,9: ntdll exports preserve TEB LastError across kernel32 calls
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddeml.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL: " fmt "\n", ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- SIB-H14A-2: rtworkq host_ended must not capture terminator's ActCtx ---- */

typedef struct IRtwqAsyncCallback_ IRtwqAsyncCallback_;
typedef struct IRtwqAsyncCallbackVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IRtwqAsyncCallback_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IRtwqAsyncCallback_ *);
    ULONG   (WINAPI *Release)(IRtwqAsyncCallback_ *);
    HRESULT (WINAPI *GetParameters)(IRtwqAsyncCallback_ *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(IRtwqAsyncCallback_ *, void *);
} IRtwqAsyncCallbackVtbl_;
struct IRtwqAsyncCallback_ {
    const IRtwqAsyncCallbackVtbl_ *lpVtbl;
    LONG refs;
    int kind;
    HANDLE ev1;
    HANDLE ev2;
    HANDLE worker_out;
    HANDLE got_actctx;
    int got_actctx_ok;
    HWND created_hwnd;
};

static HRESULT WINAPI cb_qi(IRtwqAsyncCallback_ *self, const GUID *riid, void **ppv)
{
    (void)riid;
    self->refs++;
    *ppv = self;
    return S_OK;
}
static ULONG WINAPI cb_addref(IRtwqAsyncCallback_ *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI cb_release(IRtwqAsyncCallback_ *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI cb_getparams(IRtwqAsyncCallback_ *self, DWORD *f, DWORD *q)
{
    (void)self;
    *f = 0;
    *q = 0;
    return S_OK;
}

static const wchar_t *g_wnd_cls = L"TitaniaH14SibBWnd";
static volatile LONG g_wnd_hits = 0;

static LRESULT CALLBACK test_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 77) {
        InterlockedIncrement(&g_wnd_hits);
        if (lp) SetEvent((HANDLE)(uintptr_t)lp);
        if (wp == 1) DestroyWindow(h);
        return 1;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static HRESULT WINAPI cb_invoke(IRtwqAsyncCallback_ *self, void *res)
{
    (void)res;
    if (self->kind == 1) {
        /* Item 1: expose worker thread handle and block until terminated */
        HANDLE dup = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                        GetCurrentProcess(), &dup, THREAD_ALL_ACCESS, FALSE, 0);
        self->worker_out = dup;
        SetEvent(self->ev1);
        WaitForSingleObject(self->ev2, 5000);
    } else if (self->kind == 2) {
        /* Item 2: runs on handover worker after item 1 was terminated */
        HANDLE cur = (HANDLE)(uintptr_t)0xDEAD;
        self->got_actctx_ok = GetCurrentActCtx(&cur) ? 1 : 0;
        self->got_actctx = cur;
        if (cur) ReleaseActCtx(cur);
        SetEvent(self->ev1);
    } else if (self->kind == 3) {
        /* Window queue item: create window on window-queue thread and post message to it */
        HWND h = CreateWindowExW(0, g_wnd_cls, L"wq", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
        self->created_hwnd = h;
        if (h) PostMessageW(h, WM_APP + 77, 1, (LPARAM)(uintptr_t)self->ev1);
    }
    return S_OK;
}

static const IRtwqAsyncCallbackVtbl_ g_cb_vtbl = { cb_qi, cb_addref, cb_release, cb_getparams, cb_invoke };

static HANDLE make_test_actctx(wchar_t *path_out, size_t path_cap)
{
    wchar_t dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) return INVALID_HANDLE_VALUE;
    swprintf(path_out, path_cap, L"%s\\h14_sibb_%lu.manifest", dir, (unsigned long)GetCurrentProcessId());
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Titania.H14SibB\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n";
    HANDLE f = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    DWORD wr = 0;
    WriteFile(f, manifest, (DWORD)(sizeof(manifest) - 1), &wr, NULL);
    CloseHandle(f);
    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = path_out;
    return CreateActCtxW(&ac);
}

static void test_rtwq_handover_and_winq(void)
{
    HMODULE hrt = LoadLibraryW(L"rtworkq.dll");
    CHECK(hrt != NULL, "LoadLibrary(rtworkq.dll)");
    if (!hrt) return;

    HRESULT (WINAPI *pStartup)(void) = (void *)GetProcAddress(hrt, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(hrt, "RtwqShutdown");
    HRESULT (WINAPI *pAllocWQ)(int, DWORD *) = (void *)GetProcAddress(hrt, "RtwqAllocateWorkQueue");
    HRESULT (WINAPI *pAllocSerial)(DWORD, DWORD *) = (void *)GetProcAddress(hrt, "RtwqAllocateSerialWorkQueue");
    HRESULT (WINAPI *pUnlockWQ)(DWORD) = (void *)GetProcAddress(hrt, "RtwqUnlockWorkQueue");
    HRESULT (WINAPI *pCreateRes)(void *, void *, void *, void **) = (void *)GetProcAddress(hrt, "RtwqCreateAsyncResult");
    HRESULT (WINAPI *pPutItem)(DWORD, LONG, void *) = (void *)GetProcAddress(hrt, "RtwqPutWorkItem");
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    NTSTATUS (WINAPI *pNtTermThread)(HANDLE, LONG) = hnt ? (void *)GetProcAddress(hnt, "NtTerminateThread") : NULL;
    CHECK(pStartup && pShutdown && pAllocWQ && pAllocSerial && pUnlockWQ && pCreateRes && pPutItem && pNtTermThread, "Rtwq/NtTerminateThread exports");
    if (!pStartup || !pShutdown || !pAllocWQ || !pAllocSerial || !pUnlockWQ || !pCreateRes || !pPutItem || !pNtTermThread) return;

    CHECK(pStartup() == S_OK, "RtwqStartup");

    /* Part A: SIB-H14A-2 serial queue handover must not inherit terminator's ActCtx */
    wchar_t mpath[MAX_PATH] = { 0 };
    HANDLE hAct = make_test_actctx(mpath, MAX_PATH);
    CHECK(hAct != INVALID_HANDLE_VALUE, "CreateActCtxW");
    if (hAct != INVALID_HANDLE_VALUE) {
        DWORD sq = 0;
        CHECK(pAllocSerial(4 /* RTWQ_MULTITHREADED_WORKQUEUE */, &sq) == S_OK, "RtwqAllocateSerialWorkQueue");
        if (sq) {
            HANDLE ev_run = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_never = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_done2 = CreateEventW(NULL, TRUE, FALSE, NULL);
            IRtwqAsyncCallback_ cb1 = { &g_cb_vtbl, 1, 1, ev_run, ev_never, NULL, NULL, 0, NULL };
            IRtwqAsyncCallback_ cb2 = { &g_cb_vtbl, 1, 2, ev_done2, NULL, NULL, (HANDLE)(uintptr_t)0xDEAD, 0, NULL };
            void *r1 = NULL, *r2 = NULL;
            CHECK(pCreateRes(NULL, &cb1, NULL, &r1) == S_OK && r1, "RtwqCreateAsyncResult 1");
            CHECK(pCreateRes(NULL, &cb2, NULL, &r2) == S_OK && r2, "RtwqCreateAsyncResult 2");
            CHECK(pPutItem(sq, 0, r1) == S_OK, "RtwqPutWorkItem 1");
            CHECK(WaitForSingleObject(ev_run, 2000) == WAIT_OBJECT_0, "serial item 1 started");
            CHECK(pPutItem(sq, 0, r2) == S_OK, "RtwqPutWorkItem 2");

            ULONG_PTR cookie = 0;
            BOOL act_ok = ActivateActCtx(hAct, &cookie);
            CHECK(act_ok, "ActivateActCtx");
            if (cb1.worker_out) {
                CHECK(pNtTermThread(cb1.worker_out, 0) == 0, "NtTerminateThread serial worker");
                WaitForSingleObject(cb1.worker_out, 2000);
                CloseHandle(cb1.worker_out);
            }
            if (act_ok) DeactivateActCtx(0, cookie);

            CHECK(WaitForSingleObject(ev_done2, 2000) == WAIT_OBJECT_0, "serial item 2 ran after handover");
            CHECK(cb2.got_actctx_ok && cb2.got_actctx == NULL,
                  "SIB-H14A-2 serial handover leaked terminator ActCtx (ok=%d h=%p)", cb2.got_actctx_ok, cb2.got_actctx);

            /* Also test private standard queue (drain_queue host_ended) */
            DWORD pq = 0;
            CHECK(pAllocWQ(0 /* WQ_STANDARD */, &pq) == S_OK, "RtwqAllocateWorkQueue standard");
            if (pq) {
                ResetEvent(ev_run);
                ResetEvent(ev_done2);
                IRtwqAsyncCallback_ cb3 = { &g_cb_vtbl, 1, 1, ev_run, ev_never, NULL, NULL, 0, NULL };
                IRtwqAsyncCallback_ cb4 = { &g_cb_vtbl, 1, 2, ev_done2, NULL, NULL, (HANDLE)(uintptr_t)0xDEAD, 0, NULL };
                void *r3 = NULL, *r4 = NULL;
                CHECK(pCreateRes(NULL, &cb3, NULL, &r3) == S_OK && r3, "RtwqCreateAsyncResult 3");
                CHECK(pCreateRes(NULL, &cb4, NULL, &r4) == S_OK && r4, "RtwqCreateAsyncResult 4");
                CHECK(pPutItem(pq, 0, r3) == S_OK, "RtwqPutWorkItem 3");
                CHECK(WaitForSingleObject(ev_run, 2000) == WAIT_OBJECT_0, "drain item 3 started");
                CHECK(pPutItem(pq, 0, r4) == S_OK, "RtwqPutWorkItem 4");

                cookie = 0;
                act_ok = ActivateActCtx(hAct, &cookie);
                if (cb3.worker_out) {
                    CHECK(pNtTermThread(cb3.worker_out, 0) == 0, "NtTerminateThread drain worker");
                    WaitForSingleObject(cb3.worker_out, 2000);
                    CloseHandle(cb3.worker_out);
                }
                if (act_ok) DeactivateActCtx(0, cookie);

                CHECK(WaitForSingleObject(ev_done2, 2000) == WAIT_OBJECT_0, "drain item 4 ran after handover");
                CHECK(cb4.got_actctx_ok && cb4.got_actctx == NULL,
                      "SIB-H14A-2 drain_queue handover leaked terminator ActCtx (ok=%d h=%p)", cb4.got_actctx_ok, cb4.got_actctx);

                IUnknown *u3 = (IUnknown *)r3, *u4 = (IUnknown *)r4;
                u3->lpVtbl->Release(u3);
                u4->lpVtbl->Release(u4);
                pUnlockWQ(pq);
            }

            IUnknown *u1 = (IUnknown *)r1, *u2 = (IUnknown *)r2;
            u1->lpVtbl->Release(u1);
            u2->lpVtbl->Release(u2);
            CloseHandle(ev_run);
            CloseHandle(ev_never);
            CloseHandle(ev_done2);
            pUnlockWQ(sq);
        }
        ReleaseActCtx(hAct);
        DeleteFileW(mpath);
    }

    /* Part B: SIB-H14B-1 rtworkq window_queue DispatchMessageW on non-LAA i386 */
    DWORD wq = 0;
    CHECK(pAllocWQ(1 /* WQ_WINDOW */, &wq) == S_OK, "RtwqAllocateWorkQueue window");
    if (wq) {
        HANDLE ev_wq = CreateEventW(NULL, TRUE, FALSE, NULL);
        IRtwqAsyncCallback_ cbw = { &g_cb_vtbl, 1, 3, ev_wq, NULL, NULL, NULL, 0, NULL };
        void *rw = NULL;
        LONG before = g_wnd_hits;
        CHECK(pCreateRes(NULL, &cbw, NULL, &rw) == S_OK && rw, "RtwqCreateAsyncResult window");
        CHECK(pPutItem(wq, 0, rw) == S_OK, "RtwqPutWorkItem window");
        DWORD wr = WaitForSingleObject(ev_wq, 500);
        CHECK(wr == WAIT_OBJECT_0 && g_wnd_hits == before + 1,
              "SIB-H14B-1 rtworkq window_queue DispatchMessageW (wr=%lu hits=%ld)",
              (unsigned long)wr, (long)(g_wnd_hits - before));
        ((IUnknown *)rw)->lpVtbl->Release((IUnknown *)rw);
        CloseHandle(ev_wq);
        pUnlockWQ(wq);
    }

    pShutdown();
}

/* ---- SIB-H14B-1: atl.dll, winmm.dll, dde DispatchMessageW on non-LAA i386 ---- */

static DWORD WINAPI delayed_set_event(void *p)
{
    Sleep(200);
    SetEvent((HANDLE)p);
    return 0;
}

static HDDEDATA CALLBACK dde_srv_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                    HDDEDATA hdata, ULONG_PTR dw1, ULONG_PTR dw2)
{
    (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)dw1; (void)dw2;
    if (uType == XTYP_CONNECT) return (HDDEDATA)TRUE;
    if (uType == XTYP_POKE) return (HDDEDATA)DDE_FACK;
    return NULL;
}

static HDDEDATA CALLBACK dde_cli_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                    HDDEDATA hdata, ULONG_PTR dw1, ULONG_PTR dw2)
{
    (void)uType; (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)dw1; (void)dw2;
    return NULL;
}

struct dde_srv_arg {
    HANDLE ready;
    HANDLE stop;
    DWORD tid;
};

static DWORD WINAPI dde_srv_thread(void *p)
{
    struct dde_srv_arg *a = (struct dde_srv_arg *)p;
    DWORD id = 0;
    if (DdeInitializeW(&id, dde_srv_cb, APPCLASS_STANDARD, 0) != DMLERR_NO_ERROR) {
        SetEvent(a->ready);
        return 1;
    }
    HSZ svc = DdeCreateStringHandleW(id, L"TitaniaH14SibBSvc", CP_WINUNICODE);
    DdeNameService(id, svc, NULL, DNS_REGISTER);
    a->tid = GetCurrentThreadId();
    SetEvent(a->ready);
    MSG msg;
    while (WaitForSingleObject(a->stop, 0) != WAIT_OBJECT_0) {
        DWORD r = MsgWaitForMultipleObjects(1, &a->stop, FALSE, 200, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) break;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    DdeNameService(id, svc, NULL, DNS_UNREGISTER);
    DdeFreeStringHandle(id, svc);
    DdeUninitialize(id);
    return 0;
}

static void test_dispatch_msg_loops(void)
{
    HWND h = CreateWindowExW(0, g_wnd_cls, L"disp", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowExW for dispatch loops");
    if (!h) return;

    /* 1. winmm.dll!mmTaskBlock / mmTaskSignal */
    HMODULE hmm = LoadLibraryW(L"winmm.dll");
    void (WINAPI *pMmTaskBlock)(DWORD) = hmm ? (void *)GetProcAddress(hmm, "mmTaskBlock") : NULL;
    BOOL (WINAPI *pMmTaskSignal)(DWORD) = hmm ? (void *)GetProcAddress(hmm, "mmTaskSignal") : NULL;
    CHECK(pMmTaskBlock && pMmTaskSignal, "winmm mmTaskBlock/mmTaskSignal");
    if (pMmTaskBlock && pMmTaskSignal) {
        LONG before = g_wnd_hits;
        PostMessageW(h, WM_APP + 77, 0, 0);
        pMmTaskSignal(GetCurrentThreadId());
        pMmTaskBlock(0);
        CHECK(g_wnd_hits == before + 1, "SIB-H14B-1 winmm mmTaskBlock DispatchMessageW (hits=%ld)",
              (long)(g_wnd_hits - before));
    }

    /* 2. atl.dll!AtlWaitWithMessageLoop */
    HMODULE hatl = LoadLibraryW(L"atl.dll");
    BOOL (WINAPI *pAtlWait)(HANDLE) = hatl ? (void *)GetProcAddress(hatl, "AtlWaitWithMessageLoop") : NULL;
    CHECK(pAtlWait != NULL, "atl AtlWaitWithMessageLoop");
    if (pAtlWait) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE killer = CreateThread(NULL, 0, delayed_set_event, ev, 0, NULL);
        LONG before = g_wnd_hits;
        PostMessageW(h, WM_APP + 77, 0, (LPARAM)(uintptr_t)ev);
        BOOL ok = pAtlWait(ev);
        CHECK(ok && g_wnd_hits == before + 1, "SIB-H14B-1 atl AtlWaitWithMessageLoop DispatchMessageW (ok=%d hits=%ld)",
              ok, (long)(g_wnd_hits - before));
        WaitForSingleObject(killer, 2000);
        CloseHandle(killer);
        CloseHandle(ev);
    }

    DestroyWindow(h);

    /* 3. user32!DdeClientTransaction (dde.cpp:1553) */
    struct dde_srv_arg arg = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE srv = CreateThread(NULL, 0, dde_srv_thread, &arg, 0, NULL);
    WaitForSingleObject(arg.ready, 2000);
    DWORD cid = 0;
    if (DdeInitializeW(&cid, dde_cli_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR) {
        HSZ svc = DdeCreateStringHandleW(cid, L"TitaniaH14SibBSvc", CP_WINUNICODE);
        HSZ top = DdeCreateStringHandleW(cid, L"Topic", CP_WINUNICODE);
        HSZ itm = DdeCreateStringHandleW(cid, L"Item", CP_WINUNICODE);
        HCONV conv = DdeConnect(cid, svc, top, NULL);
        CHECK(conv != NULL, "DdeConnect");
        if (conv) {
            DWORD res = 0;
            BYTE payload[4] = { 'o', 'k', 0, 0 };
            HDDEDATA hd = DdeClientTransaction(payload, 3, conv, itm, CF_TEXT, XTYP_POKE, 400, &res);
            CHECK(hd != NULL, "SIB-H14B-1 DdeClientTransaction DispatchMessageW (err=0x%x)", DdeGetLastError(cid));
            DdeDisconnect(conv);
        }
        DdeFreeStringHandle(cid, itm);
        DdeFreeStringHandle(cid, top);
        DdeFreeStringHandle(cid, svc);
        DdeUninitialize(cid);
    }
    SetEvent(arg.stop);
    WaitForSingleObject(srv, 2000);
    CloseHandle(srv);
    CloseHandle(arg.ready);
    CloseHandle(arg.stop);
}

/* ---- SIB-H14B-2: keybd_event / mouse_event ---- */

static void test_keybd_mouse_event(void)
{
    SetLastError(0x24681357);
    keybd_event(VK_F15, 0, 0, 0);
    DWORD e1 = GetLastError();
    SHORT ks = GetAsyncKeyState(VK_F15);
    keybd_event(VK_F15, 0, KEYEVENTF_KEYUP, 0);
    CHECK(e1 != ERROR_NOACCESS && (ks & 0x8000) != 0,
          "SIB-H14B-2 keybd_event failed (err=%lu state=0x%x)", (unsigned long)e1, (unsigned)(USHORT)ks);

    SetLastError(0x24681357);
    mouse_event(MOUSEEVENTF_MOVE, 3, 2, 0, 0);
    DWORD e2 = GetLastError();
    CHECK(e2 != ERROR_NOACCESS, "SIB-H14B-2 mouse_event failed (err=%lu)", (unsigned long)e2);
}

/* ---- SIB-H14B-3: GetKeyNameTextA ---- */

static void test_get_key_name_text_a(void)
{
    UINT sc = MapVirtualKeyA('A', 0 /* MAPVK_VK_TO_VSC */);
    CHECK(sc != 0, "MapVirtualKeyA('A')");
    char buf[64] = { 0 };
    SetLastError(0);
    int n = GetKeyNameTextA((LONG)(sc << 16), buf, (int)sizeof(buf));
    CHECK(n > 0 && buf[0] != 0, "SIB-H14B-3 GetKeyNameTextA failed (n=%d err=%lu buf='%s')",
          n, (unsigned long)GetLastError(), buf);
}

/* ---- SIB-H14B-4: VirtualProtectFromApp ---- */

static void test_virtual_protect_from_app(void)
{
    HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
    BOOL (WINAPI *pVPFA)(void *, SIZE_T, ULONG, ULONG *) =
        hkb ? (void *)GetProcAddress(hkb, "VirtualProtectFromApp") : NULL;
    CHECK(pVPFA != NULL, "VirtualProtectFromApp export");
    if (!pVPFA) return;
    void *mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc");
    if (!mem) return;
    ULONG old = 0;
    SetLastError(0);
    BOOL ok = pVPFA(mem, 4096, PAGE_READONLY, &old);
    CHECK(ok && old == PAGE_READWRITE, "SIB-H14B-4 VirtualProtectFromApp failed (ok=%d old=0x%lx err=%lu)",
          ok, (unsigned long)old, (unsigned long)GetLastError());
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- SIB-H14B-5: msvcrt _heapwalk / _heapset / _heapused ---- */

struct ms_heapinfo_t {
    int *_pentry;
    size_t _size;
    int _useflag;
};

static void test_crt_heapwalk(void)
{
    HMODULE hcrt = LoadLibraryW(L"msvcrt.dll");
    int (__cdecl *pHeapWalk)(struct ms_heapinfo_t *) = hcrt ? (void *)GetProcAddress(hcrt, "_heapwalk") : NULL;
    int (__cdecl *pHeapSet)(unsigned) = hcrt ? (void *)GetProcAddress(hcrt, "_heapset") : NULL;
    size_t (__cdecl *pHeapUsed)(size_t *, size_t *) = hcrt ? (void *)GetProcAddress(hcrt, "_heapused") : NULL;
    CHECK(pHeapWalk && pHeapSet && pHeapUsed, "msvcrt _heapwalk/_heapset/_heapused exports");
    if (!pHeapWalk || !pHeapSet || !pHeapUsed) return;

    void *blk = HeapAlloc(GetProcessHeap(), 0, 256);
    CHECK(blk != NULL, "HeapAlloc marker");

    struct ms_heapinfo_t hi;
    memset(&hi, 0, sizeof hi);
    int ok_cnt = 0, r = 0;
    while ((r = pHeapWalk(&hi)) == -2 /* _HEAPOK */) {
        ok_cnt++;
        if (ok_cnt > 100000) break;
    }
    CHECK(ok_cnt > 0 && r == -5 /* _HEAPEND */,
          "SIB-H14B-5 _heapwalk failed (r=%d ok_cnt=%d)", r, ok_cnt);

    int rs = pHeapSet(0);
    CHECK(rs == -2 /* _HEAPOK */, "SIB-H14B-5 _heapset failed (r=%d)", rs);

    size_t used = 0, commit = 0;
    size_t ru = pHeapUsed(&used, &commit);
    CHECK(ru > 0 && used > 0 && commit >= used,
          "SIB-H14B-5 _heapused failed (ru=%lu used=%lu commit=%lu)",
          (unsigned long)ru, (unsigned long)used, (unsigned long)commit);

    if (blk) HeapFree(GetProcessHeap(), 0, blk);
}

/* ---- SIB-H14B-9: winspool SetPortA ---- */

static void test_set_port_a(void)
{
    HMODULE hsp = LoadLibraryW(L"winspool.drv");
    BOOL (WINAPI *pSetPortA)(LPSTR, LPSTR, DWORD, LPBYTE) =
        hsp ? (void *)GetProcAddress(hsp, "SetPortA") : NULL;
    CHECK(pSetPortA != NULL, "winspool SetPortA export");
    if (!pSetPortA) return;

    DWORD port_info = 0;
    SetLastError(0);
    BOOL ok = pSetPortA(NULL, "LPT1:", 3, (LPBYTE)&port_info);
    CHECK(ok, "SIB-H14B-9 SetPortA valid failed (err=%lu)", (unsigned long)GetLastError());

    SetLastError(0);
    BOOL bad = pSetPortA(NULL, (LPSTR)(uintptr_t)0x1000, 3, (LPBYTE)&port_info);
    CHECK(!bad && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H14B-9 SetPortA bad port_name (ok=%d err=%lu)", bad, (unsigned long)GetLastError());
}

/* ---- SIB-H14D-2..7,9: ntdll exports must preserve LastError ---- */

static DWORD WINAPI dummy_etw_thread(void *p)
{
    (void)p;
    return 0;
}

typedef struct {
    DWORD dwType;
    BYTE rgb[16];
} SER_PROP_TEST_;

typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        BSTR bstrVal;
        void *ptr;
        ULONGLONG ull;
    };
} PROPVAR_TEST_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} UTF8_STR_TEST_;

static void test_ntdll_keep_last_error(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    CHECK(hnt != NULL, "ntdll.dll handle");
    if (!hnt) return;
    const DWORD S = 0x12345678u;

    /* SIB-H14D-2: RtlConvertPropertyToVariant & RtlConvertVariantToProperty */
    BOOLEAN (WINAPI *pPropToVar)(const void *, USHORT, void *, void *) =
        (void *)GetProcAddress(hnt, "RtlConvertPropertyToVariant");
    void *(WINAPI *pVarToProp)(const void *, USHORT, void *, ULONG *, ULONG, BOOLEAN, ULONG *) =
        (void *)GetProcAddress(hnt, "RtlConvertVariantToProperty");
    CHECK(pPropToVar && pVarToProp, "RtlConvertProperty* exports");
    if (pPropToVar && pVarToProp) {
        SER_PROP_TEST_ sp;
        memset(&sp, 0, sizeof sp);
        sp.dwType = 8 /* VT_BSTR */;
        DWORD slen = 5;
        memcpy(sp.rgb, &slen, 4);
        memcpy(sp.rgb + 4, "test", 5);
        PROPVAR_TEST_ pv;
        memset(&pv, 0, sizeof pv);
        SetLastError(S);
        BOOLEAN ok = pPropToVar(&sp, 9999 /* invalid codepage */, &pv, NULL);
        CHECK(!ok && GetLastError() == S,
              "SIB-H14D-2 RtlConvertPropertyToVariant clobbered LastError (ok=%d err=0x%lx)",
              ok, (unsigned long)GetLastError());

        BSTR b = SysAllocString(L"test");
        memset(&pv, 0, sizeof pv);
        pv.vt = 8 /* VT_BSTR */;
        pv.bstrVal = b;
        ULONG cb = 0;
        SetLastError(S);
        void *res = pVarToProp(&pv, 9999 /* invalid codepage */, NULL, &cb, 2, FALSE, NULL);
        CHECK(res == NULL && GetLastError() == S,
              "SIB-H14D-2 RtlConvertVariantToProperty clobbered LastError (res=%p err=0x%lx)",
              res, (unsigned long)GetLastError());
        SysFreeString(b);
    }

    /* SIB-H14D-3: PssNt* */
    NTSTATUS (WINAPI *pPssCap)(HANDLE *, HANDLE, ULONG, ULONG) =
        (void *)GetProcAddress(hnt, "PssNtCaptureSnapshot");
    NTSTATUS (WINAPI *pPssFree)(HANDLE) =
        (void *)GetProcAddress(hnt, "PssNtFreeSnapshot");
    CHECK(pPssCap && pPssFree, "PssNt* exports");
    if (pPssCap && pPssFree) {
        HANDLE snap = NULL;
        SetLastError(S);
        (void)pPssCap(&snap, (HANDLE)(uintptr_t)0xBAD0, 1, 0);
        CHECK(GetLastError() == S, "SIB-H14D-3 PssNtCaptureSnapshot clobbered LastError (0x%lx)",
              (unsigned long)GetLastError());
        if (snap) {
            SetLastError(S);
            (void)pPssFree(snap);
            CHECK(GetLastError() == S, "SIB-H14D-3 PssNtFreeSnapshot clobbered LastError (0x%lx)",
                  (unsigned long)GetLastError());
        }
        /* Test restricted process handle (PROCESS_QUERY_LIMITED_INFORMATION only -> K32GetProcessMemoryInfo / GetProcessTimes) */
        HANDLE hlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (hlim) {
            snap = NULL;
            SetLastError(S);
            NTSTATUS st2 = pPssCap(&snap, hlim, 0x1 | 0x4 /* PSS_CAPTURE_VA_CLONE | HANDLES */, 0);
            CHECK(GetLastError() == S, "SIB-H14D-3 PssNtCaptureSnapshot(limited) clobbered LastError (st=0x%lx err=0x%lx)",
                  (unsigned long)st2, (unsigned long)GetLastError());
            if (snap) pPssFree(snap);
            CloseHandle(hlim);
        }
    }

    /* SIB-H14D-4: RtlCreateTimerQueue */
    NTSTATUS (WINAPI *pCreateTQ)(HANDLE *) = (void *)GetProcAddress(hnt, "RtlCreateTimerQueue");
    CHECK(pCreateTQ != NULL, "RtlCreateTimerQueue export");
    if (pCreateTQ) {
        SetLastError(S);
        NTSTATUS st = pCreateTQ((HANDLE *)(uintptr_t)0x1000);
        CHECK(st != 0 && GetLastError() == S,
              "SIB-H14D-4 RtlCreateTimerQueue clobbered LastError (st=0x%lx err=0x%lx)",
              (unsigned long)st, (unsigned long)GetLastError());
    }

    /* SIB-H14D-5: Rtl*Heap exports */
    DWORD (WINAPI *pGetHeaps)(DWORD, HANDLE *) = (void *)GetProcAddress(hnt, "RtlGetProcessHeaps");
    HANDLE (WINAPI *pCreateHeap)(ULONG, void *, SIZE_T, SIZE_T, void *, void *) = (void *)GetProcAddress(hnt, "RtlCreateHeap");
    HANDLE (WINAPI *pDestroyHeap)(HANDLE) = (void *)GetProcAddress(hnt, "RtlDestroyHeap");
    BOOLEAN (WINAPI *pLockHeap)(HANDLE) = (void *)GetProcAddress(hnt, "RtlLockHeap");
    BOOLEAN (WINAPI *pUnlockHeap)(HANDLE) = (void *)GetProcAddress(hnt, "RtlUnlockHeap");
    ULONG (WINAPI *pCompactHeap)(HANDLE, ULONG) = (void *)GetProcAddress(hnt, "RtlCompactHeap");
    BOOLEAN (WINAPI *pValidateHeap)(HANDLE, ULONG, const void *) = (void *)GetProcAddress(hnt, "RtlValidateHeap");
    BOOLEAN (WINAPI *pGetUI)(HANDLE, ULONG, void *, void **, ULONG *) = (void *)GetProcAddress(hnt, "RtlGetUserInfoHeap");
    BOOLEAN (WINAPI *pSetUV)(HANDLE, ULONG, void *, void *) = (void *)GetProcAddress(hnt, "RtlSetUserValueHeap");
    BOOLEAN (WINAPI *pSetUF)(HANDLE, ULONG, void *, ULONG, ULONG) = (void *)GetProcAddress(hnt, "RtlSetUserFlagsHeap");
    CHECK(pGetHeaps && pCreateHeap && pDestroyHeap && pLockHeap && pUnlockHeap &&
          pCompactHeap && pValidateHeap && pGetUI && pSetUV && pSetUF, "Rtl*Heap exports");
    if (pGetHeaps && pCreateHeap && pDestroyHeap && pLockHeap && pUnlockHeap &&
        pCompactHeap && pValidateHeap && pGetUI && pSetUV && pSetUF) {
        HANDLE bad_h = (HANDLE)(uintptr_t)0x123456;
        SetLastError(S); (void)pGetHeaps(64, (HANDLE *)(uintptr_t)0x1000);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlGetProcessHeaps clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pCreateHeap(0, NULL, 0, (SIZE_T)-4096, NULL, NULL);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlCreateHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pDestroyHeap(bad_h);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlDestroyHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pLockHeap(bad_h);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlLockHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pUnlockHeap(bad_h);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlUnlockHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pCompactHeap(bad_h, 0);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlCompactHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pValidateHeap(bad_h, 0, NULL);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlValidateHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pGetUI(bad_h, 0, (void *)(uintptr_t)0x1234, NULL, NULL);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlGetUserInfoHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        SetLastError(S); (void)pSetUV(bad_h, 0, (void *)(uintptr_t)0x1234, NULL);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlSetUserValueHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());

        void *p = HeapAlloc(GetProcessHeap(), 0, 32);
        SetLastError(S); (void)pSetUF(GetProcessHeap(), 0, p, 1 /* invalid bit */, 0);
        CHECK(GetLastError() == S, "SIB-H14D-5 RtlSetUserFlagsHeap clobbered LastError (0x%lx)", (unsigned long)GetLastError());
        HeapFree(GetProcessHeap(), 0, p);
    }

    /* SIB-H14D-6: RtlInitMemoryStream */
    void (WINAPI *pInitMS)(void *) = (void *)GetProcAddress(hnt, "RtlInitMemoryStream");
    CHECK(pInitMS != NULL, "RtlInitMemoryStream export");
    if (pInitMS) {
        BYTE ms[128];
        memset(ms, 0, sizeof ms);
        SetLastError(S);
        pInitMS(ms);
        CHECK(GetLastError() == S, "SIB-H14D-6 RtlInitMemoryStream clobbered LastError (0x%lx)",
              (unsigned long)GetLastError());
    }

    /* SIB-H14D-7: EtwpCreateEtwThread */
    HANDLE (WINAPI *pEtwTh)(void *, void *) = (void *)GetProcAddress(hnt, "EtwpCreateEtwThread");
    CHECK(pEtwTh != NULL, "EtwpCreateEtwThread export");
    if (pEtwTh) {
        SetLastError(S);
        HANDLE th = pEtwTh((void *)(uintptr_t)dummy_etw_thread, NULL);
        CHECK(th != NULL && GetLastError() == S,
              "SIB-H14D-7 EtwpCreateEtwThread(valid) failed/clobbered (th=%p err=0x%lx)",
              th, (unsigned long)GetLastError());
        if (th) {
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        SetLastError(S);
        HANDLE null_th = pEtwTh(NULL, NULL);
        CHECK(null_th == NULL && GetLastError() == S,
              "SIB-H14D-7 EtwpCreateEtwThread(NULL) clobbered LastError (th=%p err=0x%lx)",
              null_th, (unsigned long)GetLastError());
    }

    /* SIB-H14D-9: RtlFreeUTF8String (nls_heap_free) */
    void (WINAPI *pFreeUtf8)(UTF8_STR_TEST_ *) = (void *)GetProcAddress(hnt, "RtlFreeUTF8String");
    CHECK(pFreeUtf8 != NULL, "RtlFreeUTF8String export");
    if (pFreeUtf8) {
        char stack_buf[16] = "notheap";
        UTF8_STR_TEST_ us = { 7, 16, stack_buf };
        SetLastError(S);
        pFreeUtf8(&us);
        CHECK(GetLastError() == S, "SIB-H14D-9 RtlFreeUTF8String clobbered LastError (0x%lx)",
              (unsigned long)GetLastError());
    }
}

/* ---- Threadpool at_end=true teardown (rev-h14-sibb R1): group_undo & destroy_common done_event ---- */

static volatile LONG g_tp_cancel_hits = 0;

static void CALLBACK tp_noop_work(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK w)
{
    (void)inst; (void)ctx; (void)w;
}
static void CALLBACK tp_noop_timer(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_TIMER t)
{
    (void)inst; (void)ctx; (void)t;
}
static void CALLBACK tp_noop_wait(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)inst; (void)ctx; (void)w; (void)r;
}
static void CALLBACK tp_cancel_exit_cb(void *obj_ctx, void *cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_tp_cancel_hits);
    /* Exit mid-CloseThreadpoolCleanupGroupMembers so group_undo (at_end=true) tears down remaining TP_TIMER/TP_WORK/TP_WAIT */
    ExitThread(0);
}

static DWORD WINAPI tp_group_exit_thread(void *p)
{
    PTP_CLEANUP_GROUP grp = (PTP_CLEANUP_GROUP)p;
    CloseThreadpoolCleanupGroupMembers(grp, TRUE, NULL);
    return 0;
}

struct tp_fin_arg {
    HANDLE ev_in_fin;
    HANDLE ev_never;
    HANDLE worker;
};

static void CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst;
    struct tp_fin_arg *a = (struct tp_fin_arg *)ctx;
    HANDLE dup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &dup, THREAD_ALL_ACCESS, FALSE, 0);
    a->worker = dup;
    SetEvent(a->ev_in_fin);
    WaitForSingleObject(a->ev_never, 5000);
}

static void CALLBACK tp_fin_work(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK w)
{
    (void)inst; (void)ctx; (void)w;
}

static void CALLBACK tp_tq_block_cb(void *ctx, BOOLEAN fired)
{
    (void)fired;
    struct tp_fin_arg *a = (struct tp_fin_arg *)ctx;
    SetEvent(a->ev_in_fin);
    WaitForSingleObject(a->ev_never, 5000);
}

static void test_threadpool_at_end_teardown(void)
{
    /* 1. CloseThreadpoolCleanupGroupMembers cancel callback exits thread while armed TP_TIMER + idle TP_WORK/TP_WAIT remain */
    PTP_POOL pool = CreateThreadpool(NULL);
    PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
    CHECK(pool && grp, "CreateThreadpool/CleanupGroup");
    if (pool && grp) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        SetThreadpoolCallbackCleanupGroup(&env, grp, tp_cancel_exit_cb);

        PTP_WORK w1 = CreateThreadpoolWork(tp_noop_work, (void *)1, &env);
        PTP_TIMER t1 = CreateThreadpoolTimer(tp_noop_timer, (void *)2, &env);
        PTP_WAIT a1 = CreateThreadpoolWait(tp_noop_wait, (void *)3, &env);
        PTP_WORK w2 = CreateThreadpoolWork(tp_noop_work, (void *)4, &env);
        CHECK(w1 && t1 && a1 && w2, "CreateThreadpoolWork/Timer/Wait in group");
        if (t1) {
            FILETIME ft;
            LONGLONG due = -600000000LL; /* 60s relative */
            ft.dwLowDateTime = (DWORD)due;
            ft.dwHighDateTime = (DWORD)(due >> 32);
            SetThreadpoolTimer(t1, &ft, 1000, 0);
        }
        HANDLE dummy_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (a1 && dummy_ev) SetThreadpoolWait(a1, dummy_ev, NULL);

        g_tp_cancel_hits = 0;
        HANDLE th = CreateThread(NULL, 0, tp_group_exit_thread, grp, 0, NULL);
        CHECK(th != NULL, "CreateThread tp_group_exit_thread");
        if (th) {
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0,
                  "group_undo (at_end=true) exited cleanly with remaining TP_TIMER/TP_WORK/TP_WAIT");
            CloseHandle(th);
        }
        CHECK(g_tp_cancel_hits == 1, "cancel callback ran once before ExitThread (hits=%ld)", (long)g_tp_cancel_hits);
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpoolCleanupGroup(grp);
        CloseThreadpool(pool);
        if (dummy_ev) CloseHandle(dummy_ev);
    }

    /* 2. Terminating a worker inside FinalizationCallback reaps closed TP_WORK via wait_undo (at_end=true) without clobbering LastError */
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    NTSTATUS (WINAPI *pNtTermThread)(HANDLE, LONG) = hnt ? (void *)GetProcAddress(hnt, "NtTerminateThread") : NULL;
    if (pNtTermThread) {
        PTP_POOL p2 = CreateThreadpool(NULL);
        CHECK(p2 != NULL, "CreateThreadpool p2");
        if (p2) {
            struct tp_fin_arg fa = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
            TP_CALLBACK_ENVIRON env2;
            InitializeThreadpoolEnvironment(&env2);
            SetThreadpoolCallbackPool(&env2, p2);
            env2.FinalizationCallback = tp_fin_cb;
            PTP_WORK w = CreateThreadpoolWork(tp_fin_work, &fa, &env2);
            CHECK(w != NULL, "CreateThreadpoolWork with FinalizationCallback");
            if (w) {
                SubmitThreadpoolWork(w);
                CHECK(WaitForSingleObject(fa.ev_in_fin, 2000) == WAIT_OBJECT_0, "entered FinalizationCallback");
                CloseThreadpoolWork(w);
                const DWORD S = 0x55AA1357u;
                SetLastError(S);
                if (fa.worker) {
                    CHECK(pNtTermThread(fa.worker, 0) == 0, "NtTerminateThread in FinalizationCallback");
                    CHECK(GetLastError() == S, "wait_undo (at_end=true) clobbered terminator LastError (0x%lx)",
                          (unsigned long)GetLastError());
                    WaitForSingleObject(fa.worker, 2000);
                    CloseHandle(fa.worker);
                }
            }
            DestroyThreadpoolEnvironment(&env2);
            CloseThreadpool(p2);
            CloseHandle(fa.ev_in_fin);
            CloseHandle(fa.ev_never);
        }
    }

    /* 3. Deferred DeleteTimerQueueTimer with a closed/invalid done_event preserves LastError across destroy_common */
    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue for done_event");
    if (tq) {
        struct tp_fin_arg ta = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
        HANDLE closed_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CloseHandle(closed_ev); /* invalid/closed handle for done_event */
        HANDLE tm = NULL;
        CHECK(CreateTimerQueueTimer(&tm, tq, tp_tq_block_cb, &ta, 1, 0, WT_EXECUTEONLYONCE), "CreateTimerQueueTimer");
        if (tm) {
            CHECK(WaitForSingleObject(ta.ev_in_fin, 2000) == WAIT_OBJECT_0, "timer cb started");
            /* Async delete with closed_ev as CompletionEvent -> returns FALSE/ERROR_IO_PENDING and arms done_event=closed_ev */
            BOOL del = DeleteTimerQueueTimer(tq, tm, closed_ev);
            CHECK(!del && GetLastError() == ERROR_IO_PENDING,
                  "DeleteTimerQueueTimer async pending (del=%d err=%lu)", del, (unsigned long)GetLastError());
            SetEvent(ta.ev_never);
        }
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx wait after closed done_event");
        CloseHandle(ta.ev_in_fin);
        CloseHandle(ta.ev_never);
    }
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = g_wnd_cls;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    test_rtwq_handover_and_winq();
    test_dispatch_msg_loops();
    test_keybd_mouse_event();
    test_get_key_name_text_a();
    test_virtual_protect_from_app();
    test_crt_heapwalk();
    test_set_port_a();
    test_ntdll_keep_last_error();
    test_threadpool_at_end_teardown();

    if (g_fail) {
        printf("TEST_H14_SIBB_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_SIBB_1440 OK\n");
    return 0;
}
