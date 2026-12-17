/*
 * wave_1017_audit21_22: regression tests for Deep Audits #21 (user32) and #22 (ntdll ports, rpcrt4, oleaut32).
 *   1. SendMessageTimeoutW(WM_GETTEXT) to another thread whose handler outlives the timeout: ERROR_TIMEOUT, and
 *      the handler never writes into the sender's stack after the call returned (src/user32_xlate.cpp). A late
 *      handler that sends back to the sender (SMTO_NORMAL and SMTO_BLOCK) does not deadlock, and one whose thread
 *      exits inside it does not hang the sender.
 *   2. TranslateAcceleratorW / CopyAcceleratorTableW racing DestroyAcceleratorTable (src/user32_ext.cpp).
 *   3. LoadStringW with a negative size and a truncated RT_STRING bundle; LoadMenuIndirectW with a template that
 *      runs into an inaccessible page (src/user32_ext.cpp, src/menu.cpp).
 *   4. NtRequestWaitReplyPort / sync NtAlpcSendWaitReceivePort: STATUS_PORT_DISCONNECTED (no hang) when the server
 *      closes its connection port with the request still queued; a reply after an ALPC timeout is not kept.
 *   5. RPC: a server routine that ends its process on a reused connection: RPC_S_CALL_FAILED, not sent again.
 *   6. oleaut32: VariantChangeType(VT_EMPTY -> VT_BSTR) and SafeArrayCopy of a BSTR array.
 */
#include <windows.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------------ 1. SendMessageTimeout + pointer message */

static LRESULT CALLBACK slow_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT) {   /* slower than the sender's timeout, then fills the whole buffer */
        Sleep(250);
        WCHAR *b = (WCHAR *)lp;
        for (WPARAM i = 0; i + 1 < wp; i++) b[i] = L'Z';
        if (wp) b[wp - 1] = 0;
        return wp ? (LRESULT)(wp - 1) : 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
typedef struct { HWND hwnd; HANDLE ready; const WCHAR *cls; } slow_ctx;
static DWORD WINAPI slow_thread(void *p)
{
    slow_ctx *c = (slow_ctx *)p;
    c->hwnd = CreateWindowExW(0, c->cls, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(c->ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) DispatchMessageW(&msg);
    return 0;
}
static __attribute__((noinline)) BOOL send_gettext(HWND h, DWORD *err)
{
    WCHAR buf[256];
    DWORD_PTR r = 0;
    SetLastError(0);
    BOOL ok = SendMessageTimeoutW(h, WM_GETTEXT, 256, (LPARAM)buf, SMTO_NORMAL, 20, &r) != 0;
    *err = GetLastError();
    return ok;
}
static __attribute__((noinline)) int canary_intact(void)
{
    volatile BYTE area[4096];
    for (size_t i = 0; i < sizeof area; i++) area[i] = 0xA5;
    Sleep(400);   /* a handler still running would write its 'Z's over this frame now */
    for (size_t i = 0; i < sizeof area; i++) if (area[i] != 0xA5) return 0;
    return 1;
}
static void test_send_timeout(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = slow_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"wave1017_slow";
    CHECK(RegisterClassW(&wc) != 0);
    slow_ctx c = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), L"wave1017_slow" };
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, slow_thread, &c, 0, &tid);
    CHECK(WaitForSingleObject(c.ready, 5000) == WAIT_OBJECT_0 && c.hwnd);
    DWORD err = 0;
    CHECK(!send_gettext(c.hwnd, &err));
    CHECK(err == ERROR_TIMEOUT);
    CHECK(canary_intact());
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CloseHandle(c.ready);
}

static HWND g_back_target;
static HANDLE g_handler_done;
static volatile LONG g_exit, g_back_result;
static LRESULT CALLBACK back_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_USER + 17) return 17;   /* on the sender's window */
    if (m == WM_GETTEXT) {   /* past the sender's timeout, then exits its thread or sends back to the sender */
        Sleep(100);
        if (g_exit) ExitThread(0);
        g_back_result = (LONG)SendMessageW(g_back_target, WM_USER + 17, 0, 0);
        SetEvent(g_handler_done);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_send_late(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = back_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"wave1017_back";
    CHECK(RegisterClassW(&wc) != 0);
    g_back_target = CreateWindowExW(0, L"wave1017_back", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    g_handler_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_back_target && g_handler_done);
    for (int i = 0; i < 4; i++) {
        UINT flags = (i & 1) ? SMTO_BLOCK : SMTO_NORMAL;
        g_exit = i >= 2;
        g_back_result = 0;
        ResetEvent(g_handler_done);
        slow_ctx c = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL), L"wave1017_back" };
        DWORD tid = 0;
        HANDLE th = CreateThread(NULL, 0, slow_thread, &c, 0, &tid);
        CHECK(WaitForSingleObject(c.ready, 5000) == WAIT_OBJECT_0 && c.hwnd);
        WCHAR buf[64];
        DWORD_PTR r = 0;
        SetLastError(0);
        CHECK(!SendMessageTimeoutW(c.hwnd, WM_GETTEXT, 64, (LPARAM)buf, flags, 20, &r));
        CHECK(GetLastError() == ERROR_TIMEOUT);
        /* Windows returned at the timeout: handle the send-back now, until the handler or its thread is done */
        HANDLE wait = g_exit ? th : g_handler_done;
        DWORD t0 = GetTickCount();
        MSG msg;
        while (GetTickCount() - t0 < 5000 && MsgWaitForMultipleObjects(1, &wait, FALSE, 5000, QS_SENDMESSAGE) == WAIT_OBJECT_0 + 1)
            PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        CHECK(WaitForSingleObject(wait, 0) == WAIT_OBJECT_0);
        if (!g_exit) CHECK(g_back_result == 17);
        PostThreadMessageW(tid, WM_QUIT, 0, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CloseHandle(c.ready);
    }
    DestroyWindow(g_back_target);
    CloseHandle(g_handler_done);
}

/* ------------------------------------------------------------------ 2. accelerator tables across threads */

static HACCEL volatile g_acc;
static volatile LONG g_stop, g_bad, g_hits;
static DWORD WINAPI acc_churn(void *p)
{
    (void)p;
    ACCEL a[3] = { { FVIRTKEY | FCONTROL, 'S', 100 }, { FVIRTKEY, VK_F5, 101 }, { 0, 'q', 102 } };
    while (!g_stop) {
        HACCEL n = CreateAcceleratorTableW(a, 3);
        HACCEL o = (HACCEL)InterlockedExchangePointer((void *volatile *)&g_acc, n);
        if (o) DestroyAcceleratorTable(o);
    }
    return 0;
}
static DWORD WINAPI acc_copy(void *p)
{
    (void)p;
    while (!g_stop) {
        ACCEL out[8];
        memset(out, 0, sizeof out);
        int n = CopyAcceleratorTableW(g_acc, out, 8);
        if (n != 0 && (n != 3 || out[2].cmd != 102 || out[0].key != 'S')) InterlockedIncrement(&g_bad);
        n = CopyAcceleratorTableW(g_acc, NULL, 0);
        if (n != 0 && n != 3) InterlockedIncrement(&g_bad);
    }
    return 0;
}
static LRESULT CALLBACK acc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND) {
        if (LOWORD(wp) == 102 && HIWORD(wp) == 1) InterlockedIncrement(&g_hits);
        else InterlockedIncrement(&g_bad);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_accelerators(void)
{
    ACCEL one = { FVIRTKEY, VK_F2, 7 }, out = { 0 };
    HACCEL dead = CreateAcceleratorTableW(&one, 1);
    CHECK(dead && DestroyAcceleratorTable(dead));
    SetLastError(0);
    CHECK(CopyAcceleratorTableW(dead, &out, 1) == 0);
    CHECK(GetLastError() == ERROR_INVALID_ACCEL_HANDLE);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = acc_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"wave1017_acc";
    CHECK(RegisterClassW(&wc) != 0);
    HWND h = CreateWindowExW(0, L"wave1017_acc", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    HANDLE t1 = CreateThread(NULL, 0, acc_churn, NULL, 0, NULL), t2 = CreateThread(NULL, 0, acc_copy, NULL, 0, NULL);
    DWORD end = GetTickCount() + 400;
    while ((LONG)(GetTickCount() - end) < 0) {
        MSG m;
        memset(&m, 0, sizeof m);
        m.hwnd = h; m.message = WM_CHAR; m.wParam = 'q';
        TranslateAcceleratorW(h, g_acc, &m);
    }
    g_stop = 1;
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0 && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
    CloseHandle(t1); CloseHandle(t2);
    CHECK(g_bad == 0);
    CHECK(g_hits > 0);
    if (g_acc) DestroyAcceleratorTable(g_acc);
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ 3. LoadStringW, LoadMenuIndirectW */

static void test_resources(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WCHAR buf[16];
    for (int i = 0; i < 16; i++) buf[i] = 0x7777;
    CHECK(LoadStringW(hi, 1, buf, -1) == 0);
    CHECK(buf[0] == 0x7777);
    CHECK(LoadStringW(hi, 1, buf, 16) == 5 && !wcscmp(buf, L"hello"));
    CHECK(LoadStringW(hi, 1, buf, 3) == 2 && !wcscmp(buf, L"he"));
    /* the truncated bundle: no read past the resource */
    CHECK(LoadStringW(hi, 32, buf, 16) == 0);
    CHECK(LoadStringW(hi, 33, buf, 16) == 0);
    CHECK(LoadStringW(hi, 47, buf, 16) == 0);

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(pg && VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &old));
    if (!pg) return;
    WORD *g = (WORD *)pg;   /* a whole one: { version 0, offset 0 } MF_END id 7 "X" */
    g[0] = 0; g[1] = 0; g[2] = MF_END; g[3] = 7; g[4] = 'X'; g[5] = 0;
    HMENU m = LoadMenuIndirectW(g);
    CHECK(m && GetMenuItemCount(m) == 1 && GetMenuItemID(m, 0) == 7);
    if (m) DestroyMenu(m);
    memset(pg + 4096 - 2, 0, 2);   /* only half a header before the inaccessible page */
    CHECK(LoadMenuIndirectW(pg + 4096 - 2) == NULL);
    WORD *w = (WORD *)(pg + 4096 - 16);   /* an item without MF_END whose text runs into it */
    w[0] = 0; w[1] = 0; w[2] = 0; w[3] = 1; w[4] = w[5] = w[6] = w[7] = 'A';
    m = LoadMenuIndirectW(w);   /* no fault; whatever came of it is a valid menu */
    if (m) CHECK(DestroyMenu(m));
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 4. LPC / ALPC request vs. closed server port */

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    struct { HANDLE UniqueProcess, UniqueThread; } ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;
typedef NTSTATUS_ (WINAPI *acp_t)(HANDLE *, const OA_ *, const void *);
typedef NTSTATUS_ (WINAPI *acex_t)(HANDLE *, const OA_ *, const OA_ *, const void *, ULONG, const void *, PORT_MSG_ *, SIZE_T *, void *, void *, const LONGLONG *);
typedef NTSTATUS_ (WINAPI *swr_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LONGLONG *);
typedef NTSTATUS_ (WINAPI *acc_t)(HANDLE *, HANDLE, DWORD, const OA_ *, const void *, void *, PORT_MSG_ *, void *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *rwr_t)(HANDLE, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *rply_t)(HANDLE, PORT_MSG_ *);
static acp_t pACP; static acex_t pACEx; static swr_t pSWR; static acc_t pAcc; static rwr_t pRWR; static rply_t pReply;
#define ST_TIMEOUT_ 0x102
#define ST_PORT_DISCONNECTED_ ((NTSTATUS_)0xC0000037)

typedef struct { HANDLE listen, comm; } srv_ctx;
static DWORD WINAPI accept_thread(void *p)
{
    srv_ctx *c = (srv_ctx *)p;
    BYTE rbuf[256], abuf[64];
    SIZE_T rsz = sizeof rbuf;
    if (pSWR(c->listen, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL)) return 1;
    memset(abuf, 0, sizeof abuf);
    PORT_MSG_ *a = (PORT_MSG_ *)abuf;
    a->MessageId = ((PORT_MSG_ *)rbuf)->MessageId;
    a->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
    return pAcc(&c->comm, c->listen, 0, NULL, NULL, NULL, a, NULL, TRUE) ? 2 : 0;
}
/* a connected client port; the server keeps its communication port and receives nothing more */
static HANDLE port_connect(const WCHAR *name, srv_ctx *c)
{
    US_ us = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2 + 2), (WCHAR *)name };
    OA_ oa = { sizeof oa, NULL, &us, 0, NULL, NULL };
    c->listen = c->comm = NULL;
    if (pACP(&c->listen, &oa, NULL)) return NULL;
    HANDLE th = CreateThread(NULL, 0, accept_thread, c, 0, NULL);
    BYTE cbuf[64];
    memset(cbuf, 0, sizeof cbuf);
    ((PORT_MSG_ *)cbuf)->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
    SIZE_T csz = sizeof cbuf;
    HANDLE cli = NULL;
    if (pACEx(&cli, &oa, NULL, NULL, 0, NULL, (PORT_MSG_ *)cbuf, &csz, NULL, NULL, NULL)) cli = NULL;
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    return cli;
}
typedef struct { HANDLE cli; int alpc; NTSTATUS_ st; } req_ctx;
static DWORD WINAPI requester(void *p)
{
    req_ctx *r = (req_ctx *)p;
    BYTE sbuf[64], rbuf[512];
    memset(sbuf, 0, sizeof sbuf); memset(rbuf, 0, sizeof rbuf);
    PORT_MSG_ *sm = (PORT_MSG_ *)sbuf;
    sm->u1.s1.DataLength = 4;
    sm->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(sbuf + sizeof(PORT_MSG_), "REQ!", 4);
    SIZE_T rsz = sizeof rbuf;
    r->st = r->alpc ? pSWR(r->cli, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, sm, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, NULL)
                    : pRWR(r->cli, sm, (PORT_MSG_ *)rbuf);
    return 0;
}
static void test_ports(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pACP = (acp_t)GetProcAddress(nt, "NtAlpcCreatePort");
    pACEx = (acex_t)GetProcAddress(nt, "NtAlpcConnectPortEx");
    pSWR = (swr_t)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    pAcc = (acc_t)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pRWR = (rwr_t)GetProcAddress(nt, "NtRequestWaitReplyPort");
    pReply = (rply_t)GetProcAddress(nt, "NtReplyPort");
    CHECK(pACP && pACEx && pSWR && pAcc && pRWR && pReply);
    if (!pACP || !pACEx || !pSWR || !pAcc || !pRWR || !pReply) return;
    for (int alpc = 0; alpc < 2; alpc++) {
        WCHAR name[96];
        swprintf(name, 96, L"\\RPC Control\\Wave1017Port%d_%lu", alpc, (unsigned long)GetCurrentProcessId());
        srv_ctx c;
        HANDLE cli = port_connect(name, &c);
        CHECK(cli && c.comm);
        if (!cli) continue;
        req_ctx r = { cli, alpc, 1 };
        HANDLE th = CreateThread(NULL, 0, requester, &r, 0, NULL);
        Sleep(150);   /* the request waits in the connection port's queue */
        CloseHandle(c.listen);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);   /* bug: hung for good */
        CHECK(r.st == ST_PORT_DISCONNECTED_);
        if (r.st != ST_PORT_DISCONNECTED_) printf("  alpc=%d st=0x%08lx\n", alpc, (unsigned long)r.st);
        CloseHandle(th);
        CloseHandle(cli);
        if (c.comm) CloseHandle(c.comm);
    }
    /* a reply that comes after the sync request timed out is not kept for nobody */
    WCHAR name[96];
    swprintf(name, 96, L"\\RPC Control\\Wave1017Late_%lu", (unsigned long)GetCurrentProcessId());
    srv_ctx c;
    HANDLE cli = port_connect(name, &c);
    CHECK(cli != NULL);
    if (!cli) return;
    BYTE sbuf[64], rbuf[512];
    memset(sbuf, 0, sizeof sbuf);
    PORT_MSG_ *sm = (PORT_MSG_ *)sbuf;
    sm->u1.s1.DataLength = 4;
    sm->u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(sbuf + sizeof(PORT_MSG_), "LATE", 4);
    SIZE_T rsz = sizeof rbuf;
    LONGLONG to = -50 * 10000LL;
    CHECK(pSWR(cli, 0x20000, sm, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, &to) == ST_TIMEOUT_);
    rsz = sizeof rbuf;
    LONGLONG to2 = -200 * 10000LL;
    if (pSWR(c.listen, 0, NULL, NULL, (PORT_MSG_ *)rbuf, &rsz, NULL, &to2) == 0) {   /* still queued here: refuse the reply */
        PORT_MSG_ *req = (PORT_MSG_ *)rbuf;
        BYTE pbuf[64];
        memset(pbuf, 0, sizeof pbuf);
        PORT_MSG_ *rep = (PORT_MSG_ *)pbuf;
        rep->MessageId = req->MessageId;
        rep->u1.s1.TotalLength = (USHORT)sizeof(PORT_MSG_);
        NTSTATUS_ st = pReply(c.comm, rep);   /* (through the client's peer: nobody waits there any more) */
        CHECK(st != 0);
        if (st == 0) printf("  late reply kept\n");
    }
    CloseHandle(cli);
    CloseHandle(c.comm);
    CloseHandle(c.listen);
}

/* ------------------------------------------------------------------ 5. RPC: a call is never sent twice */

static const RPC_SYNTAX_IDENTIFIER ndr20 = { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 } };
static const RPC_SYNTAX_IDENTIFIER if_id = { { 0x5E1A1017, 0x2122, 0x4C0D, { 0x9A, 0x31, 0x10, 0x17, 0x21, 0x22, 0x00, 0x01 } }, { 1, 0 } };
static void __RPC_STUB rpc_ok(PRPC_MESSAGE m) { m->BufferLength = 0; I_RpcGetBuffer(m); }
static void __RPC_STUB rpc_die(PRPC_MESSAGE m) { (void)m; ExitProcess(7); }   /* "Shutdown": the server goes before it replies */
static RPC_DISPATCH_FUNCTION disp[2] = { rpc_ok, rpc_die };
static RPC_DISPATCH_TABLE dtab = { 2, disp, 0 };

static int rpc_server(const char *ep, const char *ev)
{
    RPC_SERVER_INTERFACE si;
    memset(&si, 0, sizeof si);
    si.Length = sizeof si;
    si.InterfaceId = if_id;
    si.TransferSyntax = ndr20;
    si.DispatchTable = &dtab;
    if (RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL)) return 1;
    if (RpcServerRegisterIf(&si, NULL, NULL)) return 2;
    if (RpcServerListen(1, 10, TRUE)) return 3;
    HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev);
    if (!e) return 4;
    SetEvent(e);
    Sleep(30000);
    return 5;
}
static long rpc_call(RPC_BINDING_HANDLE bh, const RPC_CLIENT_INTERFACE *ci, unsigned proc)
{
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.Handle = bh;
    msg.RpcInterfaceInformation = (void *)ci;
    msg.ProcNum = proc;
    msg.BufferLength = 4;
    long st = I_RpcGetBuffer(&msg);
    if (st) return st;
    memcpy(msg.Buffer, "ping", 4);
    st = I_RpcSendReceive(&msg);
    if (!st) I_RpcFreeBuffer(&msg);
    return st;
}
static void test_rpc(const char *exe)
{
    char ep[64], ev[64], cmd[MAX_PATH * 2];
    snprintf(ep, sizeof ep, "wave1017_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(ev, sizeof ev, "wave1017_ready_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, ev);
    snprintf(cmd, sizeof cmd, "\"%s\" rpcserver %s %s", exe, ep, ev);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    RPC_CLIENT_INTERFACE ci;
    memset(&ci, 0, sizeof ci);
    ci.Length = sizeof ci;
    ci.InterfaceId = if_id;
    ci.TransferSyntax = ndr20;
    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK);
    CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK);
    RpcStringFreeA(&sb);
    CHECK(rpc_call(bh, &ci, 0) == RPC_S_OK);   /* leaves an idle connection */
    long st = rpc_call(bh, &ci, 1);             /* on it: the server runs it and ends */
    CHECK(st == RPC_S_CALL_FAILED);             /* bug: sent again on a new connection (RPC_S_SERVER_UNAVAILABLE) */
    if (st != RPC_S_CALL_FAILED) printf("  rpc st=%ld\n", st);
    DWORD code = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 7);
    if (code != 7) TerminateProcess(pi.hProcess, 1);
    RpcBindingFree(&bh);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(ready);
}

/* ------------------------------------------------------------------ 6. oleaut32 */

static void test_oleaut(void)
{
    VARIANT s, d;
    VariantInit(&s); VariantInit(&d);
    CHECK(VariantChangeType(&d, &s, 0, VT_BSTR) == S_OK && V_VT(&d) == VT_BSTR && V_BSTR(&d) && SysStringLen(V_BSTR(&d)) == 0);
    VariantClear(&d);
    SAFEARRAY *a = SafeArrayCreateVector(VT_BSTR, 0, 3), *b = NULL;
    CHECK(a != NULL);
    if (!a) return;
    BSTR *p = NULL;
    CHECK(SafeArrayAccessData(a, (void **)&p) == S_OK);
    p[0] = SysAllocString(L"one"); p[1] = NULL; p[2] = SysAllocString(L"three");
    SafeArrayUnaccessData(a);
    CHECK(SafeArrayCopy(a, &b) == S_OK && b);
    if (b && SafeArrayAccessData(b, (void **)&p) == S_OK) {
        CHECK(p[0] && !wcscmp(p[0], L"one") && !p[1] && p[2] && !wcscmp(p[2], L"three"));
        SafeArrayUnaccessData(b);
    }
    if (b) SafeArrayDestroy(b);
    SafeArrayDestroy(a);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "rpcserver")) return rpc_server(argv[2], argv[3]);
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    test_send_timeout();
    test_send_late();
    test_accelerators();
    test_resources();
    test_ports();
    test_rpc(exe);
    test_oleaut();
    if (fails) { printf("WAVE_1017 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1017 OK\n");
    return 0;
}
