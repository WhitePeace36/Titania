/*
 * test_sib_undo_left_1440.c — Regression tests for P0 -O3/LTO frame-unwind sibling bugs:
 *   1. WinHTTP inline strand (WinHttpInlineStrand always_inline ctor/dtor + notify/post_job noinline):
 *      multi-chunk async inline DATA_AVAILABLE -> ReadData -> READ_COMPLETE -> QueryDataAvailable
 *      crossing inline depth cap (both inline notify and deferred post_job) + longjmp unwind recovery.
 *   2. MMIO (tt_mmioSeek / tt_mmioRead / tt_mmioWrite noinline):
 *      mmioCreateChunk / mmioWrite / mmioAscend / mmioDescend / mmioRead / mmioSeek with custom
 *      MMIOPROC and longjmp unwind out of MMIOM_READ followed by mmioDescend + mmioClose.
 *   3. OLEAUT32 CreateTypeInfo2 (ensure_layout noinline):
 *      CreateTypeLib2 -> base + derived ICreateTypeInfo -> ITypeInfo::GetTypeAttr (recursive
 *      ensure_layout under SelfPin) + ITypeInfo::Invoke under SelfPin.
 *   4. MSI custom action / MTA guard (MsiMtaGuard always_inline + run_script_ca/run_dll noinline):
 *      Type 54 VBScript custom action (MsiDoActionW) repeated across multiple invocations verifying
 *      MsiMtaGuard + ca_undo + Wow64Redir balance.
 *   5. WLDAP32 (UnwindSessionRef drain before undo/NoStop + session_acquire noinline):
 *      Loopback LDAPv3 bind + search + unbind cycles + closed-port error path.
 *   6. Script / MSHTML (script_to_primitive noinline):
 *      VBScript SAFEARRAY indexing with custom IDispatch index object (live BoxVec<LONG> across
 *      script_to_number -> script_to_primitive), JScript relational comparison (script_compare_rel ->
 *      script_to_primitive), and longjmp unwind out of DISPID_VALUE Invoke followed by recovery.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <mmsystem.h>
#include <ole2.h>
#include <oleauto.h>
#include <winldap.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. WinHTTP inline strand */

#define HTTP_BODY_LEN 32768

struct http_srv_ctx {
    SOCKET lsock;
    USHORT port;
    int reqs;
};

static DWORD WINAPI http_srv_thread(void *arg)
{
    struct http_srv_ctx *sc = (struct http_srv_ctx *)arg;
    unsigned char *body = (unsigned char *)malloc(HTTP_BODY_LEN);
    if (!body) return 1;
    for (int i = 0; i < HTTP_BODY_LEN; i++) body[i] = (unsigned char)((i * 7 + 3) & 0xFF);
    for (int r = 0; r < sc->reqs; r++) {
        SOCKET c = accept(sc->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        int got = 0;
        while (got < (int)sizeof(req) - 1) {
            int n = recv(c, req + got, (int)sizeof(req) - 1 - got, 0);
            if (n <= 0) break;
            got += n;
            req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", HTTP_BODY_LEN);
        send(c, hdr, hlen, 0);
        int sent = 0;
        while (sent < HTTP_BODY_LEN) {
            int n = send(c, (const char *)body + sent, HTTP_BODY_LEN - sent, 0);
            if (n <= 0) break;
            sent += n;
        }
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    free(body);
    return 0;
}

struct wh_async_ctx {
    HANDLE done;
    HANDLE closed;
    DWORD total;
    DWORD bad;
    DWORD inline_reads;
    DWORD deferred_breaks;
    DWORD err;
};

static void CALLBACK wh_async_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct wh_async_ctx *c = (struct wh_async_ctx *)ctx;
    if (!c) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        WinHttpReceiveResponse(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(c->done); break; }
        unsigned char sbuf[1024];
        DWORD want = n < sizeof(sbuf) ? n : (DWORD)sizeof(sbuf);
        DWORD got = 0;
        SetLastError(0);
        BOOL ok = WinHttpReadData(h, sbuf, want, &got);
        DWORD gle = GetLastError();
        if (!ok) { c->err = gle ? gle : 1; SetEvent(c->done); break; }
        if (gle == ERROR_SUCCESS) c->inline_reads++;
        else if (gle == ERROR_IO_PENDING) c->deferred_breaks++;
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: {
        const unsigned char *p = (const unsigned char *)info;
        for (DWORD i = 0; i < len; i++) {
            if (p[i] != (unsigned char)(((c->total + i) * 7 + 3) & 0xFF)) c->bad++;
        }
        c->total += len;
        if (!len) { SetEvent(c->done); break; }
        SetLastError(0);
        BOOL ok = WinHttpQueryDataAvailable(h, NULL);
        DWORD gle = GetLastError();
        if (!ok) { c->err = gle ? gle : 1; SetEvent(c->done); break; }
        if (gle == ERROR_IO_PENDING) c->deferred_breaks++;
        break;
    }
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        c->err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(c->done);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        SetEvent(c->closed);
        break;
    }
}

static jmp_buf g_wh_jb;
static volatile int g_wh_jumped = 0;
static void CALLBACK wh_sync_jump_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_REQUEST_SENT && !g_wh_jumped) {
        g_wh_jumped = 1;
        longjmp(g_wh_jb, 1);
    }
}

static void run_async_winhttp_req(USHORT port, const char *label)
{
    HINTERNET s = WinHttpOpen(L"SibUndoTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(s != NULL, "%s WinHttpOpen", label);
    if (!s) return;
    HINTERNET conn = WinHttpConnect(s, L"127.0.0.1", port, 0);
    CHECK(conn != NULL, "%s WinHttpConnect", label);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", L"/data", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL, "%s WinHttpOpenRequest", label);
    if (req) {
        struct wh_async_ctx ac;
        memset(&ac, 0, sizeof(ac));
        ac.done = CreateEventA(NULL, TRUE, FALSE, NULL);
        ac.closed = CreateEventA(NULL, TRUE, FALSE, NULL);
        WinHttpSetStatusCallback(req, wh_async_cb,
            WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0);
        BOOL ok = WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, (DWORD_PTR)&ac);
        CHECK(ok, "%s WinHttpSendRequest", label);
        if (ok) {
            DWORD w = WaitForSingleObject(ac.done, 10000);
            CHECK(w == WAIT_OBJECT_0, "%s wait done=%lu", label, (unsigned long)w);
            CHECK(ac.err == 0 && ac.bad == 0 && ac.total == HTTP_BODY_LEN,
                  "%s total=%lu bad=%lu err=%lu inline=%lu defer=%lu",
                  label, (unsigned long)ac.total, (unsigned long)ac.bad, (unsigned long)ac.err,
                  (unsigned long)ac.inline_reads, (unsigned long)ac.deferred_breaks);
            CHECK(ac.inline_reads > 0 && ac.deferred_breaks > 0,
                  "%s expected both inline(%lu) and deferred(%lu)",
                  label, (unsigned long)ac.inline_reads, (unsigned long)ac.deferred_breaks);
        }
        WinHttpCloseHandle(req);
        WaitForSingleObject(ac.closed, 5000);
        CloseHandle(ac.done);
        CloseHandle(ac.closed);
    }
    if (conn) WinHttpCloseHandle(conn);
    WinHttpCloseHandle(s);
}

static void test_winhttp_inline_strand(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "http socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof(sa);
    CHECK(bind(ls, (struct sockaddr *)&sa, slen) == 0 && listen(ls, 8) == 0 &&
          getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "http listen");

    struct http_srv_ctx sc = { ls, ntohs(sa.sin_port), 3 };
    HANDLE th = CreateThread(NULL, 0, http_srv_thread, &sc, 0, NULL);

    /* Pass 1: clean async inline strand (hits both inline notify and deferred post_job) */
    run_async_winhttp_req(sc.port, "pass1");

    /* Pass 2: longjmp out of sync status callback to leave stale UnwindUndo, then recover */
    {
        HINTERNET s = WinHttpOpen(L"SibUndoTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = s ? WinHttpConnect(s, L"127.0.0.1", sc.port, 0) : NULL;
        HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/jump", NULL, NULL, NULL, 0) : NULL;
        if (r) {
            g_wh_jumped = 0;
            WinHttpSetStatusCallback(r, wh_sync_jump_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
            if (!setjmp(g_wh_jb)) {
                WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0);
            }
            CHECK(g_wh_jumped == 1, "winhttp sync callback jumped");
            WinHttpCloseHandle(r);
        }
        if (c) WinHttpCloseHandle(c);
        if (s) WinHttpCloseHandle(s);
    }

    /* Pass 3: async inline strand right after stale unwind entry */
    run_async_winhttp_req(sc.port, "pass3-post-unwind");

    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(ls);
}

/* ================================================================== 2. MMIO descend/read/seek */

static unsigned char g_mmio_buf[256];
static LONG g_mmio_len = 0;
static LONG g_mmio_pos = 0;
static volatile int g_mmio_jump_armed = 0;
static jmp_buf g_mmio_jb;

static LRESULT CALLBACK custom_mmioproc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    LPMMIOINFO mi = (LPMMIOINFO)lpmmioinfo;
    switch (uMsg) {
    case MMIOM_OPEN:
        g_mmio_pos = 0;
        mi->lDiskOffset = 0;
        return 0;
    case MMIOM_CLOSE:
        return 0;
    case MMIOM_SEEK: {
        LONG off = (LONG)lParam1;
        int orig = (int)lParam2;
        LONG np = orig == SEEK_SET ? off : orig == SEEK_CUR ? g_mmio_pos + off : g_mmio_len + off;
        if (np < 0 || np > g_mmio_len) return -1;
        g_mmio_pos = np;
        mi->lDiskOffset = np;
        return np;
    }
    case MMIOM_READ: {
        if (g_mmio_jump_armed) {
            g_mmio_jump_armed = 0;
            longjmp(g_mmio_jb, 1);
        }
        LONG n = (LONG)lParam2;
        if (n > g_mmio_len - g_mmio_pos) n = g_mmio_len - g_mmio_pos;
        if (n > 0) memcpy((void *)lParam1, g_mmio_buf + g_mmio_pos, (size_t)n);
        g_mmio_pos += n;
        mi->lDiskOffset = g_mmio_pos;
        return n;
    }
    case MMIOM_WRITE:
    case MMIOM_WRITEFLUSH: {
        LONG n = (LONG)lParam2;
        if (g_mmio_pos + n > (LONG)sizeof(g_mmio_buf)) return -1;
        memcpy(g_mmio_buf + g_mmio_pos, (const void *)lParam1, (size_t)n);
        g_mmio_pos += n;
        if (g_mmio_pos > g_mmio_len) g_mmio_len = g_mmio_pos;
        mi->lDiskOffset = g_mmio_pos;
        return n;
    }
    }
    return 0;
}

static void test_mmio_descend_unwind(void)
{
    /* Build a RIFF/WAVE payload in g_mmio_buf using memory mmioCreateChunk/Write/Ascend */
    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = sizeof(g_mmio_buf);
    mi.pchBuffer = (HPSTR)g_mmio_buf;
    HMMIO hm = mmioOpenA(NULL, &mi, MMIO_READWRITE);
    CHECK(hm != NULL, "mmioOpenA mem");
    if (!hm) return;

    MMCKINFO riff = { 0 }, fmt = { 0 }, data = { 0 };
    riff.fccType = mmioFOURCC('W', 'A', 'V', 'E');
    CHECK(mmioCreateChunk(hm, &riff, MMIO_CREATERIFF) == 0, "mmioCreateChunk RIFF");
    fmt.ckid = mmioFOURCC('f', 'm', 't', ' ');
    CHECK(mmioCreateChunk(hm, &fmt, 0) == 0, "mmioCreateChunk fmt");
    const char fmt_bytes[16] = "0123456789ABCDEF";
    CHECK(mmioWrite(hm, fmt_bytes, 16) == 16, "mmioWrite fmt");
    CHECK(mmioAscend(hm, &fmt, 0) == 0, "mmioAscend fmt");
    data.ckid = mmioFOURCC('d', 'a', 't', 'a');
    CHECK(mmioCreateChunk(hm, &data, 0) == 0, "mmioCreateChunk data");
    const char payload[12] = "HELLO_MMIO!!";
    CHECK(mmioWrite(hm, payload, 12) == 12, "mmioWrite data");
    CHECK(mmioAscend(hm, &data, 0) == 0, "mmioAscend data");
    CHECK(mmioAscend(hm, &riff, 0) == 0, "mmioAscend RIFF");
    g_mmio_len = (LONG)(riff.cksize + 8);
    CHECK(mmioClose(hm, 0) == 0, "mmioClose mem");

    /* Open via custom MMIOPROC, longjmp out of MMIOM_READ to leave stale MmioUse, then mmioDescend */
    MMIOINFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.pIOProc = custom_mmioproc;
    HMMIO hc = mmioOpenA(NULL, &ci, MMIO_READ);
    CHECK(hc != NULL, "mmioOpenA custom");
    if (!hc) return;

    g_mmio_jump_armed = 1;
    char tmp[8];
    if (!setjmp(g_mmio_jb)) {
        mmioRead(hc, tmp, 4);
    }
    CHECK(g_mmio_jump_armed == 0, "mmioRead jumped");

    /* mmioDescend holds live MmioUse across tt_mmioSeek + tt_mmioRead (both call MmioUse::Drain) */
    CHECK(mmioSeek(hc, 0, SEEK_SET) == 0, "mmioSeek 0");
    MMCKINFO r2 = { 0 }, c2 = { 0 };
    r2.fccType = mmioFOURCC('W', 'A', 'V', 'E');
    CHECK(mmioDescend(hc, &r2, NULL, MMIO_FINDRIFF) == 0, "mmioDescend RIFF");
    c2.ckid = mmioFOURCC('d', 'a', 't', 'a');
    CHECK(mmioDescend(hc, &c2, &r2, MMIO_FINDCHUNK) == 0 && c2.cksize == 12, "mmioDescend data");
    char got[13] = { 0 };
    CHECK(mmioRead(hc, got, 12) == 12 && memcmp(got, payload, 12) == 0, "mmioRead payload");
    CHECK(mmioClose(hc, 0) == 0, "mmioClose custom");
}

/* ================================================================== 3. OLEAUT32 CreateTypeInfo2 */

typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG calls;
} DummyDispObj;

static HRESULT WINAPI dummy_qi(void *self, REFIID iid, void **out)
{
    (void)iid;
    *out = self;
    ((DummyDispObj *)self)->refs++;
    return S_OK;
}
static ULONG WINAPI dummy_addref(void *self) { return (ULONG)++((DummyDispObj *)self)->refs; }
static ULONG WINAPI dummy_release(void *self) { return (ULONG)--((DummyDispObj *)self)->refs; }
static HRESULT WINAPI dummy_ping(void *self, LONG x, LONG *res)
{
    ((DummyDispObj *)self)->calls++;
    *res = x + 100;
    return S_OK;
}
static const void *g_dummy_vtbl[4] = {
    (const void *)dummy_qi,
    (const void *)dummy_addref,
    (const void *)dummy_release,
    (const void *)dummy_ping,
};

static void test_oleaut32_createtypeinfo2(void)
{
    WCHAR tmp[MAX_PATH], tlb[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(tlb, L"%ssib_undo_1440_%lu.tlb", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlb);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=%#lx", (unsigned long)hr);
    if (!ctl) return;

    static const GUID g_lib  = { 0x1440A001, 0x1234, 0x5678, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x01 } };
    static const GUID g_base = { 0x1440A002, 0x1234, 0x5678, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x02 } };
    static const GUID g_der  = { 0x1440A003, 0x1234, 0x5678, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x03 } };

    ICreateTypeLib2_SetName(ctl, L"SibUndoLib");
    ICreateTypeLib2_SetGuid(ctl, &g_lib);

    ICreateTypeInfo *cti_base = NULL, *cti_der = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"IBase1440", TKIND_INTERFACE, &cti_base) == S_OK && cti_base,
          "CreateTypeInfo base");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"IDerived1440", TKIND_INTERFACE, &cti_der) == S_OK && cti_der,
          "CreateTypeInfo derived");

    if (cti_base && cti_der) {
        ICreateTypeInfo_SetGuid(cti_base, &g_base);
        ICreateTypeInfo_SetGuid(cti_der, &g_der);

        /* Add a method Ping([in] LONG x, [out, retval] LONG *res) on base */
        ELEMDESC params[2];
        TYPEDESC td_plong;
        memset(params, 0, sizeof(params));
        memset(&td_plong, 0, sizeof(td_plong));
        params[0].tdesc.vt = VT_I4;
        params[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        td_plong.vt = VT_I4;
        params[1].tdesc.vt = VT_PTR;
        params[1].tdesc.lptdesc = &td_plong;
        params[1].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;

        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.lprgelemdescParam = params;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 2;
        fd.oVft = (SHORT)(3 * sizeof(void *));
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti_base, 0, &fd) == S_OK, "AddFuncDesc base");
        LPOLESTR names[3] = { L"Ping", L"x", L"res" };
        CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti_base, 0, names, 3) == S_OK, "SetFuncAndParamNames base");

        /* Derived inherits Base -> recursive ensure_layout(rec_depth + 1) when layout_dirty */
        ITypeInfo *ti_base = NULL, *ti_der = NULL;
        CHECK(ICreateTypeInfo_QueryInterface(cti_base, &IID_ITypeInfo, (void **)&ti_base) == S_OK && ti_base,
              "QI base ITypeInfo");
        CHECK(ICreateTypeInfo_QueryInterface(cti_der, &IID_ITypeInfo, (void **)&ti_der) == S_OK && ti_der,
              "QI derived ITypeInfo");
        if (ti_base && ti_der) {
            HREFTYPE href = 0;
            CHECK(ICreateTypeInfo_AddRefTypeInfo(cti_der, ti_base, &href) == S_OK, "AddRefTypeInfo");
            CHECK(ICreateTypeInfo_AddImplType(cti_der, 0, href) == S_OK, "AddImplType");

            /* GetTypeAttr holds SelfPin across ensure_layout() + recursive base ensure_layout() */
            TYPEATTR *ta = NULL;
            CHECK(ITypeInfo_GetTypeAttr(ti_der, &ta) == S_OK && ta != NULL, "GetTypeAttr derived");
            if (ta) {
                CHECK(ta->typekind == TKIND_INTERFACE && ta->cImplTypes == 1,
                      "derived attr kind=%d impls=%u", (int)ta->typekind, (unsigned)ta->cImplTypes);
                ITypeInfo_ReleaseTypeAttr(ti_der, ta);
            }

            /* Invoke on base ITypeInfo (holds SelfPin across ensure_layout()) */
            DummyDispObj obj = { g_dummy_vtbl, 1, 0 };
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_I4;
            arg.lVal = 23;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT ret;
            VariantInit(&ret);
            hr = ITypeInfo_Invoke(ti_base, &obj, 1, DISPATCH_METHOD, &dp, &ret, NULL, NULL);
            CHECK(hr == S_OK && ret.vt == VT_I4 && ret.lVal == 123 && obj.calls == 1,
                  "ITypeInfo::Invoke hr=%#lx vt=%u val=%ld calls=%ld",
                  (unsigned long)hr, (unsigned)ret.vt, (long)ret.lVal, (long)obj.calls);
            VariantClear(&ret);

            ITypeInfo_Release(ti_der);
            ITypeInfo_Release(ti_base);
        }
    }
    if (cti_der) ICreateTypeInfo_Release(cti_der);
    if (cti_base) ICreateTypeInfo_Release(cti_base);
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(tlb);
}

/* ================================================================== 4. MSI custom action / MTA guard */

static void msi_exec_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    CHECK(MsiDatabaseOpenViewA(db, q, &v) == ERROR_SUCCESS, "MsiDatabaseOpenViewA: %s", q);
    if (v) {
        CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "MsiViewExecute: %s", q);
        MsiViewClose(v);
        MsiCloseHandle(v);
    }
}

static void test_msi_custom_action_mta(void)
{
    WCHAR tmp[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(msi_path, L"%ssib_undo_1440_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    MSIHANDLE db = 0;
    CHECK(MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) == ERROR_SUCCESS && db, "MsiOpenDatabaseW");
    if (!db) return;

    msi_exec_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    msi_exec_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_exec_sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{144051B0-1440-4000-8000-000000000001}')");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'SibUndo1440')");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('VBS_CODE', 'Function Main()\r\nSession.Property(\"CA_RAN\") = \"YES\"\r\nMain = 1\r\nEnd Function')");
    msi_exec_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    msi_exec_sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunVbs', 54, 'VBS_CODE', 'Main')");

    MSIHANDLE si = 0;
    if (MsiGetSummaryInformationW(db, NULL, 4, &si) == ERROR_SUCCESS && si) {
        MsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, L"{144051B0-1440-4000-8000-000000000099}");
        MsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL);
        MsiSummaryInfoPersist(si);
        MsiCloseHandle(si);
    }
    CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
    MsiCloseHandle(db);

    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(msi_path, &hpkg) == ERROR_SUCCESS && hpkg, "MsiOpenPackageW");
    if (hpkg) {
        /* Repeatedly invoke Type 54 VBScript CA: exercises run_custom(Wow64Redir) -> run_script_ca(MsiMtaGuard + ca_undo) */
        for (int i = 0; i < 3; i++) {
            MsiSetPropertyW(hpkg, L"CA_RAN", L"");
            UINT rc = MsiDoActionW(hpkg, L"RunVbs");
            CHECK(rc == ERROR_SUCCESS, "MsiDoActionW RunVbs iter=%d rc=%u", i, rc);
            WCHAR val[32] = { 0 };
            DWORD vlen = 32;
            CHECK(MsiGetPropertyW(hpkg, L"CA_RAN", val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"YES") == 0,
                  "CA_RAN iter=%d val=%ls", i, val);
        }
        MsiCloseHandle(hpkg);
    }
    DeleteFileW(msi_path);
}

/* ================================================================== 5. WLDAP32 session acquire/unwind */

struct ldap_srv_ctx {
    SOCKET lsock;
    USHORT port;
    int sessions;
};

static int ldap_recv_all(SOCKET s, unsigned char *buf, int n)
{
    int got = 0;
    while (got < n) {
        int r = recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}

static int ldap_recv_ber(SOCKET s, unsigned char *buf, int cap)
{
    if (ldap_recv_all(s, buf, 2) != 0 || buf[0] != 0x30) return -1;
    int hdr = 2, blen = 0;
    if (!(buf[1] & 0x80)) blen = buf[1];
    else {
        int nb = buf[1] & 0x7F;
        if (nb <= 0 || nb > 2 || ldap_recv_all(s, buf + 2, nb) != 0) return -1;
        hdr += nb;
        for (int i = 0; i < nb; i++) blen = (blen << 8) | buf[2 + i];
    }
    if (hdr + blen > cap) return -1;
    if (blen > 0 && ldap_recv_all(s, buf + hdr, blen) != 0) return -1;
    return hdr + blen;
}

static DWORD WINAPI ldap_srv_thread(void *arg)
{
    struct ldap_srv_ctx *sc = (struct ldap_srv_ctx *)arg;
    unsigned char buf[1024];
    for (int i = 0; i < sc->sessions; i++) {
        SOCKET c = accept(sc->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        if (ldap_recv_ber(c, buf, sizeof(buf)) > 0) {
            static const unsigned char bind_ok[] = {
                0x30, 0x0c, 0x02, 0x01, 0x01,
                0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            };
            send(c, (const char *)bind_ok, sizeof(bind_ok), 0);
        }
        if (ldap_recv_ber(c, buf, sizeof(buf)) > 0) {
            static const unsigned char done_ok[] = {
                0x30, 0x0c, 0x02, 0x01, 0x02,
                0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            };
            send(c, (const char *)done_ok, sizeof(done_ok), 0);
        }
        ldap_recv_ber(c, buf, sizeof(buf));
        closesocket(c);
    }
    return 0;
}

static void test_wldap32_session_acquire(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "ldap socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof(sa);
    CHECK(bind(ls, (struct sockaddr *)&sa, slen) == 0 && listen(ls, 8) == 0 &&
          getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "ldap listen");

    struct ldap_srv_ctx sc = { ls, ntohs(sa.sin_port), 3 };
    HANDLE th = CreateThread(NULL, 0, ldap_srv_thread, &sc, 0, NULL);

    for (int i = 0; i < 3; i++) {
        LDAP *ld = ldap_initA("127.0.0.1", sc.port);
        CHECK(ld != NULL, "ldap_initA iter=%d", i);
        if (!ld) continue;
        ULONG ver = LDAP_VERSION3;
        CHECK(ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &ver) == LDAP_SUCCESS, "ldap_set_option");
        CHECK(ldap_connect(ld, NULL) == LDAP_SUCCESS, "ldap_connect iter=%d", i);
        CHECK(ldap_simple_bind_sA(ld, "cn=admin", "pw") == LDAP_SUCCESS, "ldap_simple_bind_sA iter=%d", i);
        LDAPMessage *res = NULL;
        CHECK(ldap_search_sA(ld, "dc=test", LDAP_SCOPE_SUBTREE, "(objectClass=*)", NULL, 0, &res) == LDAP_SUCCESS,
              "ldap_search_sA iter=%d", i);
        if (res) ldap_msgfree(res);
        CHECK(ldap_unbind_s(ld) == LDAP_SUCCESS, "ldap_unbind_s iter=%d", i);
    }

    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(ls);
}

/* ================================================================== 6. Script script_to_primitive */

static const GUID CLSID_VBScript_    = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID CLSID_JScript_     = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID IID_IActiveScript_ = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID IID_IActiveScriptSite_ = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID IID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

typedef struct {
    IDispatch iface;
    LONG refs;
    LONG val;
    int jump_once;
} PrimDisp;

static jmp_buf g_prim_jb;
static volatile int g_prim_jumped = 0;

static HRESULT WINAPI prim_qi(IDispatch *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        *out = self;
        ((PrimDisp *)self)->refs++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI prim_addref(IDispatch *self) { return (ULONG)++((PrimDisp *)self)->refs; }
static ULONG WINAPI prim_release(IDispatch *self) { return (ULONG)--((PrimDisp *)self)->refs; }
static HRESULT WINAPI prim_gtic(IDispatch *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI prim_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI prim_gidon(IDispatch *self, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)self; (void)r; (void)l;
    for (UINT i = 0; i < c; i++) {
        if (names[i] && (wcscmp(names[i], L"valueOf") == 0 || wcscmp(names[i], L"toString") == 0))
            ids[i] = DISPID_VALUE;
        else
            return DISP_E_UNKNOWNNAME;
    }
    return S_OK;
}
static HRESULT WINAPI prim_invoke(IDispatch *self, DISPID id, REFIID r, LCID l, WORD w,
                                  DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)w; (void)dp; (void)ei; (void)ae;
    PrimDisp *p = (PrimDisp *)self;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    if (p->jump_once) {
        p->jump_once = 0;
        g_prim_jumped = 1;
        longjmp(g_prim_jb, 1);
    }
    if (res) {
        VariantInit(res);
        res->vt = VT_I4;
        res->lVal = p->val;
    }
    return S_OK;
}

static IDispatchVtbl g_prim_vtbl = {
    prim_qi, prim_addref, prim_release, prim_gtic, prim_gti, prim_gidon, prim_invoke
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
    const WCHAR *names[4];
    IDispatch *objs[4];
    int count;
} MiniSite;

static HRESULT WINAPI site_qi(void *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActiveScriptSite_)) {
        *out = self;
        ((MiniSite *)self)->refs++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(void *self) { return (ULONG)++((MiniSite *)self)->refs; }
static ULONG WINAPI site_release(void *self) { return (ULONG)--((MiniSite *)self)->refs; }
static HRESULT WINAPI site_get_lcid(void *self, LCID *p) { (void)self; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI site_get_item(void *self, LPCOLESTR name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti)
{
    MiniSite *s = (MiniSite *)self;
    if (ppti) *ppti = NULL;
    if (ppunk) *ppunk = NULL;
    for (int i = 0; i < s->count; i++) {
        if (name && _wcsicmp(name, s->names[i]) == 0) {
            if ((mask & 1) && ppunk) {
                IDispatch_AddRef(s->objs[i]);
                *ppunk = (IUnknown *)s->objs[i];
            }
            return S_OK;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_get_docver(void *self, BSTR *b) { (void)self; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_on_term(void *self, const VARIANT *v, const EXCEPINFO *e) { (void)self; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI site_on_state(void *self, LONG st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI site_on_err(void *self, IUnknown *e) { (void)self; (void)e; return S_OK; }
static HRESULT WINAPI site_on_enter(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI site_on_leave(void *self) { (void)self; return S_OK; }

static const void *g_site_vtbl[11] = {
    (const void *)site_qi, (const void *)site_addref, (const void *)site_release,
    (const void *)site_get_lcid, (const void *)site_get_item, (const void *)site_get_docver,
    (const void *)site_on_term, (const void *)site_on_state, (const void *)site_on_err,
    (const void *)site_on_enter, (const void *)site_on_leave,
};

static void test_script_to_primitive(void)
{
    /* 6a: VBScript SAFEARRAY indexing via VT_DISPATCH index (hits BoxVec<LONG> idxs + script_to_number -> script_to_primitive) */
    {
        IActiveScript_c *as = NULL;
        IActiveScriptParse_c *asp = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IActiveScript_, (void **)&as);
        CHECK(hr == S_OK && as != NULL, "CoCreateInstance VBScript hr=%#lx", (unsigned long)hr);
        if (as) {
            hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);
            CHECK(hr == S_OK && asp != NULL, "QI VBScript Parse hr=%#lx", (unsigned long)hr);
            if (asp) {
                PrimDisp idx1 = { { &g_prim_vtbl }, 1, 1, 0 };
                PrimDisp idx2 = { { &g_prim_vtbl }, 1, 2, 0 };
                MiniSite site = { g_site_vtbl, 1, { L"idx1", L"idx2", NULL, NULL }, { &idx1.iface, &idx2.iface, NULL, NULL }, 2 };
                CHECK(as->lpVtbl->SetScriptSite(as, &site) == S_OK, "VBS SetScriptSite");
                CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "VBS InitNew");
                CHECK(as->lpVtbl->AddNamedItem(as, L"idx1", 2 /* SCRIPTITEM_ISVISIBLE */) == S_OK, "VBS AddNamedItem idx1");
                CHECK(as->lpVtbl->AddNamedItem(as, L"idx2", 2) == S_OK, "VBS AddNamedItem idx2");
                CHECK(as->lpVtbl->SetScriptState(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK, "VBS SetScriptState");

                EXCEPINFO ei;
                memset(&ei, 0, sizeof(ei));
                CHECK(asp->lpVtbl->ParseScriptText(asp, L"Dim a(3, 3)\r\na(idx1, idx2) = 77\r\n",
                      NULL, NULL, NULL, 0, 0, 0, NULL, &ei) == S_OK, "VBS array assign via dispatch idx");

                VARIANT vres;
                VariantInit(&vres);
                hr = asp->lpVtbl->ParseScriptText(asp, L"a(idx1, idx2)", NULL, NULL, NULL, 0, 0,
                                                  0x20 /* SCRIPTTEXT_ISEXPRESSION */, &vres, &ei);
                CHECK(hr == S_OK && ((vres.vt == VT_I2 && vres.iVal == 77) || (vres.vt == VT_I4 && vres.lVal == 77)),
                      "VBS array read hr=%#lx vt=%u val=%ld", (unsigned long)hr, (unsigned)vres.vt,
                      (long)(vres.vt == VT_I2 ? vres.iVal : vres.lVal));
                VariantClear(&vres);
                asp->lpVtbl->Release(asp);
            }
            as->lpVtbl->Close(as);
            as->lpVtbl->Release(as);
        }
    }

    /* 6b: JScript relational compare (script_compare_rel -> script_to_primitive) + longjmp unwind recovery */
    {
        IActiveScript_c *as = NULL;
        IActiveScriptParse_c *asp = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_JScript_, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IActiveScript_, (void **)&as);
        CHECK(hr == S_OK && as != NULL, "CoCreateInstance JScript hr=%#lx", (unsigned long)hr);
        if (as) {
            hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);
            CHECK(hr == S_OK && asp != NULL, "QI JScript Parse hr=%#lx", (unsigned long)hr);
            if (asp) {
                PrimDisp objA = { { &g_prim_vtbl }, 1, 10, 0 };
                PrimDisp objB = { { &g_prim_vtbl }, 1, 20, 0 };
                PrimDisp objJ = { { &g_prim_vtbl }, 1, 15, 1 };
                MiniSite site = { g_site_vtbl, 1, { L"objA", L"objB", L"objJ", NULL },
                                  { &objA.iface, &objB.iface, &objJ.iface, NULL }, 3 };
                CHECK(as->lpVtbl->SetScriptSite(as, &site) == S_OK, "JS SetScriptSite");
                CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "JS InitNew");
                CHECK(as->lpVtbl->AddNamedItem(as, L"objA", 2) == S_OK, "JS AddNamedItem objA");
                CHECK(as->lpVtbl->AddNamedItem(as, L"objB", 2) == S_OK, "JS AddNamedItem objB");
                CHECK(as->lpVtbl->AddNamedItem(as, L"objJ", 2) == S_OK, "JS AddNamedItem objJ");
                CHECK(as->lpVtbl->SetScriptState(as, 1) == S_OK, "JS SetScriptState");

                EXCEPINFO ei;
                VARIANT vres;
                memset(&ei, 0, sizeof(ei));
                VariantInit(&vres);
                hr = asp->lpVtbl->ParseScriptText(asp, L"objA < objB", NULL, NULL, NULL, 0, 0, 0x20, &vres, &ei);
                CHECK(hr == S_OK && vres.vt == VT_BOOL && vres.boolVal == VARIANT_TRUE,
                      "JS objA < objB hr=%#lx vt=%u val=%d", (unsigned long)hr, (unsigned)vres.vt, (int)vres.boolVal);
                VariantClear(&vres);

                VariantInit(&vres);
                hr = asp->lpVtbl->ParseScriptText(asp, L"objB < objA", NULL, NULL, NULL, 0, 0, 0x20, &vres, &ei);
                CHECK(hr == S_OK && vres.vt == VT_BOOL && vres.boolVal == VARIANT_FALSE,
                      "JS objB < objA hr=%#lx vt=%u val=%d", (unsigned long)hr, (unsigned)vres.vt, (int)vres.boolVal);
                VariantClear(&vres);

                /* Unwind out of script_to_primitive via longjmp, then verify clean recovery on subsequent Eval */
                g_prim_jumped = 0;
                if (!setjmp(g_prim_jb)) {
                    VariantInit(&vres);
                    asp->lpVtbl->ParseScriptText(asp, L"objJ < objB", NULL, NULL, NULL, 0, 0, 0x20, &vres, &ei);
                    VariantClear(&vres);
                }
                CHECK(g_prim_jumped == 1, "script_to_primitive jumped");

                VariantInit(&vres);
                hr = asp->lpVtbl->ParseScriptText(asp, L"objJ < objB", NULL, NULL, NULL, 0, 0, 0x20, &vres, &ei);
                CHECK(hr == S_OK && vres.vt == VT_BOOL && vres.boolVal == VARIANT_TRUE,
                      "JS post-unwind objJ < objB hr=%#lx vt=%u val=%d", (unsigned long)hr, (unsigned)vres.vt, (int)vres.boolVal);
                VariantClear(&vres);

                asp->lpVtbl->Release(asp);
            }
            as->lpVtbl->Close(as);
            as->lpVtbl->Release(as);
        }
    }
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    test_winhttp_inline_strand();
    test_mmio_descend_unwind();
    test_oleaut32_createtypeinfo2();
    test_msi_custom_action_mta();
    test_wldap32_session_acquire();
    test_script_to_primitive();

    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_UNDO_LEFT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_UNDO_LEFT_1440 OK\n");
    return 0;
}
