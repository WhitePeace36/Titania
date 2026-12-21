/*
 * Regression test for Wave 1437:
 *   1. stisvc builtin service + WIA AppID/LocalService registry + CLSCTX_LOCAL_SERVER activation (+ BITS check)
 *   2. schedsvc RPC endpoints (atsvc + ITaskSchedulerService) with demand-start & path-traversal/NDR hardening
 *   3. Win11 builtin CRYPT_ENHKEY_USAGE_OID_GROUP_ID EKU OID table (CryptEnumOIDInfo + CryptFindOIDInfo)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal NDR 2.0 wire helpers for direct RPC server verification ---- */
typedef struct {
    uint8_t data[4096];
    size_t len;
    uint32_t next_ref;
} NdrW;

static void nw_init(NdrW *w) { memset(w, 0, sizeof(*w)); w->next_ref = 0x00020000u; }
static uint32_t nw_ref(NdrW *w) { uint32_t r = w->next_ref; w->next_ref += 4; return r; }
static void nw_align(NdrW *w, size_t a) { while (w->len & (a - 1)) w->data[w->len++] = 0; }
static void nw_u8(NdrW *w, uint8_t v) { w->data[w->len++] = v; }
static void nw_u32(NdrW *w, uint32_t v) { nw_align(w, 4); memcpy(w->data + w->len, &v, 4); w->len += 4; }
static void nw_wstr(NdrW *w, const WCHAR *s) {
    uint32_t n = (uint32_t)wcslen(s) + 1;
    nw_u32(w, n); nw_u32(w, 0); nw_u32(w, n);
    memcpy(w->data + w->len, s, (size_t)n * 2);
    w->len += (size_t)n * 2;
}
static void nw_uwstr(NdrW *w, const WCHAR *s) {
    if (!s) { nw_u32(w, 0); return; }
    nw_u32(w, nw_ref(w));
    nw_wstr(w, s);
}

typedef struct {
    const uint8_t *data;
    size_t len, pos;
    int ok;
} NdrR;

static void nr_init(NdrR *r, const void *p, size_t n) { r->data = (const uint8_t *)p; r->len = n; r->pos = 0; r->ok = 1; }
static void nr_align(NdrR *r, size_t a) {
    size_t p = (r->pos + a - 1) & ~(a - 1);
    if (p > r->len) { r->ok = 0; return; }
    r->pos = p;
}
static uint8_t nr_u8(NdrR *r) { if (!r->ok || r->pos + 1 > r->len) { r->ok = 0; return 0; } return r->data[r->pos++]; }
static uint32_t nr_u32(NdrR *r) {
    uint32_t v = 0;
    nr_align(r, 4);
    if (!r->ok || r->pos + 4 > r->len) { r->ok = 0; return 0; }
    memcpy(&v, r->data + r->pos, 4);
    r->pos += 4;
    return v;
}
static int nr_wstr(NdrR *r, WCHAR *out, size_t cap) {
    uint32_t mx = nr_u32(r), off = nr_u32(r), act = nr_u32(r);
    if (!r->ok || act > mx || off > mx - act || (size_t)act * 2 > r->len - r->pos) { r->ok = 0; return 0; }
    if (out && cap) {
        size_t cp = act < cap ? act : cap - 1;
        memcpy(out, r->data + r->pos, cp * 2);
        out[cp] = 0;
    }
    r->pos += (size_t)act * 2;
    return 1;
}
static int nr_uwstr(NdrR *r, int *present, WCHAR *out, size_t cap) {
    uint32_t ref = nr_u32(r);
    if (!r->ok) return 0;
    if (!ref) { if (present) *present = 0; if (out && cap) out[0] = 0; return 1; }
    if (present) *present = 1;
    return nr_wstr(r, out, cap);
}

static const RPC_CLIENT_INTERFACE kAtsvcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x1ff70682, 0x0a51, 0x30e8, { 0x07, 0x6d, 0x74, 0x0b, 0xe8, 0xce, 0xe9, 0x8b } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};
static const RPC_CLIENT_INTERFACE kSchRpcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};

static RPC_STATUS rpc_call(RPC_BINDING_HANDLE h, const RPC_CLIENT_INTERFACE *itf, unsigned proc,
                           const NdrW *req, uint8_t *rep, size_t *rep_len)
{
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.Handle = h;
    msg.DataRepresentation = 0x10;
    msg.ProcNum = proc;
    msg.BufferLength = req ? (unsigned)req->len : 0;
    msg.RpcInterfaceInformation = (void *)itf;
    RPC_STATUS st = I_RpcGetBuffer(&msg);
    if (st != RPC_S_OK) return st;
    if (req && req->len) memcpy(msg.Buffer, req->data, req->len);
    st = I_RpcSendReceive(&msg);
    if (st == RPC_S_OK) {
        size_t n = msg.BufferLength;
        if (rep && rep_len) {
            if (n > *rep_len) n = *rep_len;
            if (n && msg.Buffer) memcpy(rep, msg.Buffer, n);
            *rep_len = n;
        }
        I_RpcFreeBuffer(&msg);
    }
    return st;
}

/* ---- Part 1: stisvc + WIA registry + CLSCTX_LOCAL_SERVER ---- */
static void check_reg_sz(HKEY root, const WCHAR *sub, const WCHAR *val, const WCHAR *expect)
{
    WCHAR buf[256] = { 0 };
    DWORD cb = sizeof(buf);
    LONG rc = RegGetValueW(root, sub, val, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, NULL, buf, &cb);
    CHECK(rc == ERROR_SUCCESS, "RegGetValueW(%ls\\%ls) rc=%ld", sub, val ? val : L"(default)", rc);
    if (rc == ERROR_SUCCESS)
        CHECK(_wcsicmp(buf, expect) == 0, "Reg %ls\\%ls got '%ls' want '%ls'", sub, val ? val : L"", buf, expect);
}

static void test_stisvc_and_wia(void)
{
    /* Registry AppID / LocalService / Parameters */
    check_reg_sz(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{A1F4E726-8CF1-11D1-BF92-0060081ED811}",
                 L"AppID", L"{A1F4E726-8CF1-11D1-BF92-0060081ED811}");
    check_reg_sz(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{B6C292BC-7C88-41EE-8B54-8EC92617E599}",
                 L"AppID", L"{A1F4E726-8CF1-11D1-BF92-0060081ED811}");
    check_reg_sz(HKEY_LOCAL_MACHINE, L"Software\\Classes\\AppID\\{A1F4E726-8CF1-11D1-BF92-0060081ED811}",
                 L"LocalService", L"stisvc");
    check_reg_sz(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\stisvc\\Parameters",
                 L"ServiceDll", L"%SystemRoot%\\System32\\wiaservc.dll");
    check_reg_sz(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\stisvc\\Parameters",
                 L"ServiceMain", L"ServiceMain");

    /* SCM stisvc service registration */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW failed (%lu)", GetLastError());
    SC_HANDLE svc = scm ? OpenServiceW(scm, L"stisvc", SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP) : NULL;
    CHECK(svc != NULL, "OpenServiceW(stisvc) failed (%lu)", GetLastError());
    if (svc) {
        BYTE cfg_buf[1024];
        DWORD need = 0;
        BOOL ok = QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW *)cfg_buf, sizeof(cfg_buf), &need);
        CHECK(ok, "QueryServiceConfigW(stisvc) failed (%lu)", GetLastError());
        if (ok) {
            QUERY_SERVICE_CONFIGW *cfg = (QUERY_SERVICE_CONFIGW *)cfg_buf;
            CHECK(cfg->dwStartType == SERVICE_DEMAND_START, "stisvc start type=%lu", cfg->dwStartType);
            CHECK(cfg->lpBinaryPathName && wcsstr(cfg->lpBinaryPathName, L"svchost.exe -k imgsvc") != NULL,
                  "stisvc binary='%ls'", cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"(null)");
            CHECK(cfg->lpServiceStartName && _wcsicmp(cfg->lpServiceStartName, L"NT AUTHORITY\\LocalService") == 0,
                  "stisvc account='%ls'", cfg->lpServiceStartName ? cfg->lpServiceStartName : L"(null)");
        }
    }

    /* COM CLSCTX_LOCAL_SERVER activation for CLSID_WiaDevMgr starts stisvc & returns IWiaDevMgr */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", hr);
    static const GUID kClsidWiaDevMgr = { 0xa1f4e726, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } };
    static const GUID kIidIWiaDevMgr  = { 0x5eb2502a, 0x8cf1, 0x11d1, { 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11 } };
    IUnknown *wia = NULL;
    hr = CoCreateInstance(&kClsidWiaDevMgr, NULL, CLSCTX_LOCAL_SERVER, &kIidIWiaDevMgr, (void **)&wia);
    CHECK(hr == S_OK && wia != NULL, "CoCreateInstance(CLSID_WiaDevMgr, LOCAL_SERVER) hr=0x%08lx p=%p", hr, (void *)wia);
    if (wia) wia->lpVtbl->Release(wia);

    if (svc) {
        SERVICE_STATUS st = { 0 };
        CHECK(QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING,
              "stisvc should be RUNNING after WiaDevMgr activation (state=%lu)", st.dwCurrentState);
        CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st) && st.dwCurrentState == SERVICE_STOPPED,
              "ControlService(stisvc, STOP) failed (%lu, state=%lu)", GetLastError(), st.dwCurrentState);
        CloseServiceHandle(svc);
    }
    if (scm) CloseServiceHandle(scm);

    /* Verify BITS (qmgr) CLSCTX_LOCAL_SERVER still works with zero regression */
    static const GUID kClsidBits = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
    IUnknown *bits = NULL;
    hr = CoCreateInstance(&kClsidBits, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&bits);
    CHECK(hr == S_OK && bits != NULL, "CoCreateInstance(BITS, LOCAL_SERVER) hr=0x%08lx", hr);
    if (bits) bits->lpVtbl->Release(bits);

    CoUninitialize();
}

/* ---- Part 2: schedsvc RPC (atsvc + ITaskSchedulerService) ---- */
static void test_schedsvc_rpc(void)
{
    unsigned char *sbind = NULL;
    RPC_BINDING_HANDLE h_at = NULL, h_sch = NULL;
    RPC_STATUS st = RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &sbind);
    CHECK(st == RPC_S_OK, "RpcStringBindingComposeA st=%ld", st);
    st = RpcBindingFromStringBindingA(sbind, &h_at);
    CHECK(st == RPC_S_OK, "RpcBindingFromStringBindingA(at) st=%ld", st);
    st = RpcBindingFromStringBindingA(sbind, &h_sch);
    CHECK(st == RPC_S_OK, "RpcBindingFromStringBindingA(sch) st=%ld", st);
    RpcStringFreeA(&sbind);

    /* Demand-start Schedule via endpoint lookup */
    st = RpcEpResolveBinding(h_sch, (RPC_IF_HANDLE)&kSchRpcIf);
    CHECK(st == RPC_S_OK, "RpcEpResolveBinding(SchRpc) st=%ld", st);
    st = RpcEpResolveBinding(h_at, (RPC_IF_HANDLE)&kAtsvcIf);
    CHECK(st == RPC_S_OK, "RpcEpResolveBinding(atsvc) st=%ld", st);

    uint8_t rep[4096];
    size_t rlen;
    NdrW req;
    NdrR rr;

    /* --- atsvc: NetrJobAdd / GetInfo / Enum / Del --- */
    nw_init(&req);
    nw_uwstr(&req, L".");          /* ServerName */
    nw_u32(&req, 3600000);         /* JobTime */
    nw_u32(&req, 0x15);            /* DaysOfMonth */
    nw_u8(&req, 0x03);             /* DaysOfWeek */
    nw_u8(&req, 0x18);             /* Flags */
    nw_u32(&req, nw_ref(&req));    /* Command ref */
    nw_wstr(&req, L"at1437.exe");  /* Command deferred */
    rlen = sizeof(rep);
    st = rpc_call(h_at, &kAtsvcIf, 0 /* NetrJobAdd */, &req, rep, &rlen);
    CHECK(st == RPC_S_OK, "NetrJobAdd rpc st=%ld", st);
    nr_init(&rr, rep, rlen);
    uint32_t job_id = nr_u32(&rr), at_rc = nr_u32(&rr);
    CHECK(rr.ok && at_rc == ERROR_SUCCESS && job_id != 0, "NetrJobAdd rc=%u id=%u", at_rc, job_id);

    /* NetrJobGetInfo */
    nw_init(&req);
    nw_uwstr(&req, NULL);
    nw_u32(&req, job_id);
    rlen = sizeof(rep);
    st = rpc_call(h_at, &kAtsvcIf, 3 /* NetrJobGetInfo */, &req, rep, &rlen);
    CHECK(st == RPC_S_OK, "NetrJobGetInfo rpc st=%ld", st);
    nr_init(&rr, rep, rlen);
    uint32_t info_ref = nr_u32(&rr);
    CHECK(info_ref != 0, "NetrJobGetInfo returned NULL info");
    if (info_ref) {
        uint32_t jt = nr_u32(&rr), dom = nr_u32(&rr);
        uint8_t dow = nr_u8(&rr), fl = nr_u8(&rr);
        uint32_t cref = nr_u32(&rr);
        WCHAR cmd[64] = { 0 };
        if (cref) nr_wstr(&rr, cmd, 64);
        uint32_t rc = nr_u32(&rr);
        CHECK(rr.ok && rc == 0 && jt == 3600000 && dom == 0x15 && dow == 0x03 && fl == 0x18 && wcscmp(cmd, L"at1437.exe") == 0,
              "NetrJobGetInfo mismatch rc=%u jt=%u cmd=%ls", rc, jt, cmd);
    }

    /* NetrJobEnum */
    nw_init(&req);
    nw_uwstr(&req, NULL);
    nw_u32(&req, 0); nw_u32(&req, 0); /* empty AT_ENUM_CONTAINER */
    nw_u32(&req, 0xFFFFFFFFu);        /* PreferredMaximumLength */
    nw_u32(&req, nw_ref(&req)); nw_u32(&req, 0); /* pResumeHandle = 0 */
    rlen = sizeof(rep);
    st = rpc_call(h_at, &kAtsvcIf, 2 /* NetrJobEnum */, &req, rep, &rlen);
    CHECK(st == RPC_S_OK, "NetrJobEnum rpc st=%ld", st);
    nr_init(&rr, rep, rlen);
    uint32_t ecnt = nr_u32(&rr), ebuf = nr_u32(&rr);
    CHECK(rr.ok && ecnt >= 1 && ebuf != 0, "NetrJobEnum cnt=%u buf=%u", ecnt, ebuf);

    /* NetrJobDel + verify deleted -> APE_AT_ID_NOT_FOUND (0xede) */
    nw_init(&req);
    nw_uwstr(&req, NULL);
    nw_u32(&req, job_id); nw_u32(&req, job_id);
    rlen = sizeof(rep);
    st = rpc_call(h_at, &kAtsvcIf, 1 /* NetrJobDel */, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == 0, "NetrJobDel st=%ld", st);

    nw_init(&req);
    nw_uwstr(&req, NULL);
    nw_u32(&req, job_id);
    rlen = sizeof(rep);
    st = rpc_call(h_at, &kAtsvcIf, 3 /* NetrJobGetInfo */, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    uint32_t gone_ref = nr_u32(&rr), gone_rc = nr_u32(&rr);
    CHECK(st == RPC_S_OK && gone_ref == 0 && gone_rc == 0x0ede, "NetrJobGetInfo after del ref=%u rc=%#x", gone_ref, gone_rc);

    /* --- ITaskSchedulerService --- */
    /* Proc 0: SchRpcHighestVersion */
    nw_init(&req);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 0, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    uint32_t ver = nr_u32(&rr), hr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && rr.ok && hr == S_OK && ver == 0x00010006u, "SchRpcHighestVersion st=%ld hr=%#x ver=%#x", st, hr, ver);

    /* Proc 3: SchRpcCreateFolder + traversal rejection + duplicate */
    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub"); nw_uwstr(&req, NULL); nw_u32(&req, 0);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 3, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "SchRpcCreateFolder(\\T1437\\Sub) failed");

    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub"); nw_uwstr(&req, NULL); nw_u32(&req, 0);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 3, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS), "SchRpcCreateFolder dup failed");

    nw_init(&req); nw_wstr(&req, L"\\..\\Escape1437"); nw_uwstr(&req, NULL); nw_u32(&req, 0);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 3, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_INVALID_NAME), "SchRpcCreateFolder traversal not rejected");

    /* Proc 1: SchRpcRegisterTask (create + traversal rejection) */
    static const WCHAR kXml[] =
        L"<?xml version=\"1.0\"?>\n"
        L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
        L"  <RegistrationInfo><Description>T1437</Description></RegistrationInfo>\n"
        L"  <Settings><Enabled>false</Enabled><Hidden>false</Hidden></Settings>\n"
        L"  <Actions><Exec><Command>cmd.exe</Command></Exec></Actions>\n"
        L"</Task>\n";
    nw_init(&req);
    nw_uwstr(&req, L"T1437\\Sub\\Job1");
    nw_wstr(&req, kXml);
    nw_u32(&req, 2 /* TASK_CREATE */);
    nw_uwstr(&req, NULL); /* sddl */
    nw_u32(&req, 0);      /* logon */
    nw_u32(&req, 0);      /* n_creds */
    nw_u32(&req, 0);      /* creds = NULL */
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 1, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    int has_ap = 0; WCHAR ap[128] = { 0 };
    nr_uwstr(&rr, &has_ap, ap, 128);
    uint32_t err_info = nr_u32(&rr), reg_hr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && rr.ok && reg_hr == S_OK && has_ap && wcscmp(ap, L"\\T1437\\Sub\\Job1") == 0 && err_info == 0,
          "SchRpcRegisterTask hr=%#x ap='%ls'", reg_hr, ap);

    /* Traversal on SchRpcRegisterTask */
    nw_init(&req);
    nw_uwstr(&req, L"\\T1437\\..\\..\\Bad1437");
    nw_wstr(&req, kXml);
    nw_u32(&req, 2); nw_uwstr(&req, NULL); nw_u32(&req, 0); nw_u32(&req, 0); nw_u32(&req, 0);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 1, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    nr_uwstr(&rr, &has_ap, ap, 128);
    (void)nr_u32(&rr);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_INVALID_NAME) && !has_ap,
          "SchRpcRegisterTask traversal not rejected");

    /* Proc 2: SchRpcRetrieveTask */
    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_wstr(&req, L""); nw_u32(&req, 0);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 2, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    WCHAR rx[1024] = { 0 }; int has_rx = 0;
    nr_uwstr(&rr, &has_rx, rx, 1024);
    CHECK(st == RPC_S_OK && rr.ok && nr_u32(&rr) == S_OK && has_rx && wcsstr(rx, L"T1437") != NULL,
          "SchRpcRetrieveTask failed");

    /* Proc 6: SchRpcEnumFolders */
    nw_init(&req); nw_wstr(&req, L"\\T1437"); nw_u32(&req, 0); nw_u32(&req, 0); nw_u32(&req, 10);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 6, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    uint32_t sidx = nr_u32(&rr), nnames = nr_u32(&rr), arr_ref = nr_u32(&rr);
    WCHAR fname[64] = { 0 };
    if (arr_ref) {
        uint32_t mx = nr_u32(&rr), r0 = mx ? nr_u32(&rr) : 0;
        if (r0) nr_wstr(&rr, fname, 64);
    }
    uint32_t ehr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && rr.ok && ehr == S_OK && sidx == 1 && nnames == 1 && wcscmp(fname, L"Sub") == 0,
          "SchRpcEnumFolders hr=%#x n=%u name='%ls'", ehr, nnames, fname);

    /* Proc 7: SchRpcEnumTasks */
    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub"); nw_u32(&req, 0); nw_u32(&req, 0); nw_u32(&req, 10);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 7, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    sidx = nr_u32(&rr); nnames = nr_u32(&rr); arr_ref = nr_u32(&rr);
    WCHAR tname[64] = { 0 };
    if (arr_ref) {
        uint32_t mx = nr_u32(&rr), r0 = mx ? nr_u32(&rr) : 0;
        if (r0) nr_wstr(&rr, tname, 64);
    }
    ehr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && rr.ok && ehr == S_OK && sidx == 1 && nnames == 1 && wcscmp(tname, L"Job1") == 0,
          "SchRpcEnumTasks hr=%#x n=%u name='%ls'", ehr, nnames, tname);

    /* Proc 17 & 19: SchRpcGetTaskInfo + SchRpcEnableTask */
    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_u32(&req, 0x10000000u /* SCH_FLAG_STATE */);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 17, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    uint32_t en = nr_u32(&rr), ts = nr_u32(&rr), ihr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && ihr == S_OK && en == 0 && ts == 1 /* DISABLED */, "GetTaskInfo pre-enable en=%u ts=%u", en, ts);

    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_u32(&req, 1);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 19, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "SchRpcEnableTask failed");

    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_u32(&req, 0x10000000u);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 17, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    en = nr_u32(&rr); ts = nr_u32(&rr); ihr = nr_u32(&rr);
    CHECK(st == RPC_S_OK && ihr == S_OK && en == 1 && ts == 3 /* READY */, "GetTaskInfo post-enable en=%u ts=%u", en, ts);

    /* Proc 13: SchRpcDelete (root denied, non-empty denied, traversal rejected, clean delete) */
    nw_init(&req); nw_wstr(&req, L""); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)E_ACCESSDENIED, "SchRpcDelete root should be E_ACCESSDENIED");

    nw_init(&req); nw_wstr(&req, L"\\T1437"); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_DIR_NOT_EMPTY), "SchRpcDelete non-empty dir");

    nw_init(&req); nw_wstr(&req, L"\\..\\escape"); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen);
    CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_INVALID_NAME), "SchRpcDelete traversal");

    /* Truncated/hostile NDR buffer must return RPC_X_BAD_STUB_DATA (1783) cleanly without crashing Schedule */
    nw_init(&req); nw_u32(&req, 999999);
    rlen = sizeof(rep);
    st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    CHECK(st == RPC_X_BAD_STUB_DATA, "Hostile NDR expected RPC_X_BAD_STUB_DATA(1783), got %ld", st);

    /* Review pins #1 & #2: SchRpcCreateFolder symlink escape & SchRpcRename symlink overwrite + ABBA deadlock */
    {
        const WCHAR *tasks_base = L"C:\\windows\\system32\\Tasks";
        WCHAR probe[MAX_PATH];
        wsprintfW(probe, L"%ls\\T1437", tasks_base);
        if (GetFileAttributesW(probe) == INVALID_FILE_ATTRIBUTES)
            tasks_base = L"C:\\windows\\sysnative\\Tasks";

        WCHAR outside[MAX_PATH] = L"C:\\t1437_outside";
        WCHAR outside_pwned[MAX_PATH] = L"C:\\t1437_outside\\Pwned";
        WCHAR victim[MAX_PATH] = L"C:\\t1437_outside\\victim.txt";
        WCHAR sym_dir[MAX_PATH], sym_dst[MAX_PATH];
        wsprintfW(sym_dir, L"%ls\\T1437\\SymEsc", tasks_base);
        wsprintfW(sym_dst, L"%ls\\T1437\\Sub\\SymDst", tasks_base);

        RemoveDirectoryW(outside_pwned);
        DeleteFileW(victim);
        RemoveDirectoryW(sym_dir);
        DeleteFileW(sym_dst);
        CreateDirectoryW(outside, NULL);

        /* Pin #1: pre-existing symlink inside Tasks must NOT allow SchRpcCreateFolder to escape */
        BOOLEAN sl_dir = CreateSymbolicLinkW(sym_dir, outside, 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */ | 2 /* ALLOW_UNPRIVILEGED_CREATE */);
        CHECK(sl_dir != 0, "CreateSymbolicLinkW(dir) failed (%lu)", GetLastError());
        if (sl_dir) {
            nw_init(&req); nw_wstr(&req, L"\\T1437\\SymEsc\\Pwned"); nw_uwstr(&req, NULL); nw_u32(&req, 0);
            rlen = sizeof(rep);
            st = rpc_call(h_sch, &kSchRpcIf, 3 /* SchRpcCreateFolder */, &req, rep, &rlen);
            nr_init(&rr, rep, rlen);
            uint32_t esc_hr = nr_u32(&rr);
            CHECK(st == RPC_S_OK && FAILED((HRESULT)esc_hr),
                  "SchRpcCreateFolder through symlink must fail, got hr=%#x", esc_hr);
            CHECK(GetFileAttributesW(outside_pwned) == INVALID_FILE_ATTRIBUTES,
                  "SchRpcCreateFolder escaped symlink and created outside dir!");
            RemoveDirectoryW(outside_pwned);
            RemoveDirectoryW(sym_dir);
        }

        /* Pin #1b: intermediate non-directory component fails cleanly with ERROR_PATH_NOT_FOUND */
        nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1\\BadChild"); nw_uwstr(&req, NULL); nw_u32(&req, 0);
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 3, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == (uint32_t)HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND),
              "SchRpcCreateFolder under task file should return ERROR_PATH_NOT_FOUND");

        /* Pin #2a: SchRpcRename must reject overwriting a pre-existing symlink target */
        HANDLE vf = CreateFileW(victim, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (vf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(vf, "KEEP", 4, &bw, NULL);
            CloseHandle(vf);
        }
        BOOLEAN sl_file = CreateSymbolicLinkW(sym_dst, victim, 2 /* ALLOW_UNPRIVILEGED_CREATE */);
        CHECK(sl_file != 0, "CreateSymbolicLinkW(file) failed (%lu)", GetLastError());
        if (sl_file) {
            nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_wstr(&req, L"SymDst"); nw_u32(&req, 0);
            rlen = sizeof(rep);
            st = rpc_call(h_sch, &kSchRpcIf, 14 /* SchRpcRename */, &req, rep, &rlen);
            nr_init(&rr, rep, rlen);
            uint32_t ren_hr = nr_u32(&rr);
            CHECK(st == RPC_S_OK && ren_hr == (uint32_t)HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS),
                  "SchRpcRename onto symlink must fail with ERROR_ALREADY_EXISTS, got hr=%#x", ren_hr);
            DWORD attr = GetFileAttributesW(sym_dst);
            CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
                  "Destination symlink was overwritten or removed (attr=%#lx)", attr);
            DeleteFileW(sym_dst);
        }
        DeleteFileW(victim);
        RemoveDirectoryW(outside);

        /* Pin #2b: legitimate SchRpcRename succeeds without StateLock/reload ABBA deadlock */
        nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_wstr(&req, L"Job1Renamed"); nw_u32(&req, 0);
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 14 /* SchRpcRename */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "SchRpcRename Job1 -> Job1Renamed failed");

        nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1Renamed"); nw_wstr(&req, L""); nw_u32(&req, 0);
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 2 /* SchRpcRetrieveTask */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        nr_uwstr(&rr, &has_rx, rx, 1024);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK && has_rx, "SchRpcRetrieveTask after rename failed");

        nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1Renamed"); nw_wstr(&req, L"Job1"); nw_u32(&req, 0);
        rlen = sizeof(rep);
        st = rpc_call(h_sch, &kSchRpcIf, 14 /* SchRpcRename */, &req, rep, &rlen);
        nr_init(&rr, rep, rlen);
        CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "SchRpcRename Job1Renamed -> Job1 failed");
    }

    /* Clean up created task & folders (also proves server survived hostile NDR!) */
    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub\\Job1"); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen); CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "Delete Job1 failed");

    nw_init(&req); nw_wstr(&req, L"\\T1437\\Sub"); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen); CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "Delete Sub failed");

    nw_init(&req); nw_wstr(&req, L"\\T1437"); nw_u32(&req, 0);
    rlen = sizeof(rep); st = rpc_call(h_sch, &kSchRpcIf, 13, &req, rep, &rlen);
    nr_init(&rr, rep, rlen); CHECK(st == RPC_S_OK && nr_u32(&rr) == S_OK, "Delete T1437 failed");

    RpcBindingFree(&h_at);
    RpcBindingFree(&h_sch);
}

/* ---- Part 3: Win11 builtin EKU OIDs ---- */
typedef struct {
    DWORD count;
    int bad_group;
    int empty_field;
} EkuCtx;

static BOOL WINAPI eku_enum_cb(PCCRYPT_OID_INFO info, void *arg)
{
    EkuCtx *c = (EkuCtx *)arg;
    c->count++;
    if (info->dwGroupId != CRYPT_ENHKEY_USAGE_OID_GROUP_ID) c->bad_group++;
    if (!info->pszOID || !info->pszOID[0] || !info->pwszName || !info->pwszName[0]) c->empty_field++;
    return TRUE;
}

static void test_eku_oids(void)
{
    EkuCtx ctx = { 0, 0, 0 };
    BOOL ok = CryptEnumOIDInfo(CRYPT_ENHKEY_USAGE_OID_GROUP_ID, 0, &ctx, eku_enum_cb);
    CHECK(ok, "CryptEnumOIDInfo(EKU) failed (%lu)", GetLastError());
    CHECK(ctx.count >= 60, "Expected >= 60 builtin Win11 EKU OIDs, got %lu", ctx.count);
    CHECK(ctx.bad_group == 0 && ctx.empty_field == 0, "EKU bad_group=%d empty=%d", ctx.bad_group, ctx.empty_field);

    static const char *const kRequired[] = {
        "1.3.6.1.5.5.7.3.1",          /* Server Authentication */
        "1.3.6.1.5.5.7.3.3",          /* Code Signing */
        "1.3.6.1.5.5.7.3.5",          /* IPsec end system */
        "1.3.6.1.5.5.7.3.8",          /* Time Stamping */
        "1.3.6.1.5.5.7.3.9",          /* OCSP Signing */
        "1.3.6.1.4.1.311.10.3.4",     /* EFS */
        "1.3.6.1.4.1.311.10.3.5",     /* WHQL */
        "1.3.6.1.4.1.311.10.3.6",     /* NT5 */
        "1.3.6.1.4.1.311.10.3.7",     /* OEM WHQL */
        "1.3.6.1.4.1.311.10.3.8",     /* Embedded NT */
        "1.3.6.1.4.1.311.10.3.12",    /* Document Signing */
        "1.3.6.1.4.1.311.10.3.13",    /* Lifetime Signing */
        "1.3.6.1.4.1.311.10.5.1",     /* DRM */
        "1.3.6.1.4.1.311.10.6.1",     /* Licenses */
        "1.3.6.1.4.1.311.20.2.1",     /* Enrollment Agent */
        "1.3.6.1.4.1.311.20.2.2",     /* Smart Card Logon */
        "1.3.6.1.4.1.311.61.1.1",     /* Kernel Mode Code Signing */
        "1.3.6.1.4.1.311.76.3.1",     /* Windows Store */
        "2.5.29.37.0",                /* Any Purpose */
    };
    for (size_t i = 0; i < sizeof(kRequired) / sizeof(kRequired[0]); i++) {
        PCCRYPT_OID_INFO info = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)kRequired[i], CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
        CHECK(info != NULL && info->dwGroupId == CRYPT_ENHKEY_USAGE_OID_GROUP_ID,
              "CryptFindOIDInfo missing EKU %s", kRequired[i]);
    }
    PCCRYPT_OID_INFO by_name = CryptFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)L"Code Signing", CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
    CHECK(by_name != NULL && strcmp(by_name->pszOID, "1.3.6.1.5.5.7.3.3") == 0, "CryptFindOIDInfo by name failed");

    /* Review pin #4: "Windows Update" must resolve to 1.3.6.1.4.1.311.76.6.1, not bogus 1.3.6.1.4.1.311.73.1.1.1 */
    PCCRYPT_OID_INFO wu_name = CryptFindOIDInfo(CRYPT_OID_INFO_NAME_KEY, (void *)L"Windows Update", CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
    CHECK(wu_name != NULL && strcmp(wu_name->pszOID, "1.3.6.1.4.1.311.76.6.1") == 0,
          "Windows Update resolved to %s, expected 1.3.6.1.4.1.311.76.6.1", wu_name ? wu_name->pszOID : "(null)");
    PCCRYPT_OID_INFO wu_real = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.3.6.1.4.1.311.76.6.1", CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
    CHECK(wu_real != NULL && wu_real->dwGroupId == CRYPT_ENHKEY_USAGE_OID_GROUP_ID, "Real Windows Update OID missing");
    PCCRYPT_OID_INFO wu_bogus = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.3.6.1.4.1.311.73.1.1.1", CRYPT_ENHKEY_USAGE_OID_GROUP_ID);
    CHECK(wu_bogus == NULL, "Bogus OID 1.3.6.1.4.1.311.73.1.1.1 should not be registered");
}

int main(void)
{
    test_stisvc_and_wia();
    test_schedsvc_rpc();
    test_eku_oids();
    if (g_fail) {
        fprintf(stderr, "SERVICES_SCHEDSVC_ASN1_1437 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("SERVICES_SCHEDSVC_ASN1_1437 OK\n");
    return 0;
}
