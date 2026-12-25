/*
 * Regression test for SV-11 / Q150 / Q157 (Task Scheduler job-limit visibility,
 * service-account task tokens, schtasks /IT / groups / SYSTEM / no-/ru / XML
 * normalization / wrong-password parity, and SchRpcRegisterTask credential checks).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <shellapi.h>
#include <sddl.h>
#include <taskschd.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        DWORD e_ = GetLastError(); \
        fprintf(stderr, "FAIL [%s:%d] (gle=%lu): " fmt "\n", __FILE__, __LINE__, e_, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static WCHAR g_self[MAX_PATH];
static WCHAR g_dir[MAX_PATH];

/* ---- helper: run command capturing stdout+stderr and exit code ---- */
static DWORD run_cmd(const WCHAR *cmd, char *out, size_t out_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (out && out_cap) {
        out[0] = 0;
        if (!CreatePipe(&rd, &wr, &sa, 0)) return 0xDEADBEEF;
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    }
    STARTUPINFOW si = { sizeof si };
    if (wr) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; }
    PROCESS_INFORMATION pi = { 0 };
    WCHAR cl[2048];
    wcsncpy(cl, cmd, 2047); cl[2047] = 0;
    BOOL ok = CreateProcessW(NULL, cl, NULL, NULL, wr != NULL, 0, NULL, NULL, &si, &pi);
    if (wr) CloseHandle(wr);
    if (!ok) { if (rd) CloseHandle(rd); return 0xDEADBEEF; }
    if (rd) {
        size_t pos = 0; DWORD n = 0;
        while (pos + 1 < out_cap && ReadFile(rd, out + pos, (DWORD)(out_cap - 1 - pos), &n, NULL) && n) pos += n;
        out[pos] = 0;
        CloseHandle(rd);
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0xDEADBEEF;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static BOOL wait_file(const WCHAR *path, DWORD timeout_ms, char *buf, size_t cap)
{
    ULONGLONG end = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < end) {
        FILE *f = _wfopen(path, L"rb");
        if (f) {
            size_t n = fread(buf, 1, cap - 1, f);
            buf[n] = 0;
            fclose(f);
            if (n > 0 && strchr(buf, '\n')) return TRUE;
        }
        Sleep(15);
    }
    buf[0] = 0;
    return FALSE;
}

static void write_marker(const WCHAR *path, const char *text)
{
    WCHAR tmp[MAX_PATH];
    swprintf(tmp, MAX_PATH, L"%ls.tmp", path);
    FILE *f = _wfopen(tmp, L"wb");
    if (f) { fputs(text, f); fputc('\n', f); fclose(f); MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING); }
}

/* ---- worker mode: probe session, token user/elevation/IL, job limits, child breakaway, nested job ---- */
static int worker_child(const WCHAR *out_path)
{
    BOOL in_job = 9;
    IsProcessInJob(GetCurrentProcess(), NULL, &in_job);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    memset(&li, 0xAA, sizeof li);
    DWORD rl = 0;
    BOOL qok = QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &li, sizeof li, &rl);
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
    memset(&acc, 0xAA, sizeof acc);
    BOOL aok = QueryInformationJobObject(NULL, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl);
    char line[256];
    snprintf(line, sizeof line, "in=%d qok=%d lim=%lx aok=%d act=%lu",
             (int)in_job, (int)qok, (unsigned long)(qok ? li.BasicLimitInformation.LimitFlags : 0xFFFFu),
             (int)aok, (unsigned long)(aok ? acc.ActiveProcesses : 99u));
    write_marker(out_path, line);
    return 0;
}

static int worker_probe(const WCHAR *out_path, int do_children)
{
    DWORD sess = 99;
    ProcessIdToSessionId(GetCurrentProcessId(), &sess);

    /* Token user SID, elevation, integrity */
    char sid_str[128] = "none";
    DWORD elev = 99, il = 0;
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        BYTE b[512]; DWORD n = 0;
        if (GetTokenInformation(tok, TokenUser, b, sizeof b, &n)) {
            LPSTR s = NULL;
            if (ConvertSidToStringSidA(((TOKEN_USER *)b)->User.Sid, &s) && s) {
                strncpy(sid_str, s, sizeof sid_str - 1); sid_str[sizeof sid_str - 1] = 0;
                LocalFree(s);
            }
        }
        GetTokenInformation(tok, TokenElevation, &elev, sizeof elev, &n);
        if (GetTokenInformation(tok, TokenIntegrityLevel, b, sizeof b, &n)) {
            PSID isid = ((TOKEN_MANDATORY_LABEL *)b)->Label.Sid;
            il = *GetSidSubAuthority(isid, *GetSidSubAuthorityCount(isid) - 1);
        }
        CloseHandle(tok);
    }

    /* Job visibility via QueryInformationJobObject(NULL, ...) */
    BOOL in_job = 9;
    IsProcessInJob(GetCurrentProcess(), NULL, &in_job);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
    struct { DWORD n, k; ULONG_PTR pid[32]; } plist;
    DWORD rl = 0;
    memset(&li, 0xCC, sizeof li);
    memset(&bl, 0xCC, sizeof bl);
    memset(&ui, 0xCC, sizeof ui);
    memset(&acc, 0xCC, sizeof acc);
    memset(&plist, 0xCC, sizeof plist);
    BOOL q_ext = QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &li, sizeof li, &rl);
    BOOL q_bas = QueryInformationJobObject(NULL, JobObjectBasicLimitInformation, &bl, sizeof bl, &rl);
    BOOL q_ui  = QueryInformationJobObject(NULL, JobObjectBasicUIRestrictions, &ui, sizeof ui, &rl);
    BOOL q_acc = QueryInformationJobObject(NULL, JobObjectBasicAccountingInformation, &acc, sizeof acc, &rl);
    BOOL q_pid = QueryInformationJobObject(NULL, JobObjectBasicProcessIdList, &plist, sizeof plist, &rl);
    int self_in_list = 0;
    if (q_pid) {
        DWORD me = GetCurrentProcessId();
        for (DWORD i = 0; i < plist.k && i < 32; i++) if (plist.pid[i] == me) self_in_list = 1;
    }

    char child_info[256] = "skip";
    int away_ok = -1; DWORD away_err = 0;
    int nested_ok = -1; DWORD nested_lim = 0;
    if (do_children) {
        WCHAR cpath[MAX_PATH], cmd[2 * MAX_PATH];
        swprintf(cpath, MAX_PATH, L"%ls.child", out_path);
        swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" child \"%ls\"", g_self, cpath);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            if (!wait_file(cpath, 3000, child_info, sizeof child_info)) strcpy(child_info, "timeout");
            else child_info[strcspn(child_info, "\r\n")] = 0;
        } else strcpy(child_info, "spawn_fail");

        WCHAR apath[MAX_PATH];
        swprintf(apath, MAX_PATH, L"%ls.away", out_path);
        swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" child \"%ls\"", g_self, apath);
        SetLastError(0);
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB, NULL, NULL, &si, &pi)) {
            away_ok = 1; away_err = 0;
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        } else {
            away_ok = 0; away_err = GetLastError();
        }

        /* Nested job: assign self and verify QueryInformationJobObject(NULL) switches to inner job */
        HANDLE nj = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION nli = { 0 };
        nli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        if (nj && SetInformationJobObject(nj, JobObjectExtendedLimitInformation, &nli, sizeof nli) &&
            AssignProcessToJobObject(nj, GetCurrentProcess())) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION qn = { 0 };
            if (QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &qn, sizeof qn, &rl)) {
                nested_ok = 1;
                nested_lim = qn.BasicLimitInformation.LimitFlags;
            } else nested_ok = 0;
        } else nested_ok = 0;
        if (nj) CloseHandle(nj);
    }

    char out[1024];
    snprintf(out, sizeof out,
             "sess=%lu sid=%s elev=%lu il=%lx prio=%lx in=%d ext=%d/%lx bas=%d/%lx ui=%d/%lx acc=%d/%lu pid=%d/%d/%lu away=%d/%lu nest=%d/%lx child=[%s]",
             (unsigned long)sess, sid_str, (unsigned long)elev, (unsigned long)il,
             (unsigned long)GetPriorityClass(GetCurrentProcess()),
             (int)in_job, (int)q_ext, (unsigned long)li.BasicLimitInformation.LimitFlags,
             (int)q_bas, (unsigned long)bl.LimitFlags,
             (int)q_ui, (unsigned long)ui.UIRestrictionsClass,
             (int)q_acc, (unsigned long)acc.ActiveProcesses,
             (int)q_pid, self_in_list, (unsigned long)plist.n,
             away_ok, (unsigned long)away_err, nested_ok, (unsigned long)nested_lim, child_info);
    write_marker(out_path, out);
    return 0;
}

/* ---- helper: query XML of a task and extract tag value ("" if absent) ---- */
static int query_xml(const WCHAR *tn, char *xml, size_t cap)
{
    WCHAR cmd[512];
    swprintf(cmd, 512, L"schtasks.exe /Query /TN %ls /XML", tn);
    return run_cmd(cmd, xml, cap) == 0;
}
static int extract_tag(const char *xml, const char *tag, char *val, size_t cap)
{
    char open[64], close[64];
    snprintf(open, sizeof open, "<%s>", tag);
    snprintf(close, sizeof close, "</%s>", tag);
    const char *p = strstr(xml, open);
    if (!p) { val[0] = 0; return 0; }
    p += strlen(open);
    const char *e = strstr(p, close);
    if (!e) { val[0] = 0; return 0; }
    size_t n = (size_t)(e - p);
    if (n >= cap) n = cap - 1;
    memcpy(val, p, n); val[n] = 0;
    return 1;
}

/* ---- Minimal NDR 2.0 client for SchRpcRegisterTask (Proc 1) ---- */
typedef struct { uint8_t data[4096]; size_t len; uint32_t next_ref; } NdrW;
static void nw_init(NdrW *w) { memset(w, 0, sizeof *w); w->next_ref = 0x00020000u; }
static uint32_t nw_ref(NdrW *w) { uint32_t r = w->next_ref; w->next_ref += 4; return r; }
static void nw_align(NdrW *w, size_t a) { while (w->len & (a - 1)) w->data[w->len++] = 0; }
static void nw_u32(NdrW *w, uint32_t v) { nw_align(w, 4); memcpy(w->data + w->len, &v, 4); w->len += 4; }
static void nw_wstr(NdrW *w, const WCHAR *s) {
    uint32_t n = (uint32_t)wcslen(s) + 1;
    nw_u32(w, n); nw_u32(w, 0); nw_u32(w, n);
    memcpy(w->data + w->len, s, (size_t)n * 2);
    w->len += (size_t)n * 2;
}
static void nw_uwstr(NdrW *w, const WCHAR *s) { if (!s) { nw_u32(w, 0); return; } nw_u32(w, nw_ref(w)); nw_wstr(w, s); }

typedef struct { const uint8_t *data; size_t len, pos; int ok; } NdrR;
static void nr_init(NdrR *r, const void *p, size_t n) { r->data = (const uint8_t *)p; r->len = n; r->pos = 0; r->ok = 1; }
static uint32_t nr_u32(NdrR *r) {
    size_t p = (r->pos + 3u) & ~3u;
    if (!r->ok || p + 4 > r->len) { r->ok = 0; return 0; }
    uint32_t v = 0; memcpy(&v, r->data + p, 4); r->pos = p + 4; return v;
}
static void nr_skip_uwstr(NdrR *r) {
    uint32_t ref = nr_u32(r);
    if (!r->ok || !ref) return;
    uint32_t mx = nr_u32(r), off = nr_u32(r), act = nr_u32(r);
    if (!r->ok || act > mx || off > mx - act || (size_t)act * 2 > r->len - r->pos) { r->ok = 0; return; }
    r->pos += (size_t)act * 2;
}

static const RPC_CLIENT_INTERFACE kSchRpcIf = {
    sizeof(RPC_CLIENT_INTERFACE),
    { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, 0, NULL, 0
};

typedef RPC_STATUS (WINAPI *fn_ComposeW)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR **);
typedef RPC_STATUS (WINAPI *fn_FromStrW)(WCHAR *, RPC_BINDING_HANDLE *);
typedef RPC_STATUS (WINAPI *fn_BindFree)(RPC_BINDING_HANDLE *);
typedef RPC_STATUS (WINAPI *fn_StrFreeW)(WCHAR **);
typedef RPC_STATUS (WINAPI *fn_GetBuf)(RPC_MESSAGE *);
typedef RPC_STATUS (WINAPI *fn_SendRecv)(RPC_MESSAGE *);
typedef RPC_STATUS (WINAPI *fn_FreeBuf)(RPC_MESSAGE *);

static HRESULT rpc_register(RPC_BINDING_HANDLE h, fn_GetBuf pGet, fn_SendRecv pSend, fn_FreeBuf pFree,
                            const WCHAR *path, const WCHAR *xml, DWORD logon,
                            int has_cred, const WCHAR *cred_user, const WCHAR *cred_pw)
{
    NdrW req; nw_init(&req);
    nw_uwstr(&req, path);
    nw_wstr(&req, xml);
    nw_u32(&req, 6 /* TASK_CREATE_OR_UPDATE */);
    nw_uwstr(&req, NULL); /* sddl */
    nw_u32(&req, logon);
    if (has_cred) {
        nw_u32(&req, 1); /* n_creds */
        nw_u32(&req, nw_ref(&req)); /* creds ptr */
        nw_u32(&req, 1); /* conformant max */
        nw_u32(&req, cred_user ? nw_ref(&req) : 0);
        nw_u32(&req, cred_pw ? nw_ref(&req) : 0);
        nw_u32(&req, 0); /* flags */
        if (cred_user) nw_wstr(&req, cred_user);
        if (cred_pw) nw_wstr(&req, cred_pw);
    } else {
        nw_u32(&req, 0);
        nw_u32(&req, 0);
    }
    RPC_MESSAGE msg; memset(&msg, 0, sizeof msg);
    msg.Handle = h;
    msg.DataRepresentation = 0x10;
    msg.ProcNum = 1; /* SchRpcRegisterTask */
    msg.RpcInterfaceInformation = (void *)&kSchRpcIf;
    msg.BufferLength = (unsigned int)req.len;
    RPC_STATUS st = pGet(&msg);
    if (st != RPC_S_OK) return HRESULT_FROM_WIN32(st);
    memcpy(msg.Buffer, req.data, req.len);
    st = pSend(&msg);
    if (st != RPC_S_OK) return HRESULT_FROM_WIN32(st);
    NdrR rr; nr_init(&rr, msg.Buffer, msg.BufferLength);
    nr_skip_uwstr(&rr); /* actual_path */
    (void)nr_u32(&rr);  /* xml_error_info */
    HRESULT hr = (HRESULT)nr_u32(&rr);
    pFree(&msg);
    return rr.ok ? hr : E_UNEXPECTED;
}

static void test_rpc_q157(const WCHAR *me)
{
    HMODULE m = LoadLibraryW(L"rpcrt4.dll");
    CHECK(m != NULL, "LoadLibrary rpcrt4");
    if (!m) return;
    fn_ComposeW pComp = (fn_ComposeW)(void *)GetProcAddress(m, "RpcStringBindingComposeW");
    fn_FromStrW pFrom = (fn_FromStrW)(void *)GetProcAddress(m, "RpcBindingFromStringBindingW");
    fn_BindFree pBFree = (fn_BindFree)(void *)GetProcAddress(m, "RpcBindingFree");
    fn_StrFreeW pSFree = (fn_StrFreeW)(void *)GetProcAddress(m, "RpcStringFreeW");
    fn_GetBuf pGet = (fn_GetBuf)(void *)GetProcAddress(m, "I_RpcGetBuffer");
    fn_SendRecv pSend = (fn_SendRecv)(void *)GetProcAddress(m, "I_RpcSendReceive");
    fn_FreeBuf pFree = (fn_FreeBuf)(void *)GetProcAddress(m, "I_RpcFreeBuffer");
    CHECK(pComp && pFrom && pBFree && pSFree && pGet && pSend && pFree, "rpcrt4 exports");
    if (!pComp || !pFrom || !pBFree || !pSFree || !pGet || !pSend || !pFree) return;

    WCHAR *sb = NULL;
    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = pComp(NULL, (WCHAR *)L"ncalrpc", NULL, (WCHAR *)L"schedsvc", NULL, &sb);
    CHECK(st == RPC_S_OK && sb != NULL, "RpcStringBindingComposeW=%ld", st);
    st = pFrom(sb, &h);
    pSFree(&sb);
    CHECK(st == RPC_S_OK && h != NULL, "RpcBindingFromStringBindingW=%ld", st);
    if (!h) return;

    static const WCHAR kXmlItop[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"><LogonType>InteractiveTokenOrPassword</LogonType></Principal></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";
    static const WCHAR kXmlPw[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"><LogonType>Password</LogonType></Principal></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";
    static const WCHAR kXmlIt[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType></Principal></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";

    const HRESULT kLogonFail = (HRESULT)0x8007052Eu;
    /* Q157 raw Win11 26100 rows: Password / InteractiveTokenOrPassword without valid password -> 0x8007052E */
    HRESULT hr;
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11Rpc1", kXmlItop, 0 /* NONE */, 0, NULL, NULL);
    CHECK(hr == kLogonFail, "Q157 Itop/NONE/no_user hr=0x%08lx want 0x8007052E", (unsigned long)hr);
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11Rpc2", kXmlItop, 1 /* PASSWORD */, 1, me, L"");
    CHECK(hr == kLogonFail, "Q157 Itop/PASSWORD/empty_pw hr=0x%08lx want 0x8007052E", (unsigned long)hr);
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11Rpc3", kXmlItop, 6 /* ITOP */, 1, me, NULL);
    CHECK(hr == kLogonFail, "Q157 Itop/ITOP/null_pw hr=0x%08lx want 0x8007052E", (unsigned long)hr);
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11Rpc4", kXmlIt, 1 /* PASSWORD */, 0, NULL, NULL);
    CHECK(hr == kLogonFail, "Q157 It/PASSWORD/no_user hr=0x%08lx want 0x8007052E", (unsigned long)hr);
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11Rpc5", kXmlPw, 1 /* PASSWORD */, 1, L"NoSuchUser1440", L"wrongpw");
    CHECK(hr == kLogonFail, "Q157 Pw/PASSWORD/bad_user hr=0x%08lx want 0x8007052E", (unsigned long)hr);

    /* Ensure none of the rejected tasks were stored */
    char xml[4096];
    CHECK(!query_xml(L"\\Sv11Rpc1", xml, sizeof xml), "rejected Sv11Rpc1 must not exist");
    CHECK(!query_xml(L"\\Sv11Rpc5", xml, sizeof xml), "rejected Sv11Rpc5 must not exist");

    /* Q157 raw Win11 26100: explicit INTERACTIVE_TOKEN (3) overrides XML InteractiveTokenOrPassword -> S_OK & stored InteractiveToken */
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11RpcOk", kXmlItop, 3 /* INTERACTIVE_TOKEN */, 0, NULL, NULL);
    CHECK(hr == S_OK, "Q157 Itop/INTERACTIVE_TOKEN hr=0x%08lx", (unsigned long)hr);
    char lt[64];
    CHECK(query_xml(L"\\Sv11RpcOk", xml, sizeof xml) && extract_tag(xml, "LogonType", lt, sizeof lt) && !strcmp(lt, "InteractiveToken"),
          "Q157 stored LogonType='%s' want InteractiveToken", lt);

    /* Q157 RPC no_LogonType + NONE -> stored InteractiveToken */
    static const WCHAR kXmlNoLt[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"/></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";
    hr = rpc_register(h, pGet, pSend, pFree, L"\\Sv11RpcNoLt", kXmlNoLt, 0 /* NONE */, 0, NULL, NULL);
    CHECK(hr == S_OK, "Q157 RPC no_LogonType/NONE hr=0x%08lx", (unsigned long)hr);
    CHECK(query_xml(L"\\Sv11RpcNoLt", xml, sizeof xml) && extract_tag(xml, "LogonType", lt, sizeof lt) && !strcmp(lt, "InteractiveToken"),
          "Q157 RPC no_LogonType stored LogonType='%s' want InteractiveToken", lt);

    pBFree(&h);
}

static void test_com_q157(const WCHAR *me)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    ITaskService *svc = NULL;
    ITaskFolder *root = NULL;
    VARIANT vnull; VariantInit(&vnull);
    CHECK(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc) == S_OK && svc, "CoCreateInstance TaskScheduler");
    if (!svc) { CoUninitialize(); return; }
    CHECK(ITaskService_Connect(svc, vnull, vnull, vnull, vnull) == S_OK, "ITaskService::Connect");
    BSTR bslash = SysAllocString(L"\\");
    CHECK(ITaskService_GetFolder(svc, bslash, &root) == S_OK && root, "GetFolder \\");
    SysFreeString(bslash);
    if (!root) { ITaskService_Release(svc); CoUninitialize(); return; }

    static const WCHAR kXmlItop[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"><LogonType>InteractiveTokenOrPassword</LogonType></Principal></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";
    static const WCHAR kXmlNoLt[] =
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Principals><Principal id=\"Author\"/></Principals>"
        L"<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";

    const HRESULT kLogonFail = (HRESULT)0x8007052Eu;
    VARIANT vme, vempty, vbadu, vbadpw;
    VariantInit(&vme); vme.vt = VT_BSTR; vme.bstrVal = SysAllocString(me);
    VariantInit(&vempty); vempty.vt = VT_BSTR; vempty.bstrVal = SysAllocString(L"");
    VariantInit(&vbadu); vbadu.vt = VT_BSTR; vbadu.bstrVal = SysAllocString(L"NoSuchComUser1440");
    VariantInit(&vbadpw); vbadpw.vt = VT_BSTR; vbadpw.bstrVal = SysAllocString(L"wrongpw");

    BSTR xitop = SysAllocString(kXmlItop), xnolt = SysAllocString(kXmlNoLt);
    IRegisteredTask *rt = NULL;
    BSTR tn = SysAllocString(L"Sv11ComFail1");
    CHECK(ITaskFolder_RegisterTask(root, tn, xitop, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_NONE, vnull, &rt) == kLogonFail && !rt,
          "COM Itop/NONE/null must fail 0x8007052E");
    CHECK(ITaskFolder_RegisterTask(root, tn, xitop, TASK_CREATE_OR_UPDATE, vme, vempty, TASK_LOGON_PASSWORD, vnull, &rt) == kLogonFail && !rt,
          "COM Itop/PASSWORD/empty_pw must fail 0x8007052E");
    CHECK(ITaskFolder_RegisterTask(root, tn, xitop, TASK_CREATE_OR_UPDATE, vme, vnull, TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD, vnull, &rt) == kLogonFail && !rt,
          "COM Itop/ITOP/null_pw must fail 0x8007052E");
    CHECK(ITaskFolder_RegisterTask(root, tn, xnolt, TASK_CREATE_OR_UPDATE, vbadu, vbadpw, TASK_LOGON_PASSWORD, vnull, &rt) == kLogonFail && !rt,
          "COM noLt/PASSWORD/bad_user must fail 0x8007052E");
    SysFreeString(tn);

    /* COM RegisterTaskDefinition also checks credentials */
    ITaskDefinition *def = NULL;
    if (ITaskService_NewTask(svc, 0, &def) == S_OK && def) {
        ITaskDefinition_put_XmlText(def, xitop);
        tn = SysAllocString(L"Sv11ComDefFail");
        CHECK(ITaskFolder_RegisterTaskDefinition(root, tn, def, TASK_CREATE_OR_UPDATE, vme, vempty, TASK_LOGON_PASSWORD, vnull, &rt) == kLogonFail && !rt,
              "COM RegisterTaskDefinition PASSWORD/empty_pw must fail 0x8007052E");
        SysFreeString(tn);
        ITaskDefinition_Release(def);
    }

    /* COM explicit INTERACTIVE_TOKEN (3) overrides XML InteractiveTokenOrPassword -> S_OK & get_LogonType == 3 */
    tn = SysAllocString(L"Sv11ComOkIt");
    CHECK(ITaskFolder_RegisterTask(root, tn, xitop, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt) == S_OK && rt,
          "COM Itop/INTERACTIVE_TOKEN must succeed");
    if (rt) {
        ITaskDefinition *d = NULL; IPrincipal *pr = NULL; TASK_LOGON_TYPE lt = TASK_LOGON_NONE;
        CHECK(IRegisteredTask_get_Definition(rt, &d) == S_OK && d && ITaskDefinition_get_Principal(d, &pr) == S_OK && pr &&
              IPrincipal_get_LogonType(pr, &lt) == S_OK && lt == TASK_LOGON_INTERACTIVE_TOKEN,
              "COM Itop/INTERACTIVE_TOKEN stored LogonType=%d want 3", (int)lt);
        if (pr) IPrincipal_Release(pr);
        if (d) ITaskDefinition_Release(d);
        IRegisteredTask_Release(rt); rt = NULL;
    }
    SysFreeString(tn);

    /* COM no_LogonType + TASK_LOGON_NONE -> S_OK & stored get_LogonType == 3 (p9_sweep181 rows 243-244) */
    tn = SysAllocString(L"Sv11ComNoLt");
    CHECK(ITaskFolder_RegisterTask(root, tn, xnolt, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_NONE, vnull, &rt) == S_OK && rt,
          "COM no_LogonType/NONE must succeed");
    if (rt) {
        ITaskDefinition *d = NULL; IPrincipal *pr = NULL; TASK_LOGON_TYPE lt = TASK_LOGON_NONE;
        CHECK(IRegisteredTask_get_Definition(rt, &d) == S_OK && d && ITaskDefinition_get_Principal(d, &pr) == S_OK && pr &&
              IPrincipal_get_LogonType(pr, &lt) == S_OK && lt == TASK_LOGON_INTERACTIVE_TOKEN,
              "COM no_LogonType/NONE stored LogonType=%d want 3", (int)lt);
        if (pr) IPrincipal_Release(pr);
        if (d) ITaskDefinition_Release(d);
        IRegisteredTask_Release(rt); rt = NULL;
    }
    SysFreeString(tn);

    SysFreeString(xitop); SysFreeString(xnolt);
    VariantClear(&vme); VariantClear(&vempty); VariantClear(&vbadu); VariantClear(&vbadpw);
    ITaskFolder_Release(root);
    ITaskService_Release(svc);
    CoUninitialize();
}

int main(void)
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    if (argc >= 3 && !wcscmp(argv[1], L"child")) return worker_child(argv[2]);
    if (argc >= 4 && !wcscmp(argv[1], L"probe")) return worker_probe(argv[2], _wtoi(argv[3]));
    if (argc < 2) { fprintf(stderr, "usage: test_p2_sv11_sch_1440 <dir>\n"); return 2; }
    wcsncpy(g_dir, argv[1], MAX_PATH - 1); g_dir[MAX_PATH - 1] = 0;

    WCHAR me[256]; DWORD me_n = 256;
    CHECK(GetUserNameW(me, &me_n), "GetUserNameW");

    char out[8192], xml[8192], lt[64], rl[64], uid[128], gid[128], res[1024];
    WCHAR cmd[2048], m[MAX_PATH];

    /* 1. schtasks /create without /ru -> LogonType=InteractiveToken, RunLevel=none, UserId=1, GroupId=0 + job visibility */
    swprintf(m, MAX_PATH, L"%ls\\noru.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11NoRu /SC ONCE /ST 23:59 /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 1\"", g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11NoRu: %s", out);
    CHECK(query_xml(L"Sv11NoRu", xml, sizeof xml), "query Sv11NoRu");
    CHECK(extract_tag(xml, "LogonType", lt, sizeof lt) && !strcmp(lt, "InteractiveToken"), "NoRu LogonType='%s'", lt);
    CHECK(!extract_tag(xml, "RunLevel", rl, sizeof rl), "NoRu RunLevel='%s' want none", rl);
    CHECK(extract_tag(xml, "UserId", uid, sizeof uid) && uid[0] != 0, "NoRu UserId missing! xml=%s", xml);
    CHECK(!extract_tag(xml, "GroupId", gid, sizeof gid), "NoRu GroupId='%s' want none", gid);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11NoRu", out, sizeof out) == 0, "run Sv11NoRu: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11NoRu");
    CHECK(strstr(res, "sess=1 ") && strstr(res, "prio=4000 ") && strstr(res, "in=1 ") &&
          strstr(res, "ext=1/0 ") && strstr(res, "bas=1/0 ") && strstr(res, "ui=1/0 ") &&
          strstr(res, "pid=1/1/") && strstr(res, "away=0/5 ") && strstr(res, "nest=1/800 ") &&
          strstr(res, "child=[in=1 qok=1 lim=0 aok=1 act=2]"),
          "NoRu probe: %s", res);

    /* 2. schtasks /create /ru "BUILTIN\Users" -> LogonType=none, RunLevel=none, UserId=0, GroupId=1 + user session & job limits=0 */
    swprintf(m, MAX_PATH, L"%ls\\grp.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11Grp /SC ONCE /ST 23:59 /RU \"BUILTIN\\Users\" /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 1\"", g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11Grp: %s", out);
    CHECK(query_xml(L"Sv11Grp", xml, sizeof xml), "query Sv11Grp");
    CHECK(!extract_tag(xml, "LogonType", lt, sizeof lt), "Grp LogonType='%s' want none", lt);
    CHECK(!extract_tag(xml, "RunLevel", rl, sizeof rl), "Grp RunLevel='%s' want none", rl);
    CHECK(!extract_tag(xml, "UserId", uid, sizeof uid), "Grp UserId='%s' want none", uid);
    CHECK(extract_tag(xml, "GroupId", gid, sizeof gid) && !strcmp(gid, "S-1-5-32-545"), "Grp GroupId='%s' want S-1-5-32-545", gid);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11Grp", out, sizeof out) == 0, "run Sv11Grp: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11Grp");
    CHECK(strstr(res, "sess=1 ") && strstr(res, "in=1 ") && strstr(res, "ext=1/0 ") && strstr(res, "away=0/5 "),
          "Grp probe: %s", res);

    /* 3. schtasks /create /ru SYSTEM & /ru "NT AUTHORITY\NETWORK SERVICE" & /ru "NT AUTHORITY\LOCAL SERVICE" */
    swprintf(m, MAX_PATH, L"%ls\\sys.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11Sys /SC ONCE /ST 23:59 /RU SYSTEM /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 1\"", g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11Sys: %s", out);
    CHECK(query_xml(L"Sv11Sys", xml, sizeof xml), "query Sv11Sys");
    CHECK(!extract_tag(xml, "LogonType", lt, sizeof lt), "Sys LogonType='%s' want none", lt);
    CHECK(!extract_tag(xml, "RunLevel", rl, sizeof rl), "Sys RunLevel='%s' want none", rl);
    CHECK(extract_tag(xml, "UserId", uid, sizeof uid) && !strcmp(uid, "S-1-5-18"), "Sys UserId='%s' want S-1-5-18", uid);
    CHECK(!extract_tag(xml, "GroupId", gid, sizeof gid), "Sys GroupId='%s' want none", gid);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11Sys", out, sizeof out) == 0, "run Sv11Sys: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11Sys");
    CHECK(strstr(res, "sess=0 ") && strstr(res, "sid=S-1-5-18 ") && strstr(res, "elev=1 ") && strstr(res, "il=4000 ") &&
          strstr(res, "prio=4000 ") && strstr(res, "in=1 ") && strstr(res, "ext=1/1000 ") && strstr(res, "bas=1/1000 ") &&
          strstr(res, "acc=1/1 ") && strstr(res, "pid=1/1/1 ") && strstr(res, "away=1/0 ") && strstr(res, "nest=1/800 ") &&
          strstr(res, "child=[in=0 "),
          "Sys probe: %s", res);

    swprintf(m, MAX_PATH, L"%ls\\nsvc.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11NetSvc /SC ONCE /ST 23:59 /RU \"NT AUTHORITY\\NETWORK SERVICE\" /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 0\"", g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11NetSvc: %s", out);
    CHECK(query_xml(L"Sv11NetSvc", xml, sizeof xml), "query Sv11NetSvc");
    CHECK(!extract_tag(xml, "LogonType", lt, sizeof lt), "NetSvc LogonType='%s' want none", lt);
    CHECK(extract_tag(xml, "UserId", uid, sizeof uid) && !strcmp(uid, "S-1-5-20"), "NetSvc UserId='%s' want S-1-5-20", uid);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11NetSvc", out, sizeof out) == 0, "run Sv11NetSvc: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11NetSvc");
    CHECK(strstr(res, "sess=0 ") && strstr(res, "sid=S-1-5-20 ") && strstr(res, "elev=0 ") && strstr(res, "il=4000 ") &&
          strstr(res, "ext=1/1000 "),
          "NetSvc probe: %s", res);

    swprintf(m, MAX_PATH, L"%ls\\lsvc.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11LocSvc /SC ONCE /ST 23:59 /RU \"NT AUTHORITY\\LOCAL SERVICE\" /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 0\"", g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11LocSvc: %s", out);
    CHECK(query_xml(L"Sv11LocSvc", xml, sizeof xml), "query Sv11LocSvc");
    CHECK(!extract_tag(xml, "LogonType", lt, sizeof lt), "LocSvc LogonType='%s' want none", lt);
    CHECK(extract_tag(xml, "UserId", uid, sizeof uid) && !strcmp(uid, "S-1-5-19"), "LocSvc UserId='%s' want S-1-5-19", uid);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11LocSvc", out, sizeof out) == 0, "run Sv11LocSvc: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11LocSvc");
    CHECK(strstr(res, "sess=0 ") && strstr(res, "sid=S-1-5-19 ") && strstr(res, "elev=0 ") && strstr(res, "il=4000 ") &&
          strstr(res, "ext=1/1000 "),
          "LocSvc probe: %s", res);

    /* 4. schtasks /create /ru <me> /rp x /it -> LogonType=InteractiveTokenOrPassword, RunLevel=none, UserId=1, runs in sess=1 */
    swprintf(m, MAX_PATH, L"%ls\\it.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11It /SC ONCE /ST 23:59 /RU \"%ls\" /RP x /IT /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 0\"", me, g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11It: %s", out);
    CHECK(query_xml(L"Sv11It", xml, sizeof xml), "query Sv11It");
    CHECK(extract_tag(xml, "LogonType", lt, sizeof lt) && !strcmp(lt, "InteractiveTokenOrPassword"),
          "It LogonType='%s' want InteractiveTokenOrPassword", lt);
    CHECK(!extract_tag(xml, "RunLevel", rl, sizeof rl), "It RunLevel='%s' want none", rl);
    CHECK(extract_tag(xml, "UserId", uid, sizeof uid) && uid[0] != 0, "It UserId missing");
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11It", out, sizeof out) == 0, "run Sv11It: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11It");
    CHECK(strstr(res, "sess=1 ") && strstr(res, "ext=1/0 "), "It probe: %s", res);

    /* 4b. UPN <me>@localhost with /rp x /it -> InteractiveTokenOrPassword, runs in user session */
    swprintf(m, MAX_PATH, L"%ls\\it_upn.txt", g_dir);
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11ItUpn /SC ONCE /ST 23:59 /RU \"%ls@localhost\" /RP x /IT /TR \"\\\"%ls\\\" probe \\\"%ls\\\" 0\"", me, g_self, m);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11ItUpn: %s", out);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11ItUpn", out, sizeof out) == 0, "run Sv11ItUpn: %s", out);
    CHECK(wait_file(m, 10000, res, sizeof res), "wait Sv11ItUpn");
    CHECK(strstr(res, "sess=1 ") && strstr(res, "ext=1/0 "), "ItUpn probe: %s", res);

    /* 4c. Non-NT-AUTHORITY domain with service name must NOT be treated as a service account */
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11FakeSvc /SC ONCE /ST 23:59 /RU \"OTHER\\LOCAL SERVICE\" /RP wrongpw /TR cmd.exe /HRESULT");
    CHECK(run_cmd(cmd, out, sizeof out) == 0x8007052Eu, "OTHER\\LOCAL SERVICE must not bypass cred check: %s", out);

    /* 5. /run of InteractiveTokenOrPassword for a non-logged-on user -> exit 1 */
    WCHAR xfile[MAX_PATH];
    swprintf(xfile, MAX_PATH, L"%ls\\other_itop.xml", g_dir);
    {
        FILE *f = _wfopen(xfile, L"wb");
        fprintf(f, "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                   "<Principals><Principal id=\"Author\"><UserId>NotLoggedOn1440</UserId><LogonType>InteractiveTokenOrPassword</LogonType></Principal></Principals>"
                   "<Settings/><Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions></Task>");
        fclose(f);
    }
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11OtherItop /XML \"%ls\"", xfile);
    CHECK(run_cmd(cmd, out, sizeof out) == 0, "create Sv11OtherItop: %s", out);
    CHECK(run_cmd(L"schtasks.exe /Run /TN Sv11OtherItop", out, sizeof out) == 1, "run Sv11OtherItop must fail (user not logged on): %s", out);

    /* 6. XML normalization via schtasks /create /xml (Q150b) */
    const struct { const WCHAR *tn; const char *pr; const char *want_lt; } xcases[] = {
        { L"Sv11XmlNoP", NULL, "InteractiveToken" },
        { L"Sv11XmlEmptyP", "", "InteractiveToken" },
        { L"Sv11XmlUserNoLt", "<UserId>S-1-5-21-0-0-0-1000</UserId>", "InteractiveToken" },
        { L"Sv11XmlGrp", "<GroupId>S-1-5-32-545</GroupId>", "" },
        { L"Sv11XmlSys", "<UserId>S-1-5-18</UserId>", "" },
    };
    for (size_t i = 0; i < sizeof xcases / sizeof xcases[0]; i++) {
        swprintf(xfile, MAX_PATH, L"%ls\\x%u.xml", g_dir, (unsigned)i);
        FILE *f = _wfopen(xfile, L"wb");
        fprintf(f, "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers/>");
        if (xcases[i].pr) fprintf(f, "<Principals><Principal id=\"Author\">%s</Principal></Principals>", xcases[i].pr);
        fprintf(f, "<Settings/><Actions%s><Exec><Command>cmd.exe</Command></Exec></Actions></Task>", xcases[i].pr ? " Context=\"Author\"" : "");
        fclose(f);
        swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN %ls /XML \"%ls\"", xcases[i].tn, xfile);
        CHECK(run_cmd(cmd, out, sizeof out) == 0, "create %ls: %s", xcases[i].tn, out);
        CHECK(query_xml(xcases[i].tn, xml, sizeof xml), "query %ls", xcases[i].tn);
        int has_lt = extract_tag(xml, "LogonType", lt, sizeof lt);
        if (xcases[i].want_lt[0])
            CHECK(has_lt && !strcmp(lt, xcases[i].want_lt), "%ls LogonType='%s' want '%s'", xcases[i].tn, lt, xcases[i].want_lt);
        else
            CHECK(!has_lt, "%ls LogonType='%s' want none", xcases[i].tn, lt);
    }

    /* 7. Wrong / empty password rejection (Q150b + Q157): exit 1, /HRESULT = 0x8007052E, no task stored */
    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11BadPw1 /SC ONCE /ST 23:59 /RU NoSuchUser1440 /RP wrongpw /TR cmd.exe");
    CHECK(run_cmd(cmd, out, sizeof out) == 1, "bad user/pw exit != 1: %s", out);
    CHECK(!query_xml(L"Sv11BadPw1", xml, sizeof xml), "Sv11BadPw1 must not exist");

    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11BadPw2 /SC ONCE /ST 23:59 /RU NoSuchUser1440 /RP wrongpw /TR cmd.exe /HRESULT");
    CHECK(run_cmd(cmd, out, sizeof out) == 0x8007052Eu, "bad user/pw /HRESULT != 0x8007052E: %s", out);

    swprintf(cmd, 2048, L"schtasks.exe /Create /F /TN Sv11EmptyPw /SC ONCE /ST 23:59 /RU \"%ls\" /RP \"\" /TR cmd.exe /HRESULT", me);
    CHECK(run_cmd(cmd, out, sizeof out) == 0x8007052Eu, "empty pw /HRESULT != 0x8007052E: %s", out);
    CHECK(!query_xml(L"Sv11EmptyPw", xml, sizeof xml), "Sv11EmptyPw must not exist");

    /* 8. Direct SchRpcRegisterTask + COM ITaskFolder Q157 credential & LogonType checks */
    test_rpc_q157(me);
    test_com_q157(me);

    printf(g_fail ? "TEST_P2_SV11_SCH_1440 FAIL (%d)\n" : "TEST_P2_SV11_SCH_1440 OK\n", g_fail);
    return g_fail != 0;
}
