/*
 * Bug Hunt 40 P1 Security / HTTP.SYS / DirectShow Renderer regression test (dual-arch x64 & i386):
 *   1. H40-W11-03 (src/ntdll_sec_syscalls.cpp): SeAuditPrivilege (LUID 21) & AUDIT_ALLOW_NO_PRIVILEGE
 *      enforcement + UNICODE_STRING buffer probing across NtAccessCheckByTypeResultListAndAuditAlarm,
 *      NtAccessCheckByTypeResultListAndAuditAlarmByHandle, NtOpenObjectAuditAlarm,
 *      NtPrivilegeObjectAuditAlarm, NtPrivilegedServiceAuditAlarm, and NtDeleteObjectAuditAlarm
 *      (both unprivileged and SYSTEM child with SeAuditPrivilege).
 *   2. H40-NFR-06 (src/httpapi.cpp): FILE_READ_DATA handle access enforcement in HTTP.SYS
 *      ChunkFromFileHandle for HttpAddFragmentToCache and HttpSendHttpResponse (rejecting write-only,
 *      FILE_READ_ATTRIBUTES-only, 0-access, and narrowed DuplicateHandle handles with
 *      ERROR_ACCESS_DENIED while allowing FILE_READ_DATA handles), plus sibling no-partial-clobber
 *      checks in HttpEvaluateRequest / HttpQueryRequestProperty.
 *   3. H40-COM-08 + siblings (src/dshow_render.cpp): BasicVideoImpl (GetVideoPaletteEntries,
 *      GetPreferredAspectRatio, get_AvgTimePerFrame, get_BitRate, get_BitErrorRate, get_VideoWidth,
 *      get_VideoHeight, get_SourceLeft, get_DestinationLeft, GetVideoSize), VideoWindowImpl,
 *      WindowlessControl, and BasicAudioImpl reject PAGE_NOACCESS, PAGE_READONLY, RW->RO
 *      page-straddling, and mixed (RW, RO) out-pointers with E_POINTER and ZERO partial clobbers.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <d3d9.h>
#include <vmr9.h>
#include <http.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US_;

#define ST_OK                  ((LONG)0x00000000L)
#define ST_AV                  ((LONG)0xC0000005L)
#define ST_GUARD               ((LONG)0x80000001L)
#define ST_OBJ_TYPE_MISMATCH   ((LONG)0xC0000024L)
#define ST_NO_IMPERSONATION    ((LONG)0xC000005CL)
#define ST_PRIV_NOT_HELD       ((LONG)0xC0000061L)

static void arm_guard(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
}

/* ================================================================== 1. H40-W11-03 (ntdll_sec_syscalls) */
static void test_audit_syscalls_core(BOOL as_system)
{
    typedef LONG (WINAPI *acrla_t)(const US_ *, HANDLE, const US_ *, const US_ *, void *, void *, ACCESS_MASK, ULONG, ULONG, OBJECT_TYPE_LIST *, ULONG, const GENERIC_MAPPING *, BOOLEAN, ACCESS_MASK *, LONG *, BOOLEAN *);
    typedef LONG (WINAPI *acrlah_t)(const US_ *, HANDLE, HANDLE, const US_ *, const US_ *, void *, void *, ACCESS_MASK, ULONG, ULONG, OBJECT_TYPE_LIST *, ULONG, const GENERIC_MAPPING *, BOOLEAN, ACCESS_MASK *, LONG *, BOOLEAN *);
    typedef LONG (WINAPI *delaud_t)(const US_ *, HANDLE, BOOLEAN);
    typedef LONG (WINAPI *opnaud_t)(const US_ *, void *, const US_ *, const US_ *, void *, HANDLE, ACCESS_MASK, ACCESS_MASK, const void *, BOOLEAN, BOOLEAN, BOOLEAN *);
    typedef LONG (WINAPI *pobj_t)(const US_ *, HANDLE, HANDLE, ACCESS_MASK, const void *, BOOLEAN);
    typedef LONG (WINAPI *psvc_t)(const US_ *, const US_ *, HANDLE, const void *, BOOLEAN);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    acrla_t  f_acrla  = (acrla_t)(void *)GetProcAddress(nt, "NtAccessCheckByTypeResultListAndAuditAlarm");
    acrlah_t f_acrlah = (acrlah_t)(void *)GetProcAddress(nt, "NtAccessCheckByTypeResultListAndAuditAlarmByHandle");
    delaud_t f_delaud = (delaud_t)(void *)GetProcAddress(nt, "NtDeleteObjectAuditAlarm");
    opnaud_t f_opnaud = (opnaud_t)(void *)GetProcAddress(nt, "NtOpenObjectAuditAlarm");
    pobj_t   f_pobj   = (pobj_t)(void *)GetProcAddress(nt, "NtPrivilegeObjectAuditAlarm");
    psvc_t   f_psvc   = (psvc_t)(void *)GetProcAddress(nt, "NtPrivilegedServiceAuditAlarm");
    CHECK(f_acrla && f_acrlah && f_delaud && f_opnaud && f_pobj && f_psvc, "resolve 6 Nt*AuditAlarm");
    if (!f_acrla || !f_acrlah || !f_delaud || !f_opnaud || !f_pobj || !f_psvc) return;

    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *gd_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(na_page && gd_page, "alloc probe pages");

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "world sid");
    BYTE acl_buf[128] = {0};
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof acl_buf, ACL_REVISION) && AddAccessAllowedAce(dacl, ACL_REVISION, 0x3, world_sid), "dacl");
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
          SetSecurityDescriptorOwner(&sd, world_sid, FALSE) &&
          SetSecurityDescriptorGroup(&sd, world_sid, FALSE) &&
          SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE), "sd");

    HANDLE ptok = NULL, itok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &itok), "DuplicateTokenEx");

    GUID g0 = { 0x11111111, 0x2222, 0x3333, {1,2,3,4,5,6,7,8} };
    OBJECT_TYPE_LIST otl = { 0, 0, &g0 };
    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0x7 };
    WCHAR sub_w[] = L"H40Sub", typ_w[] = L"H40Type", obj_w[] = L"H40Obj";
    US_ subsys = { sizeof(sub_w) - 2, sizeof(sub_w), sub_w };
    US_ tname  = { sizeof(typ_w) - 2, sizeof(typ_w), typ_w };
    US_ oname  = { sizeof(obj_w) - 2, sizeof(obj_w), obj_w };
    US_ bad_us = { 8, 8, (PWSTR)na_page };
    US_ gd_us  = { 8, 8, (PWSTR)gd_page };
    PRIVILEGE_SET pset = {0};
    ACCESS_MASK granted = 0x5A5A5A5Au;
    LONG ast = 0x5A5A5A5AL;
    BOOLEAN on_close = TRUE;

    /* Bad UNICODE_STRING buffer probes beat privilege/impersonation checks */
    CHECK(f_acrla(&bad_us, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_AV, "acrla bad_us");
    arm_guard(gd_page);
    CHECK(f_acrla(&gd_us, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_GUARD, "acrla gd_us");
    CHECK(f_acrlah(&subsys, NULL, itok, &bad_us, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_AV, "acrlah bad_us");
    CHECK(f_opnaud(&subsys, NULL, &tname, &bad_us, &sd, ptok, 1, 1, &pset, FALSE, TRUE, &on_close) == ST_AV, "opnaud bad_us");
    CHECK(f_pobj(&bad_us, NULL, ptok, 1, &pset, TRUE) == ST_AV, "pobj bad_us");
    CHECK(f_psvc(&subsys, &bad_us, ptok, &pset, TRUE) == ST_AV, "psvc bad_us");
    CHECK(f_delaud(&bad_us, NULL, FALSE) == ST_AV, "delaud bad_us");

    /* Without impersonation: acrla -> STATUS_NO_IMPERSONATION_TOKEN */
    CHECK(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_NO_IMPERSONATION,
          "acrla no-imp");

    CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");

    if (!as_system) {
        /* Unprivileged: flags=0 fails STATUS_PRIVILEGE_NOT_HELD without touching outputs */
        granted = 0x5A5A5A5Au; ast = 0x5A5A5A5AL; on_close = TRUE;
        CHECK(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_PRIV_NOT_HELD &&
              granted == 0x5A5A5A5Au && ast == 0x5A5A5A5AL && on_close == TRUE,
              "acrla unpriv flags=0");
        /* flags=1 (AUDIT_ALLOW_NO_PRIVILEGE) succeeds */
        CHECK(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 1, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_OK &&
              granted == 0x1 && ast == ST_OK && on_close == FALSE,
              "acrla unpriv flags=1");

        granted = 0x5A5A5A5Au; ast = 0x5A5A5A5AL; on_close = TRUE;
        CHECK(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_PRIV_NOT_HELD &&
              granted == 0x5A5A5A5Au && ast == 0x5A5A5A5AL && on_close == TRUE,
              "acrlah unpriv flags=0");
        /* Primary token with flags=0 still fails STATUS_PRIVILEGE_NOT_HELD first (Win11 26100) */
        CHECK(f_acrlah(&subsys, NULL, ptok, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_PRIV_NOT_HELD,
              "acrlah unpriv primary flags=0");
        CHECK(f_acrlah(&subsys, NULL, ptok, &tname, &oname, &sd, NULL, 0x1, 0, 1, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_NO_IMPERSONATION,
              "acrlah unpriv primary flags=1");
        CHECK(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 1, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_OK &&
              granted == 0x1 && ast == ST_OK && on_close == FALSE,
              "acrlah unpriv flags=1");

        on_close = TRUE;
        CHECK(f_opnaud(&subsys, NULL, &tname, &oname, &sd, ptok, 1, 1, &pset, FALSE, TRUE, &on_close) == ST_PRIV_NOT_HELD && on_close == TRUE,
              "opnaud unpriv");
        CHECK(f_pobj(&subsys, NULL, ptok, 1, &pset, TRUE) == ST_PRIV_NOT_HELD, "pobj unpriv");
        CHECK(f_psvc(&subsys, &tname, ptok, &pset, TRUE) == ST_PRIV_NOT_HELD, "psvc unpriv");
        CHECK(f_delaud(&subsys, NULL, FALSE) == ST_OK && f_delaud(&subsys, NULL, TRUE) == ST_PRIV_NOT_HELD, "delaud unpriv");
    } else {
        /* SYSTEM process holds SeAuditPrivilege: flags=0 and all 6 audit alarm syscalls succeed */
        granted = 0; ast = -1; on_close = TRUE;
        CHECK(f_acrla(&subsys, NULL, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_OK &&
              granted == 0x1 && ast == ST_OK && on_close == FALSE,
              "acrla SYSTEM flags=0");
        granted = 0; ast = -1; on_close = TRUE;
        CHECK(f_acrlah(&subsys, NULL, itok, &tname, &oname, &sd, NULL, 0x1, 0, 0, &otl, 1, &gm, FALSE, &granted, &ast, &on_close) == ST_OK &&
              granted == 0x1 && ast == ST_OK && on_close == FALSE,
              "acrlah SYSTEM flags=0");
        on_close = TRUE;
        CHECK(f_opnaud(&subsys, NULL, &tname, &oname, &sd, ptok, 1, 1, &pset, FALSE, TRUE, &on_close) == ST_OK && on_close == FALSE,
              "opnaud SYSTEM");
        CHECK(f_opnaud(&subsys, NULL, &tname, &oname, &sd, (HANDLE)(LONG_PTR)-1, 1, 1, &pset, FALSE, TRUE, &on_close) == ST_OBJ_TYPE_MISMATCH,
              "opnaud SYSTEM bad tok");
        CHECK(f_pobj(&subsys, NULL, ptok, 1, &pset, TRUE) == ST_OK, "pobj SYSTEM");
        CHECK(f_pobj(&subsys, NULL, (HANDLE)(LONG_PTR)-2, 1, &pset, TRUE) == ST_OBJ_TYPE_MISMATCH, "pobj SYSTEM bad tok");
        CHECK(f_psvc(&subsys, &tname, ptok, &pset, TRUE) == ST_OK, "psvc SYSTEM");
        CHECK(f_psvc(&subsys, &tname, (HANDLE)(LONG_PTR)-2, &pset, TRUE) == ST_OBJ_TYPE_MISMATCH, "psvc SYSTEM bad tok");
        CHECK(f_delaud(&subsys, NULL, TRUE) == ST_OK, "delaud SYSTEM");
    }

    RevertToSelf();
    CloseHandle(itok);
    CloseHandle(ptok);
    FreeSid(world_sid);
    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(gd_page, 0, MEM_RELEASE);
}

static void test_audit_syscalls(void)
{
    test_audit_syscalls_core(FALSE);

    HANDLE stok = NULL;
    STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    char self[MAX_PATH], cmd[] = "test_h40_p1_sec_http_dsh_1440.exe as_system";
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    CHECK(LogonUserA("SYSTEM", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok &&
          CreateProcessAsUserA(stok, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "spawn SYSTEM child: err=%lu", (unsigned long)GetLastError());
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(pi.hProcess, &code) && code == 0,
              "SYSTEM child exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (stok) CloseHandle(stok);
}

/* ================================================================== 2. H40-NFR-06 (httpapi) */
typedef struct {
    unsigned short port;
    char recv_buf[512];
    int recv_len;
} HttpCliArg;

static DWORD WINAPI http_client_thread(void *p)
{
    HttpCliArg *a = (HttpCliArg *)p;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(a->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        const char req[] = "GET /h40file HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        send(s, req, (int)sizeof(req) - 1, 0);
        int tot = 0;
        while (tot < (int)sizeof(a->recv_buf) - 1) {
            int r = recv(s, a->recv_buf + tot, (int)sizeof(a->recv_buf) - 1 - tot, 0);
            if (r <= 0) break;
            tot += r;
        }
        a->recv_buf[tot] = '\0';
        a->recv_len = tot;
    }
    closesocket(s);
    return 0;
}

static void test_httpapi_file_rights(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "HttpInitialize");

    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    HANDLE hq = NULL;
    CHECK(HttpCreateServerSession(ver, &sid, 0) == NO_ERROR && sid != 0, "HttpCreateServerSession");
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR && gid != 0, "HttpCreateUrlGroup");
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &hq) == NO_ERROR && hq != NULL, "HttpCreateRequestQueue");

    HTTP_BINDING_INFO bi = { {1}, hq };
    CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR, "Bind queue");

    /* Create test file with known payload */
    WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"h40", 0, tmp_path) != 0, "temp file");
    const char payload[] = "H40-HTTP-FILE-DATA";
    HANDLE h_rw = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_rw != INVALID_HANDLE_VALUE, "open rw");
    DWORD wr = 0;
    CHECK(WriteFile(h_rw, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL) && wr == sizeof(payload) - 1, "write payload");

    HANDLE h_wo = CreateFileW(tmp_path, FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_attr = CreateFileW(tmp_path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_zero = CreateFileW(tmp_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_dup = NULL;
    CHECK(h_wo != INVALID_HANDLE_VALUE && h_attr != INVALID_HANDLE_VALUE && h_zero != INVALID_HANDLE_VALUE, "open restricted handles");
    CHECK(DuplicateHandle(GetCurrentProcess(), h_rw, GetCurrentProcess(), &h_dup, FILE_READ_ATTRIBUTES, FALSE, 0) && h_dup,
          "DuplicateHandle narrowed");

    /* 2a. HttpAddFragmentToCache (gather_data_chunks) */
    HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
    HTTP_DATA_CHUNK ch;
    memset(&ch, 0, sizeof ch);
    ch.DataChunkType = HttpDataChunkFromFileHandle;
    ch.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
    ch.FromFileHandle.ByteRange.Length.QuadPart = HTTP_BYTE_RANGE_TO_EOF;

    HANDLE bad_handles[4] = { h_wo, h_attr, h_zero, h_dup };
    for (int i = 0; i < 4; i++) {
        ch.FromFileHandle.FileHandle = bad_handles[i];
        ULONG rc = HttpAddFragmentToCache(hq, L"http://127.0.0.1/h40frag", &ch, &cp, NULL);
        CHECK(rc == ERROR_ACCESS_DENIED, "AddFragmentToCache bad[%d] rc=%lu", i, (unsigned long)rc);
    }

    ch.FromFileHandle.FileHandle = h_rw;
    CHECK(HttpAddFragmentToCache(hq, L"http://127.0.0.1/h40frag", &ch, &cp, NULL) == NO_ERROR, "AddFragmentToCache rw");
    char fbuf[64] = {0};
    ULONG fgot = 0;
    CHECK(HttpReadFragmentFromCache(hq, L"http://127.0.0.1/h40frag", NULL, fbuf, sizeof fbuf, &fgot, NULL) == NO_ERROR &&
          fgot == sizeof(payload) - 1 && memcmp(fbuf, payload, fgot) == 0,
          "ReadFragmentFromCache got=%lu", (unsigned long)fgot);

    /* 2b. HttpSendHttpResponse (prepare_tx_chunks) over loopback */
    unsigned short port = 0;
    WCHAR url_buf[128];
    for (unsigned short p = 24400; p < 24500; p++) {
        wsprintfW(url_buf, L"http://127.0.0.1:%u/h40file/", (unsigned)p);
        if (HttpAddUrlToUrlGroup(gid, url_buf, 1, 0) == NO_ERROR) { port = p; break; }
    }
    CHECK(port != 0, "bind loopback port");
    if (port) {
        HttpCliArg cli;
        memset(&cli, 0, sizeof cli);
        cli.port = port;
        HANDLE ct = CreateThread(NULL, 0, http_client_thread, &cli, 0, NULL);
        CHECK(ct != NULL, "client thread");

        BYTE req_mem[4096];
        PHTTP_REQUEST req = (PHTTP_REQUEST)req_mem;
        ULONG req_bytes = 0;
        ULONG rrc = HttpReceiveHttpRequest(hq, HTTP_NULL_ID, 0, req, sizeof req_mem, &req_bytes, NULL);
        CHECK(rrc == NO_ERROR, "HttpReceiveHttpRequest rc=%lu", (unsigned long)rrc);
        if (rrc == NO_ERROR) {
            HTTP_RESPONSE resp;
            memset(&resp, 0, sizeof resp);
            resp.StatusCode = 200;
            resp.pReason = "OK";
            resp.ReasonLength = 2;
            resp.EntityChunkCount = 1;
            resp.pEntityChunks = &ch;
            ULONG sent = 0;

            for (int i = 0; i < 4; i++) {
                ch.FromFileHandle.FileHandle = bad_handles[i];
                ULONG src = HttpSendHttpResponse(hq, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
                CHECK(src == ERROR_ACCESS_DENIED, "HttpSendHttpResponse bad[%d] rc=%lu", i, (unsigned long)src);
            }

            ch.FromFileHandle.FileHandle = h_rw;
            ULONG src = HttpSendHttpResponse(hq, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
            CHECK(src == NO_ERROR, "HttpSendHttpResponse rw rc=%lu", (unsigned long)src);
        }
        if (ct) {
            CHECK(WaitForSingleObject(ct, 10000) == WAIT_OBJECT_0, "client join");
            CloseHandle(ct);
        }
        CHECK(cli.recv_len > 0 && strstr(cli.recv_buf, payload) != NULL, "client got payload: '%s'", cli.recv_buf);
    }

    /* 2c. Sibling: HttpEvaluateRequest / HttpQueryRequestProperty bad out_buf must not clobber ret_len */
    HMODULE hmod = GetModuleHandleW(L"httpapi.dll");
    typedef ULONG (WINAPI *eval_t)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *);
    typedef ULONG (WINAPI *qprop_t)(HANDLE, ULONGLONG, ULONG, void *, ULONG, void *, ULONG, ULONG *, void *);
    eval_t pEval = (eval_t)(void *)GetProcAddress(hmod, "HttpEvaluateRequest");
    qprop_t pQProp = (qprop_t)(void *)GetProcAddress(hmod, "HttpQueryRequestProperty");
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (pEval && na) {
        ULONG ret_len = 0xDEADBEEFu;
        CHECK(pEval(hq, 1, 0, na, 16, &ret_len) == ERROR_NOACCESS && ret_len == 0xDEADBEEFu,
              "HttpEvaluateRequest no clobber ret_len=0x%lx", (unsigned long)ret_len);
    }
    if (pQProp && na) {
        ULONG ret_len = 0xCAFEBABEu;
        CHECK(pQProp(hq, 1, 0, NULL, 0, na, 16, &ret_len, NULL) == ERROR_NOACCESS && ret_len == 0xCAFEBABEu,
              "HttpQueryRequestProperty no clobber ret_len=0x%lx", (unsigned long)ret_len);
    }
    if (na) VirtualFree(na, 0, MEM_RELEASE);

    CloseHandle(h_dup);
    CloseHandle(h_zero);
    CloseHandle(h_attr);
    CloseHandle(h_wo);
    CloseHandle(h_rw);
    DeleteFileW(tmp_path);
    HttpCloseRequestQueue(hq);
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
}

/* ================================================================== 3. H40-COM-08 + siblings (dshow_render) */
/* Minimal dummy output pin so VideoRenderer::ReceiveConnection connects cleanly */
typedef struct { IPin pin; LONG refs; } DummyPin;
static HRESULT WINAPI dp_qi(IPin *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) { *out = self; IPin_AddRef(self); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dp_addref(IPin *self) { return (ULONG)InterlockedIncrement(&((DummyPin *)self)->refs); }
static ULONG WINAPI dp_release(IPin *self) { return (ULONG)InterlockedDecrement(&((DummyPin *)self)->refs); }
static HRESULT WINAPI dp_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *m) { (void)s;(void)r;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI dp_recv(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s;(void)c;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI dp_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_conn_to(IPin *s, IPin **p) { (void)s;(void)p; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dp_conn_mt(IPin *s, AM_MEDIA_TYPE *m) { (void)s;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dp_qpi(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dp_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dp_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dp_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s;(void)m; return S_OK; }
static HRESULT WINAPI dp_emt(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dp_qic(IPin *s, IPin **p, ULONG *n) { (void)s;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI dp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s;(void)a;(void)b;(void)r; return S_OK; }
static IPinVtbl g_dp_vtbl = {
    dp_qi, dp_addref, dp_release, dp_connect, dp_recv, dp_disc, dp_conn_to, dp_conn_mt,
    dp_qpi, dp_qdir, dp_qid, dp_qacc, dp_emt, dp_qic, dp_eos, dp_bf, dp_ef, dp_ns
};
static DummyPin g_dummy_pin = { { &g_dp_vtbl }, 1 };

static void test_dshow_render_probes(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    /* Allocate RW + RO adjacent pages and a PAGE_NOACCESS page */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pair && na, "alloc guard/ro pages");
    DWORD old = 0;
    CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &old), "protect RO page");
    BYTE *ro = pair + 4096;
    /* 4-byte straddle: 2 bytes in RW, 2 bytes in RO */
    LONG *straddle4 = (LONG *)(ro - 2);
    /* 8-byte straddle: 4 bytes in RW, 4 bytes in RO */
    REFTIME *straddle8 = (REFTIME *)(ro - 4);

    /* 3a. VideoRenderer: IBasicVideo / IBasicVideo2 / IVideoWindow */
    IBaseFilter *vr = NULL;
    CHECK(CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr) == S_OK && vr,
          "create VideoRenderer");
    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    ULONG got_pins = 0;
    CHECK(IBaseFilter_EnumPins(vr, &ep) == S_OK && IEnumPins_Next(ep, 1, &in_pin, &got_pins) == S_OK && in_pin, "find input pin");
    if (ep) IEnumPins_Release(ep);

    VIDEOINFOHEADER vih;
    memset(&vih, 0, sizeof vih);
    vih.AvgTimePerFrame = 333333;
    vih.dwBitRate = 123456;
    vih.dwBitErrorRate = 7;
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = 64;
    vih.bmiHeader.biHeight = 48;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    vih.bmiHeader.biSizeImage = 64 * 48 * 4;
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 64 * 48 * 4;
    mt.formattype = FORMAT_VideoInfo;
    mt.cbFormat = sizeof vih;
    mt.pbFormat = (BYTE *)&vih;
    CHECK(IPin_ReceiveConnection(in_pin, &g_dummy_pin.pin, &mt) == S_OK, "ReceiveConnection RGB32");

    IBasicVideo2 *bv2 = NULL;
    CHECK(IBaseFilter_QueryInterface(vr, &IID_IBasicVideo2, (void **)&bv2) == S_OK && bv2, "QI IBasicVideo2");

    /* H40-COM-08: GetVideoPaletteEntries */
    CHECK(IBasicVideo2_GetVideoPaletteEntries(bv2, 0, 1, NULL, NULL) == E_POINTER, "GetVideoPaletteEntries NULL");
    CHECK(IBasicVideo2_GetVideoPaletteEntries(bv2, 0, 1, (LONG *)na, NULL) == E_POINTER, "GetVideoPaletteEntries NA");
    CHECK(IBasicVideo2_GetVideoPaletteEntries(bv2, 0, 1, (LONG *)ro, NULL) == E_POINTER, "GetVideoPaletteEntries RO");
    ro[-2] = 0xA5; ro[-1] = 0x5A;
    CHECK(IBasicVideo2_GetVideoPaletteEntries(bv2, 0, 1, straddle4, NULL) == E_POINTER &&
          ro[-2] == 0xA5 && ro[-1] == 0x5A,
          "GetVideoPaletteEntries RW->RO zero clobber");
    LONG pal_got = 99;
    CHECK(IBasicVideo2_GetVideoPaletteEntries(bv2, 0, 1, &pal_got, NULL) == VFW_E_NO_PALETTE_AVAILABLE && pal_got == 0,
          "GetVideoPaletteEntries valid");

    /* H40-COM-08: GetPreferredAspectRatio */
    LONG arx = 0x11223344, ary = 0x55667788;
    CHECK(IBasicVideo2_GetPreferredAspectRatio(bv2, NULL, &ary) == E_POINTER && ary == 0x55667788, "GetPreferredAspectRatio NULL x");
    CHECK(IBasicVideo2_GetPreferredAspectRatio(bv2, (LONG *)na, &ary) == E_POINTER && ary == 0x55667788, "GetPreferredAspectRatio NA x");
    CHECK(IBasicVideo2_GetPreferredAspectRatio(bv2, &arx, (LONG *)ro) == E_POINTER && arx == 0x11223344,
          "GetPreferredAspectRatio (RW, RO) zero clobber");
    ro[-2] = 0x3C; ro[-1] = 0xC3;
    CHECK(IBasicVideo2_GetPreferredAspectRatio(bv2, straddle4, &ary) == E_POINTER &&
          ro[-2] == 0x3C && ro[-1] == 0xC3 && ary == 0x55667788,
          "GetPreferredAspectRatio RW->RO zero clobber");
    CHECK(IBasicVideo2_GetPreferredAspectRatio(bv2, &arx, &ary) == S_OK && arx > 0 && ary > 0,
          "GetPreferredAspectRatio valid (%ld x %ld)", (long)arx, (long)ary);

    /* BasicVideoImpl siblings */
    ro[-4] = 0x11; ro[-3] = 0x22; ro[-2] = 0x33; ro[-1] = 0x44;
    CHECK(IBasicVideo2_get_AvgTimePerFrame(bv2, (REFTIME *)ro) == E_POINTER, "get_AvgTimePerFrame RO");
    CHECK(IBasicVideo2_get_AvgTimePerFrame(bv2, straddle8) == E_POINTER &&
          ro[-4] == 0x11 && ro[-3] == 0x22 && ro[-2] == 0x33 && ro[-1] == 0x44,
          "get_AvgTimePerFrame RW->RO zero clobber");
    CHECK(IBasicVideo2_get_BitRate(bv2, (LONG *)ro) == E_POINTER, "get_BitRate RO");
    CHECK(IBasicVideo2_get_BitErrorRate(bv2, (LONG *)ro) == E_POINTER, "get_BitErrorRate RO");
    CHECK(IBasicVideo2_get_VideoWidth(bv2, (LONG *)ro) == E_POINTER, "get_VideoWidth RO");
    CHECK(IBasicVideo2_get_VideoHeight(bv2, (LONG *)na) == E_POINTER, "get_VideoHeight NA");
    CHECK(IBasicVideo2_get_SourceLeft(bv2, (LONG *)ro) == E_POINTER, "get_SourceLeft RO");
    CHECK(IBasicVideo2_get_DestinationLeft(bv2, (LONG *)ro) == E_POINTER, "get_DestinationLeft RO");
    LONG vw = 0x77777777, vh = 0x88888888;
    CHECK(IBasicVideo2_GetVideoSize(bv2, &vw, (LONG *)ro) == E_POINTER && vw == 0x77777777,
          "GetVideoSize (RW, RO) zero clobber");
    CHECK(IBasicVideo2_GetVideoSize(bv2, &vw, &vh) == S_OK && vw == 64 && vh == 48, "GetVideoSize valid");

    /* VideoWindowImpl siblings */
    IVideoWindow *vwin = NULL;
    CHECK(IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vwin) == S_OK && vwin, "QI IVideoWindow");
    vw = 0x66666666;
    CHECK(IVideoWindow_GetMinIdealImageSize(vwin, &vw, (LONG *)ro) == E_POINTER && vw == 0x66666666,
          "IVideoWindow::GetMinIdealImageSize (RW, RO) zero clobber");
    CHECK(IVideoWindow_GetMaxIdealImageSize(vwin, &vw, (LONG *)ro) == E_POINTER && vw == 0x66666666,
          "IVideoWindow::GetMaxIdealImageSize (RW, RO) zero clobber");
    LONG pl = 0x1234, pt = 0x5678, pw = 0x9ABC;
    CHECK(IVideoWindow_GetWindowPosition(vwin, &pl, &pt, &pw, (LONG *)ro) == E_POINTER &&
          pl == 0x1234 && pt == 0x5678 && pw == 0x9ABC,
          "IVideoWindow::GetWindowPosition (RW,RW,RW,RO) zero clobber");
    IVideoWindow_Release(vwin);
    IBasicVideo2_Release(bv2);
    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IBaseFilter_Release(vr);

    /* 3b. VMR9 WindowlessControl siblings */
    IBaseFilter *vmr = NULL;
    IVMRFilterConfig9 *cfg = NULL;
    IVMRWindowlessControl9 *wl = NULL;
    CHECK(CoCreateInstance(&CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr) == S_OK && vmr,
          "create VMR9");
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg) == S_OK &&
          IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Windowless) == S_OK &&
          IBaseFilter_QueryInterface(vmr, &IID_IVMRWindowlessControl9, (void **)&wl) == S_OK && wl,
          "VMR9 windowless");
    vw = 0x42424242;
    CHECK(IVMRWindowlessControl9_GetMaxIdealVideoSize(wl, &vw, (LONG *)ro) == E_POINTER && vw == 0x42424242,
          "VMR9 GetMaxIdealVideoSize (RW, RO) zero clobber");
    CHECK(IVMRWindowlessControl9_GetBorderColor(wl, (COLORREF *)ro) == E_POINTER, "VMR9 GetBorderColor RO");
    CHECK(IVMRFilterConfig9_SetNumberOfStreams(cfg, 2) == S_OK, "VMR9 SetNumberOfStreams(2)");
    CHECK(IVMRFilterConfig9_GetNumberOfStreams(cfg, (DWORD *)ro) == E_POINTER, "VMR9 GetNumberOfStreams RO");
    IVMRWindowlessControl9_Release(wl);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_Release(vmr);

    /* 3c. AudioRenderer BasicAudioImpl siblings */
    IBaseFilter *ar = NULL;
    IBasicAudio *ba = NULL;
    CHECK(CoCreateInstance(&CLSID_AudioRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar) == S_OK && ar &&
          IBaseFilter_QueryInterface(ar, &IID_IBasicAudio, (void **)&ba) == S_OK && ba,
          "create AudioRender + IBasicAudio");
    ro[-2] = 0x7E; ro[-1] = 0xE7;
    CHECK(IBasicAudio_get_Volume(ba, straddle4) == E_POINTER && ro[-2] == 0x7E && ro[-1] == 0xE7,
          "IBasicAudio::get_Volume RW->RO zero clobber");
    CHECK(IBasicAudio_get_Balance(ba, (LONG *)na) == E_POINTER, "IBasicAudio::get_Balance NA");
    LONG vol = -123, bal = -123;
    CHECK(IBasicAudio_get_Volume(ba, &vol) == S_OK && vol == 0 &&
          IBasicAudio_get_Balance(ba, &bal) == S_OK && bal == 0,
          "IBasicAudio valid");
    IBasicAudio_Release(ba);
    IBaseFilter_Release(ar);

    VirtualFree(na, 0, MEM_RELEASE);
    VirtualFree(pair, 0, MEM_RELEASE);
    CoUninitialize();
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "as_system") == 0) {
        test_audit_syscalls_core(TRUE);
        return g_fail != 0;
    }

    test_audit_syscalls();
    test_httpapi_file_rights();
    test_dshow_render_probes();

    if (g_fail) {
        printf("TEST_H40_P1_SEC_HTTP_DSH_1440 FAIL (%ld failed, %ld passed)\n", (long)g_fail, (long)g_pass);
        return 1;
    }
    printf("TEST_H40_P1_SEC_HTTP_DSH_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
