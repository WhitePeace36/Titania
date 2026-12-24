/*
 * Wave 1440, B34-WEBSERVICES-BITS:
 *   BITS-1: cross-process BITS job persistence & adoption (GetJob/EnumJobs/Complete/Cancel/Resume after creator exit)
 *   BITS-2: BITS uploads (BG_JOB_TYPE_UPLOAD, BG_JOB_TYPE_UPLOAD_REPLY, BITS_POST protocol, SetReplyFileName/GetReplyData/GetReplyProgress)
 *   BITS-9: truncated BITxxxx.tmp detected via GetFileSizeEx before resume (restarts from offset 0, no zero gap)
 *   CLR-10: WSDL wsp:Policy parsing (transport SSL, UsernameToken, SSPI, HTTP auth, ExactlyOne) + WsMatchPolicyAlternative securityConstraints
 *   CLR-22: HTTP header authentication (Basic, Digest, NTLM, Negotiate over HTTP & HTTPS) + 401 WWW-Authenticate scheme mapping
 *   CLR-23: SSL localCertCredential (custom, thumbprint, subject-name mTLS) + WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT
 *   W19-2:  WS_SERVICE_HOST contract operation dispatch (stubCallback + methodTable, 2-way, 1-way, fault, multi-call) over HTTP and net.tcp
 *   WS-35:  one-way WsCall over HTTP drains 202 Accepted / 204 No Content so next WsCall succeeds
 *   WS-36:  server closing idle kept HTTP connection without Connection: close retries cleanly
 */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <objbase.h>
#include <initguid.h>
#include <bits.h>
#include <bits1_5.h>
#include <bits2_0.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static USHORT listen_loopback(SOCKET s)
{
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(s, 16) == 0 && getsockname(s, (struct sockaddr *)&a, &al) == 0,
          "listen_loopback err=%d", WSAGetLastError());
    return ntohs(a.sin_port);
}

static USHORT free_tcp_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    USHORT p = listen_loopback(s);
    closesocket(s);
    return p;
}

static int recv_until(SOCKET c, char *buf, int cap, const char *needle)
{
    int tot = 0;
    while (tot < cap - 1) {
        int n = recv(c, buf + tot, cap - 1 - tot, 0);
        if (n <= 0) break;
        tot += n;
        buf[tot] = 0;
        if (needle && strstr(buf, needle)) break;
    }
    return tot;
}

static int recv_http_request(SOCKET c, char *buf, int cap, char **body_out, int *body_len_out)
{
    int tot = 0;
    char *hdr_end = NULL;
    while (tot < cap - 1) {
        int n = recv(c, buf + tot, cap - 1 - tot, 0);
        if (n <= 0) return -1;
        tot += n;
        buf[tot] = 0;
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) return -1;
    int hdr_len = (int)(hdr_end - buf) + 4;
    int cl = 0;
    const char *p = buf;
    while (p < hdr_end) {
        const char *nl = strstr(p, "\r\n");
        if (!nl || nl > hdr_end) nl = hdr_end;
        if ((nl - p) >= 15 && !_strnicmp(p, "Content-Length:", 15))
            cl = atoi(p + 15);
        p = nl + 2;
    }
    if (hdr_len + cl >= cap) return -1;
    while (tot < hdr_len + cl) {
        int n = recv(c, buf + tot, hdr_len + cl - tot, 0);
        if (n <= 0) return -1;
        tot += n;
        buf[tot] = 0;
    }
    if (body_out) *body_out = buf + hdr_len;
    if (body_len_out) *body_len_out = cl;
    return tot;
}

static BOOL get_http_header(const char *req, const char *name, char *out, int out_cap)
{
    const char *end = strstr(req, "\r\n\r\n");
    if (!end) return FALSE;
    size_t nlen = strlen(name);
    const char *p = strstr(req, "\r\n");
    if (!p) return FALSE;
    p += 2;
    while (p < end) {
        const char *nl = strstr(p, "\r\n");
        if (!nl || nl > end) nl = end;
        if ((size_t)(nl - p) > nlen + 1 && !_strnicmp(p, name, nlen) && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (v < nl && (*v == ' ' || *v == '\t')) v++;
            int len = (int)(nl - v);
            if (len >= out_cap) len = out_cap - 1;
            memcpy(out, v, (size_t)len);
            out[len] = 0;
            return TRUE;
        }
        p = nl + 2;
    }
    return FALSE;
}

static int b64_encode(const BYTE *in, int len, char *out, int cap)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | (i + 1 < len ? ((uint32_t)in[i + 1] << 8) : 0) | (i + 2 < len ? in[i + 2] : 0);
        if (o + 4 >= cap) return -1;
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? T[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? T[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *in, BYTE *out, int cap)
{
    int o = 0, val = 0, bits = -8;
    for (; *in; in++) {
        if (*in == '=' || *in == ' ' || *in == '\r' || *in == '\n') continue;
        int d = b64_val((unsigned char)*in);
        if (d < 0) return -1;
        val = (val << 6) | d;
        bits += 6;
        if (bits >= 0) {
            if (o >= cap) return -1;
            out[o++] = (BYTE)((val >> bits) & 0xFF);
            bits -= 8;
        }
    }
    return o;
}

/* ============================================================================
 * PART 1: BITS tests (BITS-9, BITS-2, BITS-1)
 * ============================================================================ */

static const BYTE *g_bits_dl_data;
static int g_bits_dl_len = 131072;
static volatile LONG g_bits_cut_count;
static volatile LONG g_bits_hold_release;
static HANDLE g_bits_hold_ev;
static HANDLE g_bits_hit_ev;

/* BITS upload server state */
static CRITICAL_SECTION g_up_cs;
static BYTE g_up_buf[262144];
static int g_up_received;
static int g_up_total;
static int g_up_create_hits;
static int g_up_frag_hits;
static int g_up_close_hits;
static int g_up_reply_hits;
static char g_up_session[64];
static const char g_up_reply_body[] = "BITS-UPLOAD-REPLY-PAYLOAD-1440";

static void bits_send_resp(SOCKET c, const char *status, const char *hdrs, const void *body, int announced, int send_len)
{
    char head[1024];
    int n;
    if (announced >= 0)
        n = snprintf(head, sizeof(head), "HTTP/1.1 %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n", status, hdrs, announced);
    else
        n = snprintf(head, sizeof(head), "HTTP/1.1 %s\r\n%sConnection: close\r\n\r\n", status, hdrs);
    send(c, head, n, 0);
    const BYTE *p = (const BYTE *)body;
    int left = send_len;
    while (left > 0) {
        int s = send(c, (const char *)p, left > 16384 ? 16384 : left, 0);
        if (s <= 0) break;
        p += s;
        left -= s;
    }
}

static DWORD WINAPI bits_http_client(void *arg)
{
    SOCKET c = (SOCKET)(INT_PTR)arg;
    static const int CAP = 300000;
    char *req = (char *)malloc((size_t)CAP);
    if (!req) { closesocket(c); return 0; }
    char *body = NULL;
    int body_len = 0;
    if (recv_http_request(c, req, CAP, &body, &body_len) > 0) {
        if (!strncmp(req, "GET /cut ", 9)) {
            char rh[128] = "";
            LONG hit = InterlockedIncrement(&g_bits_cut_count);
            if (hit == 1) {
                /* Send half then cut socket */
                bits_send_resp(c, "200 OK", "ETag: \"bits9-v1\"\r\n", g_bits_dl_data, g_bits_dl_len, g_bits_dl_len / 2);
            } else if (get_http_header(req, "Range", rh, sizeof(rh))) {
                /* Should NOT be asked for Range after truncation; still serve honestly if asked */
                long a = 0;
                sscanf(rh, "bytes=%ld-", &a);
                char h[256];
                snprintf(h, sizeof(h), "ETag: \"bits9-v1\"\r\nContent-Range: bytes %ld-%d/%d\r\n", a, g_bits_dl_len - 1, g_bits_dl_len);
                bits_send_resp(c, "206 Partial Content", h, g_bits_dl_data + a, g_bits_dl_len - (int)a, g_bits_dl_len - (int)a);
            } else {
                bits_send_resp(c, "200 OK", "ETag: \"bits9-v1\"\r\n", g_bits_dl_data, g_bits_dl_len, g_bits_dl_len);
            }
        } else if (!strncmp(req, "GET /persist ", 13)) {
            bits_send_resp(c, "200 OK", "ETag: \"bits1-p\"\r\n", g_bits_dl_data, 32768, 32768);
        } else if (!strncmp(req, "GET /hold ", 10)) {
            SetEvent(g_bits_hit_ev);
            WaitForSingleObject(g_bits_hold_ev, 5000);
            bits_send_resp(c, "200 OK", "ETag: \"bits1-h\"\r\n", g_bits_dl_data, 16384, 16384);
        } else if (!strncmp(req, "GET /reply ", 11)) {
            EnterCriticalSection(&g_up_cs);
            g_up_reply_hits++;
            LeaveCriticalSection(&g_up_cs);
            bits_send_resp(c, "200 OK", "", g_up_reply_body, (int)strlen(g_up_reply_body), (int)strlen(g_up_reply_body));
        } else if (!strncmp(req, "GET /reply_trunc ", 17)) {
            bits_send_resp(c, "200 OK", "", "partial", 1000, 7);
        } else if (!strncmp(req, "BITS_POST ", 10)) {
            char ptype[64] = "", sid[64] = "", cr[128] = "";
            get_http_header(req, "BITS-Packet-Type", ptype, sizeof(ptype));
            get_http_header(req, "BITS-Session-Id", sid, sizeof(sid));
            BOOL inline_reply = strstr(req, "BITS_POST /upload_inline ") != NULL;
            BOOL url_reply = strstr(req, "BITS_POST /upload_reply ") != NULL;
            BOOL trunc_reply = strstr(req, "BITS_POST /upload_trunc_reply ") != NULL;
            BOOL stall_frag = strstr(req, "BITS_POST /upload_stall ") != NULL;
            BOOL bad_sid = strstr(req, "BITS_POST /upload_badsid ") != NULL;
            EnterCriticalSection(&g_up_cs);
            if (!_stricmp(ptype, "Create-Session")) {
                g_up_create_hits++;
                g_up_received = 0;
                g_up_total = 0;
                snprintf(g_up_session, sizeof(g_up_session), "sess-%d", g_up_create_hits);
                char h[256];
                if (bad_sid) {
                    snprintf(h, sizeof(h),
                             "BITS-Packet-Type: Ack\r\nBITS-Protocol: {7df0354d-249b-430f-820d-3d2a9bef4931}\r\nBITS-Session-Id: bad\x01id\r\n");
                } else {
                    snprintf(h, sizeof(h),
                             "BITS-Packet-Type: Ack\r\nBITS-Protocol: {7df0354d-249b-430f-820d-3d2a9bef4931}\r\nBITS-Session-Id: %s\r\n",
                             g_up_session);
                }
                LeaveCriticalSection(&g_up_cs);
                bits_send_resp(c, "200 OK", h, "", 0, 0);
            } else if (!_stricmp(ptype, "Fragment")) {
                g_up_frag_hits++;
                long first = 0, last = 0, total = 0;
                if (get_http_header(req, "Content-Range", cr, sizeof(cr)) &&
                    sscanf(cr, "bytes %ld-%ld/%ld", &first, &last, &total) == 3 &&
                    first >= 0 && last >= first && total <= (long)sizeof(g_up_buf) &&
                    (last - first + 1) == body_len) {
                    memcpy(g_up_buf + first, body, (size_t)body_len);
                    g_up_total = (int)total;
                    if (last + 1 > g_up_received) g_up_received = (int)(last + 1);
                    char h[256];
                    snprintf(h, sizeof(h), "BITS-Packet-Type: Ack\r\nBITS-Received-Content-Range: %d\r\n", stall_frag ? 0 : g_up_received);
                    LeaveCriticalSection(&g_up_cs);
                    bits_send_resp(c, "200 OK", h, "", 0, 0);
                } else {
                    LeaveCriticalSection(&g_up_cs);
                    bits_send_resp(c, "400 Bad Request", "", "", 0, 0);
                }
            } else if (!_stricmp(ptype, "Close-Session")) {
                g_up_close_hits++;
                LeaveCriticalSection(&g_up_cs);
                if (trunc_reply) {
                    bits_send_resp(c, "200 OK", "BITS-Packet-Type: Ack\r\nBITS-Reply-URL: /reply_trunc\r\n", "", 0, 0);
                } else if (url_reply) {
                    bits_send_resp(c, "200 OK", "BITS-Packet-Type: Ack\r\nBITS-Reply-URL: /reply\r\n", "", 0, 0);
                } else if (inline_reply) {
                    bits_send_resp(c, "200 OK", "BITS-Packet-Type: Ack\r\n", g_up_reply_body, (int)strlen(g_up_reply_body), (int)strlen(g_up_reply_body));
                } else {
                    bits_send_resp(c, "200 OK", "BITS-Packet-Type: Ack\r\n", "", 0, 0);
                }
            } else {
                LeaveCriticalSection(&g_up_cs);
                bits_send_resp(c, "400 Bad Request", "", "", 0, 0);
            }
        } else {
            bits_send_resp(c, "404 Not Found", "", "", 0, 0);
        }
    }
    free(req);
    closesocket(c);
    return 0;
}

static DWORD WINAPI bits_http_server(void *arg)
{
    SOCKET s = (SOCKET)(INT_PTR)arg;
    SOCKET c;
    while ((c = accept(s, NULL, NULL)) != INVALID_SOCKET) {
        HANDLE h = CreateThread(NULL, 0, bits_http_client, (void *)(INT_PTR)c, 0, NULL);
        if (h) CloseHandle(h);
        else closesocket(c);
    }
    return 0;
}

static BG_JOB_STATE wait_job_state(IBackgroundCopyJob *j, BG_JOB_STATE want1, BG_JOB_STATE want2, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    BG_JOB_STATE st = BG_JOB_STATE_SUSPENDED;
    while (GetTickCount() - start < timeout_ms) {
        if (IBackgroundCopyJob_GetState(j, &st) != S_OK) break;
        if (st == want1 || st == want2) return st;
        Sleep(10);
    }
    return st;
}

static BOOL read_whole_file(const WCHAR *path, BYTE *buf, int cap, int *out_len)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, (DWORD)cap, &got, NULL);
    CloseHandle(f);
    if (out_len) *out_len = (int)got;
    return ok;
}

static BOOL write_whole_file(const WCHAR *path, const void *buf, int len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD put = 0;
    BOOL ok = WriteFile(f, buf, (DWORD)len, &put, NULL) && (int)put == len;
    CloseHandle(f);
    return ok;
}

static void test_bits_9_truncated_tmp(IBackgroundCopyManager *mgr, USHORT port, const WCHAR *dir)
{
    WCHAR url[128], dst[MAX_PATH], pat[MAX_PATH], tmp_path[MAX_PATH] = L"";
    swprintf(url, 128, L"http://127.0.0.1:%u/cut", port);
    swprintf(dst, MAX_PATH, L"%ls\\bits9_target.bin", dir);
    DeleteFileW(dst);
    g_bits_cut_count = 0;

    GUID id = {0};
    IBackgroundCopyJob *job = NULL;
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits9-trunc", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK, "CreateJob bits9");
    if (!job) return;
    CHECK(IBackgroundCopyJob_SetMinimumRetryDelay(job, 600) == S_OK, "SetMinimumRetryDelay");
    CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile bits9");
    CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume bits9");
    BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSIENT_ERROR, BG_JOB_STATE_ERROR, 3000);
    CHECK(st == BG_JOB_STATE_TRANSIENT_ERROR, "bits9 first try state=%d (want TRANSIENT_ERROR)", st);
    CHECK(IBackgroundCopyJob_Suspend(job) == S_OK, "Suspend bits9");

    /* Find hidden BITxxxx.tmp in dir and truncate it to 16 KiB (smaller than 64 KiB transferred!) */
    swprintf(pat, MAX_PATH, L"%ls\\BIT*.tmp", dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    CHECK(hf != INVALID_HANDLE_VALUE, "bits9 BIT*.tmp must exist");
    if (hf != INVALID_HANDLE_VALUE) {
        swprintf(tmp_path, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
        FindClose(hf);
        HANDLE tf = CreateFileW(tmp_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(tf != INVALID_HANDLE_VALUE, "open BIT*.tmp for truncate gle=%lu", GetLastError());
        if (tf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER pos;
            pos.QuadPart = 16384;
            CHECK(SetFilePointerEx(tf, pos, NULL, FILE_BEGIN) && SetEndOfFile(tf), "truncate BIT*.tmp");
            CloseHandle(tf);
        }
    }

    CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume bits9 after truncate");
    st = wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
    CHECK(st == BG_JOB_STATE_TRANSFERRED, "bits9 resumed state=%d", st);
    CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete bits9");
    IBackgroundCopyJob_Release(job);

    BYTE *got = (BYTE *)malloc((size_t)g_bits_dl_len + 16);
    int got_len = 0;
    CHECK(got && read_whole_file(dst, got, g_bits_dl_len + 16, &got_len) && got_len == g_bits_dl_len &&
          memcmp(got, g_bits_dl_data, (size_t)g_bits_dl_len) == 0,
          "BITS-9: downloaded file corrupted after truncated tmp (got_len=%d, match=%d)",
          got_len, (got && got_len == g_bits_dl_len) ? (memcmp(got, g_bits_dl_data, (size_t)g_bits_dl_len) == 0) : 0);
    free(got);
    DeleteFileW(dst);
}

static void test_bits_2_uploads(IBackgroundCopyManager *mgr, USHORT port, const WCHAR *dir)
{
    WCHAR src[MAX_PATH], reply_dst[MAX_PATH], url[128];
    swprintf(src, MAX_PATH, L"%ls\\upload_src.bin", dir);
    swprintf(reply_dst, MAX_PATH, L"%ls\\upload_reply.bin", dir);
    DeleteFileW(reply_dst);

    const int up_len = 160000;
    BYTE *up_data = (BYTE *)malloc((size_t)up_len);
    for (int i = 0; i < up_len; i++) up_data[i] = (BYTE)((i * 73 + 19) & 0xFF);
    CHECK(write_whole_file(src, up_data, up_len), "write upload_src.bin");

    /* 2A: BG_JOB_TYPE_UPLOAD */
    EnterCriticalSection(&g_up_cs);
    g_up_create_hits = g_up_frag_hits = g_up_close_hits = g_up_reply_hits = 0;
    g_up_received = g_up_total = 0;
    memset(g_up_buf, 0, sizeof(g_up_buf));
    LeaveCriticalSection(&g_up_cs);

    GUID id = {0};
    IBackgroundCopyJob *job = NULL;
    swprintf(url, 128, L"http://127.0.0.1:%u/upload", port);
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits2-upload", BG_JOB_TYPE_UPLOAD, &id, &job) == S_OK, "CreateJob UPLOAD");
    if (job) {
        CHECK(IBackgroundCopyJob_AddFile(job, url, src) == S_OK, "AddFile UPLOAD");
        CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume UPLOAD");
        BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
        CHECK(st == BG_JOB_STATE_TRANSFERRED, "BITS-2 UPLOAD state=%d (want TRANSFERRED)", st);
        BG_JOB_PROGRESS pr = {0};
        CHECK(IBackgroundCopyJob_GetProgress(job, &pr) == S_OK && pr.BytesTotal == (UINT64)up_len &&
              pr.BytesTransferred == (UINT64)up_len && pr.FilesTransferred == 1,
              "BITS-2 UPLOAD progress total=%llu xfer=%llu files=%lu",
              (unsigned long long)pr.BytesTotal, (unsigned long long)pr.BytesTransferred, pr.FilesTransferred);
        CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete UPLOAD");
        IBackgroundCopyJob_Release(job);
    }
    EnterCriticalSection(&g_up_cs);
    CHECK(g_up_create_hits == 1 && g_up_frag_hits >= 2 && g_up_close_hits == 1 &&
          g_up_received == up_len && memcmp(g_up_buf, up_data, (size_t)up_len) == 0,
          "BITS-2 UPLOAD protocol: create=%d frag=%d close=%d recv=%d/%d match=%d",
          g_up_create_hits, g_up_frag_hits, g_up_close_hits, g_up_received, up_len,
          memcmp(g_up_buf, up_data, (size_t)up_len) == 0);
    LeaveCriticalSection(&g_up_cs);

    /* 2B: BG_JOB_TYPE_UPLOAD_REPLY with SetReplyFileName + BITS-Reply-URL */
    EnterCriticalSection(&g_up_cs);
    g_up_create_hits = g_up_frag_hits = g_up_close_hits = g_up_reply_hits = 0;
    g_up_received = g_up_total = 0;
    LeaveCriticalSection(&g_up_cs);

    job = NULL;
    swprintf(url, 128, L"http://127.0.0.1:%u/upload_reply", port);
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits2-upreply", BG_JOB_TYPE_UPLOAD_REPLY, &id, &job) == S_OK, "CreateJob UPLOAD_REPLY");
    if (job) {
        IBackgroundCopyJob2 *job2 = NULL;
        CHECK(IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob2, (void **)&job2) == S_OK && job2, "QI Job2");
        if (job2) {
            CHECK(IBackgroundCopyJob2_SetReplyFileName(job2, reply_dst) == S_OK, "SetReplyFileName");
            CHECK(IBackgroundCopyJob_AddFile(job, url, src) == S_OK, "AddFile UPLOAD_REPLY");
            CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume UPLOAD_REPLY");
            BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
            CHECK(st == BG_JOB_STATE_TRANSFERRED, "BITS-2 UPLOAD_REPLY state=%d", st);

            BG_JOB_REPLY_PROGRESS rpr = {0};
            CHECK(IBackgroundCopyJob2_GetReplyProgress(job2, &rpr) == S_OK &&
                  rpr.BytesTotal == strlen(g_up_reply_body) && rpr.BytesTransferred == strlen(g_up_reply_body),
                  "BITS-2 GetReplyProgress total=%llu xfer=%llu",
                  (unsigned long long)rpr.BytesTotal, (unsigned long long)rpr.BytesTransferred);

            BYTE *rbuf = NULL;
            UINT64 rlen = 0;
            HRESULT hr = IBackgroundCopyJob2_GetReplyData(job2, &rbuf, &rlen);
            CHECK(hr == S_OK && rbuf && rlen == strlen(g_up_reply_body) && memcmp(rbuf, g_up_reply_body, (size_t)rlen) == 0,
                  "BITS-2 GetReplyData hr=%#lx len=%llu", (unsigned long)hr, (unsigned long long)rlen);
            if (rbuf) CoTaskMemFree(rbuf);

            LPWSTR rname = NULL;
            CHECK(IBackgroundCopyJob2_GetReplyFileName(job2, &rname) == S_OK && rname && !wcscmp(rname, reply_dst),
                  "BITS-2 GetReplyFileName");
            if (rname) CoTaskMemFree(rname);

            CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete UPLOAD_REPLY");
            IBackgroundCopyJob2_Release(job2);
        }
        IBackgroundCopyJob_Release(job);
    }
    BYTE rf_got[128] = {0};
    int rf_len = 0;
    CHECK(read_whole_file(reply_dst, rf_got, sizeof(rf_got), &rf_len) && rf_len == (int)strlen(g_up_reply_body) &&
          memcmp(rf_got, g_up_reply_body, (size_t)rf_len) == 0,
          "BITS-2 reply file content len=%d", rf_len);
    DeleteFileW(reply_dst);

    /* 2C: BG_JOB_TYPE_UPLOAD_REPLY without SetReplyFileName + inline reply body */
    job = NULL;
    swprintf(url, 128, L"http://127.0.0.1:%u/upload_inline", port);
    CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits2-inline", BG_JOB_TYPE_UPLOAD_REPLY, &id, &job) == S_OK, "CreateJob inline");
    if (job) {
        IBackgroundCopyJob2 *job2 = NULL;
        if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob2, (void **)&job2) == S_OK && job2) {
            CHECK(IBackgroundCopyJob_AddFile(job, url, src) == S_OK, "AddFile inline");
            CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume inline");
            BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
            CHECK(st == BG_JOB_STATE_TRANSFERRED, "BITS-2 inline state=%d", st);
            BYTE *rbuf = NULL;
            UINT64 rlen = 0;
            CHECK(IBackgroundCopyJob2_GetReplyData(job2, &rbuf, &rlen) == S_OK && rbuf &&
                  rlen == strlen(g_up_reply_body) && memcmp(rbuf, g_up_reply_body, (size_t)rlen) == 0,
                  "BITS-2 inline GetReplyData len=%llu", (unsigned long long)rlen);
            if (rbuf) CoTaskMemFree(rbuf);
            LPWSTR auto_name = NULL;
            CHECK(IBackgroundCopyJob2_GetReplyFileName(job2, &auto_name) == S_OK && auto_name && auto_name[0] != 0,
                  "BITS-2 auto reply filename");
            CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete inline");
            if (auto_name) { DeleteFileW(auto_name); CoTaskMemFree(auto_name); }
            IBackgroundCopyJob2_Release(job2);
        }
        IBackgroundCopyJob_Release(job);
    }

    /* R6: Truncated upload reply must NOT leak hidden BIT*.tmp */
    {
        WCHAR r6_dir[MAX_PATH], r6_dst[MAX_PATH], r6_pat[MAX_PATH];
        swprintf(r6_dir, MAX_PATH, L"%ls\\r6", dir);
        CreateDirectoryW(r6_dir, NULL);
        swprintf(r6_dst, MAX_PATH, L"%ls\\rep.bin", r6_dir);
        swprintf(url, 128, L"http://127.0.0.1:%u/upload_trunc_reply", port);
        job = NULL;
        CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits-r6", BG_JOB_TYPE_UPLOAD_REPLY, &id, &job) == S_OK && job, "R6 CreateJob");
        if (job) {
            IBackgroundCopyJob2 *job2 = NULL;
            if (IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob2, (void **)&job2) == S_OK && job2) {
                IBackgroundCopyJob2_SetReplyFileName(job2, r6_dst);
                IBackgroundCopyJob2_Release(job2);
            }
            IBackgroundCopyJob_SetMinimumRetryDelay(job, 600);
            IBackgroundCopyJob_AddFile(job, url, src);
            IBackgroundCopyJob_Resume(job);
            BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSIENT_ERROR, BG_JOB_STATE_ERROR, 2500);
            CHECK(st == BG_JOB_STATE_TRANSIENT_ERROR || st == BG_JOB_STATE_ERROR, "R6 state=%d", st);
            IBackgroundCopyJob_Cancel(job);
            IBackgroundCopyJob_Release(job);
        }
        swprintf(r6_pat, MAX_PATH, L"%ls\\BIT*.tmp", r6_dir);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(r6_pat, &fd);
        CHECK(hf == INVALID_HANDLE_VALUE, "R6 truncated upload reply leaked BIT*.tmp");
        if (hf != INVALID_HANDLE_VALUE) { FindClose(hf); }
        RemoveDirectoryW(r6_dir);
    }

    /* R7: Non-advancing BITS-Received-Content-Range & control char in BITS-Session-Id fail cleanly */
    {
        WCHAR small_src[MAX_PATH];
        swprintf(small_src, MAX_PATH, L"%ls\\small_up.bin", dir);
        write_whole_file(small_src, "hello-r7-upload", 15);
        for (int k = 0; k < 2; k++) {
            swprintf(url, 128, L"http://127.0.0.1:%u/%hs", port, k ? "upload_badsid" : "upload_stall");
            job = NULL;
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"bits-r7", BG_JOB_TYPE_UPLOAD, &id, &job) == S_OK && job, "R7 CreateJob %d", k);
            if (job) {
                IBackgroundCopyJob_AddFile(job, url, small_src);
                IBackgroundCopyJob_Resume(job);
                BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_ERROR, BG_JOB_STATE_TRANSFERRED, 2500);
                CHECK(st == BG_JOB_STATE_ERROR, "R7 case=%d state=%d (want ERROR)", k, st);
                IBackgroundCopyJob_Cancel(job);
                IBackgroundCopyJob_Release(job);
            }
        }
        DeleteFileW(small_src);
    }

    free(up_data);
    DeleteFileW(src);
}

static int run_bits_child(const char *mode, const char *url_a, const char *dst_a, const char *guid_file_a)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBackgroundCopyManager *mgr = NULL;
    if (CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_ALL, &IID_IBackgroundCopyManager, (void **)&mgr) != S_OK || !mgr)
        return 2;
    WCHAR url[256], dst[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, url_a, -1, url, 256);
    MultiByteToWideChar(CP_UTF8, 0, dst_a, -1, dst, MAX_PATH);
    GUID id = {0};
    IBackgroundCopyJob *job = NULL;
    if (IBackgroundCopyManager_CreateJob(mgr, L"bits1-child-job", BG_JOB_TYPE_DOWNLOAD, &id, &job) != S_OK || !job)
        return 3;
    IBackgroundCopyJob_SetDescription(job, L"persisted-desc-1440");
    IBackgroundCopyJob_AddFile(job, url, dst);

    FILE *f = fopen(guid_file_a, "wb");
    if (f) { fwrite(&id, sizeof(id), 1, f); fclose(f); }

    if (!strcmp(mode, "transferred")) {
        IBackgroundCopyJob_Resume(job);
        wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
    } else if (!strcmp(mode, "inflight")) {
        IBackgroundCopyJob_Resume(job);
        wait_job_state(job, BG_JOB_STATE_CONNECTING, BG_JOB_STATE_TRANSFERRING, 2000);
        Sleep(30);
    } else if (!strcmp(mode, "cancel_partial")) {
        IBackgroundCopyJob_Resume(job);
        wait_job_state(job, BG_JOB_STATE_TRANSIENT_ERROR, BG_JOB_STATE_ERROR, 3000);
        IBackgroundCopyJob_Suspend(job);
    }
    /* Deliberately exit WITHOUT calling Complete() or Cancel() */
    ExitProcess(0);
}

static BOOL spawn_bits_child(const char *mode, const char *url, const char *dst, const char *guid_file)
{
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --bits-child %s \"%s\" \"%s\" \"%s\"", exe, mode, url, dst, guid_file);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return FALSE;
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return w == WAIT_OBJECT_0 && ec == 0;
}

static void test_bits_1_persistence(IBackgroundCopyManager *mgr, USHORT port, const WCHAR *dir)
{
    char dir_a[MAX_PATH], url_a[128], dst_a[MAX_PATH], gfile_a[MAX_PATH];
    WideCharToMultiByte(CP_UTF8, 0, dir, -1, dir_a, sizeof(dir_a), NULL, NULL);

    /* 1A: Child downloads to TRANSFERRED and exits; parent finds via GetJob & EnumJobs, sees files/desc/state, completes! */
    snprintf(url_a, sizeof(url_a), "http://127.0.0.1:%u/persist", port);
    snprintf(dst_a, sizeof(dst_a), "%s\\bits1_a.bin", dir_a);
    snprintf(gfile_a, sizeof(gfile_a), "%s\\bits1_a.guid", dir_a);
    DeleteFileA(dst_a);
    CHECK(spawn_bits_child("transferred", url_a, dst_a, gfile_a), "spawn bits1 child 1A");
    GUID id_a = {0};
    FILE *gf = fopen(gfile_a, "rb");
    CHECK(gf && fread(&id_a, sizeof(id_a), 1, gf) == 1, "read child guid 1A");
    if (gf) fclose(gf);
    DeleteFileA(gfile_a);

    IBackgroundCopyJob *job = NULL;
    CHECK(IBackgroundCopyManager_GetJob(mgr, &id_a, &job) == S_OK && job, "BITS-1A GetJob after creator exit");
    if (job) {
        BG_JOB_STATE st = BG_JOB_STATE_SUSPENDED;
        LPWSTR desc = NULL;
        BG_JOB_PROGRESS pr = {0};
        IEnumBackgroundCopyFiles *ef = NULL;
        ULONG fcnt = 0;
        CHECK(IBackgroundCopyJob_GetState(job, &st) == S_OK && st == BG_JOB_STATE_TRANSFERRED,
              "BITS-1A state=%d (want TRANSFERRED)", st);
        CHECK(IBackgroundCopyJob_GetDescription(job, &desc) == S_OK && desc && !wcscmp(desc, L"persisted-desc-1440"),
              "BITS-1A description mismatch");
        if (desc) CoTaskMemFree(desc);
        CHECK(IBackgroundCopyJob_GetProgress(job, &pr) == S_OK && pr.FilesTotal == 1 && pr.FilesTransferred == 1 && pr.BytesTransferred == 32768,
              "BITS-1A progress files=%lu/%lu bytes=%llu", pr.FilesTransferred, pr.FilesTotal, (unsigned long long)pr.BytesTransferred);
        CHECK(IBackgroundCopyJob_EnumFiles(job, &ef) == S_OK && ef && IEnumBackgroundCopyFiles_GetCount(ef, &fcnt) == S_OK && fcnt == 1,
              "BITS-1A EnumFiles count=%lu", fcnt);
        if (ef) IEnumBackgroundCopyFiles_Release(ef);
        CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "BITS-1A Complete in parent");
        IBackgroundCopyJob_Release(job);
    }
    WCHAR dst_w[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, dst_a, -1, dst_w, MAX_PATH);
    BYTE *got = (BYTE *)malloc(32768 + 16);
    int got_len = 0;
    CHECK(got && read_whole_file(dst_w, got, 32768 + 16, &got_len) && got_len == 32768 &&
          memcmp(got, g_bits_dl_data, 32768) == 0,
          "BITS-1A target file after parent Complete len=%d", got_len);
    free(got);
    DeleteFileW(dst_w);

    /* Verify job is gone after Complete */
    job = NULL;
    CHECK(IBackgroundCopyManager_GetJob(mgr, &id_a, &job) == BG_E_NOT_FOUND, "BITS-1A gone after Complete");

    /* 1B: Child exits WHILE download is in flight; parent adopts via GetJob, finishes transfer, completes! */
    ResetEvent(g_bits_hold_ev);
    ResetEvent(g_bits_hit_ev);
    snprintf(url_a, sizeof(url_a), "http://127.0.0.1:%u/hold", port);
    snprintf(dst_a, sizeof(dst_a), "%s\\bits1_b.bin", dir_a);
    snprintf(gfile_a, sizeof(gfile_a), "%s\\bits1_b.guid", dir_a);
    DeleteFileA(dst_a);
    CHECK(spawn_bits_child("inflight", url_a, dst_a, gfile_a), "spawn bits1 child 1B");
    SetEvent(g_bits_hold_ev);
    GUID id_b = {0};
    gf = fopen(gfile_a, "rb");
    CHECK(gf && fread(&id_b, sizeof(id_b), 1, gf) == 1, "read child guid 1B");
    if (gf) fclose(gf);
    DeleteFileA(gfile_a);

    job = NULL;
    CHECK(IBackgroundCopyManager_GetJob(mgr, &id_b, &job) == S_OK && job, "BITS-1B GetJob inflight");
    if (job) {
        BG_JOB_STATE st = wait_job_state(job, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 3000);
        CHECK(st == BG_JOB_STATE_TRANSFERRED, "BITS-1B adopted inflight state=%d (want TRANSFERRED)", st);
        CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "BITS-1B Complete");
        IBackgroundCopyJob_Release(job);
    }
    MultiByteToWideChar(CP_UTF8, 0, dst_a, -1, dst_w, MAX_PATH);
    got = (BYTE *)malloc(16384 + 16);
    got_len = 0;
    CHECK(got && read_whole_file(dst_w, got, 16384 + 16, &got_len) && got_len == 16384 &&
          memcmp(got, g_bits_dl_data, 16384) == 0,
          "BITS-1B adopted file content len=%d", got_len);
    free(got);
    DeleteFileW(dst_w);

    /* 1C: Child gets partial BITxxxx.tmp, suspends, exits; parent calls Cancel() and BIT*.tmp is deleted! */
    g_bits_cut_count = 0;
    WCHAR sub_dir[MAX_PATH];
    swprintf(sub_dir, MAX_PATH, L"%ls\\c1c", dir);
    CreateDirectoryW(sub_dir, NULL);
    snprintf(url_a, sizeof(url_a), "http://127.0.0.1:%u/cut", port);
    snprintf(dst_a, sizeof(dst_a), "%s\\c1c\\bits1_c.bin", dir_a);
    snprintf(gfile_a, sizeof(gfile_a), "%s\\bits1_c.guid", dir_a);
    CHECK(spawn_bits_child("cancel_partial", url_a, dst_a, gfile_a), "spawn bits1 child 1C");
    GUID id_c = {0};
    gf = fopen(gfile_a, "rb");
    CHECK(gf && fread(&id_c, sizeof(id_c), 1, gf) == 1, "read child guid 1C");
    if (gf) fclose(gf);
    DeleteFileA(gfile_a);

    job = NULL;
    CHECK(IBackgroundCopyManager_GetJob(mgr, &id_c, &job) == S_OK && job, "BITS-1C GetJob");
    if (job) {
        CHECK(IBackgroundCopyJob_Cancel(job) == S_OK, "BITS-1C Cancel");
        IBackgroundCopyJob_Release(job);
    }
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\BIT*.tmp", sub_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    CHECK(hf == INVALID_HANDLE_VALUE, "BITS-1C BIT*.tmp must be deleted on Cancel after creator exit");
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
    RemoveDirectoryW(sub_dir);

    /* R8: Crafted v2 .job file with owner_pid=0xFFFFFFFFu (must NOT call kill(-1,0)) and invalid priority=99 */
    {
        char pfx[MAX_PATH] = "";
        if (GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof(pfx)) == 0)
            strcpy(pfx, "/tmp/pfx");
        {
            /* Create a real suspended job to obtain a valid v2 .job template */
            GUID tmpl_id = {0};
            IBackgroundCopyJob *tjob = NULL;
            WCHAR turl[128], tdst[MAX_PATH];
            swprintf(turl, 128, L"http://127.0.0.1:%u/persist", port);
            swprintf(tdst, MAX_PATH, L"%ls\\r8_adopt.bin", dir);
            DeleteFileW(tdst);
            if (IBackgroundCopyManager_CreateJob(mgr, L"bits-r8-tmpl", BG_JOB_TYPE_DOWNLOAD, &tmpl_id, &tjob) == S_OK && tjob) {
                IBackgroundCopyJob_AddFile(tjob, turl, tdst);
                char tpath[512];
                snprintf(tpath, sizeof(tpath), "Z:%s\\.titania_bits\\%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x.job",
                         pfx, (unsigned long)tmpl_id.Data1, tmpl_id.Data2, tmpl_id.Data3,
                         tmpl_id.Data4[0], tmpl_id.Data4[1], tmpl_id.Data4[2], tmpl_id.Data4[3],
                         tmpl_id.Data4[4], tmpl_id.Data4[5], tmpl_id.Data4[6], tmpl_id.Data4[7]);
                BYTE jbuf[8192];
                int jlen = 0;
                FILE *jf = fopen(tpath, "rb");
                if (jf) { jlen = (int)fread(jbuf, 1, sizeof(jbuf), jf); fclose(jf); }
                IBackgroundCopyJob_Cancel(tjob);
                IBackgroundCopyJob_Release(tjob);

                CHECK(jlen > 32 && memcmp(jbuf, "TTBJ", 4) == 0, "R8 read template .job len=%d", jlen);
                if (jlen > 32 && memcmp(jbuf, "TTBJ", 4) == 0) {
                    uint32_t bid_len = 0;
                    memcpy(&bid_len, jbuf + 16, 4);
                    int off_state = 20 + (int)bid_len + 4;
                    int off_prio = 20 + (int)bid_len + 8;
                    if (off_prio + 4 <= jlen) {
                        /* IEEE CRC32 helper inline */
                        uint32_t crc_tab[256];
                        for (uint32_t i = 0; i < 256; i++) {
                            uint32_t c = i;
                            for (int b = 0; b < 8; b++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                            crc_tab[i] = c;
                        }
                        /* 8A: owner_pid=0xFFFFFFFFu + state=QUEUED -> treated as dead and adopted! */
                        BYTE b1[8192];
                        memcpy(b1, jbuf, (size_t)jlen);
                        uint32_t neg_pid = 0xFFFFFFFFu, st_q = BG_JOB_STATE_QUEUED;
                        memcpy(b1 + 12, &neg_pid, 4);
                        memcpy(b1 + off_state, &st_q, 4);
                        uint32_t crc = 0xFFFFFFFFu;
                        for (int i = 12; i < jlen; i++) crc = crc_tab[(crc ^ b1[i]) & 0xFF] ^ (crc >> 8);
                        crc ^= 0xFFFFFFFFu;
                        memcpy(b1 + 8, &crc, 4);

                        GUID id_neg = tmpl_id;
                        id_neg.Data1 ^= 0x5A5A1234u;
                        char p1[512];
                        snprintf(p1, sizeof(p1), "Z:%s\\.titania_bits\\%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x.job",
                                 pfx, (unsigned long)id_neg.Data1, id_neg.Data2, id_neg.Data3,
                                 id_neg.Data4[0], id_neg.Data4[1], id_neg.Data4[2], id_neg.Data4[3],
                                 id_neg.Data4[4], id_neg.Data4[5], id_neg.Data4[6], id_neg.Data4[7]);
                        jf = fopen(p1, "wb");
                        if (jf) { fwrite(b1, 1, (size_t)jlen, jf); fclose(jf); }
                        IBackgroundCopyJob *jneg = NULL;
                        CHECK(IBackgroundCopyManager_GetJob(mgr, &id_neg, &jneg) == S_OK && jneg, "R8A GetJob neg_pid");
                        if (jneg) {
                            BG_JOB_STATE st = wait_job_state(jneg, BG_JOB_STATE_TRANSFERRED, BG_JOB_STATE_ERROR, 2500);
                            CHECK(st == BG_JOB_STATE_TRANSFERRED, "R8A owner_pid=0xFFFFFFFF must be adopted (state=%d)", st);
                            IBackgroundCopyJob_Cancel(jneg);
                            IBackgroundCopyJob_Release(jneg);
                        }
                        DeleteFileA(p1);
                        DeleteFileW(tdst);

                        /* 8B: invalid priority=99 -> rejected by bits_read_job_file (BG_E_NOT_FOUND) */
                        BYTE b2[8192];
                        memcpy(b2, jbuf, (size_t)jlen);
                        uint32_t bad_prio = 99u;
                        memcpy(b2 + off_prio, &bad_prio, 4);
                        crc = 0xFFFFFFFFu;
                        for (int i = 12; i < jlen; i++) crc = crc_tab[(crc ^ b2[i]) & 0xFF] ^ (crc >> 8);
                        crc ^= 0xFFFFFFFFu;
                        memcpy(b2 + 8, &crc, 4);

                        GUID id_bp = tmpl_id;
                        id_bp.Data1 ^= 0x5A5A5678u;
                        char p2[512];
                        snprintf(p2, sizeof(p2), "Z:%s\\.titania_bits\\%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x.job",
                                 pfx, (unsigned long)id_bp.Data1, id_bp.Data2, id_bp.Data3,
                                 id_bp.Data4[0], id_bp.Data4[1], id_bp.Data4[2], id_bp.Data4[3],
                                 id_bp.Data4[4], id_bp.Data4[5], id_bp.Data4[6], id_bp.Data4[7]);
                        jf = fopen(p2, "wb");
                        if (jf) { fwrite(b2, 1, (size_t)jlen, jf); fclose(jf); }
                        IBackgroundCopyJob *jbp = NULL;
                        HRESULT hr_bp = IBackgroundCopyManager_GetJob(mgr, &id_bp, &jbp);
                        CHECK(hr_bp == BG_E_NOT_FOUND && !jbp, "R8B invalid priority=99 must be rejected hr=%#lx", (unsigned long)hr_bp);
                        if (jbp) { IBackgroundCopyJob_Cancel(jbp); IBackgroundCopyJob_Release(jbp); }
                        DeleteFileA(p2);
                    }
                }
            }
        }
    }
}

static void run_bits_tests(void)
{
    InitializeCriticalSection(&g_up_cs);
    g_bits_hold_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_bits_hit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE *dl = (BYTE *)malloc((size_t)g_bits_dl_len);
    for (int i = 0; i < g_bits_dl_len; i++) dl[i] = (BYTE)((i * 37 + 11) & 0xFF);
    g_bits_dl_data = dl;

    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    USHORT port = listen_loopback(srv);
    HANDLE th = CreateThread(NULL, 0, bits_http_server, (void *)(INT_PTR)srv, 0, NULL);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBackgroundCopyManager *mgr = NULL;
    CHECK(CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_ALL, &IID_IBackgroundCopyManager, (void **)&mgr) == S_OK && mgr,
          "CoCreateInstance BackgroundCopyManager");

    WCHAR tmp_base[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(dir, MAX_PATH, L"%lsbits1440_%lu", tmp_base, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    if (mgr) {
        test_bits_9_truncated_tmp(mgr, port, dir);
        test_bits_2_uploads(mgr, port, dir);
        test_bits_1_persistence(mgr, port, dir);
        IBackgroundCopyManager_Release(mgr);
    }

    closesocket(srv);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    RemoveDirectoryW(dir);
    CloseHandle(g_bits_hold_ev);
    CloseHandle(g_bits_hit_ev);
    DeleteCriticalSection(&g_up_cs);
    free(dl);
    CoUninitialize();
}

/* ============================================================================
 * PART 2: WebServices tests (WS-35, WS-36, W19-2, CLR-10, CLR-22, CLR-23)
 * ============================================================================ */

/* Microsoft webservices.h ABI constants & structs not in older mingw headers */
enum {
    WS_SSL_BINDING_ = 1,
    WS_TCP_SSPI_BINDING_ = 2,
    WS_HTTP_HEADER_AUTH_BINDING_ = 3,
    WS_USERNAME_BINDING_ = 4,
};
enum {
    WS_LEVEL_NONE_ = 1,
    WS_LEVEL_SIGN_ = 2,
    WS_LEVEL_ENCRYPT_ = 3,
};
typedef struct { ULONG type; } WS_CRED_BASE_;
typedef struct { ULONG type; WS_STRING user, password, domain; } WS_WIN_STRING_CRED_;
typedef struct { WS_SECURITY_BINDING binding; void *credential; } WS_TRANSPORT_BINDING_;
typedef struct {
    ULONG type;
    ULONG storeLocation;
    WS_STRING storeName;
    WS_STRING value; /* subjectName or thumbprint */
} WS_STORE_CERT_CRED_;
typedef HRESULT (WINAPI *WS_GET_CERT_CB_)(void *state, const WS_ENDPOINT_ADDRESS *targetAddress,
                                          const WS_STRING *viaUri, PCCERT_CONTEXT *cert, WS_ERROR *error);
typedef struct {
    ULONG type;
    WS_GET_CERT_CB_ getCertCallback;
    void *getCertCallbackState;
    void *issuerCb;
    void *issuerState;
} WS_CUSTOM_CERT_CRED_;
typedef HRESULT (WINAPI *WS_CERT_VAL_CB_)(PCCERT_CONTEXT certContext, void *state);
typedef struct {
    WS_CERT_VAL_CB_ callback;
    void *state;
} WS_CERT_VAL_CTX_;
typedef struct {
    ULONG type;
    void *propertyConstraints;
    ULONG propertyConstraintCount;
} WS_SEC_BINDING_CONSTRAINT_;
typedef struct {
    void *securityPropertyConstraints;
    ULONG securityPropertyConstraintCount;
    void **securityBindingConstraints;
    ULONG securityBindingConstraintCount;
} WS_SEC_CONSTRAINTS_;
typedef struct {
    WS_CHANNEL_BINDING channelBinding;
    void *channelPropertyConstraints;
    ULONG channelPropertyConstraintCount;
    const WS_SEC_CONSTRAINTS_ *securityConstraints;
    void *policyExtensions;
    ULONG policyExtensionCount;
} WS_POL_CONSTRAINTS_;
typedef struct {
    WS_ENDPOINT_ADDRESS address;
    WS_CHANNEL_BINDING channelBinding;
    WS_CHANNEL_TYPE channelType;
    const WS_SECURITY_DESCRIPTION *securityDescription;
    const void *contract;
    void *authorizationCallback;
    const void *properties;
    ULONG propertyCount;
    WS_CHANNEL_PROPERTIES channelProperties;
} WS_SVC_ENDPOINT_;
typedef struct {
    ULONG operationCount;
    WS_OPERATION_DESCRIPTION **operations;
} WS_CONTRACT_DESC_;
typedef struct {
    const WS_CONTRACT_DESC_ *contractDescription;
    void *defaultMessageHandlerCallback;
    const void *methodTable;
} WS_SVC_CONTRACT_;

/* Common SOAP operation descriptions for WS-35, WS-36, W19-2, CLR-22, CLR-23 */
typedef struct { INT32 a; INT32 b; } ADD_REQ;
typedef struct { INT32 sum; } ADD_REP;
typedef struct { WCHAR *text; } ECHO_REQ;
typedef struct { WCHAR *text; } ECHO_REP;
typedef struct { INT32 code; } NOTIFY_REQ;

static WS_XML_STRING ns_op = WS_XML_STRING_VALUE("urn:titania:b34");
static WS_XML_STRING act_add_in = WS_XML_STRING_VALUE("urn:titania:b34:Add");
static WS_XML_STRING act_add_out = WS_XML_STRING_VALUE("urn:titania:b34:AddResp");
static WS_XML_STRING act_echo_in = WS_XML_STRING_VALUE("urn:titania:b34:Echo");
static WS_XML_STRING act_echo_out = WS_XML_STRING_VALUE("urn:titania:b34:EchoResp");
static WS_XML_STRING act_notify = WS_XML_STRING_VALUE("urn:titania:b34:Notify");
static WS_XML_STRING act_fail_in = WS_XML_STRING_VALUE("urn:titania:b34:Fail");
static WS_XML_STRING act_fail_out = WS_XML_STRING_VALUE("urn:titania:b34:FailResp");

static WS_XML_STRING loc_add_req = WS_XML_STRING_VALUE("AddReq");
static WS_XML_STRING loc_add_rep = WS_XML_STRING_VALUE("AddRep");
static WS_XML_STRING loc_a = WS_XML_STRING_VALUE("a");
static WS_XML_STRING loc_b = WS_XML_STRING_VALUE("b");
static WS_XML_STRING loc_sum = WS_XML_STRING_VALUE("sum");
static WS_XML_STRING loc_echo_req = WS_XML_STRING_VALUE("EchoReq");
static WS_XML_STRING loc_echo_rep = WS_XML_STRING_VALUE("EchoRep");
static WS_XML_STRING loc_text = WS_XML_STRING_VALUE("text");
static WS_XML_STRING loc_notify_req = WS_XML_STRING_VALUE("NotifyReq");
static WS_XML_STRING loc_code = WS_XML_STRING_VALUE("code");

static WS_FIELD_DESCRIPTION f_add_a = { WS_ELEMENT_FIELD_MAPPING, &loc_a, &ns_op, WS_INT32_TYPE, NULL, offsetof(ADD_REQ, a) };
static WS_FIELD_DESCRIPTION f_add_b = { WS_ELEMENT_FIELD_MAPPING, &loc_b, &ns_op, WS_INT32_TYPE, NULL, offsetof(ADD_REQ, b) };
static WS_FIELD_DESCRIPTION *fs_add_req[] = { &f_add_a, &f_add_b };
static WS_STRUCT_DESCRIPTION sd_add_req = { sizeof(ADD_REQ), TYPE_ALIGNMENT(ADD_REQ), fs_add_req, 2, &loc_add_req, &ns_op };
static WS_ELEMENT_DESCRIPTION ed_add_req = { &loc_add_req, &ns_op, WS_STRUCT_TYPE, &sd_add_req };

static WS_FIELD_DESCRIPTION f_add_sum = { WS_ELEMENT_FIELD_MAPPING, &loc_sum, &ns_op, WS_INT32_TYPE, NULL, offsetof(ADD_REP, sum) };
static WS_FIELD_DESCRIPTION *fs_add_rep[] = { &f_add_sum };
static WS_STRUCT_DESCRIPTION sd_add_rep = { sizeof(ADD_REP), TYPE_ALIGNMENT(ADD_REP), fs_add_rep, 1, &loc_add_rep, &ns_op };
static WS_ELEMENT_DESCRIPTION ed_add_rep = { &loc_add_rep, &ns_op, WS_STRUCT_TYPE, &sd_add_rep };

static WS_MESSAGE_DESCRIPTION md_add_in = { &act_add_in, &ed_add_req };
static WS_MESSAGE_DESCRIPTION md_add_out = { &act_add_out, &ed_add_rep };
static WS_PARAMETER_DESCRIPTION pd_add[] = {
    { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF },
    { WS_PARAMETER_TYPE_NORMAL, 1, 0xFFFF },
    { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 }
};

static WS_FIELD_DESCRIPTION f_echo_in = { WS_ELEMENT_FIELD_MAPPING, &loc_text, &ns_op, WS_WSZ_TYPE, NULL, offsetof(ECHO_REQ, text) };
static WS_FIELD_DESCRIPTION *fs_echo_req[] = { &f_echo_in };
static WS_STRUCT_DESCRIPTION sd_echo_req = { sizeof(ECHO_REQ), TYPE_ALIGNMENT(ECHO_REQ), fs_echo_req, 1, &loc_echo_req, &ns_op };
static WS_ELEMENT_DESCRIPTION ed_echo_req = { &loc_echo_req, &ns_op, WS_STRUCT_TYPE, &sd_echo_req };

static WS_FIELD_DESCRIPTION f_echo_out = { WS_ELEMENT_FIELD_MAPPING, &loc_text, &ns_op, WS_WSZ_TYPE, NULL, offsetof(ECHO_REP, text) };
static WS_FIELD_DESCRIPTION *fs_echo_rep[] = { &f_echo_out };
static WS_STRUCT_DESCRIPTION sd_echo_rep = { sizeof(ECHO_REP), TYPE_ALIGNMENT(ECHO_REP), fs_echo_rep, 1, &loc_echo_rep, &ns_op };
static WS_ELEMENT_DESCRIPTION ed_echo_rep = { &loc_echo_rep, &ns_op, WS_STRUCT_TYPE, &sd_echo_rep };

static WS_MESSAGE_DESCRIPTION md_echo_in = { &act_echo_in, &ed_echo_req };
static WS_MESSAGE_DESCRIPTION md_echo_out = { &act_echo_out, &ed_echo_rep };
static WS_PARAMETER_DESCRIPTION pd_echo[] = {
    { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF },
    { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 }
};

static WS_FIELD_DESCRIPTION f_notify_code = { WS_ELEMENT_FIELD_MAPPING, &loc_code, &ns_op, WS_INT32_TYPE, NULL, offsetof(NOTIFY_REQ, code) };
static WS_FIELD_DESCRIPTION *fs_notify_req[] = { &f_notify_code };
static WS_STRUCT_DESCRIPTION sd_notify_req = { sizeof(NOTIFY_REQ), TYPE_ALIGNMENT(NOTIFY_REQ), fs_notify_req, 1, &loc_notify_req, &ns_op };
static WS_ELEMENT_DESCRIPTION ed_notify_req = { &loc_notify_req, &ns_op, WS_STRUCT_TYPE, &sd_notify_req };
static WS_MESSAGE_DESCRIPTION md_notify_in = { &act_notify, &ed_notify_req };
static WS_PARAMETER_DESCRIPTION pd_notify[] = { { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF } };

static WS_MESSAGE_DESCRIPTION md_fail_in = { &act_fail_in, &ed_notify_req };
static WS_MESSAGE_DESCRIPTION md_fail_out = { &act_fail_out, &ed_add_rep };
static WS_PARAMETER_DESCRIPTION pd_fail[] = {
    { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF },
    { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 }
};

/* --- WS-35: One-way WsCall over HTTP drains 202 Accepted / 204 No Content --- */
static DWORD WINAPI ws35_server(void *arg)
{
    SOCKET srv = (SOCKET)(INT_PTR)arg;
    SOCKET c;
    while ((c = accept(srv, NULL, NULL)) != INVALID_SOCKET) {
        char buf[8192];
        char *body = NULL;
        int blen = 0;
        while (recv_http_request(c, buf, sizeof(buf), &body, &blen) > 0) {
            if (strstr(buf, "urn:titania:b34:Notify")) {
                if (strstr(buf, "/204 ")) {
                    const char resp[] = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n";
                    send(c, resp, (int)sizeof(resp) - 1, 0);
                } else {
                    const char resp[] = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                    send(c, resp, (int)sizeof(resp) - 1, 0);
                }
            } else {
                const char soap[] =
                    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
                    "<s:Header><a:Action s:mustUnderstand=\"1\">urn:titania:b34:AddResp</a:Action></s:Header>"
                    "<s:Body><AddRep xmlns=\"urn:titania:b34\"><sum>99</sum></AddRep></s:Body></s:Envelope>";
                char resp[1024];
                int n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                                 (int)strlen(soap), soap);
                send(c, resp, n, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_ws_35_oneway_202(void)
{
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    USHORT port = listen_loopback(srv);
    HANDLE th = CreateThread(NULL, 0, ws35_server, (void *)(INT_PTR)srv, 0, NULL);

    static const WS_OPERATION_DESCRIPTION op_oneway = { 1, &md_notify_in, NULL, 0, 0, 1, pd_notify, NULL, WS_NON_RPC_LITERAL_OPERATION };
    static const WS_OPERATION_DESCRIPTION op_add = { 1, &md_add_in, &md_add_out, 0, 0, 3, pd_add, NULL, WS_NON_RPC_LITERAL_OPERATION };

    for (int variant = 0; variant < 2; variant++) {
        WS_SERVICE_PROXY *px = NULL;
        WS_HEAP *heap = NULL;
        ULONG rto = 1500;
        WS_CHANNEL_PROPERTY cp = { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &rto, sizeof(rto) };
        WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, &cp, 1, &px, NULL) == S_OK, "WS-35 create proxy");
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/%hs", port, variant ? "204" : "202");
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "WS-35 open proxy");

        INT32 code = 7;
        const void *args1[1] = { &code };
        HRESULT hr = WsCall(px, &op_oneway, args1, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK, "WS-35 one-way (%s) hr=%#lx", variant ? "204" : "202", (unsigned long)hr);

        INT32 a = 40, b = 59, sum = 0, *psum = &sum;
        const void *args2[3] = { &a, &b, &psum };
        hr = WsCall(px, &op_add, args2, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 99, "WS-35 next WsCall after %s hr=%#lx sum=%d", variant ? "204" : "202", (unsigned long)hr, sum);

        if (variant == 0) {
            /* #9a: WsCall with both inputMessageDescription and outputMessageDescription NULL must NOT drain HTTP */
            static const WS_OPERATION_DESCRIPTION op_noop = { 1, NULL, NULL, 0, 0, 0, NULL, NULL, WS_NON_RPC_LITERAL_OPERATION };
            hr = WsCall(px, &op_noop, NULL, heap, NULL, 0, NULL, NULL);
            CHECK(hr == S_OK, "WS-35 #9a null in/out WsCall hr=%#lx (want S_OK)", (unsigned long)hr);
        }

        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        WsFreeHeap(heap);
    }

    closesocket(srv);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
}

/* --- WS-36: Idle kept HTTP connection closed by server without Connection: close --- */
static volatile LONG g_ws36_calls;
static DWORD WINAPI ws36_server(void *arg)
{
    SOCKET srv = (SOCKET)(INT_PTR)arg;
    SOCKET c;
    while ((c = accept(srv, NULL, NULL)) != INVALID_SOCKET) {
        char buf[8192];
        char *body = NULL;
        int blen = 0;
        if (recv_http_request(c, buf, sizeof(buf), &body, &blen) > 0) {
            LONG seq = InterlockedIncrement(&g_ws36_calls);
            char soap[512];
            snprintf(soap, sizeof(soap),
                     "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
                     "<s:Header><a:Action s:mustUnderstand=\"1\">urn:titania:b34:AddResp</a:Action></s:Header>"
                     "<s:Body><AddRep xmlns=\"urn:titania:b34\"><sum>%ld</sum></AddRep></s:Body></s:Envelope>", seq);
            char resp[1024];
            /* Deliberately NO Connection: close header, then immediately close! */
            int n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s",
                             (int)strlen(soap), soap);
            send(c, resp, n, 0);
        }
        closesocket(c);
    }
    return 0;
}

static void test_ws_36_idle_close(void)
{
    g_ws36_calls = 0;
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    USHORT port = listen_loopback(srv);
    HANDLE th = CreateThread(NULL, 0, ws36_server, (void *)(INT_PTR)srv, 0, NULL);

    static const WS_OPERATION_DESCRIPTION op_add = { 1, &md_add_in, &md_add_out, 0, 0, 3, pd_add, NULL, WS_NON_RPC_LITERAL_OPERATION };
    WS_SERVICE_PROXY *px = NULL;
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &px, NULL) == S_OK, "WS-36 create proxy");
    WCHAR url[128];
    int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/idle", port);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
    CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "WS-36 open proxy");

    for (int i = 1; i <= 4; i++) {
        if (i == 3) Sleep(25); /* Let FIN settle before poll check */
        INT32 a = 1, b = i, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == i, "WS-36 call #%d hr=%#lx sum=%d", i, (unsigned long)hr, sum);
    }

    WsCloseServiceProxy(px, NULL, NULL);
    WsFreeServiceProxy(px);
    WsFreeHeap(heap);
    closesocket(srv);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
}

/* --- W19-2: WS_SERVICE_HOST contract operation dispatch (stubCallback + methodTable) --- */
typedef HRESULT (WINAPI *ADD_FN)(const WS_OPERATION_CONTEXT *, INT32, INT32, INT32 *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (WINAPI *ECHO_FN)(const WS_OPERATION_CONTEXT *, WCHAR *, WCHAR **, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (WINAPI *NOTIFY_FN)(const WS_OPERATION_CONTEXT *, INT32, const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (WINAPI *FAIL_FN)(const WS_OPERATION_CONTEXT *, INT32, INT32 *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

typedef struct { INT32 *a; INT32 *b; INT32 *sum; } ADD_FRAME;
typedef struct { WCHAR **in; WCHAR **out; } ECHO_FRAME;
typedef struct { INT32 *code; } NOTIFY_FRAME;
typedef struct { INT32 *code; INT32 *sum; } FAIL_FRAME;

static HRESULT WINAPI add_stub(const WS_OPERATION_CONTEXT *ctx, void *frame, const void *cb, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    ADD_FRAME *f = (ADD_FRAME *)frame;
    return ((ADD_FN)cb)(ctx, *f->a, *f->b, f->sum, ac, err);
}
static HRESULT WINAPI echo_stub(const WS_OPERATION_CONTEXT *ctx, void *frame, const void *cb, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    ECHO_FRAME *f = (ECHO_FRAME *)frame;
    return ((ECHO_FN)cb)(ctx, *f->in, f->out, ac, err);
}
static HRESULT WINAPI notify_stub(const WS_OPERATION_CONTEXT *ctx, void *frame, const void *cb, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    NOTIFY_FRAME *f = (NOTIFY_FRAME *)frame;
    return ((NOTIFY_FN)cb)(ctx, *f->code, ac, err);
}
static HRESULT WINAPI fail_stub(const WS_OPERATION_CONTEXT *ctx, void *frame, const void *cb, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    FAIL_FRAME *f = (FAIL_FRAME *)frame;
    return ((FAIL_FN)cb)(ctx, *f->code, f->sum, ac, err);
}

static volatile LONG g_w19_notify_got;
static volatile LONG g_w19_add_calls;

static HRESULT WINAPI impl_add(const WS_OPERATION_CONTEXT *ctx, INT32 a, INT32 b, INT32 *sum, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ctx; (void)ac; (void)err;
    InterlockedIncrement(&g_w19_add_calls);
    *sum = a + b;
    return S_OK;
}
static HRESULT WINAPI impl_echo(const WS_OPERATION_CONTEXT *ctx, WCHAR *in, WCHAR **out, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ac;
    WS_HEAP *heap = NULL;
    typedef HRESULT (WINAPI *get_prop_t)(const WS_OPERATION_CONTEXT *, ULONG, void *, ULONG, WS_ERROR *);
    get_prop_t gp = (get_prop_t)GetProcAddress(GetModuleHandleA("webservices"), "WsGetOperationContextProperty");
    gp(ctx, 6 /* WS_OPERATION_CONTEXT_PROPERTY_HEAP */, &heap, sizeof(heap), err);
    size_t n = in ? wcslen(in) : 0;
    WCHAR *buf = NULL;
    WsAlloc(heap, (ULONG)((n + 6) * sizeof(WCHAR)), (void **)&buf, err);
    if (!buf) return E_OUTOFMEMORY;
    swprintf(buf, n + 6, L"OK:%ls", in ? in : L"");
    *out = buf;
    return S_OK;
}
static HRESULT WINAPI impl_notify(const WS_OPERATION_CONTEXT *ctx, INT32 code, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ctx; (void)ac; (void)err;
    InterlockedExchange(&g_w19_notify_got, code);
    return S_OK;
}
static HRESULT WINAPI impl_fail(const WS_OPERATION_CONTEXT *ctx, INT32 code, INT32 *sum, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ctx; (void)code; (void)sum; (void)ac; (void)err;
    return E_FAIL;
}

static void test_w19_2_service_host_dispatch(void)
{
    HMODULE m = GetModuleHandleA("webservices");
    HRESULT (WINAPI *h_create)(const void **, USHORT, const void *, ULONG, void **, WS_ERROR *) = (void *)GetProcAddress(m, "WsCreateServiceHost");
    HRESULT (WINAPI *h_open)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *) = (void *)GetProcAddress(m, "WsOpenServiceHost");
    HRESULT (WINAPI *h_close)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *) = (void *)GetProcAddress(m, "WsCloseServiceHost");
    void (WINAPI *h_free)(void *) = (void *)GetProcAddress(m, "WsFreeServiceHost");

    static WS_OPERATION_DESCRIPTION op_add = { 1, &md_add_in, &md_add_out, 0, 0, 3, pd_add, add_stub, WS_NON_RPC_LITERAL_OPERATION };
    static WS_OPERATION_DESCRIPTION op_echo = { 1, &md_echo_in, &md_echo_out, 0, 0, 2, pd_echo, echo_stub, WS_NON_RPC_LITERAL_OPERATION };
    static WS_OPERATION_DESCRIPTION op_notify = { 1, &md_notify_in, NULL, 0, 0, 1, pd_notify, notify_stub, WS_NON_RPC_LITERAL_OPERATION };
    static WS_OPERATION_DESCRIPTION op_fail = { 1, &md_fail_in, &md_fail_out, 0, 0, 2, pd_fail, fail_stub, WS_NON_RPC_LITERAL_OPERATION };
    static WS_OPERATION_DESCRIPTION *ops[] = { &op_add, &op_echo, &op_notify, &op_fail };
    static WS_CONTRACT_DESC_ cdesc = { 4, ops };
    static struct { ADD_FN add; ECHO_FN echo; NOTIFY_FN notify; FAIL_FN fail; } mtable = { impl_add, impl_echo, impl_notify, impl_fail };
    static WS_SVC_CONTRACT_ contract = { &cdesc, NULL, &mtable };

    for (int is_tcp = 0; is_tcp < 2; is_tcp++) {
        USHORT port = free_tcp_port();
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"%hs://127.0.0.1:%u/svc", is_tcp ? "net.tcp" : "http", port);
        WS_SVC_ENDPOINT_ ep;
        memset(&ep, 0, sizeof(ep));
        ep.address.url.length = (ULONG)ulen;
        ep.address.url.chars = url;
        ep.channelBinding = is_tcp ? WS_TCP_CHANNEL_BINDING : WS_HTTP_CHANNEL_BINDING;
        ep.channelType = is_tcp ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REPLY;
        ep.contract = &contract;

        const void *eplist[1] = { &ep };
        void *host = NULL;
        g_w19_notify_got = 0;
        g_w19_add_calls = 0;
        CHECK(h_create(eplist, 1, NULL, 0, &host, NULL) == S_OK && host, "W19-2 create host tcp=%d", is_tcp);
        CHECK(h_open(host, NULL, NULL) == S_OK, "W19-2 open host tcp=%d", is_tcp);

        WS_SERVICE_PROXY *px = NULL;
        WS_HEAP *heap = NULL;
        WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
        CHECK(WsCreateServiceProxy(is_tcp ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST,
                                   is_tcp ? WS_TCP_CHANNEL_BINDING : WS_HTTP_CHANNEL_BINDING,
                                   NULL, NULL, 0, NULL, 0, &px, NULL) == S_OK, "W19-2 create proxy tcp=%d", is_tcp);
        CHECK(WsOpenServiceProxy(px, &ep.address, NULL, NULL) == S_OK, "W19-2 open proxy tcp=%d", is_tcp);

        /* Call Add twice on the same proxy/session */
        INT32 a = 17, b = 25, sum = 0, *psum = &sum;
        const void *a1[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, a1, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 42, "W19-2 Add #1 tcp=%d hr=%#lx sum=%d", is_tcp, (unsigned long)hr, sum);

        a = 100; b = 23; sum = 0;
        hr = WsCall(px, &op_add, a1, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 123, "W19-2 Add #2 tcp=%d hr=%#lx sum=%d", is_tcp, (unsigned long)hr, sum);

        /* Call Echo */
        WCHAR *ein = L"hello1440", *eout = NULL, **peout = &eout;
        const void *a2[2] = { &ein, &peout };
        hr = WsCall(px, &op_echo, a2, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && eout && !wcscmp(eout, L"OK:hello1440"), "W19-2 Echo tcp=%d hr=%#lx out=%ls", is_tcp, (unsigned long)hr, eout ? eout : L"(null)");

        /* Call one-way Notify */
        INT32 ncode = 777;
        const void *a3[1] = { &ncode };
        hr = WsCall(px, &op_notify, a3, heap, NULL, 0, NULL, NULL);
        for (int i = 0; i < 100 && g_w19_notify_got != 777; i++) Sleep(5);
        CHECK(hr == S_OK && g_w19_notify_got == 777, "W19-2 Notify tcp=%d hr=%#lx got=%ld", is_tcp, (unsigned long)hr, g_w19_notify_got);

        /* Call Fail -> expects SOAP fault (WS_E_ENDPOINT_FAULT_RECEIVED = 0x803D0013) */
        INT32 fcode = 1, fsum = 0, *pfsum = &fsum;
        const void *a4[2] = { &fcode, &pfsum };
        hr = WsCall(px, &op_fail, a4, heap, NULL, 0, NULL, NULL);
        CHECK(hr == (HRESULT)0x803D0013, "W19-2 Fail tcp=%d hr=%#lx (want 0x803D0013)", is_tcp, (unsigned long)hr);

        CHECK(g_w19_add_calls == 2, "W19-2 add_calls=%ld", g_w19_add_calls);

        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        WsFreeHeap(heap);
        h_close(host, NULL, NULL);
        h_free(host);
    }

    /* R4: OOB output field offset (off < size, off+fieldSz > size) & bogus operationCount must fault cleanly without OOB/hang */
    {
        static WS_FIELD_DESCRIPTION f_oob_sum = { WS_ELEMENT_FIELD_MAPPING, &loc_sum, &ns_op, WS_INT32_TYPE, NULL, sizeof(ADD_REP) - 2 };
        static WS_FIELD_DESCRIPTION *fs_oob_rep[] = { &f_oob_sum };
        static WS_STRUCT_DESCRIPTION sd_oob_rep = { sizeof(ADD_REP), TYPE_ALIGNMENT(ADD_REP), fs_oob_rep, 1, &loc_add_rep, &ns_op };
        static WS_ELEMENT_DESCRIPTION ed_oob_rep = { &loc_add_rep, &ns_op, WS_STRUCT_TYPE, &sd_oob_rep };
        static WS_MESSAGE_DESCRIPTION md_oob_out = { &act_add_out, &ed_oob_rep };
        static WS_OPERATION_DESCRIPTION op_oob = { 1, &md_add_in, &md_oob_out, 0, 0, 3, pd_add, add_stub, WS_NON_RPC_LITERAL_OPERATION };
        static WS_OPERATION_DESCRIPTION *oob_ops[] = { &op_oob };
        static WS_CONTRACT_DESC_ oob_cdesc = { 1, oob_ops };
        static WS_CONTRACT_DESC_ bogus_cdesc = { 0x7FFFFFFFu, (WS_OPERATION_DESCRIPTION **)(uintptr_t)0x1000 };
        static WS_SVC_CONTRACT_ c_oob = { &oob_cdesc, NULL, &mtable };
        static WS_SVC_CONTRACT_ c_bogus = { &bogus_cdesc, NULL, &mtable };
        const WS_SVC_CONTRACT_ *cs[2] = { &c_oob, &c_bogus };
        for (int k = 0; k < 2; k++) {
            USHORT port = free_tcp_port();
            WCHAR url[128];
            int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/r4_%d", port, k);
            WS_SVC_ENDPOINT_ ep;
            memset(&ep, 0, sizeof(ep));
            ep.address.url.length = (ULONG)ulen;
            ep.address.url.chars = url;
            ep.channelBinding = WS_HTTP_CHANNEL_BINDING;
            ep.channelType = WS_CHANNEL_TYPE_REPLY;
            ep.contract = cs[k];
            const void *eplist[1] = { &ep };
            void *host = NULL;
            g_w19_add_calls = 0;
            CHECK(h_create(eplist, 1, NULL, 0, &host, NULL) == S_OK && host, "R4 create host k=%d", k);
            CHECK(h_open(host, NULL, NULL) == S_OK, "R4 open host k=%d", k);
            WS_SERVICE_PROXY *px = NULL;
            WS_HEAP *heap = NULL;
            ULONG rto = 1500;
            WS_CHANNEL_PROPERTY cp = { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &rto, sizeof(rto) };
            WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
            WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, &cp, 1, &px, NULL);
            WsOpenServiceProxy(px, &ep.address, NULL, NULL);
            INT32 a = 1, b = 2, sum = 0, *psum = &sum;
            const void *args[3] = { &a, &b, &psum };
            HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
            CHECK(hr == (HRESULT)0x803D0013 && g_w19_add_calls == 0,
                  "R4 k=%d hr=%#lx calls=%ld (want fault 0x803D0013)", k, (unsigned long)hr, g_w19_add_calls);
            WsCloseServiceProxy(px, NULL, NULL);
            WsFreeServiceProxy(px);
            WsFreeHeap(heap);
            h_close(host, NULL, NULL);
            h_free(host);
        }
    }
}

/* --- CLR-10: WSDL wsp:Policy reading + WsMatchPolicyAlternative securityConstraints --- */
static void test_clr_10_wsdl_policy(void)
{
    HMODULE m = GetModuleHandleA("webservices");
    HRESULT (WINAPI *meta_create)(const void *, ULONG, void **, WS_ERROR *) = (void *)GetProcAddress(m, "WsCreateMetadata");
    HRESULT (WINAPI *meta_read)(void *, WS_XML_READER *, const WS_STRING *, WS_ERROR *) = (void *)GetProcAddress(m, "WsReadMetadata");
    HRESULT (WINAPI *meta_eps)(void *, void *, WS_ERROR *) = (void *)GetProcAddress(m, "WsGetMetadataEndpoints");
    void (WINAPI *meta_free)(void *) = (void *)GetProcAddress(m, "WsFreeMetadata");
    HRESULT (WINAPI *pol_cnt)(void *, ULONG *, WS_ERROR *) = (void *)GetProcAddress(m, "WsGetPolicyAlternativeCount");
    HRESULT (WINAPI *pol_match)(void *, ULONG, void *, BOOL, WS_HEAP *, WS_ERROR *) = (void *)GetProcAddress(m, "WsMatchPolicyAlternative");

    static const char wsdl[] =
        "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\""
        " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
        " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
        " xmlns:sp=\"http://schemas.xmlsoap.org/ws/2005/07/securitypolicy\""
        " xmlns:http=\"http://schemas.microsoft.com/ws/06/2004/policy/http\""
        " xmlns:msf=\"http://schemas.microsoft.com/ws/2006/05/framing/policy\" xmlns:tns=\"urn:test\">"
        "<wsp:Policy wsu:Id=\"SslUserPol\"><wsp:ExactlyOne>"
        "  <wsp:All><sp:TransportBinding><wsp:Policy><sp:TransportToken><wsp:Policy><sp:HttpsToken/></wsp:Policy></sp:TransportToken></wsp:Policy></sp:TransportBinding>"
        "           <sp:SignedSupportingTokens><wsp:Policy><sp:UsernameToken/></wsp:Policy></sp:SignedSupportingTokens></wsp:All>"
        "  <wsp:All><sp:TransportBinding><wsp:Policy><sp:TransportToken><wsp:Policy><sp:HttpsToken/></wsp:Policy></sp:TransportToken></wsp:Policy></sp:TransportBinding></wsp:All>"
        "</wsp:ExactlyOne></wsp:Policy>"
        "<wsp:Policy wsu:Id=\"TcpSspiPol\"><wsp:All><msf:WindowsTransportSecurity/></wsp:All></wsp:Policy>"
        "<wsp:Policy wsu:Id=\"HttpBasicPol\"><wsp:All><http:BasicAuthentication/></wsp:All></wsp:Policy>"
        "<binding name=\"B1\"><wsp:PolicyReference URI=\"#SslUserPol\"/></binding>"
        "<binding name=\"B2\"><wsp:PolicyReference URI=\"#TcpSspiPol\"/></binding>"
        "<binding name=\"B3\"><wsp:PolicyReference URI=\"#HttpBasicPol\"/></binding>"
        "<service name=\"S\">"
        "  <port name=\"P1\" binding=\"tns:B1\"><soap:address location=\"https://127.0.0.1/s1\"/></port>"
        "  <port name=\"P2\" binding=\"tns:B2\"><soap:address location=\"net.tcp://127.0.0.1/s2\"/></port>"
        "  <port name=\"P3\" binding=\"tns:B3\"><soap:address location=\"http://127.0.0.1/s3\"/></port>"
        "</service></definitions>";

    WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)wsdl, (ULONG)(sizeof(wsdl) - 1) };
    WS_XML_READER *r = NULL;
    WS_HEAP *heap = NULL;
    void *meta = NULL;
    struct { struct { WS_ENDPOINT_ADDRESS address; void *policy; void *a[7]; } *e; ULONG n; } eps = { NULL, 0 };

    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    CHECK(WsCreateReader(NULL, 0, &r, NULL) == S_OK && WsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL) == S_OK &&
          meta_create(NULL, 0, &meta, NULL) == S_OK && meta_read(meta, r, NULL, NULL) == S_OK &&
          meta_eps(meta, &eps, NULL) == S_OK && eps.n == 3, "CLR-10 read WSDL n=%lu", eps.n);
    if (eps.n == 3) {
        ULONG ac = 0;
        CHECK(pol_cnt(eps.e[0].policy, &ac, NULL) == S_OK && ac == 2, "CLR-10 P1 alternatives=%lu (want 2)", ac);

        WS_SEC_BINDING_CONSTRAINT_ c_ssl = { WS_SSL_BINDING_, NULL, 0 };
        WS_SEC_BINDING_CONSTRAINT_ c_user = { WS_USERNAME_BINDING_, NULL, 0 };
        WS_SEC_BINDING_CONSTRAINT_ c_sspi = { WS_TCP_SSPI_BINDING_, NULL, 0 };
        WS_SEC_BINDING_CONSTRAINT_ c_hdr = { WS_HTTP_HEADER_AUTH_BINDING_, NULL, 0 };
        void *list_ssl[] = { &c_ssl };
        void *list_ssl_user[] = { &c_ssl, &c_user };
        void *list_sspi[] = { &c_sspi };
        void *list_hdr[] = { &c_hdr };

        WS_SEC_CONSTRAINTS_ sc_ssl = { NULL, 0, list_ssl, 1 };
        WS_SEC_CONSTRAINTS_ sc_ssl_user = { NULL, 0, list_ssl_user, 2 };
        WS_SEC_CONSTRAINTS_ sc_sspi = { NULL, 0, list_sspi, 1 };
        WS_SEC_CONSTRAINTS_ sc_hdr = { NULL, 0, list_hdr, 1 };

        /* P1 alt 0 requires SSL + Username */
        WS_POL_CONSTRAINTS_ pc = { WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, NULL, 0 };
        CHECK(pol_match(eps.e[0].policy, 0, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P1 alt0 rejects no security");
        CHECK(FAILED(pol_match(eps.e[0].policy, 0, &pc, TRUE, heap, NULL)), "CLR-10 P1 alt0 matchRequired fails");
        pc.securityConstraints = &sc_ssl;
        CHECK(pol_match(eps.e[0].policy, 0, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P1 alt0 rejects SSL alone");
        pc.securityConstraints = &sc_ssl_user;
        CHECK(pol_match(eps.e[0].policy, 0, &pc, FALSE, heap, NULL) == S_OK, "CLR-10 P1 alt0 matches SSL+Username");

        /* P1 alt 1 requires SSL only */
        if (ac >= 2) {
            pc.securityConstraints = NULL;
            CHECK(pol_match(eps.e[0].policy, 1, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P1 alt1 rejects no security");
            pc.securityConstraints = &sc_ssl;
            CHECK(pol_match(eps.e[0].policy, 1, &pc, FALSE, heap, NULL) == S_OK, "CLR-10 P1 alt1 matches SSL");
            pc.securityConstraints = &sc_ssl_user;
            CHECK(pol_match(eps.e[0].policy, 1, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P1 alt1 rejects SSL+Username");
        }

        /* P2 requires TCP + SSPI */
        pc.channelBinding = WS_TCP_CHANNEL_BINDING;
        pc.securityConstraints = NULL;
        CHECK(pol_match(eps.e[1].policy, 0, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P2 rejects plain TCP");
        pc.securityConstraints = &sc_sspi;
        CHECK(pol_match(eps.e[1].policy, 0, &pc, FALSE, heap, NULL) == S_OK, "CLR-10 P2 matches TCP+SSPI");

        /* P3 requires HTTP + Header Auth */
        pc.channelBinding = WS_HTTP_CHANNEL_BINDING;
        pc.securityConstraints = NULL;
        CHECK(pol_match(eps.e[2].policy, 0, &pc, FALSE, heap, NULL) == S_FALSE, "CLR-10 P3 rejects plain HTTP");
        pc.securityConstraints = &sc_hdr;
        CHECK(pol_match(eps.e[2].policy, 0, &pc, FALSE, heap, NULL) == S_OK, "CLR-10 P3 matches HTTP+HeaderAuth");
    }
    if (meta) meta_free(meta);
    if (r) WsFreeReader(r);

    /* R1 (32 distinct 2-alt PolicyReferences -> bounded & deduped, no 2^32 OOM) + #9b (<port> without <address> must not overwrite prior port) */
    {
        char big_wsdl[16384];
        int pos = snprintf(big_wsdl, sizeof(big_wsdl),
            "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\""
            " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
            " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
            " xmlns:sp=\"http://schemas.xmlsoap.org/ws/2005/07/securitypolicy\""
            " xmlns:http=\"http://schemas.microsoft.com/ws/06/2004/policy/http\" xmlns:tns=\"urn:test\">");
        for (int i = 0; i < 32; i++)
            pos += snprintf(big_wsdl + pos, sizeof(big_wsdl) - (size_t)pos,
                "<wsp:Policy wsu:Id=\"T%d\"><wsp:ExactlyOne><wsp:All><sp:HttpsToken/></wsp:All><wsp:All><sp:UsernameToken/></wsp:All></wsp:ExactlyOne></wsp:Policy>", i);
        pos += snprintf(big_wsdl + pos, sizeof(big_wsdl) - (size_t)pos,
            "<wsp:Policy wsu:Id=\"SslOnly\"><wsp:All><sp:HttpsToken/></wsp:All></wsp:Policy>"
            "<binding name=\"B32\">");
        for (int i = 0; i < 32; i++)
            pos += snprintf(big_wsdl + pos, sizeof(big_wsdl) - (size_t)pos, "<wsp:PolicyReference URI=\"#T%d\"/>", i);
        pos += snprintf(big_wsdl + pos, sizeof(big_wsdl) - (size_t)pos,
            "</binding>"
            "<binding name=\"BSsl\"><wsp:PolicyReference URI=\"#SslOnly\"/></binding>"
            "<service name=\"S2\">"
            "  <port name=\"P32\" binding=\"tns:B32\"><soap:address location=\"https://127.0.0.1/p32\"/></port>"
            "  <port name=\"PGood\" binding=\"tns:BSsl\"><soap:address location=\"https://127.0.0.1/good\"/></port>"
            "  <port name=\"PNoAddr\" binding=\"tns:BSsl\"><wsp:Policy><wsp:All><http:BasicAuthentication/></wsp:All></wsp:Policy></port>"
            "</service></definitions>");

        WS_XML_READER_BUFFER_INPUT in2 = { { WS_XML_READER_INPUT_TYPE_BUFFER }, big_wsdl, (ULONG)pos };
        WS_XML_READER *r2 = NULL;
        void *meta2 = NULL;
        struct { struct { WS_ENDPOINT_ADDRESS address; void *policy; void *a[7]; } *e; ULONG n; } eps2 = { NULL, 0 };
        CHECK(WsCreateReader(NULL, 0, &r2, NULL) == S_OK && WsSetInput(r2, &enc.encoding, &in2.input, NULL, 0, NULL) == S_OK &&
              meta_create(NULL, 0, &meta2, NULL) == S_OK && meta_read(meta2, r2, NULL, NULL) == S_OK &&
              meta_eps(meta2, &eps2, NULL) == S_OK && eps2.n == 2, "R1/#9b read WSDL n=%lu", eps2.n);
        if (eps2.n == 2) {
            ULONG ac2 = 0;
            CHECK(pol_cnt(eps2.e[0].policy, &ac2, NULL) == S_OK && ac2 >= 1 && ac2 <= 32 && ac2 == 3,
                  "R1 32x TwoAlt deduped count=%lu (want 3)", ac2);
            WS_SEC_BINDING_CONSTRAINT_ c_ssl = { WS_SSL_BINDING_, NULL, 0 };
            void *list_ssl[] = { &c_ssl };
            WS_SEC_CONSTRAINTS_ sc_ssl = { NULL, 0, list_ssl, 1 };
            WS_POL_CONSTRAINTS_ pc = { WS_HTTP_CHANNEL_BINDING, NULL, 0, &sc_ssl, NULL, 0 };
            CHECK(pol_match(eps2.e[1].policy, 0, &pc, FALSE, heap, NULL) == S_OK,
                  "#9b PGood must keep SSL-only policy (not overwritten by PNoAddr)");
        }
        if (meta2) meta_free(meta2);
        if (r2) WsFreeReader(r2);
    }

    WsFreeHeap(heap);
}

/* --- CLR-22: HTTP Header Auth (Basic, Digest, NTLM, Negotiate) + 401 mapping --- */
static CRITICAL_SECTION g_clr22_cs;
static char g_clr22_cnonce[2][64];
static int g_clr22_cnonce_n;
static volatile LONG g_clr22_injected_seen;
static volatile LONG g_clr22_bad_digest_sent;

static DWORD WINAPI clr22_http_client(void *arg)
{
    SOCKET c = (SOCKET)(INT_PTR)arg;
    char buf[8192];
    char *body = NULL;
    int blen = 0;
    CredHandle srv_cred = {0, 0};
    CtxtHandle srv_ctx = {0, 0};
    BOOL have_cred = FALSE, have_ctx = FALSE;
    int nego_fb_stage = 0;
    const char soap_ok[] =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
        "<s:Header><a:Action s:mustUnderstand=\"1\">urn:titania:b34:AddResp</a:Action></s:Header>"
        "<s:Body><AddRep xmlns=\"urn:titania:b34\"><sum>55</sum></AddRep></s:Body></s:Envelope>";

    while (recv_http_request(c, buf, sizeof(buf), &body, &blen) > 0) {
        char auth[2048] = "";
        get_http_header(buf, "Authorization", auth, sizeof(auth));
        if (strstr(buf, "X-Injected:")) InterlockedIncrement(&g_clr22_injected_seen);
        if (!strncmp(buf, "POST /err_", 10)) {
            const char *hdr = "Basic realm=\"r\"";
            if (!strncmp(buf, "POST /err_digest ", 17)) hdr = "Digest realm=\"r\", nonce=\"abc123\", qop=\"auth\"";
            else if (!strncmp(buf, "POST /err_ntlm ", 15)) hdr = "NTLM";
            else if (!strncmp(buf, "POST /err_nego ", 15)) hdr = "Negotiate";
            char resp[256];
            int n = snprintf(resp, sizeof(resp), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: %s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", hdr);
            send(c, resp, n, 0);
        } else if (!strncmp(buf, "POST /basic ", 12)) {
            /* "alice:s3cr3t" -> "YWxpY2U6czNjcjN0" */
            if (!strcmp(auth, "Basic YWxpY2U6czNjcjN0")) {
                char resp[1024];
                int n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                                 (int)strlen(soap_ok), soap_ok);
                send(c, resp, n, 0);
            } else {
                const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
            }
        } else if (!strncmp(buf, "POST /digest ", 13) || !strncmp(buf, "POST /multi_digest ", 19)) {
            BOOL is_multi = !strncmp(buf, "POST /multi_digest ", 19);
            if (!strncmp(auth, "Digest ", 7) && strstr(auth, "username=\"alice\"") && strstr(auth, "realm=\"test\"") &&
                strstr(auth, "nonce=\"n1440\"") && strstr(auth, "response=\"")) {
                const char *cn = strstr(auth, "cnonce=\"");
                if (cn && !is_multi) {
                    cn += 8;
                    const char *ce = strchr(cn, '"');
                    EnterCriticalSection(&g_clr22_cs);
                    if (ce && g_clr22_cnonce_n < 2) {
                        int cl = (int)(ce - cn);
                        if (cl >= 63) cl = 63;
                        memcpy(g_clr22_cnonce[g_clr22_cnonce_n], cn, (size_t)cl);
                        g_clr22_cnonce[g_clr22_cnonce_n][cl] = 0;
                        g_clr22_cnonce_n++;
                    }
                    LeaveCriticalSection(&g_clr22_cs);
                }
                char resp[1024];
                int n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                                 (int)strlen(soap_ok), soap_ok);
                send(c, resp, n, 0);
            } else if (is_multi) {
                const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r, x\", Digest realm=\"test\", nonce=\"n1440\", qop=\"auth\"\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
            } else {
                const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"test\", nonce=\"n1440\", qop=\"auth\"\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
            }
        } else if (!strncmp(buf, "POST /digest_bad ", 17)) {
            if (auth[0]) InterlockedIncrement(&g_clr22_bad_digest_sent);
            const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=evil\"quote, nonce=n1440, qop=auth\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
            send(c, resp, (int)sizeof(resp) - 1, 0);
        } else if (!strncmp(buf, "POST /nego_fb ", 14)) {
            /* Force Negotiate Type1->Type2->Type3, then reject with 401 WWW-Authenticate: NTLM to test clean SSPI fallback */
            if (nego_fb_stage == 0) {
                if (!_strnicmp(auth, "Negotiate ", 10)) {
                    BYTE tok_in[4096], tok_out[4096];
                    int in_len = b64_decode(auth + 10, tok_in, sizeof(tok_in));
                    TimeStamp ts;
                    if (in_len > 0 && AcquireCredentialsHandleA(NULL, (char *)"Negotiate", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &srv_cred, &ts) == SEC_E_OK) {
                        have_cred = TRUE;
                        SecBuffer ib = { (DWORD)in_len, SECBUFFER_TOKEN, tok_in };
                        SecBuffer ob = { sizeof(tok_out), SECBUFFER_TOKEN, tok_out };
                        SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
                        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                        ULONG attr = 0;
                        SECURITY_STATUS st = AcceptSecurityContext(&srv_cred, NULL, &id, 0, SECURITY_NATIVE_DREP, &srv_ctx, &od, &attr, &ts);
                        have_ctx = TRUE;
                        if (st == SEC_I_CONTINUE_NEEDED && ob.cbBuffer > 0) {
                            char b64[8192], resp[8500];
                            b64_encode(tok_out, (int)ob.cbBuffer, b64, sizeof(b64));
                            int n = snprintf(resp, sizeof(resp), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate %s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", b64);
                            send(c, resp, n, 0);
                            nego_fb_stage = 1;
                            continue;
                        }
                    }
                    break;
                }
                const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate, NTLM\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
            } else if (nego_fb_stage == 1 && !_strnicmp(auth, "Negotiate ", 10)) {
                /* Reject completed Negotiate Type 3 and challenge with NTLM */
                if (have_ctx) { DeleteSecurityContext(&srv_ctx); have_ctx = FALSE; }
                if (have_cred) { FreeCredentialsHandle(&srv_cred); have_cred = FALSE; }
                nego_fb_stage = 2;
                const char resp[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
            } else if (nego_fb_stage == 2 && !_strnicmp(auth, "NTLM ", 5)) {
                BYTE tok_in[4096], tok_out[4096];
                int in_len = b64_decode(auth + 5, tok_in, sizeof(tok_in));
                if (in_len <= 0) break;
                if (!have_cred) {
                    TimeStamp ts;
                    if (AcquireCredentialsHandleA(NULL, (char *)"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &srv_cred, &ts) != SEC_E_OK) break;
                    have_cred = TRUE;
                }
                SecBuffer ib = { (DWORD)in_len, SECBUFFER_TOKEN, tok_in };
                SecBuffer ob = { sizeof(tok_out), SECBUFFER_TOKEN, tok_out };
                SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
                SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
                ULONG attr = 0;
                TimeStamp ts;
                SECURITY_STATUS st = AcceptSecurityContext(&srv_cred, have_ctx ? &srv_ctx : NULL, &id, 0, SECURITY_NATIVE_DREP, &srv_ctx, &od, &attr, &ts);
                have_ctx = TRUE;
                if (st == SEC_I_CONTINUE_NEEDED && ob.cbBuffer > 0) {
                    char b64[8192], resp[8500];
                    b64_encode(tok_out, (int)ob.cbBuffer, b64, sizeof(b64));
                    int n = snprintf(resp, sizeof(resp), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM %s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", b64);
                    send(c, resp, n, 0);
                } else if (st == SEC_E_OK) {
                    char resp[1024];
                    int n = snprintf(resp, sizeof(resp),
                                     "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                                     (int)strlen(soap_ok), soap_ok);
                    send(c, resp, n, 0);
                } else {
                    break;
                }
            } else {
                const char resp[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
                break;
            }
        } else if (!strncmp(buf, "POST /ntlm ", 11) || !strncmp(buf, "POST /nego ", 11)) {
            BOOL is_nego = !strncmp(buf, "POST /nego ", 11);
            const char *scheme = is_nego ? "Negotiate" : "NTLM";
            size_t slen = strlen(scheme);
            if (_strnicmp(auth, scheme, slen) != 0 || auth[slen] != ' ') {
                char resp[256];
                int n = snprintf(resp, sizeof(resp), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: %s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", scheme);
                send(c, resp, n, 0);
                continue;
            }
            BYTE tok_in[4096], tok_out[4096];
            int in_len = b64_decode(auth + slen + 1, tok_in, sizeof(tok_in));
            if (in_len <= 0) break;
            if (!have_cred) {
                TimeStamp ts;
                if (AcquireCredentialsHandleA(NULL, (char *)scheme, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &srv_cred, &ts) != SEC_E_OK) break;
                have_cred = TRUE;
            }
            SecBuffer ib = { (DWORD)in_len, SECBUFFER_TOKEN, tok_in };
            SecBuffer ob = { sizeof(tok_out), SECBUFFER_TOKEN, tok_out };
            SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            ULONG attr = 0;
            TimeStamp ts;
            SECURITY_STATUS st = AcceptSecurityContext(&srv_cred, have_ctx ? &srv_ctx : NULL, &id, 0, SECURITY_NATIVE_DREP, &srv_ctx, &od, &attr, &ts);
            have_ctx = TRUE;
            if (st == SEC_I_CONTINUE_NEEDED && ob.cbBuffer > 0) {
                char b64[8192], resp[8500];
                b64_encode(tok_out, (int)ob.cbBuffer, b64, sizeof(b64));
                int n = snprintf(resp, sizeof(resp), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: %s %s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", scheme, b64);
                send(c, resp, n, 0);
            } else if (st == SEC_E_OK) {
                char resp[1024];
                int n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                                 (int)strlen(soap_ok), soap_ok);
                send(c, resp, n, 0);
            } else {
                const char resp[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, resp, (int)sizeof(resp) - 1, 0);
                break;
            }
        }
    }
    if (have_ctx) DeleteSecurityContext(&srv_ctx);
    if (have_cred) FreeCredentialsHandle(&srv_cred);
    closesocket(c);
    return 0;
}

static DWORD WINAPI clr22_http_server(void *arg)
{
    SOCKET srv = (SOCKET)(INT_PTR)arg;
    SOCKET c;
    while ((c = accept(srv, NULL, NULL)) != INVALID_SOCKET) {
        HANDLE h = CreateThread(NULL, 0, clr22_http_client, (void *)(INT_PTR)c, 0, NULL);
        if (h) CloseHandle(h);
        else closesocket(c);
    }
    return 0;
}

static void test_clr_22_http_auth(void)
{
    InitializeCriticalSection(&g_clr22_cs);
    g_clr22_cnonce_n = 0;
    memset(g_clr22_cnonce, 0, sizeof(g_clr22_cnonce));
    g_clr22_injected_seen = 0;
    g_clr22_bad_digest_sent = 0;
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    USHORT port = listen_loopback(srv);
    HANDLE th = CreateThread(NULL, 0, clr22_http_server, (void *)(INT_PTR)srv, 0, NULL);

    static const WS_OPERATION_DESCRIPTION op_add = { 1, &md_add_in, &md_add_out, 0, 0, 3, pd_add, NULL, WS_NON_RPC_LITERAL_OPERATION };
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);

    /* 22A: 401 WWW-Authenticate mapping without auth binding */
    static const struct { const char *path; HRESULT want; } errs[] = {
        { "/err_basic",  (HRESULT)0x803D001C }, /* WS_E_SERVER_REQUIRES_BASIC_AUTH */
        { "/err_digest", (HRESULT)0x803D001D }, /* WS_E_SERVER_REQUIRES_DIGEST_AUTH */
        { "/err_ntlm",   (HRESULT)0x803D001E }, /* WS_E_SERVER_REQUIRES_NTLM_AUTH */
        { "/err_nego",   (HRESULT)0x803D001F }, /* WS_E_SERVER_REQUIRES_NEGOTIATE_AUTH */
    };
    for (int i = 0; i < 4; i++) {
        WS_SERVICE_PROXY *px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &px, NULL);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u%hs", port, errs[i].path);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == errs[i].want, "CLR-22 401 mapping %s got=%#lx want=%#lx", errs[i].path, (unsigned long)hr, (unsigned long)errs[i].want);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* 22B: Basic, Digest, NTLM, Negotiate login over HTTP */
    static const struct { const char *path; ULONG scheme; BOOL use_default; } logins[] = {
        { "/basic",  2 /* BASIC */,     FALSE },
        { "/digest", 4 /* DIGEST */,    FALSE },
        { "/ntlm",   8 /* NTLM */,      TRUE  },
        { "/nego",   16 /* NEGOTIATE */, TRUE },
    };
    ULONG level_none = WS_LEVEL_NONE_;
    WS_SECURITY_PROPERTY unprot = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &level_none, sizeof(level_none) };
    WS_WIN_STRING_CRED_ str_cred = { 1, WS_STRING_VALUE(L"alice"), WS_STRING_VALUE(L"s3cr3t"), WS_STRING_VALUE(L"") };
    WS_CRED_BASE_ def_cred = { 2 /* WS_DEFAULT_WINDOWS_INTEGRATED_AUTH_CREDENTIAL_TYPE */ };

    for (int i = 0; i < 4; i++) {
        ULONG sc = logins[i].scheme;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, logins[i].use_default ? (void *)&def_cred : (void *)&str_cred };
        WS_SECURITY_BINDING *blist[1] = { &hb.binding };
        WS_SECURITY_DESCRIPTION sd = { blist, 1, &unprot, 1 };

        WS_SERVICE_PROXY *px = NULL;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL) == S_OK && px,
              "CLR-22 create proxy %s", logins[i].path);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u%hs", port, logins[i].path);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "CLR-22 open proxy %s", logins[i].path);

        INT32 a = 20, b = 35, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 55, "CLR-22 login %s hr=%#lx sum=%d", logins[i].path, (unsigned long)hr, sum);

        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* R2A: Second Digest login verifies random cnonce (not hardcoded "7f3a91c2b4e8d015" and differs across logins) */
    {
        ULONG sc = 4 /* DIGEST */;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, (void *)&str_cred };
        WS_SECURITY_BINDING *blist[1] = { &hb.binding };
        WS_SECURITY_DESCRIPTION sd = { blist, 1, &unprot, 1 };
        WS_SERVICE_PROXY *px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/digest", port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        CHECK(WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL) == S_OK && sum == 55, "R2A second digest login");
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        EnterCriticalSection(&g_clr22_cs);
        CHECK(g_clr22_cnonce_n == 2 && strcmp(g_clr22_cnonce[0], "7f3a91c2b4e8d015") != 0 &&
              strcmp(g_clr22_cnonce[0], g_clr22_cnonce[1]) != 0,
              "R2A Digest cnonce must be random (got '%s' vs '%s')", g_clr22_cnonce[0], g_clr22_cnonce[1]);
        LeaveCriticalSection(&g_clr22_cs);
    }

    /* R2B: Digest CRLF/quote injection refused both in server realm and in client username */
    {
        ULONG sc = 4 /* DIGEST */;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, (void *)&str_cred };
        WS_SECURITY_BINDING *blist[1] = { &hb.binding };
        WS_SECURITY_DESCRIPTION sd = { blist, 1, &unprot, 1 };
        WS_SERVICE_PROXY *px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/digest_bad", port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == (HRESULT)0x803D001D && g_clr22_bad_digest_sent == 0,
              "R2B bad server Digest realm refused hr=%#lx sent=%ld", (unsigned long)hr, g_clr22_bad_digest_sent);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);

        WS_WIN_STRING_CRED_ evil_cred = { 1, WS_STRING_VALUE(L"alice\r\nX-Injected: 1"), WS_STRING_VALUE(L"s3cr3t"), WS_STRING_VALUE(L"") };
        WS_TRANSPORT_BINDING_ hb2 = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, (void *)&evil_cred };
        blist[0] = &hb2.binding;
        px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        ulen = swprintf(url, 128, L"http://127.0.0.1:%u/digest", port);
        ep.url.length = (ULONG)ulen;
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == (HRESULT)0x803D001D && g_clr22_injected_seen == 0,
              "R2B CRLF user refused hr=%#lx injected=%ld", (unsigned long)hr, g_clr22_injected_seen);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* R3A: Single-line multi-scheme WWW-Authenticate: Basic realm="r, x", Digest ... */
    {
        ULONG sc = 4 /* DIGEST */;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, (void *)&str_cred };
        WS_SECURITY_BINDING *blist[1] = { &hb.binding };
        WS_SECURITY_DESCRIPTION sd = { blist, 1, &unprot, 1 };
        WS_SERVICE_PROXY *px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/multi_digest", port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 55, "R3A multi-scheme WWW-Authenticate Digest hr=%#lx sum=%d", (unsigned long)hr, sum);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* R3B: Negotiate rejected after Type 3 -> clean SSPI reset & fallback to NTLM */
    {
        ULONG sc = 8 | 16 /* NTLM | NEGOTIATE */;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, (void *)&def_cred };
        WS_SECURITY_BINDING *blist[1] = { &hb.binding };
        WS_SECURITY_DESCRIPTION sd = { blist, 1, &unprot, 1 };
        WS_SERVICE_PROXY *px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/nego_fb", port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };
        WsOpenServiceProxy(px, &ep, NULL, NULL);
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 55, "R3B Negotiate->NTLM SSPI fallback hr=%#lx sum=%d", (unsigned long)hr, sum);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    WsFreeHeap(heap);
    closesocket(srv);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    DeleteCriticalSection(&g_clr22_cs);
}

/* --- CLR-23: SSL localCertCredential (mTLS) + CERTIFICATE_VALIDATION_CALLBACK_CONTEXT --- */
static PCCERT_CONTEXT g_srv_cert;
static PCCERT_CONTEXT g_cli_cert;
static volatile LONG g_tls_got_client_cert;
static volatile LONG g_tls_got_http_req;
static volatile LONG g_val_cb_called;
static volatile LONG g_val_cb_matched_srv;
static HRESULT g_val_cb_ret;
static int g_val_cb_state_cookie = 0x1440BEEF;

static PCCERT_CONTEXT make_self_cert(const char *cn, const WCHAR *container)
{
    BYTE name[128];
    DWORD n = sizeof(name);
    HCRYPTPROV p = 0;
    HCRYPTKEY k = 0;
    if (!CertStrToNameA(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name, &n, NULL)) return NULL;
    CryptAcquireContextW(&p, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&p, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return NULL;
    if (!CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k)) { CryptReleaseContext(p, 0); return NULL; }
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)container, (LPWSTR)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CERT_NAME_BLOB subj = { n, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
    return c;
}

static DWORD WINAPI clr23_tls_client(void *arg)
{
    SOCKET c = (SOCKET)(INT_PTR)arg;
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &g_srv_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle cred = {0, 0};
    CtxtHandle ctx = {0, 0};
    TimeStamp ts;
    if (AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) != SEC_E_OK) {
        closesocket(c);
        return 0;
    }

    BYTE inbuf[32768], outbuf[32768];
    int inlen = 0;
    BOOL have_ctx = FALSE;
    SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (inlen == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
            int n = recv(c, (char *)inbuf + inlen, (int)sizeof(inbuf) - inlen, 0);
            if (n <= 0) break;
            inlen += n;
        }
        SecBuffer ib[2] = { { (DWORD)inlen, SECBUFFER_TOKEN, inbuf }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBuffer ob = { sizeof(outbuf), SECBUFFER_TOKEN, outbuf };
        SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        ULONG attr = 0;
        st = AcceptSecurityContext(&cred, have_ctx ? &ctx : NULL, &id, ASC_REQ_STREAM | ASC_REQ_MUTUAL_AUTH, 0, &ctx, &od, &attr, &ts);
        have_ctx = TRUE;
        if (ob.cbBuffer > 0) send(c, (const char *)outbuf, (int)ob.cbBuffer, 0);
        if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
        if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0) {
            memmove(inbuf, inbuf + (inlen - (int)ib[1].cbBuffer), ib[1].cbBuffer);
            inlen = (int)ib[1].cbBuffer;
        } else {
            inlen = 0;
        }
        if (st != SEC_I_CONTINUE_NEEDED) break;
    }

    if (st == SEC_E_OK) {
        PCCERT_CONTEXT peer = NULL;
        if (QueryContextAttributesA(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer) == SEC_E_OK && peer) {
            if (CertCompareCertificate(X509_ASN_ENCODING, peer->pCertInfo, g_cli_cert->pCertInfo))
                InterlockedIncrement(&g_tls_got_client_cert);
            CertFreeCertificateContext(peer);
        }

        SecPkgContext_StreamSizes sz;
        QueryContextAttributesA(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz);

        /* Read encrypted HTTP request */
        char plain[8192];
        int plen = 0;
        while (plen < (int)sizeof(plain) - 1) {
            if (inlen == 0) {
                int n = recv(c, (char *)inbuf, sizeof(inbuf), 0);
                if (n <= 0) break;
                inlen = n;
            }
            SecBuffer db[4] = { { (DWORD)inlen, SECBUFFER_DATA, inbuf }, {0,0,0}, {0,0,0}, {0,0,0} };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            SECURITY_STATUS dst = DecryptMessage(&ctx, &dd, 0, NULL);
            if (dst == SEC_E_INCOMPLETE_MESSAGE) {
                int n = recv(c, (char *)inbuf + inlen, (int)sizeof(inbuf) - inlen, 0);
                if (n <= 0) break;
                inlen += n;
                continue;
            }
            if (dst != SEC_E_OK) break;
            if (db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer > 0) {
                int cp = (int)db[1].cbBuffer;
                if (plen + cp >= (int)sizeof(plain)) cp = (int)sizeof(plain) - 1 - plen;
                memcpy(plain + plen, db[1].pvBuffer, (size_t)cp);
                plen += cp;
                plain[plen] = 0;
            }
            if (db[3].BufferType == SECBUFFER_EXTRA && db[3].cbBuffer > 0) {
                memmove(inbuf, db[3].pvBuffer, db[3].cbBuffer);
                inlen = (int)db[3].cbBuffer;
            } else {
                inlen = 0;
            }
            if (strstr(plain, "Envelope>")) {
                InterlockedIncrement(&g_tls_got_http_req);
                const char soap_ok[] =
                    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
                    "<s:Header><a:Action s:mustUnderstand=\"1\">urn:titania:b34:AddResp</a:Action></s:Header>"
                    "<s:Body><AddRep xmlns=\"urn:titania:b34\"><sum>88</sum></AddRep></s:Body></s:Envelope>";
                char resp[1024];
                int rlen;
                if (strstr(plain, "POST /https_basic ") && !strstr(plain, "Authorization: Basic YWxpY2U6czNjcjN0")) {
                    rlen = snprintf(resp, sizeof(resp),
                                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"tls\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                } else {
                    rlen = snprintf(resp, sizeof(resp),
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                                    (int)strlen(soap_ok), soap_ok);
                }
                memcpy(outbuf + sz.cbHeader, resp, (size_t)rlen);
                SecBuffer eb[4] = {
                    { sz.cbHeader, SECBUFFER_STREAM_HEADER, outbuf },
                    { (DWORD)rlen, SECBUFFER_DATA, outbuf + sz.cbHeader },
                    { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, outbuf + sz.cbHeader + rlen },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                if (EncryptMessage(&ctx, 0, &ed, 0) == SEC_E_OK)
                    send(c, (const char *)outbuf, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer), 0);
                break;
            }
        }
    }
    if (have_ctx) DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
    closesocket(c);
    return 0;
}

static DWORD WINAPI clr23_tls_server(void *arg)
{
    SOCKET srv = (SOCKET)(INT_PTR)arg;
    SOCKET c;
    while ((c = accept(srv, NULL, NULL)) != INVALID_SOCKET) {
        HANDLE h = CreateThread(NULL, 0, clr23_tls_client, (void *)(INT_PTR)c, 0, NULL);
        if (h) CloseHandle(h);
        else closesocket(c);
    }
    return 0;
}

static HRESULT WINAPI test_get_cert_cb(void *state, const WS_ENDPOINT_ADDRESS *target, const WS_STRING *via, PCCERT_CONTEXT *cert, WS_ERROR *err)
{
    (void)target; (void)via; (void)err;
    if (state != &g_val_cb_state_cookie) return E_UNEXPECTED;
    *cert = CertDuplicateCertificateContext(g_cli_cert);
    return *cert ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI test_cert_val_cb(PCCERT_CONTEXT certContext, void *state)
{
    InterlockedIncrement(&g_val_cb_called);
    if (state == &g_val_cb_state_cookie && certContext &&
        CertCompareCertificate(X509_ASN_ENCODING, certContext->pCertInfo, g_srv_cert->pCertInfo))
        InterlockedIncrement(&g_val_cb_matched_srv);
    if (certContext) CertFreeCertificateContext(certContext);
    return g_val_cb_ret;
}

static WS_CHANNEL *g_r5_ch;
static HRESULT WINAPI r5_get_cert_close_cb(void *state, const WS_ENDPOINT_ADDRESS *target, const WS_STRING *via, PCCERT_CONTEXT *cert, WS_ERROR *err)
{
    (void)state; (void)target; (void)via; (void)cert; (void)err;
    WsCloseChannel(g_r5_ch, NULL, NULL);
    return E_ABORT;
}

static HRESULT WINAPI r5_cert_val_close_cb(PCCERT_CONTEXT certContext, void *state)
{
    (void)state;
    if (certContext) CertFreeCertificateContext(certContext);
    WsCloseChannel(g_r5_ch, NULL, NULL);
    return S_OK;
}

static void test_clr_23_ssl_client_cert_and_val_cb(void)
{
    g_srv_cert = make_self_cert("CN=127.0.0.1", L"titania_b34_srv");
    g_cli_cert = make_self_cert("CN=b34-client-1440", L"titania_b34_cli");
    CHECK(g_srv_cert && g_cli_cert, "CLR-23 create self-signed certs");
    if (!g_srv_cert || !g_cli_cert) return;

    /* Put client cert into CU\My store for thumbprint & subject-name tests */
    HCERTSTORE my = CertOpenSystemStoreW(0, L"MY");
    PCCERT_CONTEXT stored_cli = NULL;
    if (my) CertAddCertificateContextToStore(my, g_cli_cert, CERT_STORE_ADD_REPLACE_EXISTING, &stored_cli);

    BYTE sha1[20];
    DWORD sha1_len = sizeof(sha1);
    WCHAR thumb_hex[48] = L"";
    if (CertGetCertificateContextProperty(g_cli_cert, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_len) && sha1_len == 20) {
        for (int i = 0; i < 20; i++) swprintf(thumb_hex + i * 2, 4, L"%02X", sha1[i]);
    }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    USHORT port = listen_loopback(srv);
    HANDLE th = CreateThread(NULL, 0, clr23_tls_server, (void *)(INT_PTR)srv, 0, NULL);

    static const WS_OPERATION_DESCRIPTION op_add = { 1, &md_add_in, &md_add_out, 0, 0, 3, pd_add, NULL, WS_NON_RPC_LITERAL_OPERATION };
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    WCHAR url[128];
    int ulen = swprintf(url, 128, L"https://127.0.0.1:%u/mtls", port);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)ulen, url }, NULL, NULL, NULL };

    ULONG ignore = 1 | 2 | 4 | 8 | 16; /* ignore self-signed root/name/revocation */
    ULONG no_rev = 1;

    /* 23A: Custom cert credential + validation callback returning S_OK */
    WS_CUSTOM_CERT_CRED_ cust_cred = { 3, test_get_cert_cb, &g_val_cb_state_cookie, NULL, NULL };
    WS_CERT_VAL_CTX_ val_ctx = { test_cert_val_cb, &g_val_cb_state_cookie };
    WS_SECURITY_BINDING_PROPERTY props[3] = {
        { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, &ignore, sizeof(ignore) },
        { WS_SECURITY_BINDING_PROPERTY_DISABLE_CERT_REVOCATION_CHECK, &no_rev, sizeof(no_rev) },
        { WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT, &val_ctx, sizeof(val_ctx) },
    };
    WS_TRANSPORT_BINDING_ ssl = { { WS_SSL_BINDING_, props, 3 }, &cust_cred };
    WS_SECURITY_BINDING *blist[1] = { &ssl.binding };
    WS_SECURITY_DESCRIPTION sd = { blist, 1, NULL, 0 };

    g_tls_got_client_cert = 0;
    g_tls_got_http_req = 0;
    g_val_cb_called = 0;
    g_val_cb_matched_srv = 0;
    g_val_cb_ret = S_OK;

    WS_SERVICE_PROXY *px = NULL;
    CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL) == S_OK && px, "CLR-23A create proxy");
    if (px) {
        CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "CLR-23A open proxy");
        INT32 a = 40, b = 48, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && sum == 88, "CLR-23A mTLS+valCb S_OK hr=%#lx sum=%d", (unsigned long)hr, sum);
        CHECK(g_tls_got_client_cert == 1, "CLR-23A server saw client cert=%ld", g_tls_got_client_cert);
        CHECK(g_val_cb_called == 1 && g_val_cb_matched_srv == 1, "CLR-23A valCb called=%ld matched=%ld", g_val_cb_called, g_val_cb_matched_srv);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* 23B: Validation callback returning E_ACCESSDENIED aborts BEFORE sending HTTP request */
    g_tls_got_http_req = 0;
    g_val_cb_called = 0;
    g_val_cb_ret = E_ACCESSDENIED;
    px = NULL;
    CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL) == S_OK && px, "CLR-23B create proxy");
    if (px) {
        CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "CLR-23B open proxy");
        INT32 a = 1, b = 2, sum = 0, *psum = &sum;
        const void *args[3] = { &a, &b, &psum };
        HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == E_ACCESSDENIED && g_val_cb_called == 1 && g_tls_got_http_req == 0,
              "CLR-23B valCb reject hr=%#lx called=%ld http_sent=%ld", (unsigned long)hr, g_val_cb_called, g_tls_got_http_req);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }

    /* 23C: Thumbprint cert credential (type=2) */
    if (thumb_hex[0]) {
        WS_STORE_CERT_CRED_ tp_cred = {
            2, CERT_SYSTEM_STORE_CURRENT_USER, WS_STRING_VALUE(L"MY"), { (ULONG)wcslen(thumb_hex), thumb_hex }
        };
        WS_TRANSPORT_BINDING_ ssl_tp = { { WS_SSL_BINDING_, props, 2 }, &tp_cred };
        blist[0] = &ssl_tp.binding;
        g_tls_got_client_cert = 0;
        px = NULL;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL) == S_OK && px, "CLR-23C create proxy");
        if (px) {
            CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "CLR-23C open proxy");
            INT32 a = 1, b = 2, sum = 0, *psum = &sum;
            const void *args[3] = { &a, &b, &psum };
            HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
            CHECK(hr == S_OK && sum == 88 && g_tls_got_client_cert == 1,
                  "CLR-23C thumbprint mTLS hr=%#lx sum=%d cli_cert=%ld", (unsigned long)hr, sum, g_tls_got_client_cert);
            WsCloseServiceProxy(px, NULL, NULL);
            WsFreeServiceProxy(px);
        }
    }

    /* 23D: Subject name cert credential (type=1) */
    {
        WS_STORE_CERT_CRED_ sn_cred = {
            1, CERT_SYSTEM_STORE_CURRENT_USER, WS_STRING_VALUE(L"MY"), WS_STRING_VALUE(L"b34-client-1440")
        };
        WS_TRANSPORT_BINDING_ ssl_sn = { { WS_SSL_BINDING_, props, 2 }, &sn_cred };
        blist[0] = &ssl_sn.binding;
        g_tls_got_client_cert = 0;
        px = NULL;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL) == S_OK && px, "CLR-23D create proxy");
        if (px) {
            CHECK(WsOpenServiceProxy(px, &ep, NULL, NULL) == S_OK, "CLR-23D open proxy");
            INT32 a = 1, b = 2, sum = 0, *psum = &sum;
            const void *args[3] = { &a, &b, &psum };
            HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
            CHECK(hr == S_OK && sum == 88 && g_tls_got_client_cert == 1,
                  "CLR-23D subject-name mTLS hr=%#lx sum=%d cli_cert=%ld", (unsigned long)hr, sum, g_tls_got_client_cert);
            WsCloseServiceProxy(px, NULL, NULL);
            WsFreeServiceProxy(px);
        }
    }

    /* 23E: CLR-22 over HTTPS (SSL + HTTP_HEADER_AUTH Basic over TLS) */
    {
        ULONG sc = 2 /* BASIC */;
        WS_SECURITY_BINDING_PROPERTY bp = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &sc, sizeof(sc) };
        WS_WIN_STRING_CRED_ str_cred = { 1, WS_STRING_VALUE(L"alice"), WS_STRING_VALUE(L"s3cr3t"), WS_STRING_VALUE(L"") };
        WS_TRANSPORT_BINDING_ ssl_plain = { { WS_SSL_BINDING_, props, 2 }, NULL };
        WS_TRANSPORT_BINDING_ hb = { { WS_HTTP_HEADER_AUTH_BINDING_, &bp, 1 }, &str_cred };
        WS_SECURITY_BINDING *bl2[2] = { &ssl_plain.binding, &hb.binding };
        WS_SECURITY_DESCRIPTION sd2 = { bl2, 2, NULL, 0 };
        WCHAR url2[128];
        int ulen2 = swprintf(url2, 128, L"https://127.0.0.1:%u/https_basic", port);
        WS_ENDPOINT_ADDRESS ep2 = { { (ULONG)ulen2, url2 }, NULL, NULL, NULL };
        px = NULL;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd2, NULL, 0, NULL, 0, &px, NULL) == S_OK && px, "CLR-22/HTTPS create proxy");
        if (px) {
            CHECK(WsOpenServiceProxy(px, &ep2, NULL, NULL) == S_OK, "CLR-22/HTTPS open proxy");
            INT32 a = 1, b = 2, sum = 0, *psum = &sum;
            const void *args[3] = { &a, &b, &psum };
            HRESULT hr = WsCall(px, &op_add, args, heap, NULL, 0, NULL, NULL);
            CHECK(hr == S_OK && sum == 88, "CLR-22/HTTPS Basic login hr=%#lx sum=%d", (unsigned long)hr, sum);
            WsCloseServiceProxy(px, NULL, NULL);
            WsFreeServiceProxy(px);
        }
    }

    /* R5A: Non-ASCII U+01xx thumbprint char (low byte matches hex) must be rejected with CRYPT_E_NOT_FOUND */
    if (thumb_hex[0]) {
        WCHAR bad_thumb[48];
        wcscpy(bad_thumb, thumb_hex);
        bad_thumb[0] = (WCHAR)(0x0100u | (bad_thumb[0] & 0xFFu));
        WS_STORE_CERT_CRED_ tp_bad = {
            2, CERT_SYSTEM_STORE_CURRENT_USER, WS_STRING_VALUE(L"MY"), { (ULONG)wcslen(bad_thumb), bad_thumb }
        };
        WS_TRANSPORT_BINDING_ ssl_bad = { { WS_SSL_BINDING_, props, 2 }, &tp_bad };
        blist[0] = &ssl_bad.binding;
        px = NULL;
        WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &sd, NULL, 0, NULL, 0, &px, NULL);
        if (px) {
            HRESULT hr = WsOpenServiceProxy(px, &ep, NULL, NULL);
            CHECK(hr == (HRESULT)0x80092004u, "R5A non-ASCII thumbprint hr=%#lx (want CRYPT_E_NOT_FOUND)", (unsigned long)hr);
            WsCloseServiceProxy(px, NULL, NULL);
            WsFreeServiceProxy(px);
        }
    }

    /* R5B: WsCloseChannel inside getCertCb must NOT self-deadlock */
    {
        WS_CUSTOM_CERT_CRED_ r5_cred = { 3, r5_get_cert_close_cb, NULL, NULL, NULL };
        WS_TRANSPORT_BINDING_ ssl_r5 = { { WS_SSL_BINDING_, props, 2 }, &r5_cred };
        blist[0] = &ssl_r5.binding;
        WS_CHANNEL *ch = NULL;
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL) == S_OK && ch, "R5B create channel");
        if (ch) {
            g_r5_ch = ch;
            HRESULT hr = WsOpenChannel(ch, &ep, NULL, NULL);
            CHECK(FAILED(hr), "R5B WsOpenChannel after close-in-getCertCb hr=%#lx", (unsigned long)hr);
            WsFreeChannel(ch);
            g_r5_ch = NULL;
        }
    }

    /* R5C: WsCloseChannel inside certValCb must NOT self-deadlock */
    {
        WS_CERT_VAL_CTX_ r5_vctx = { r5_cert_val_close_cb, NULL };
        WS_SECURITY_BINDING_PROPERTY r5_props[3] = {
            { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, &ignore, sizeof(ignore) },
            { WS_SECURITY_BINDING_PROPERTY_DISABLE_CERT_REVOCATION_CHECK, &no_rev, sizeof(no_rev) },
            { WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT, &r5_vctx, sizeof(r5_vctx) },
        };
        WS_TRANSPORT_BINDING_ ssl_r5c = { { WS_SSL_BINDING_, r5_props, 3 }, NULL };
        blist[0] = &ssl_r5c.binding;
        WS_CHANNEL *ch = NULL;
        WS_MESSAGE *msg = NULL;
        CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL) == S_OK && ch, "R5C create channel");
        if (ch) {
            g_r5_ch = ch;
            CHECK(WsOpenChannel(ch, &ep, NULL, NULL) == S_OK, "R5C open channel");
            WsCreateMessageForChannel(ch, NULL, 0, &msg, NULL);
            if (msg) {
                ADD_REQ req = { 1, 2 };
                HRESULT hr = WsSendMessage(ch, msg, &md_add_in, WS_WRITE_REQUIRED_VALUE, &req, sizeof(req), NULL, NULL);
                CHECK(hr == (HRESULT)0x803D0004u, "R5C WsSendMessage after close-in-certValCb hr=%#lx (want ABORTED)", (unsigned long)hr);
                WsFreeMessage(msg);
            }
            WsCloseChannel(ch, NULL, NULL);
            WsFreeChannel(ch);
            g_r5_ch = NULL;
        }
    }

    WsFreeHeap(heap);
    closesocket(srv);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    if (stored_cli) CertDeleteCertificateFromStore(stored_cli);
    if (my) CertCloseStore(my, 0);
    CertFreeCertificateContext(g_srv_cert);
    CertFreeCertificateContext(g_cli_cert);
}

static void run_ws_tests(void)
{
    test_ws_35_oneway_202();
    test_ws_36_idle_close();
    test_w19_2_service_host_dispatch();
    test_clr_10_wsdl_policy();
    test_clr_22_http_auth();
    test_clr_23_ssl_client_cert_and_val_cb();
}

int main(int argc, char **argv)
{
    WSADATA wd;
    WSAStartup(0x202, &wd);

    if (argc >= 6 && !strcmp(argv[1], "--bits-child"))
        return run_bits_child(argv[2], argv[3], argv[4], argv[5]);

    const char *which = argc >= 2 ? argv[1] : "all";
    if (!strcmp(which, "bits") || !strcmp(which, "all"))
        run_bits_tests();
    if (!strcmp(which, "ws") || !strcmp(which, "all"))
        run_ws_tests();

    if (!fails) printf("TEST_BITS_WEBSERVICES_1440 %s OK\n", which);
    else printf("TEST_BITS_WEBSERVICES_1440 %s FAILED (%d)\n", which, fails);
    fflush(stdout);
    return fails != 0;
}
