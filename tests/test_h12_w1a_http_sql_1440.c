/*
 * Hunt-12 Wave 1A regression tests:
 *   H12N-1  (P1): httpapi.cpp fault-safe guest copies under g_mu & native I/O thread
 *   H12N-2  (P1): odbc32.cpp tt_read_regular_file on File DSN paths (no FIFO hang / /dev/zero OOM)
 *   H12N-3  (P1): mapi32.cpp OpenStreamOnFile O_NONBLOCK + fstat/S_ISREG + EINTR
 *   H12N-4  (P1): winsqlite3.cpp tt::AppCall on callbacks + UnwindUndo on R-Tree hdr->pContext
 *   H12N-12 (P2): httpapi.cpp FromFileHandle tt_pread_all
 *   H12N-13 (P2): mapi32.cpp MapiMemoryStream / RTF / Progress / AdviseSink AppCall/UnwindUndo/off-lock/vtable probe
 */
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fails++; } } while (0)

#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION 0xC0000005u
#endif
#ifndef MAPI_E_NO_ACCESS
#define MAPI_E_NO_ACCESS ((HRESULT)0x80070005u)
#endif
#ifndef MAPI_E_INVALID_PARAMETER
#define MAPI_E_INVALID_PARAMETER ((HRESULT)0x80070057u)
#endif

/* =========================================================================
 * H12N-1 & H12N-12: httpapi.dll fault-safe async buffers & FromFileHandle
 * ========================================================================= */
typedef ULONG (WINAPI *pfn_HttpInitialize)(HTTPAPI_VERSION, ULONG, PVOID);
typedef ULONG (WINAPI *pfn_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *pfn_HttpCreateHttpHandle)(PHANDLE, ULONG);
typedef ULONG (WINAPI *pfn_HttpAddUrl)(HANDLE, PCWSTR, PVOID);
typedef ULONG (WINAPI *pfn_HttpRemoveUrl)(HANDLE, PCWSTR);
typedef ULONG (WINAPI *pfn_HttpReceiveHttpRequest)(HANDLE, HTTP_REQUEST_ID, ULONG, PHTTP_REQUEST, ULONG, PULONG, LPOVERLAPPED);
typedef ULONG (WINAPI *pfn_HttpReceiveRequestEntityBody)(HANDLE, HTTP_REQUEST_ID, ULONG, PVOID, ULONG, PULONG, LPOVERLAPPED);
typedef ULONG (WINAPI *pfn_HttpSendHttpResponse)(HANDLE, HTTP_REQUEST_ID, ULONG, PHTTP_RESPONSE, PHTTP_CACHE_POLICY, PULONG, PVOID, ULONG, LPOVERLAPPED, PHTTP_LOG_DATA);

typedef int (WSAAPI *pfn_WSAStartup)(WORD, LPWSADATA);
typedef int (WSAAPI *pfn_WSACleanup)(void);
typedef SOCKET (WSAAPI *pfn_socket)(int, int, int);
typedef int (WSAAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pfn_send)(SOCKET, const char *, int, int);
typedef int (WSAAPI *pfn_recv)(SOCKET, char *, int, int);
typedef int (WSAAPI *pfn_closesocket)(SOCKET);
typedef int (WSAAPI *pfn_setsockopt)(SOCKET, int, int, const char *, int);
typedef u_short (WSAAPI *pfn_htons)(u_short);
typedef u_short (WSAAPI *pfn_ntohs)(u_short);
typedef u_long (WSAAPI *pfn_htonl)(u_long);

static struct {
    pfn_WSAStartup startup;
    pfn_WSACleanup cleanup;
    pfn_socket sock;
    pfn_bind bind_fn;
    pfn_getsockname getsockname_fn;
    pfn_connect connect_fn;
    pfn_send send_fn;
    pfn_recv recv_fn;
    pfn_closesocket close_fn;
    pfn_setsockopt setsockopt_fn;
    pfn_htons htons_fn;
    pfn_ntohs ntohs_fn;
    pfn_htonl htonl_fn;
} ws;

static int load_ws2(void)
{
    HMODULE m = LoadLibraryA("ws2_32.dll");
    if (!m) return 0;
    ws.startup = (pfn_WSAStartup)GetProcAddress(m, "WSAStartup");
    ws.cleanup = (pfn_WSACleanup)GetProcAddress(m, "WSACleanup");
    ws.sock = (pfn_socket)GetProcAddress(m, "socket");
    ws.bind_fn = (pfn_bind)GetProcAddress(m, "bind");
    ws.getsockname_fn = (pfn_getsockname)GetProcAddress(m, "getsockname");
    ws.connect_fn = (pfn_connect)GetProcAddress(m, "connect");
    ws.send_fn = (pfn_send)GetProcAddress(m, "send");
    ws.recv_fn = (pfn_recv)GetProcAddress(m, "recv");
    ws.close_fn = (pfn_closesocket)GetProcAddress(m, "closesocket");
    ws.setsockopt_fn = (pfn_setsockopt)GetProcAddress(m, "setsockopt");
    ws.htons_fn = (pfn_htons)GetProcAddress(m, "htons");
    ws.ntohs_fn = (pfn_ntohs)GetProcAddress(m, "ntohs");
    ws.htonl_fn = (pfn_htonl)GetProcAddress(m, "htonl");
    return ws.startup && ws.sock && ws.bind_fn && ws.getsockname_fn && ws.connect_fn && ws.send_fn && ws.recv_fn && ws.close_fn;
}

static unsigned short pick_free_port(void)
{
    SOCKET s = ws.sock(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ws.htonl_fn(INADDR_LOOPBACK);
    sa.sin_port = 0;
    unsigned short port = 0;
    if (ws.bind_fn(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int slen = sizeof sa;
        if (ws.getsockname_fn(s, (struct sockaddr *)&sa, &slen) == 0)
            port = ws.ntohs_fn(sa.sin_port);
    }
    ws.close_fn(s);
    return port;
}

static SOCKET connect_loopback(unsigned short port)
{
    SOCKET s = ws.sock(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    DWORD tv = 4000;
    ws.setsockopt_fn(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
    ws.setsockopt_fn(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof tv);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ws.htonl_fn(INADDR_LOOPBACK);
    sa.sin_port = ws.htons_fn(port);
    if (ws.connect_fn(s, (struct sockaddr *)&sa, sizeof sa) != 0) {
        ws.close_fn(s);
        return INVALID_SOCKET;
    }
    return s;
}

static void send_all(SOCKET s, const char *data, int len)
{
    int off = 0;
    while (off < len) {
        int n = ws.send_fn(s, data + off, len - off, 0);
        if (n <= 0) break;
        off += n;
    }
}

static void test_httpapi_h12n1_h12n12(void)
{
    HMODULE hm = LoadLibraryA("httpapi.dll");
    CHECK(hm != NULL, "LoadLibraryA(httpapi.dll)");
    if (!hm || !load_ws2()) return;

    WSADATA wd;
    CHECK(ws.startup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    pfn_HttpInitialize pInit = (pfn_HttpInitialize)GetProcAddress(hm, "HttpInitialize");
    pfn_HttpTerminate pTerm = (pfn_HttpTerminate)GetProcAddress(hm, "HttpTerminate");
    pfn_HttpCreateHttpHandle pCreate = (pfn_HttpCreateHttpHandle)GetProcAddress(hm, "HttpCreateHttpHandle");
    pfn_HttpAddUrl pAddUrl = (pfn_HttpAddUrl)GetProcAddress(hm, "HttpAddUrl");
    pfn_HttpRemoveUrl pRemUrl = (pfn_HttpRemoveUrl)GetProcAddress(hm, "HttpRemoveUrl");
    pfn_HttpReceiveHttpRequest pRecvReq = (pfn_HttpReceiveHttpRequest)GetProcAddress(hm, "HttpReceiveHttpRequest");
    pfn_HttpReceiveRequestEntityBody pRecvBody = (pfn_HttpReceiveRequestEntityBody)GetProcAddress(hm, "HttpReceiveRequestEntityBody");
    pfn_HttpSendHttpResponse pSendResp = (pfn_HttpSendHttpResponse)GetProcAddress(hm, "HttpSendHttpResponse");
    CHECK(pInit && pTerm && pCreate && pAddUrl && pRemUrl && pRecvReq && pRecvBody && pSendResp, "resolve httpapi exports");

    HTTPAPI_VERSION ver = { 1, 0 };
    CHECK(pInit(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "HttpInitialize");

    HANDLE q = NULL;
    CHECK(pCreate(&q, 0) == NO_ERROR && q != NULL, "HttpCreateHttpHandle");

    WCHAR url[128] = { 0 };
    unsigned short port = 0;
    for (int i = 0; i < 16; i++) {
        port = pick_free_port();
        if (!port) continue;
        swprintf(url, 128, L"http://127.0.0.1:%u/h12/", (unsigned)port);
        if (pAddUrl(q, url, NULL) == NO_ERROR) break;
        port = 0;
    }
    CHECK(port != 0, "HttpAddUrl ephemeral port");
    if (!port) { CloseHandle(q); pTerm(HTTP_INITIALIZE_SERVER, NULL); return; }

    /* H12N-1A: async HttpReceiveHttpRequest buffer becomes PAGE_NOACCESS before request arrives */
    void *bad_req_buf = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bad_req_buf != NULL, "VirtualAlloc bad_req_buf");
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov1;
    memset(&ov1, 0, sizeof ov1);
    ov1.hEvent = ev1;

    ULONG r = pRecvReq(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)bad_req_buf, 8192, NULL, &ov1);
    CHECK(r == ERROR_IO_PENDING, "HttpReceiveHttpRequest pending got=%lu", (unsigned long)r);

    DWORD oldp = 0;
    CHECK(VirtualProtect(bad_req_buf, 8192, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect PAGE_NOACCESS");

    SOCKET c1 = connect_loopback(port);
    CHECK(c1 != INVALID_SOCKET, "connect c1");
    char raw_req[256];
    int rlen = sprintf(raw_req,
                       "POST /h12/a HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 12\r\nConnection: close\r\n\r\n",
                       (unsigned)port);
    send_all(c1, raw_req, rlen);

    DWORD wr1 = WaitForSingleObject(ev1, 3000);
    CHECK(wr1 == WAIT_OBJECT_0, "ov1 completed wr=%lu", (unsigned long)wr1);
    DWORD got1 = 0;
    BOOL ok1 = GetOverlappedResult(q, &ov1, &got1, FALSE);
    DWORD err1 = GetLastError();
    CHECK(!ok1 && err1 == ERROR_NOACCESS && (DWORD)ov1.Internal == STATUS_ACCESS_VIOLATION,
          "H12N-1A expected ERROR_NOACCESS/STATUS_ACCESS_VIOLATION ok=%d err=%lu st=0x%lx",
          (int)ok1, (unsigned long)err1, (unsigned long)ov1.Internal);
    VirtualFree(bad_req_buf, 0, MEM_RELEASE);
    CloseHandle(ev1);

    /* Request must still be queued and receivable into a valid buffer */
    BYTE good_buf[8192];
    ULONG good_bytes = 0;
    r = pRecvReq(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)good_buf, sizeof good_buf, &good_bytes, NULL);
    CHECK(r == NO_ERROR && good_bytes >= sizeof(HTTP_REQUEST_V1), "re-queued recv err=%lu", (unsigned long)r);
    HTTP_REQUEST *req = (HTTP_REQUEST *)good_buf;
    HTTP_REQUEST_ID rid = req->RequestId;
    CHECK(rid != HTTP_NULL_ID, "valid RequestId");

    /* H12N-1B: async HttpReceiveRequestEntityBody buffer becomes PAGE_NOACCESS before body arrives */
    void *bad_body_buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bad_body_buf != NULL, "VirtualAlloc bad_body_buf");
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov2;
    memset(&ov2, 0, sizeof ov2);
    ov2.hEvent = ev2;

    r = pRecvBody(q, rid, 0, bad_body_buf, 4096, NULL, &ov2);
    CHECK(r == ERROR_IO_PENDING, "HttpReceiveRequestEntityBody pending got=%lu", (unsigned long)r);
    CHECK(VirtualProtect(bad_body_buf, 4096, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect body PAGE_NOACCESS");

    const char *body_str = "hello-h12n1!";
    send_all(c1, body_str, 12);

    DWORD wr2 = WaitForSingleObject(ev2, 3000);
    CHECK(wr2 == WAIT_OBJECT_0, "ov2 completed wr=%lu", (unsigned long)wr2);
    DWORD got2 = 0;
    BOOL ok2 = GetOverlappedResult(q, &ov2, &got2, FALSE);
    DWORD err2 = GetLastError();
    CHECK(!ok2 && err2 == ERROR_NOACCESS && (DWORD)ov2.Internal == STATUS_ACCESS_VIOLATION,
          "H12N-1B expected ERROR_NOACCESS/STATUS_ACCESS_VIOLATION ok=%d err=%lu st=0x%lx",
          (int)ok2, (unsigned long)err2, (unsigned long)ov2.Internal);
    VirtualFree(bad_body_buf, 0, MEM_RELEASE);
    CloseHandle(ev2);

    /* Body bytes must not have been consumed on fault: subsequent read gets all 12 bytes */
    char body_out[32] = { 0 };
    ULONG body_got = 0;
    r = pRecvBody(q, rid, 0, body_out, sizeof body_out, &body_got, NULL);
    CHECK(r == NO_ERROR && body_got == 12 && memcmp(body_out, body_str, 12) == 0,
          "body preserved after fault err=%lu got=%lu str=%.12s", (unsigned long)r, (unsigned long)body_got, body_out);

    /* H12N-12: HttpSendHttpResponse with HttpDataChunkFromFileHandle (exact full read) */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h12", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW FromFileHandle");
    const char *fpayload = "FILE_CHUNK_PAYLOAD_H12N12";
    DWORD fplen = (DWORD)strlen(fpayload), fwr = 0;
    WriteFile(hf, fpayload, fplen, &fwr, NULL);

    HTTP_DATA_CHUNK chunk;
    memset(&chunk, 0, sizeof chunk);
    chunk.DataChunkType = HttpDataChunkFromFileHandle;
    chunk.FromFileHandle.FileHandle = hf;
    chunk.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
    chunk.FromFileHandle.ByteRange.Length.QuadPart = fplen;

    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK";
    resp.ReasonLength = 2;
    resp.EntityChunkCount = 1;
    resp.pEntityChunks = &chunk;
    ULONG sent = 0;
    r = pSendResp(q, rid, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
    CHECK(r == NO_ERROR, "HttpSendHttpResponse(FromFileHandle) err=%lu", (unsigned long)r);

    char rx[512] = { 0 };
    int total_rx = 0;
    while (total_rx < (int)sizeof(rx) - 1) {
        int n = ws.recv_fn(c1, rx + total_rx, (int)sizeof(rx) - 1 - total_rx, 0);
        if (n <= 0) break;
        total_rx += n;
    }
    CHECK(strstr(rx, fpayload) != NULL, "HTTP response contains full FromFileHandle payload");

    CloseHandle(hf);
    DeleteFileW(tmpfile);
    ws.close_fn(c1);

    /* H12N-1C (R1-3): HTTP_RECEIVE_REQUEST_FLAG_COPY_BODY fault must preserve inline body bytes */
    void *bad_copy_buf = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(bad_copy_buf != NULL, "VirtualAlloc bad_copy_buf");
    HANDLE ev3 = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov3;
    memset(&ov3, 0, sizeof ov3);
    ov3.hEvent = ev3;
    r = pRecvReq(q, HTTP_NULL_ID, HTTP_RECEIVE_REQUEST_FLAG_COPY_BODY, (PHTTP_REQUEST)bad_copy_buf, 8192, NULL, &ov3);
    CHECK(r == ERROR_IO_PENDING, "COPY_BODY pending got=%lu", (unsigned long)r);
    CHECK(VirtualProtect(bad_copy_buf, 8192, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect copy_buf PAGE_NOACCESS");

    SOCKET c2 = connect_loopback(port);
    CHECK(c2 != INVALID_SOCKET, "connect c2");
    const char *copy_body = "INLINE_BODY_OK!";
    int rlen2 = sprintf(raw_req,
                        "POST /h12/b HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 15\r\nConnection: close\r\n\r\n%s",
                        (unsigned)port, copy_body);
    send_all(c2, raw_req, rlen2);

    CHECK(WaitForSingleObject(ev3, 3000) == WAIT_OBJECT_0, "ov3 completed");
    DWORD got3 = 0;
    BOOL ok3 = GetOverlappedResult(q, &ov3, &got3, FALSE);
    CHECK(!ok3 && GetLastError() == ERROR_NOACCESS && (DWORD)ov3.Internal == STATUS_ACCESS_VIOLATION,
          "H12N-1C COPY_BODY fault ok=%d err=%lu st=0x%lx", (int)ok3, (unsigned long)GetLastError(), (unsigned long)ov3.Internal);
    VirtualFree(bad_copy_buf, 0, MEM_RELEASE);
    CloseHandle(ev3);

    BYTE good_buf2[8192];
    ULONG good_bytes2 = 0;
    r = pRecvReq(q, HTTP_NULL_ID, HTTP_RECEIVE_REQUEST_FLAG_COPY_BODY, (PHTTP_REQUEST)good_buf2, sizeof good_buf2, &good_bytes2, NULL);
    CHECK(r == NO_ERROR, "H12N-1C re-queued COPY_BODY recv err=%lu", (unsigned long)r);
    HTTP_REQUEST *req2 = (HTTP_REQUEST *)good_buf2;
    CHECK(req2->EntityChunkCount == 1 && req2->pEntityChunks &&
          req2->pEntityChunks[0].FromMemory.BufferLength == 15 &&
          memcmp(req2->pEntityChunks[0].FromMemory.pBuffer, copy_body, 15) == 0,
          "H12N-1C inline body preserved chunks=%u len=%lu",
          (unsigned)req2->EntityChunkCount,
          req2->EntityChunkCount ? (unsigned long)req2->pEntityChunks[0].FromMemory.BufferLength : 0ul);
    ws.close_fn(c2);

    pRemUrl(q, url);
    CloseHandle(q);
    pTerm(HTTP_INITIALIZE_SERVER, NULL);
    ws.cleanup();
}

/* =========================================================================
 * H12N-2: odbc32.cpp SQLReadFileDSNW / SQLWriteFileDSNW on non-regular files
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_SQLWriteFileDSNW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pfn_SQLReadFileDSNW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *);

static void test_odbc_h12n2(void)
{
    HMODULE hm = LoadLibraryA("odbccp32.dll");
    CHECK(hm != NULL, "LoadLibraryA(odbccp32.dll)");
    if (!hm) return;

    pfn_SQLWriteFileDSNW pWrite = (pfn_SQLWriteFileDSNW)GetProcAddress(hm, "SQLWriteFileDSNW");
    pfn_SQLReadFileDSNW pRead = (pfn_SQLReadFileDSNW)GetProcAddress(hm, "SQLReadFileDSNW");
    CHECK(pWrite && pRead, "resolve SQLWriteFileDSNW/SQLReadFileDSNW");
    if (!pWrite || !pRead) return;

    /* Non-regular files: /dev/zero (would OOM std::ifstream) and directory Z:\tmp */
    WCHAR out[64] = { 0 };
    WORD pcb = 0;
    CHECK(pRead(L"Z:\\dev\\zero", L"ODBC", L"DRIVER", out, 64, &pcb) == FALSE,
          "SQLReadFileDSNW(/dev/zero) must fail without OOM");
    CHECK(pWrite(L"Z:\\dev\\zero", L"ODBC", L"DRIVER", L"x") == FALSE,
          "SQLWriteFileDSNW(/dev/zero) must fail without OOM");
    CHECK(pRead(L"Z:\\tmp", L"ODBC", L"DRIVER", out, 64, &pcb) == FALSE,
          "SQLReadFileDSNW(dir) must fail");
    CHECK(pWrite(L"Z:\\tmp", L"ODBC", L"DRIVER", L"x") == FALSE,
          "SQLWriteFileDSNW(dir) must fail");

    /* Normal round-trip, key update, key delete, section delete */
    WCHAR tmpdir[MAX_PATH], dsn[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"dsn", 0, dsn);
    DeleteFileW(dsn); /* verify creating new file when ENOENT */

    CHECK(pWrite(dsn, L"ODBC", L"DRIVER", L"SQLite3") == TRUE, "SQLWriteFileDSNW create");
    CHECK(pWrite(dsn, L"ODBC", L"SERVER", L"localhost") == TRUE, "SQLWriteFileDSNW add key");
    out[0] = 0;
    CHECK(pRead(dsn, L"ODBC", L"DRIVER", out, 64, &pcb) == TRUE && wcscmp(out, L"SQLite3") == 0,
          "SQLReadFileDSNW DRIVER");
    out[0] = 0;
    CHECK(pRead(dsn, L"ODBC", L"SERVER", out, 64, &pcb) == TRUE && wcscmp(out, L"localhost") == 0,
          "SQLReadFileDSNW SERVER");
    CHECK(pWrite(dsn, L"ODBC", L"DRIVER", L"Postgres") == TRUE, "SQLWriteFileDSNW update");
    out[0] = 0;
    CHECK(pRead(dsn, L"ODBC", L"DRIVER", out, 64, &pcb) == TRUE && wcscmp(out, L"Postgres") == 0,
          "SQLReadFileDSNW updated DRIVER");
    CHECK(pWrite(dsn, L"ODBC", L"SERVER", NULL) == TRUE, "SQLWriteFileDSNW delete key");
    CHECK(pRead(dsn, L"ODBC", L"SERVER", out, 64, &pcb) == FALSE, "deleted key not found");
    CHECK(pWrite(dsn, L"ODBC", NULL, NULL) == TRUE, "SQLWriteFileDSNW delete section");
    CHECK(pRead(dsn, L"ODBC", L"DRIVER", out, 64, &pcb) == FALSE, "deleted section not found");

    DeleteFileW(dsn);
}

/* =========================================================================
 * H12N-3 & H12N-13: mapi32.cpp OpenStreamOnFile + RTF / COM wrappers
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_OpenStreamOnFile)(void *, void *, ULONG, LPCSTR, LPCSTR, void **);
typedef HRESULT (WINAPI *pfn_WrapCompressedRTFStream)(void *, ULONG, void **);
typedef HRESULT (WINAPI *pfn_WrapProgress)(ULONG, void *, ULONG, ULONG, void **);
typedef HRESULT (WINAPI *pfn_HrThisThreadAdviseSink)(void *, void **);

struct MockStream;
typedef struct MockStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct MockStream *);
    ULONG   (WINAPI *Release)(struct MockStream *);
    HRESULT (WINAPI *Read)(struct MockStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct MockStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct MockStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(struct MockStream *, ULARGE_INTEGER);
} MockStreamVtbl;

typedef struct MockStream {
    const MockStreamVtbl *lpVtbl;
    LONG refs;
    int write_attempt;
    int write_ok_count;
    BYTE buf[512];
    ULONG pos;
    ULONG len;
} MockStream;

static jmp_buf g_mapi_jmp;
static volatile int g_mapi_expect_seh;
static volatile int g_mapi_caught_seh;

static LONG CALLBACK mapi_seh_veh(PEXCEPTION_POINTERS ep)
{
    if (g_mapi_expect_seh && ep->ExceptionRecord->ExceptionCode == 0xE0001234u) {
        g_mapi_expect_seh = 0;
        g_mapi_caught_seh = 1;
        longjmp(g_mapi_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static HRESULT WINAPI mock_qi(MockStream *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mock_addref(MockStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mock_release(MockStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mock_read(MockStream *s, void *pv, ULONG cb, ULONG *pcb) {
    ULONG avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->buf + s->pos, n);
    s->pos += n;
    if (pcb) *pcb = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI mock_write(MockStream *s, const void *pv, ULONG cb, ULONG *pcb) {
    s->write_attempt++;
    if (s->write_attempt == 1) {
        if (pcb) *pcb = 0;
        return E_FAIL;
    }
    if (s->write_attempt == 2) {
        RaiseException(0xE0001234u, 0, 0, NULL);
    }
    if (s->pos + cb > sizeof(s->buf)) return E_FAIL;
    memcpy(s->buf + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->len) s->len = s->pos;
    if (pcb) *pcb = cb;
    s->write_ok_count++;
    return S_OK;
}
static HRESULT WINAPI mock_seek(MockStream *s, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *np) {
    LONGLONG base = (orig == 0) ? 0 : (orig == 1) ? (LONGLONG)s->pos : (LONGLONG)s->len;
    LONGLONG tgt = base + move.QuadPart;
    if (tgt < 0 || tgt > (LONGLONG)sizeof(s->buf)) return E_FAIL;
    s->pos = (ULONG)tgt;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI mock_setsize(MockStream *s, ULARGE_INTEGER sz) {
    if (sz.QuadPart > sizeof(s->buf)) return E_FAIL;
    s->len = (ULONG)sz.QuadPart;
    return S_OK;
}

static const MockStreamVtbl g_mock_stream_vtbl = {
    mock_qi, mock_addref, mock_release, mock_read, mock_write, mock_seek, mock_setsize
};

/* Mock IMAPIProgress & IMAPIAdviseSink */
struct MockProg;
typedef struct MockProgVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockProg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct MockProg *);
    ULONG   (WINAPI *Release)(struct MockProg *);
    HRESULT (WINAPI *Progress)(struct MockProg *, ULONG, ULONG, ULONG);
} MockProgVtbl;
typedef struct MockProg {
    const MockProgVtbl *lpVtbl;
    LONG refs;
    ULONG last_v;
} MockProg;
static HRESULT WINAPI mp_qi(MockProg *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mp_addref(MockProg *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI mp_release(MockProg *p) { return (ULONG)InterlockedDecrement(&p->refs); }
static HRESULT WINAPI mp_prog(MockProg *p, ULONG v, ULONG c, ULONG t) { (void)c; (void)t; p->last_v = v; return S_OK; }
static const MockProgVtbl g_mock_prog_vtbl = { mp_qi, mp_addref, mp_release, mp_prog };

struct MockSink;
typedef struct MockSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct MockSink *);
    ULONG   (WINAPI *Release)(struct MockSink *);
    ULONG   (WINAPI *OnNotify)(struct MockSink *, ULONG, void *);
} MockSinkVtbl;
typedef struct MockSink {
    const MockSinkVtbl *lpVtbl;
    LONG refs;
    ULONG notified;
} MockSink;
static HRESULT WINAPI ms_qi(MockSink *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(MockSink *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI ms_release(MockSink *p) { return (ULONG)InterlockedDecrement(&p->refs); }
static ULONG WINAPI ms_notify(MockSink *p, ULONG c, void *n) { (void)n; p->notified += c; return 0; }
static const MockSinkVtbl g_mock_sink_vtbl = { ms_qi, ms_addref, ms_release, ms_notify };

static void test_mapi_h12n3_h12n13(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibraryA(mapi32.dll)");
    if (!hm) return;

    pfn_OpenStreamOnFile pOpen = (pfn_OpenStreamOnFile)GetProcAddress(hm, "OpenStreamOnFile");
    pfn_WrapCompressedRTFStream pWrapRtf = (pfn_WrapCompressedRTFStream)GetProcAddress(hm, "WrapCompressedRTFStream");
    pfn_WrapProgress pWrapProg = (pfn_WrapProgress)GetProcAddress(hm, "WrapProgress@20");
    pfn_HrThisThreadAdviseSink pWrapSink = (pfn_HrThisThreadAdviseSink)GetProcAddress(hm, "HrThisThreadAdviseSink@8");
    CHECK(pOpen && pWrapRtf && pWrapProg && pWrapSink, "resolve mapi32 exports");
    if (!pOpen || !pWrapRtf || !pWrapProg || !pWrapSink) return;

    /* H12N-3: OpenStreamOnFile must reject directories and non-regular files */
    void *stm = (void *)(uintptr_t)0x1;
    HRESULT hr = pOpen(NULL, NULL, 0, "Z:\\tmp", NULL, &stm);
    CHECK(FAILED(hr) && stm == NULL, "OpenStreamOnFile(dir) must fail hr=0x%08lx", (unsigned long)hr);
    stm = (void *)(uintptr_t)0x1;
    hr = pOpen(NULL, NULL, 0, "Z:\\dev\\null", NULL, &stm);
    CHECK(FAILED(hr) && stm == NULL, "OpenStreamOnFile(/dev/null) must fail hr=0x%08lx", (unsigned long)hr);

    /* H12N-3 positive: regular file OpenStreamOnFile + Write/SetSize/Seek/Read/Stat */
    char tmpdir[MAX_PATH], tmpf[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "mpi", 0, tmpf);
    IStream *fstm = NULL;
    hr = pOpen(NULL, NULL, 0x00000010u /* STGM_DELETEONRELEASE */, tmpf, NULL, (void **)&fstm);
    CHECK(hr == S_OK && fstm != NULL, "OpenStreamOnFile regular hr=0x%08lx", (unsigned long)hr);
    if (fstm) {
        ULONG wr = 0, rd = 0;
        CHECK(fstm->lpVtbl->Write(fstm, "abcdef", 6, &wr) == S_OK && wr == 6, "MapiStream Write");
        ULARGE_INTEGER sz; sz.QuadPart = 4;
        CHECK(fstm->lpVtbl->SetSize(fstm, sz) == S_OK, "MapiStream SetSize");
        STATSTG st; memset(&st, 0, sizeof st);
        CHECK(fstm->lpVtbl->Stat(fstm, &st, 0) == S_OK && st.cbSize.QuadPart == 4, "MapiStream Stat");
        LARGE_INTEGER z = {{0, 0}};
        ULARGE_INTEGER np; np.QuadPart = 99;
        CHECK(fstm->lpVtbl->Seek(fstm, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "MapiStream Seek");
        char rb[8] = { 0 };
        CHECK(fstm->lpVtbl->Read(fstm, rb, 4, &rd) == S_OK && rd == 4 && memcmp(rb, "abcd", 4) == 0, "MapiStream Read");
        fstm->lpVtbl->Release(fstm);
    }

    /* H12N-13A: bad COM vtable pointers must not crash WrapCompressedRTFStream / WrapProgress / HrThisThreadAdviseSink */
    uintptr_t bad_obj[4] = { 0xdeadbeefu, 0xdeadbeefu, 0xdeadbeefu, 0xdeadbeefu };
    void *outp = NULL;
    hr = pWrapRtf(bad_obj, 0, &outp);
    CHECK(hr == MAPI_E_INVALID_PARAMETER && outp == NULL, "WrapCompressedRTFStream(bad vtbl, ro) hr=0x%08lx", (unsigned long)hr);
    hr = pWrapRtf(bad_obj, 1 /* MAPI_MODIFY */, &outp);
    CHECK(hr == MAPI_E_INVALID_PARAMETER && outp == NULL, "WrapCompressedRTFStream(bad vtbl, rw) hr=0x%08lx", (unsigned long)hr);
    hr = pWrapProg(0, bad_obj, 0, 100, &outp);
    CHECK(hr == MAPI_E_INVALID_PARAMETER && outp == NULL, "WrapProgress(bad vtbl) hr=0x%08lx", (unsigned long)hr);
    hr = pWrapSink(bad_obj, &outp);
    CHECK(hr == MAPI_E_INVALID_PARAMETER && outp == NULL, "HrThisThreadAdviseSink(bad vtbl) hr=0x%08lx", (unsigned long)hr);

    /* H12N-13B: WrapCompressedRTFStream(MAPI_MODIFY) preserves rtf_dirty_ across Write error + SEH unwind */
    MockStream ms;
    memset(&ms, 0, sizeof ms);
    ms.lpVtbl = &g_mock_stream_vtbl;
    ms.refs = 1;
    IStream *rtf_stm = NULL;
    hr = pWrapRtf(&ms, 1 /* MAPI_MODIFY */, (void **)&rtf_stm);
    CHECK(hr == S_OK && rtf_stm != NULL && ms.refs == 2, "WrapCompressedRTFStream(MAPI_MODIFY) mock");
    if (rtf_stm) {
        const char *txt = "{\\rtf1 retry-ok}";
        ULONG wr = 0;
        CHECK(rtf_stm->lpVtbl->Write(rtf_stm, txt, (ULONG)strlen(txt), &wr) == S_OK, "rtf Write");

        /* Commit #1: mock Write fails with E_FAIL -> rtf_dirty_ must remain true */
        hr = rtf_stm->lpVtbl->Commit(rtf_stm, 0);
        CHECK(hr == E_FAIL && ms.write_attempt == 1, "Commit #1 E_FAIL hr=0x%08lx att=%d", (unsigned long)hr, ms.write_attempt);

        /* Commit #2: mock Write raises SEH -> must unwind cleanly without holding mu_ or leaking ref */
        void *veh = AddVectoredExceptionHandler(1, mapi_seh_veh);
        g_mapi_caught_seh = 0;
        if (setjmp(g_mapi_jmp) == 0) {
            g_mapi_expect_seh = 1;
            (void)rtf_stm->lpVtbl->Commit(rtf_stm, 0);
            g_mapi_expect_seh = 0;
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_mapi_caught_seh == 1 && ms.write_attempt == 2, "Commit #2 caught SEH=%d att=%d", g_mapi_caught_seh, ms.write_attempt);
        CHECK(ms.refs == 2, "ComBox ref not leaked on SEH unwind refs=%ld", (long)ms.refs);

        /* Commit #3: must not deadlock on mu_ AND must still be dirty so Write succeeds */
        hr = rtf_stm->lpVtbl->Commit(rtf_stm, 0);
        CHECK(hr == S_OK && ms.write_ok_count == 2 && ms.len == 16 + strlen(txt) &&
              memcmp(ms.buf + 16, txt, strlen(txt)) == 0,
              "Commit #3 flushed after failure+SEH hr=0x%08lx ok=%d len=%lu",
              (unsigned long)hr, ms.write_ok_count, (unsigned long)ms.len);

        rtf_stm->lpVtbl->Release(rtf_stm);
        CHECK(ms.refs == 1, "mock stream released cleanly refs=%ld", (long)ms.refs);
    }

    /* H12N-13D (R1-2): SEH unwind during final Release() flush_rtf_ctx must NOT leak guest COM ref */
    MockStream ms2;
    memset(&ms2, 0, sizeof ms2);
    ms2.lpVtbl = &g_mock_stream_vtbl;
    ms2.refs = 1;
    ms2.write_attempt = 1; /* next Write (attempt 2) raises SEH 0xE0001234 */
    IStream *rtf_rel = NULL;
    hr = pWrapRtf(&ms2, 1 /* MAPI_MODIFY */, (void **)&rtf_rel);
    CHECK(hr == S_OK && rtf_rel != NULL && ms2.refs == 2, "WrapCompressedRTFStream(MAPI_MODIFY) release-unwind");
    if (rtf_rel) {
        ULONG wr = 0;
        CHECK(rtf_rel->lpVtbl->Write(rtf_rel, "{\\rtf1 rel-unwind}", 18, &wr) == S_OK, "rtf_rel Write");
        void *veh2 = AddVectoredExceptionHandler(1, mapi_seh_veh);
        g_mapi_caught_seh = 0;
        if (setjmp(g_mapi_jmp) == 0) {
            g_mapi_expect_seh = 1;
            rtf_rel->lpVtbl->Release(rtf_rel);
            g_mapi_expect_seh = 0;
        }
        RemoveVectoredExceptionHandler(veh2);
        CHECK(g_mapi_caught_seh == 1 && ms2.write_attempt == 2, "final Release caught SEH=%d att=%d", g_mapi_caught_seh, ms2.write_attempt);
        CHECK(ms2.refs == 1, "H12N-13D guest COM ref released on final Release SEH unwind refs=%ld", (long)ms2.refs);
    }

    /* H12N-13C: valid WrapProgress & HrThisThreadAdviseSink round-trip */
    MockProg mp = { &g_mock_prog_vtbl, 1, 0 };
    MockProg *wmp = NULL;
    CHECK(pWrapProg(0, &mp, 0, 100, (void **)&wmp) == S_OK && wmp && mp.refs == 2, "WrapProgress valid");
    if (wmp) {
        CHECK(wmp->lpVtbl->Progress(wmp, 42, 1, 2) == S_OK && mp.last_v == 42, "WrapProgress::Progress");
        wmp->lpVtbl->Release(wmp);
        CHECK(mp.refs == 1, "WrapProgress Release");
    }

    MockSink mk = { &g_mock_sink_vtbl, 1, 0 };
    MockSink *wmk = NULL;
    CHECK(pWrapSink(&mk, (void **)&wmk) == S_OK && wmk && mk.refs == 2, "HrThisThreadAdviseSink valid");
    if (wmk) {
        CHECK(wmk->lpVtbl->OnNotify(wmk, 3, NULL) == 0 && mk.notified == 3, "AdviseSink::OnNotify");
        wmk->lpVtbl->Release(wmk);
        CHECK(mk.refs == 1, "AdviseSink Release");
    }
}

/* =========================================================================
 * H12N-4: winsqlite3.cpp AppCall on callbacks + UnwindUndo on R-Tree pContext
 * ========================================================================= */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef struct sqlite3_rtree_geometry {
    void *pContext;
    int nParam;
    double *aParam;
    void *pUser;
    void (WINAPI *xDelUser)(void *);
} sqlite3_rtree_geometry;

typedef struct sqlite3_rtree_query_info {
    void *pContext;
    int nParam;
    double *aParam;
    void *pUser;
    void (WINAPI *xDelUser)(void *);
    double *aCoord;
    unsigned int *anQueue;
    int nCoord;
    int iLevel;
    int mxLevel;
    int64_t iRowid;
    double rParentScore;
    int eParentWithin;
    int eWithin;
    double rScore;
} sqlite3_rtree_query_info;

typedef int (WINAPI *pfn_sqlite3_open)(const char *, sqlite3 **);
typedef int (WINAPI *pfn_sqlite3_close)(sqlite3 *);
typedef int (WINAPI *pfn_sqlite3_exec)(sqlite3 *, const char *, int (WINAPI *)(void *, int, char **, char **), void *, char **);
typedef int (WINAPI *pfn_sqlite3_prepare_v2)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
typedef int (WINAPI *pfn_sqlite3_step)(sqlite3_stmt *);
typedef int (WINAPI *pfn_sqlite3_reset)(sqlite3_stmt *);
typedef int (WINAPI *pfn_sqlite3_finalize)(sqlite3_stmt *);
typedef int (WINAPI *pfn_sqlite3_rtree_geometry_callback)(sqlite3 *, const char *, int (WINAPI *)(sqlite3_rtree_geometry *, int, double *, int *), void *);
typedef int (WINAPI *pfn_sqlite3_rtree_query_callback)(sqlite3 *, const char *, int (WINAPI *)(sqlite3_rtree_query_info *), void *, void (WINAPI *)(void *));
typedef int (WINAPI *pfn_sqlite3_create_function_v2)(sqlite3 *, const char *, int, int, void *, void *, void *, void *, void (WINAPI *)(void *));
typedef int (WINAPI *pfn_sqlite3_create_module_v2)(sqlite3 *, const char *, const void *, void *, void (WINAPI *)(void *));
typedef int (WINAPI *pfn_sqlite3_create_window_function)(sqlite3 *, const char *, int, int, void *, void *, void *, void *, void *, void (WINAPI *)(void *));

static jmp_buf g_rtree_jmp;
static volatile int g_geom_calls;
static volatile int g_query_calls;
static sqlite3_rtree_geometry *g_saved_geom;
static sqlite3_rtree_query_info *g_saved_qinfo;
static void *volatile g_del_user_arg;
static void *const g_rtree_magic_ctx = (void *)(uintptr_t)0x12345678u;
static void *const g_rtree_user_magic = (void *)(uintptr_t)0x55AA1234u;

static void WINAPI test_rtree_del_user(void *p)
{
    g_del_user_arg = p;
}

static int WINAPI test_rtree_geom_cb(sqlite3_rtree_geometry *g, int nCoord, double *aCoord, int *pRes)
{
    (void)nCoord; (void)aCoord;
    g_geom_calls++;
    CHECK(g->pContext == g_rtree_magic_ctx, "geom pContext mismatch got=%p", g->pContext);
    if (g_geom_calls == 1) {
        g_saved_geom = g;
        g->pUser = g_rtree_user_magic;
        g->xDelUser = test_rtree_del_user;
        /* Unwind straight out of SQLite via longjmp: UnwindUndo must restore hdr->pContext & wrap xDelUser! */
        longjmp(g_rtree_jmp, 1);
    }
    *pRes = 1;
    return 0; /* SQLITE_OK */
}

static int WINAPI test_rtree_query_cb(sqlite3_rtree_query_info *info)
{
    g_query_calls++;
    CHECK(info->pContext == g_rtree_magic_ctx, "query pContext mismatch got=%p", info->pContext);
    if (g_query_calls == 1) {
        g_saved_qinfo = info;
        info->pUser = g_rtree_user_magic;
        info->xDelUser = test_rtree_del_user;
        longjmp(g_rtree_jmp, 1);
    }
    info->eWithin = 2; /* FULLY_WITHIN */
    return 0; /* SQLITE_OK */
}

/* Verify SuspendThread/ResumeThread succeeds during a winsqlite3 callback (AppCall) */
static volatile LONG g_cb_entered;
static volatile LONG g_cb_release;
static HANDLE g_cb_ev;

static int WINAPI test_exec_suspend_cb(void *arg, int cols, char **vals, char **names)
{
    (void)arg; (void)cols; (void)vals; (void)names;
    InterlockedExchange(&g_cb_entered, 1);
    SetEvent(g_cb_ev);
    while (!InterlockedCompareExchange(&g_cb_release, 0, 0))
        SwitchToThread();
    return 0;
}

typedef struct {
    pfn_sqlite3_exec pExec;
    sqlite3 *db;
    int rc;
} ExecWorkerArg;

static DWORD WINAPI exec_worker(LPVOID lp)
{
    ExecWorkerArg *a = (ExecWorkerArg *)lp;
    a->rc = a->pExec(a->db, "SELECT 1;", test_exec_suspend_cb, NULL, NULL);
    return 0;
}

static volatile LONG g_xdestroy_hits;
static void WINAPI test_unreg_xdestroy(void *p)
{
    if (p == (void *)(uintptr_t)0xCAFEu) {
        InterlockedIncrement(&g_xdestroy_hits);
        SetEvent(g_cb_ev);
        while (!InterlockedCompareExchange(&g_cb_release, 0, 0))
            SwitchToThread();
    } else {
        InterlockedIncrement(&g_xdestroy_hits);
    }
}

typedef struct {
    pfn_sqlite3_create_function_v2 pCreateFn;
    sqlite3 *db;
    int rc;
} UnregWorkerArg;

static DWORD WINAPI unreg_worker(LPVOID lp)
{
    UnregWorkerArg *a = (UnregWorkerArg *)lp;
    a->rc = a->pCreateFn(a->db, "h12_unreg_fn", 0, 1, (void *)(uintptr_t)0xCAFEu, NULL, NULL, NULL, test_unreg_xdestroy);
    return 0;
}

static void test_sqlite_h12n4(void)
{
    HMODULE hm = LoadLibraryA("winsqlite3.dll");
    CHECK(hm != NULL, "LoadLibraryA(winsqlite3.dll)");
    if (!hm) return;

    pfn_sqlite3_open pOpen = (pfn_sqlite3_open)GetProcAddress(hm, "sqlite3_open");
    pfn_sqlite3_close pClose = (pfn_sqlite3_close)GetProcAddress(hm, "sqlite3_close");
    pfn_sqlite3_exec pExec = (pfn_sqlite3_exec)GetProcAddress(hm, "sqlite3_exec");
    pfn_sqlite3_prepare_v2 pPrep = (pfn_sqlite3_prepare_v2)GetProcAddress(hm, "sqlite3_prepare_v2");
    pfn_sqlite3_step pStep = (pfn_sqlite3_step)GetProcAddress(hm, "sqlite3_step");
    pfn_sqlite3_reset pReset = (pfn_sqlite3_reset)GetProcAddress(hm, "sqlite3_reset");
    pfn_sqlite3_finalize pFin = (pfn_sqlite3_finalize)GetProcAddress(hm, "sqlite3_finalize");
    pfn_sqlite3_rtree_geometry_callback pRtreeGeom = (pfn_sqlite3_rtree_geometry_callback)GetProcAddress(hm, "sqlite3_rtree_geometry_callback");
    pfn_sqlite3_rtree_query_callback pRtreeQuery = (pfn_sqlite3_rtree_query_callback)GetProcAddress(hm, "sqlite3_rtree_query_callback");
    pfn_sqlite3_create_function_v2 pCreateFn = (pfn_sqlite3_create_function_v2)GetProcAddress(hm, "sqlite3_create_function_v2");
    pfn_sqlite3_create_module_v2 pCreateMod = (pfn_sqlite3_create_module_v2)GetProcAddress(hm, "sqlite3_create_module_v2");
    pfn_sqlite3_create_window_function pCreateWin = (pfn_sqlite3_create_window_function)GetProcAddress(hm, "sqlite3_create_window_function");
    CHECK(pOpen && pClose && pExec && pPrep && pStep && pReset && pFin && pRtreeGeom && pRtreeQuery && pCreateFn && pCreateMod && pCreateWin, "resolve winsqlite3 exports");
    if (!pOpen || !pClose || !pExec || !pPrep || !pStep || !pReset || !pFin || !pRtreeGeom || !pRtreeQuery || !pCreateFn || !pCreateMod || !pCreateWin) return;

    sqlite3 *db = NULL;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open(:memory:)");
    if (!db) return;

    /* H12N-4C (run before longjmp tests on clean DB): SuspendThread/ResumeThread during sqlite3_exec cb */
    g_cb_entered = 0;
    g_cb_release = 0;
    g_cb_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ExecWorkerArg arg = { pExec, db, -1 };
    HANDLE th = CreateThread(NULL, 0, exec_worker, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread exec_worker");
    if (th) {
        CHECK(WaitForSingleObject(g_cb_ev, 3000) == WAIT_OBJECT_0, "worker entered sqlite3_exec cb");
        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "SuspendThread during sqlite3_exec cb sc=%lu", (unsigned long)sc);
        DWORD rc_res = ResumeThread(th);
        CHECK(rc_res != (DWORD)-1, "ResumeThread during sqlite3_exec cb rc=%lu", (unsigned long)rc_res);
        InterlockedExchange(&g_cb_release, 1);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && arg.rc == 0, "worker completed rc=%d", arg.rc);
        CloseHandle(th);
    }
    CloseHandle(g_cb_ev);

    /* H12N-4D (R1-1): direct xDestroy on unregister (function/module/window) uses AppCall & runs cleanly */
    g_xdestroy_hits = 0;
    g_cb_release = 0;
    g_cb_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    UnregWorkerArg uarg = { pCreateFn, db, -1 };
    HANDLE uth = CreateThread(NULL, 0, unreg_worker, &uarg, 0, NULL);
    CHECK(uth != NULL, "CreateThread unreg_worker");
    if (uth) {
        CHECK(WaitForSingleObject(g_cb_ev, 3000) == WAIT_OBJECT_0, "worker entered direct xDestroy");
        CHECK(SuspendThread(uth) != (DWORD)-1, "SuspendThread during direct xDestroy");
        CHECK(ResumeThread(uth) != (DWORD)-1, "ResumeThread during direct xDestroy");
        InterlockedExchange(&g_cb_release, 1);
        CHECK(WaitForSingleObject(uth, 3000) == WAIT_OBJECT_0 && uarg.rc == 0, "unreg_worker completed rc=%d", uarg.rc);
        CloseHandle(uth);
    }
    CloseHandle(g_cb_ev);
    CHECK(pCreateMod(db, "h12_unreg_mod", NULL, NULL, test_unreg_xdestroy) == 0, "create_module_v2 unreg");
    CHECK(pCreateWin(db, "h12_unreg_win", 0, 1, NULL, NULL, NULL, NULL, NULL, test_unreg_xdestroy) == 0, "create_window_function unreg");
    CHECK(g_xdestroy_hits == 3, "all 3 direct xDestroy callbacks ran hits=%ld", (long)g_xdestroy_hits);

    /* R-Tree setup */
    int rc = pExec(db, "CREATE VIRTUAL TABLE rt USING rtree(id, minX, maxX); INSERT INTO rt VALUES (1, 0, 10);", NULL, NULL, NULL);
    CHECK(rc == 0, "create rtree table rc=%d", rc);

    /* H12N-4A: R-Tree geometry callback longjmp unwind must restore hdr->pContext & wrap xDelUser */
    rc = pRtreeGeom(db, "g_unwind", test_rtree_geom_cb, g_rtree_magic_ctx);
    CHECK(rc == 0, "sqlite3_rtree_geometry_callback rc=%d", rc);

    sqlite3_stmt *stmt = NULL;
    rc = pPrep(db, "SELECT id FROM rt WHERE id MATCH g_unwind(5);", -1, &stmt, NULL);
    CHECK(rc == 0 && stmt != NULL, "prepare geom stmt rc=%d", rc);
    if (stmt) {
        g_geom_calls = 0;
        g_saved_geom = NULL;
        g_del_user_arg = NULL;
        if (setjmp(g_rtree_jmp) == 0) {
            (void)pStep(stmt);
        }
        CHECK(g_geom_calls == 1 && g_saved_geom != NULL, "geom unwind happened calls=%d", g_geom_calls);
        if (g_saved_geom) {
            CHECK(g_saved_geom->pContext != g_rtree_magic_ctx && g_saved_geom->pContext != NULL,
                  "H12N-4A geom hdr->pContext must be restored after longjmp got=%p", g_saved_geom->pContext);
        }
        pFin(stmt);
        CHECK(g_del_user_arg == g_rtree_user_magic, "H12N-4A geom xDelUser got WINAPI arg=%p", g_del_user_arg);
    }

    /* H12N-4B: R-Tree query callback longjmp unwind must restore hdr->pContext & wrap xDelUser */
    rc = pRtreeQuery(db, "q_unwind", test_rtree_query_cb, g_rtree_magic_ctx, NULL);
    CHECK(rc == 0, "sqlite3_rtree_query_callback rc=%d", rc);

    stmt = NULL;
    rc = pPrep(db, "SELECT id FROM rt WHERE id MATCH q_unwind(5);", -1, &stmt, NULL);
    CHECK(rc == 0 && stmt != NULL, "prepare query stmt rc=%d", rc);
    if (stmt) {
        g_query_calls = 0;
        g_saved_qinfo = NULL;
        g_del_user_arg = NULL;
        if (setjmp(g_rtree_jmp) == 0) {
            (void)pStep(stmt);
        }
        CHECK(g_query_calls == 1 && g_saved_qinfo != NULL, "query unwind happened calls=%d", g_query_calls);
        if (g_saved_qinfo) {
            CHECK(g_saved_qinfo->pContext != g_rtree_magic_ctx && g_saved_qinfo->pContext != NULL,
                  "H12N-4B query hdr->pContext must be restored after longjmp got=%p", g_saved_qinfo->pContext);
        }
        pFin(stmt);
        CHECK(g_del_user_arg == g_rtree_user_magic, "H12N-4B query xDelUser got WINAPI arg=%p", g_del_user_arg);
    }

    pClose(db);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "http") == 0)   test_httpapi_h12n1_h12n12();
    if (!only || strcmp(only, "odbc") == 0)   test_odbc_h12n2();
    if (!only || strcmp(only, "mapi") == 0)   test_mapi_h12n3_h12n13();
    if (!only || strcmp(only, "sqlite") == 0) test_sqlite_h12n4();

    if (g_fails) {
        printf("test_h12_w1a_http_sql_1440: %d FAILURES\n", g_fails);
        return 1;
    }
    printf("test_h12_w1a_http_sql_1440: OK\n");
    return 0;
}
