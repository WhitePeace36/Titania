/* Wave 1440 (CT-1): a webservices.dll channel over https that one thread reads while another writes. Both ran on the
 * same OpenSSL object at once, which OpenSSL forbids: messages were lost or damaged, or the process ended.
 * The server is tests/tls_duplex.py (it also sends TLS 1.3 KeyUpdates and TLS 1.2 renegotiations).
 * usage: test_ws_tls_duplex_1440.exe TLS13PORT TLS12PORT CERT.pem [bench] */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *channel, WS_ERROR *error);   /* (not in the MinGW header) */
static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

static WS_XML_STRING act_req = WS_XML_STRING_VALUE("urn:titania:Req"), act_rep = WS_XML_STRING_VALUE("urn:titania:Rep");
static WS_XML_STRING loc_req = WS_XML_STRING_VALUE("Req"), loc_rep = WS_XML_STRING_VALUE("Rep"), ns_t = WS_XML_STRING_VALUE("urn:titania:tls");
static WS_ELEMENT_DESCRIPTION body_req = { &loc_req, &ns_t, WS_WSZ_TYPE, NULL }, body_rep = { &loc_rep, &ns_t, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION d_req = { &act_req, &body_req }, d_rep = { &act_rep, &body_rep };

typedef struct {
    WS_CHANNEL *ch;
    int count, chars;            /* messages; characters in each (0: many sizes) */
    volatile LONG done;          /* messages that arrived or left whole and in order */
    volatile HRESULT hr;         /* of the last one */
    ULONGLONG ended;
} job;

static HRESULT send_one(WS_CHANNEL *ch, int i, int chars)
{
    static __thread WCHAR text[40001];
    WCHAR *p = text;
    int n = chars ? chars : 1 + i * 7919 % 40000;
    for (int k = 0; k < n; k++) text[k] = (WCHAR)('a' + i % 26);
    text[n] = 0;
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsSendMessage(ch, m, &d_req, WS_WRITE_REQUIRED_POINTER, &p, sizeof p, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}
static HRESULT recv_one(WS_CHANNEL *ch, int *value)
{
    const WS_MESSAGE_DESCRIPTION *d[1] = { &d_rep };
    WS_MESSAGE *m = NULL;
    *value = -1;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsReceiveMessage(ch, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, value, sizeof *value, NULL, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}
static DWORD WINAPI writer(void *p)
{
    job *j = p;
    for (int i = 0; i < j->count; i++) {
        if ((j->hr = send_one(j->ch, i, j->chars)) != S_OK) break;
        InterlockedIncrement(&j->done);
    }
    j->ended = GetTickCount64();
    return 0;
}
static DWORD WINAPI reader(void *p)
{
    job *j = p;
    for (int i = 0, v; i < j->count; i++) {
        if ((j->hr = recv_one(j->ch, &v)) != S_OK || v != i) break;
        InterlockedIncrement(&j->done);
    }
    j->ended = GetTickCount64();
    return 0;
}

static WS_CHANNEL *open_channel(int port, const char *scheme, const char *path, ULONG send_ms)
{
    WCHAR url[100];
    int n = swprintf(url, 100, L"%hs://127.0.0.1:%d%hs", scheme, port, path);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
    ULONG recv_ms = 5000;
    WS_CHANNEL_PROPERTY pr[] = { { WS_CHANNEL_PROPERTY_SEND_TIMEOUT, &send_ms, sizeof send_ms },
                                 { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &recv_ms, sizeof recv_ms } };
    WS_CHANNEL *ch = NULL;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, pr, 2, NULL, &ch, NULL);
    if (hr == S_OK) hr = WsOpenChannel(ch, &ep, NULL, NULL);
    CHECK(hr == S_OK, "open %s hr=%#lx", path, (unsigned long)hr);
    return hr == S_OK ? ch : NULL;
}
static void done(WS_CHANNEL *ch)
{
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);
}
static void wait2(HANDLE a, HANDLE b)
{
    HANDLE h[2] = { a, b };
    CHECK(WaitForMultipleObjects(b ? 2 : 1, h, TRUE, 15000) == WAIT_OBJECT_0, "a thread hangs");
    CloseHandle(a);
    if (b) CloseHandle(b);
}

/* both directions at once; the server says how many of the requests were whole */
static double duplex(int port, const char *what, int m, int n, int chars)
{
    char path[64];
    LARGE_INTEGER f, a, b;
    int v;
    snprintf(path, sizeof path, "/%s/%d/%d", what, m, n);
    WS_CHANNEL *ch = open_channel(port, "https", path, 5000);
    if (!ch) return 0;
    HRESULT hr = send_one(ch, 0, chars);   /* connects */
    CHECK(hr == S_OK, "%s: first message hr=%#lx", path, (unsigned long)hr);
    job w = { ch, m - 1, chars, 0, S_OK, 0 }, r = { ch, n, 0, 0, S_OK, 0 };
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    HANDLE tw = CreateThread(NULL, 0, writer, &w, 0, NULL), tr = n ? CreateThread(NULL, 0, reader, &r, 0, NULL) : NULL;
    wait2(tw, tr);
    CHECK(w.done == m - 1 && w.hr == S_OK, "%s: %ld of %d messages sent, hr=%#lx", path, w.done, m - 1, (unsigned long)w.hr);
    CHECK(r.done == n && r.hr == S_OK, "%s: %ld of %d messages received, hr=%#lx", path, r.done, n, (unsigned long)r.hr);
    if (w.done == m - 1 && r.done == n) {
        hr = recv_one(ch, &v);
        CHECK(hr == S_OK && v == m, "%s: the server got %d of %d messages whole, hr=%#lx", path, v, m, (unsigned long)hr);
    }
    QueryPerformanceCounter(&b);
    done(ch);
    return (double)(b.QuadPart - a.QuadPart) / (double)f.QuadPart;
}

/* a writer blocked by a full socket: the reader still gets its messages, and an abort or close ends both */
static void blocked(int port, int how)
{
    char path[32] = "/noread/20";
    WS_CHANNEL *ch = open_channel(port, "https", path, 20000);
    if (!ch) return;
    CHECK(send_one(ch, 0, 10) == S_OK, "first message");
    job w = { ch, 2000, 40000, 0, S_OK, 0 }, r = { ch, 21, 0, 0, S_OK, 0 };   /* the 21st message never comes */
    HANDLE tw = CreateThread(NULL, 0, writer, &w, 0, NULL);
    LONG last = -1;
    for (int i = 0; i < 100 && w.done != last; i++) { last = w.done; Sleep(100); }
    CHECK(!w.ended, "the writer never blocked (hr=%#lx)", (unsigned long)w.hr);
    HANDLE tr = CreateThread(NULL, 0, reader, &r, 0, NULL);
    for (int i = 0; i < 100 && r.done < 20; i++) Sleep(20);
    CHECK(r.done == 20 && !w.ended, "the reader got %ld of 20 messages behind a blocked writer", r.done);
    Sleep(50);
    ULONGLONG t = GetTickCount64();
    if (how) WsAbortChannel(ch, NULL); else WsCloseChannel(ch, NULL, NULL);
    wait2(tw, tr);
    CHECK(w.ended - t < 1500 && FAILED(w.hr), "writer ended %d ms after the %s, hr=%#lx", (int)(w.ended - t), how ? "abort" : "close", (unsigned long)w.hr);
    CHECK(r.ended - t < 1500 && r.hr != S_OK, "reader ended %d ms after the %s, hr=%#lx", (int)(r.ended - t), how ? "abort" : "close", (unsigned long)r.hr);
    done(ch);
}

/* a message that could only be sent in part ends the connection: the reader hears of it, the next message gets a new one */
static void half_sent(int port)
{
    WS_CHANNEL *ch = open_channel(port, "https", "/silent", 300);
    if (!ch) return;
    CHECK(send_one(ch, 0, 10) == S_OK, "first message");
    job w = { ch, 2000, 40000, 0, S_OK, 0 }, r = { ch, 1, 0, 0, S_OK, 0 };
    HANDLE tr = CreateThread(NULL, 0, reader, &r, 0, NULL);
    Sleep(50);
    wait2(CreateThread(NULL, 0, writer, &w, 0, NULL), tr);
    CHECK(w.done > 0 && FAILED(w.hr), "a send that times out: %ld sent, hr=%#lx", w.done, (unsigned long)w.hr);
    CHECK(r.hr != S_OK && r.ended <= w.ended + 1500, "the reader ended %d ms after the writer, hr=%#lx", (int)(r.ended - w.ended), (unsigned long)r.hr);
    HRESULT hr = send_one(ch, 0, 10);
    CHECK(hr == S_OK, "a message after the broken connection hr=%#lx", (unsigned long)hr);
    done(ch);
}

/* responses that arrive in one piece: each is read (the rest behind the first was dropped), also behind a chunked one */
#define ENV(v) "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\"><s:Header>" \
    "<a:Action s:mustUnderstand=\"1\">urn:titania:Rep</a:Action></s:Header><s:Body><Rep xmlns=\"urn:titania:tls\">" v "</Rep></s:Body></s:Envelope>"
static DWORD WINAPI plain_server(void *p)
{
    char buf[8192], out[4096];
    SOCKET c = accept((SOCKET)p, NULL, NULL);
    recv(c, buf, sizeof buf, 0);
    int len = (int)strlen(ENV("0"));
    int n = snprintf(out, sizeof out,
                     "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: %d\r\n\r\n%s"
                     "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\nX-T: 1\r\n\r\n"
                     "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: %d\r\n\r\n%s", len, ENV("0"), len, ENV("1"), len, ENV("2"));
    send(c, out, n, 0);
    recv(c, buf, sizeof buf, 0);
    closesocket(c);
    return 0;
}
static void coalesced(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1) && !getsockname(l, (struct sockaddr *)&a, &al), "listen");
    HANDLE t = CreateThread(NULL, 0, plain_server, (void *)l, 0, NULL);
    WS_CHANNEL *ch = open_channel(ntohs(a.sin_port), "http", "/", 2000);
    if (!ch) return;
    CHECK(send_one(ch, 0, 10) == S_OK, "request");
    Sleep(50);
    job r = { ch, 3, 0, 0, S_OK, 0 };
    reader(&r);
    CHECK(r.done == 3, "%ld of 3 responses that came in one piece, hr=%#lx", r.done, (unsigned long)r.hr);
    done(ch);
    wait2(t, NULL);
    closesocket(l);
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    int p13 = atoi(argv[1]), p12 = atoi(argv[2]);
    WSADATA wd;
    WSAStartup(0x202, &wd);
    char pem[4096];
    BYTE der[4096];
    DWORD got = 0, len = sizeof der;
    HANDLE f = CreateFileA(argv[3], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(f, pem, sizeof pem - 1, &got, NULL) && got, "%s: error %lu", argv[3], GetLastError());
    CloseHandle(f);
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
    CHECK(CryptStringToBinaryA(pem, got, CRYPT_STRING_BASE64HEADER, der, &len, NULL, NULL) &&
          CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, der, len, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "trust the server");
    if (argc > 4) {
        printf("one direction %.1f MB/s\n", 500 * .04 / duplex(p13, "nosend", 500, 0, 40000));
        fflush(stdout);
        printf("both directions %.1f MB/s\n", (500 * .04 + 2000 * .005) / duplex(p13, "duplex", 500, 2000, 40000));
    } else {
        duplex(p13, "duplex", 150, 600, 0);
        duplex(p12, "duplex", 150, 600, 0);
        duplex(p12, "reneg", 150, 600, 0);
        duplex(p13, "nosend", 50, 0, 0);
        blocked(p13, 0);
        blocked(p13, 1);
        half_sent(p13);
        coalesced();
    }
    CertCloseStore(root, 0);
    if (!g_fail) printf("test_ws_tls_duplex_1440: all OK\n");
    fflush(stdout);
    return g_fail != 0;
}
