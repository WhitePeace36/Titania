/* q20http.h - http servers of this process on 127.0.0.1: the path says what they answer, the log what they were asked. Included after q20.h. */
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
typedef struct { SOCKET s; int port; const char *name; } HSrv; typedef struct { HSrv *h; SOCKET s; } HConn;
static HSrv hs[3] = { { 0, 0, "origin" }, { 0, 0, "proxy" }, { 0, 0, "other" } }; static CRITICAL_SECTION hlock; static char hlog[3000]; static char hto[200];     /* hto: where /to leads */
static void hnote(const char *f, ...) { va_list a; size_t n; EnterCriticalSection(&hlock); n = strlen(hlog); va_start(a, f); if (n < sizeof hlog - 300) vsnprintf(hlog + n, 290, f, a); va_end(a); LeaveCriticalSection(&hlock); }
static void hclean(char *o, const char *i, const char *e, size_t n) { size_t k = 0; int j; for (; i < e && k < n - 12; i++) { for (j = 0; j < 3; j++) { char p[12]; sprintf(p, ":%d", hs[j].port); if (hs[j].port && !strncmp(i, p, strlen(p)) && !(i[strlen(p)] >= '0' && i[strlen(p)] <= '9')) { o[k++] = ':'; o[k++] = (char)('A' + j); i += strlen(p) - 1; goto next; } } if ((BYTE)*i < 32 || (BYTE)*i > 126) k += (size_t)sprintf(o + k, "<%02X>", (BYTE)*i); else o[k++] = *i; next:; } o[k] = 0; }
static DWORD WINAPI hconn(void *a)
{
    HConn c = *(HConn *)a; static const char body[] = "0123456789"; free(a);
    for (;;) { char b[8000], l[300], x[80] = "", h[600]; int n = 0, r, code = 200, from = 0; char *e, *q, *p; for (;;) { if (n > 7900 || (r = recv(c.s, b + n, 7990 - n, 0)) <= 0) { closesocket(c.s); return 0; } n += r; b[n] = 0; if (strstr(b, "\r\n\r\n")) break; } e = strstr(b, "\r\n"); hclean(l, b, e, sizeof l); if ((q = strstr(b, "Authorization:")) != NULL && (q[-1] == '\n')) sprintf(x, " auth=%.40s", q + 15), x[strcspn(x, "\r")] = 0; if ((q = strstr(b, "\nRange:")) != NULL) from = atoi(strstr(q, "=") ? strstr(q, "=") + 1 : "0"), sprintf(x + strlen(x), " range"); hnote(" %s:{%s%s}", c.h->name, l, x); p = b;
        if (strstr(l, "/auth") && !strstr(x, "auth=")) code = 401; if (strstr(l, "/to")) code = 302; if (from) code = code == 200 ? 206 : code; n = sprintf(h, "HTTP/1.1 %s\r\nContent-Length: %d\r\nAccept-Ranges: bytes\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\nServed-By: %s\r\n%s%s%s%s", code == 200 ? "200 OK" : code == 206 ? "206 Partial Content" : code == 401 ? "401 Unauthorized" : "302 Found", code == 200 ? 10 : code == 206 ? 10 - from : 0, c.h->name, code == 401 ? "WWW-Authenticate: Basic realm=\"q\"\r\n" : "", code == 302 ? "Location: " : "", code == 302 ? hto : "", code == 302 ? "\r\n" : ""); if (code == 206) n += sprintf(h + n, "Content-Range: bytes %d-9/10\r\n", from); n += sprintf(h + n, "\r\n"); send(c.s, h, n, 0); if (code < 300 && strncmp(p, "HEAD", 4)) send(c.s, body + from, 10 - from, 0); }
}
static DWORD WINAPI hsrv(void *a) { HSrv *h = a; SOCKET s; while ((s = accept(h->s, NULL, NULL)) != INVALID_SOCKET) { HConn *c = malloc(sizeof *c); c->h = h; c->s = s; CloseHandle(CreateThread(NULL, 0, hconn, c, 0, NULL)); } return 0; }
static void hstart(void) { WSADATA w; int i, z; struct sockaddr_in a; if (hs[0].port) return; InitializeCriticalSection(&hlock); WSAStartup(0x202, &w); for (i = 0; i < 3; i++) { hs[i].s = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(hs[i].s, (struct sockaddr *)&a, sizeof a); z = sizeof a; getsockname(hs[i].s, (struct sockaddr *)&a, &z); hs[i].port = ntohs(a.sin_port); listen(hs[i].s, 20); CloseHandle(CreateThread(NULL, 0, hsrv, &hs[i], 0, NULL)); } }
