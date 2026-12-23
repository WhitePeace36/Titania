/* Wave 1440 (CT-4): the ACM codec drivers converted under one lock for all streams: a conversion waited for every other one, and
 * a buffer that went away during it ended the process.
 * usage: test_acm_streams_1440.exe [wait | gone | kill] */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
enum { OPEN_ = 0x604C, CLOSE_ = 0x604D, CONVERT_ = 0x604F, SUGGEST_ = 0x601B, DRV_OPEN_ = 3 };

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fdwStatus; DWORD_PTR dwUser;
    BYTE *pbSrc; DWORD cbSrcLength, cbSrcLengthUsed; DWORD_PTR dwSrcUser;
    BYTE *pbDst; DWORD cbDstLength, cbDstLengthUsed; DWORD_PTR dwDstUser;
    DWORD fdwConvert; void *padshNext; DWORD fdwDriver; DWORD_PTR dwDriver; DWORD fdwPrepared; DWORD_PTR dwPrepared;
    BYTE *pbPreparedSrc; DWORD cbPreparedSrcLength; BYTE *pbPreparedDst; DWORD cbPreparedDstLength;
} header;
#pragma pack(pop)
typedef struct {
    DWORD cbStruct; void *src, *dst, *filter; DWORD_PTR callback, instance; DWORD open, driver; DWORD_PTR id; HANDLE has;
} instance;
typedef struct { DWORD cbStruct, fdwSuggest; void *src; DWORD cbSrc; void *dst; DWORD cbDst; } suggest;
typedef LRESULT (WINAPI *driver_proc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef struct { driver_proc dp; DWORD_PTR did; instance enc, dec; WAVEFORMATEX pcm; BYTE coded[64]; } codec;
typedef struct { codec *c; instance *si; BYTE *src, *dst; DWORD ns, nd; volatile LONG state; LRESULT st; DWORD used; } job;

static LRESULT convert(codec *c, instance *si, BYTE *src, DWORD ns, BYTE *dst, DWORD nd, DWORD *used)
{
    header h = { .cbStruct = sizeof h, .pbSrc = src, .cbSrcLength = ns, .pbDst = dst, .cbDstLength = nd, .fdwConvert = 0x10 };
    LRESULT r = c->dp(c->did, NULL, CONVERT_, (LPARAM)si, (LPARAM)&h);
    if (used) *used = h.cbDstLengthUsed;
    return r;
}
static BOOL codec_open(codec *c, const char *dll, WORD tag)
{
    memset(c, 0, sizeof *c);
    c->pcm = (WAVEFORMATEX){ 1, 1, 8000, 16000, 2, 16, 0 };
    c->dp = (driver_proc)(void *)GetProcAddress(LoadLibraryA(dll), "DriverProc");
    if (!c->dp) return FALSE;
    c->did = (DWORD_PTR)c->dp(0, NULL, DRV_OPEN_, 0, 0);
    ((WAVEFORMATEX *)c->coded)->wFormatTag = tag;
    suggest s = { sizeof s, 0x00010000, &c->pcm, sizeof c->pcm, c->coded, sizeof c->coded };
    c->enc = (instance){ .cbStruct = sizeof(instance), .src = &c->pcm, .dst = c->coded };
    c->dec = (instance){ .cbStruct = sizeof(instance), .src = c->coded, .dst = &c->pcm };
    if (tag == 0x31) {   /* GSM 6.10: decoded only, and not suggested */
        WAVEFORMATEX g = { tag, 1, 8000, 1625, 65, 0, 2 };
        memcpy(c->coded, &g, sizeof g);
        memcpy(c->coded + 18, "\x40\x01", 2);
    }
    LRESULT a = tag == 0x31 ? 0 : c->dp(c->did, NULL, SUGGEST_, (LPARAM)&s, 0), b = c->dp(c->did, NULL, OPEN_, (LPARAM)&c->enc, 0), d = c->dp(c->did, NULL, OPEN_, (LPARAM)&c->dec, 0);
    CHECK(!a && !d, "%s: suggest %ld, streams %ld %ld", dll, (long)a, (long)b, (long)d);
    return !a && !d;
}
static DWORD WINAPI converter(void *p)
{
    job *j = p;
    j->state = 1;
    j->st = convert(j->c, j->si, j->src, j->ns, j->dst, j->nd, &j->used);
    j->state = 2;
    return 0;
}

#define BIG (48u << 20)
static BYTE *g_a, *g_b, *g_page;

/* a short conversion on one stream while a long one runs on another */
static void wait_test(void)
{
    static const struct { const char *dll; WORD tag; } t[] = { { "msg711.acm", 7 }, { "imaadp32.acm", 0x11 }, { "msadp32.acm", 2 } };
    for (int i = 0; i < 3; i++) {
        codec a, b;
        BYTE small[4096] = { 0 }, out[4096];
        if (!codec_open(&a, t[i].dll, t[i].tag) || !codec_open(&b, t[i].dll, t[i].tag)) continue;
        job j = { &a, &a.enc, g_a, g_b, BIG, BIG, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, converter, &j, 0, NULL);
        while (!j.state) YieldProcessor();
        Sleep(8);
        CHECK(j.state == 1, "%s: the long conversion is already over", t[i].dll);
        int during = 0;
        DWORD used = 0;
        while (j.state == 1) {
            LRESULT r = convert(&b, &b.enc, small, sizeof small, out, sizeof out, &used);
            CHECK(r == 0 && used, "%s: short conversion %ld", t[i].dll, (long)r);
            during += j.state == 1;
        }
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        CHECK(j.st == 0 && j.used, "%s: long conversion %ld", t[i].dll, (long)j.st);
        /* (one or two also end between the long one's last byte and the end of its thread) */
        CHECK(during >= 20, "%s: only %d conversions while another stream's ran", t[i].dll, during);
    }
}

/* the output (or input) goes away during the conversion: an exception or an error, not the end of the process */
static volatile LONG g_stop, g_faults;
static __thread int g_armed;
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)
{
    if (!g_armed || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    BYTE *at = (BYTE *)e->ExceptionRecord->ExceptionInformation[1];
    if (at < g_page || at >= g_page + 8 * 4096) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_faults);
    return EXCEPTION_CONTINUE_EXECUTION;   /* the page comes back */
}
static DWORD WINAPI flipper(void *p)
{
    DWORD old;
    (void)p;
    while (!g_stop) {
        VirtualProtect(g_page, 8 * 4096, PAGE_NOACCESS, &old);
        VirtualProtect(g_page, 8 * 4096, PAGE_READWRITE, &old);
        for (volatile int i = 0; i < 300; i++) { }
    }
    return 0;
}
static void gone_test(void)
{
    static const struct { const char *dll; WORD tag; int decode; } t[] = { { "msg711.acm", 7, 0 }, { "imaadp32.acm", 0x11, 0 }, { "imaadp32.acm", 0x11, 1 }, { "msgsm32.acm", 0x31, 1 } };
    AddVectoredExceptionHandler(1, on_fault);
    for (int i = 0; i < 4; i++) {
        codec c;
        static BYTE in[16384], out[8 * 4096 * 4];
        if (!codec_open(&c, t[i].dll, t[i].tag)) continue;
        memset(g_page, 0, 8 * 4096);
        g_stop = 0;
        HANDLE th = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
        int ok = 0, refused = 0, other = 0;
        g_armed = 1;
        for (ULONGLONG end = GetTickCount64() + 200; GetTickCount64() < end;) {
            for (int way = 0; way < 2; way++) {   /* 0: into the page, 1: out of it */
                LRESULT r = convert(&c, t[i].decode ? &c.dec : &c.enc, way ? g_page : in, way ? 8 * 4096 : sizeof in, way ? out : g_page, way ? sizeof out : 8 * 4096, NULL);
                if (r == 0) ok++; else if (r == 11 /* MMSYSERR_INVALPARAM */) refused++; else other++;
            }
        }
        g_armed = 0;
        g_stop = 1;
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        printf("%s %s: %d done, %d refused, %ld faults\n", t[i].dll, t[i].decode ? "decode" : "encode", ok, refused, g_faults);
        CHECK(ok > 0 && refused > 0 && !other, "%s: %d done, %d refused, %d other", t[i].dll, ok, refused, other);
        CHECK(c.dp(c.did, NULL, CLOSE_, (LPARAM)&c.dec, 0) == 0, "%s: close", t[i].dll);
    }
}

/* a thread that is ended inside a conversion leaves nothing locked: this stream and all others go on */
static DWORD WINAPI after_kill(void *p)
{
    codec *c = p, d;
    BYTE in[2048] = { 0 }, out[2048];
    DWORD used = 0;
    CHECK(convert(c, &c->enc, in, sizeof in, out, sizeof out, &used) == 0 && used, "the same stream after a TerminateThread");
    CHECK(c->dp(c->did, NULL, CLOSE_, (LPARAM)&c->enc, 0) == 0, "close after a TerminateThread");
    CHECK(codec_open(&d, "msg711.acm", 7), "open after a TerminateThread");
    return 0;
}
static void kill_test(void)
{
    codec c;
    if (!codec_open(&c, "msg711.acm", 7)) return;
    job j = { &c, &c.enc, g_a, g_b, BIG, BIG, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, converter, &j, 0, NULL);
    while (!j.state) YieldProcessor();
    Sleep(3);
    TerminateThread(th, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    th = CreateThread(NULL, 0, after_kill, &c, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "a conversion hangs after a TerminateThread");
    CloseHandle(th);
}

int main(int argc, char **argv)
{
    g_a = VirtualAlloc(NULL, BIG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_b = VirtualAlloc(NULL, BIG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(g_a, 0, BIG);   /* (or the first use would spend its time on page faults, outside of the conversion) */
    memset(g_b, 0, BIG);
    g_page = VirtualAlloc(NULL, 8 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (argc < 2 || !strcmp(argv[1], "wait")) wait_test();
    if (argc < 2 || !strcmp(argv[1], "kill")) kill_test();
    if (argc < 2 || !strcmp(argv[1], "gone")) gone_test();
    if (!g_fail) printf("test_acm_streams_1440: all OK\n");
    fflush(stdout);
    return g_fail != 0;
}
