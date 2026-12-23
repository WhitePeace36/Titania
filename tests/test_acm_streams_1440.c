/* Wave 1440 (CT-4): the ACM codec drivers converted under one lock for all streams: a conversion waited for every other one, and
 * a buffer that went away during it ended the process.
 * And MP3 that came in pieces was not decoded.
 * usage: test_acm_streams_1440.exe [wait | gone | kill | mp3 [FILE]] */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
enum { OPEN_ = 0x604C, CLOSE_ = 0x604D, CONVERT_ = 0x604F, SUGGEST_ = 0x601B, DRV_OPEN_ = 3 };

#pragma pack(push, 1)   /* msacmdrv.h: all of them (bug: instance and suggest had natural alignment, as the runtime then) */
typedef struct {
    DWORD cbStruct, fdwStatus; DWORD_PTR dwUser;
    BYTE *pbSrc; DWORD cbSrcLength, cbSrcLengthUsed; DWORD_PTR dwSrcUser;
    BYTE *pbDst; DWORD cbDstLength, cbDstLengthUsed; DWORD_PTR dwDstUser;
    DWORD fdwConvert; void *padshNext; DWORD fdwDriver; DWORD_PTR dwDriver; DWORD fdwPrepared; DWORD_PTR dwPrepared;
    BYTE *pbPreparedSrc; DWORD cbPreparedSrcLength; BYTE *pbPreparedDst; DWORD cbPreparedDstLength;
} header;
typedef struct {
    DWORD cbStruct; void *src, *dst, *filter; DWORD_PTR callback, instance; DWORD open, driver; DWORD_PTR id; HANDLE has;
} instance;
typedef struct { DWORD cbStruct, fdwSuggest; void *src; DWORD cbSrc; void *dst; DWORD cbDst; } suggest;
#pragma pack(pop)
typedef LRESULT (WINAPI *driver_proc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef struct { driver_proc dp; DWORD_PTR did; instance enc, dec; WAVEFORMATEX pcm; BYTE coded[64]; } codec;
typedef struct { codec *c; instance *si; BYTE *src, *dst; DWORD ns, nd; volatile LONG state; LRESULT st; DWORD used; } job;

static DWORD g_flags = 0x10;   /* ACM_STREAMCONVERTF_START */
static LRESULT convert(codec *c, instance *si, BYTE *src, DWORD ns, BYTE *dst, DWORD nd, DWORD *used)
{
    header h = { .cbStruct = sizeof h, .pbSrc = src, .cbSrcLength = ns, .pbDst = dst, .cbDstLength = nd, .fdwConvert = g_flags };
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
    if (tag == 0x55) {
        WAVEFORMATEX g = { tag, 1, 48000, 4000, 1, 0, 12 };
        memcpy(c->coded, &g, sizeof g);
        memcpy(c->coded + 18, "\1\0" "\0\0\0\0" "\x60\0" "\1\0" "\x71\5", 12);
        c->pcm = (WAVEFORMATEX){ 1, 1, 48000, 96000, 2, 16, 0 };
    }
    LRESULT a = tag == 0x31 || tag == 0x55 ? 0 : c->dp(c->did, NULL, SUGGEST_, (LPARAM)&s, 0), b = c->dp(c->did, NULL, OPEN_, (LPARAM)&c->enc, 0), d = c->dp(c->did, NULL, OPEN_, (LPARAM)&c->dec, 0);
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

/* A short conversion on one stream while a long one runs on another. Counted only from the long one's first output byte to its
 * last one: before and after, a driver with one lock for all streams does not hold it (it probes the buffers, for example). */
static void wait_test(void)
{
    static const struct { const char *dll; WORD tag; } t[] = { { "msg711.acm", 7 }, { "imaadp32.acm", 0x11 }, { "msadp32.acm", 2 } };
    for (int i = 0; i < 3; i++) {
        codec a, b;
        BYTE small[4096] = { 0 }, out[4096];
        DWORD total = 0, used = 0;
        if (!codec_open(&a, t[i].dll, t[i].tag) || !codec_open(&b, t[i].dll, t[i].tag)) continue;
        LRESULT r = convert(&a, &a.enc, g_a, BIG, g_b, BIG, &total);
        CHECK(r == 0 && total, "%s: conversion %ld", t[i].dll, (long)r);
        /* the bytes that show the start and the end: any that the conversion writes other than 0xAA */
        volatile BYTE *first = g_b, *last = g_b + total - 1;
        while (*first == 0xAA) first++;
        while (*last == 0xAA) last--;
        memset(g_b, 0xAA, BIG);
        job j = { &a, &a.enc, g_a, g_b, BIG, BIG, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, converter, &j, 0, NULL);
        while (*first == 0xAA && j.state != 2) YieldProcessor();
        int during = 0;
        BOOL running = *last == 0xAA;
        CHECK(running, "%s: the long conversion is already over", t[i].dll);
        while (*last == 0xAA && j.state != 2) {
            r = convert(&b, &b.enc, small, sizeof small, out, sizeof out, &used);
            CHECK(r == 0 && used, "%s: short conversion %ld", t[i].dll, (long)r);
            during += *last == 0xAA;
        }
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        CHECK(j.st == 0 && j.used == total, "%s: long conversion %ld, %lu of %lu bytes", t[i].dll, (long)j.st, j.used, total);
        CHECK(during >= 20, "%s: only %d conversions while another stream's ran", t[i].dll, during);
    }
}

/* the output (or input) goes away during the conversion: an exception or an error, not the end of the process */
static volatile LONG g_stop, g_faults, g_flips;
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
        g_flips++;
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
        DWORD old;   /* without any race first */
        VirtualProtect(g_page, 8 * 4096, PAGE_NOACCESS, &old);
        instance *way_in = t[i].decode ? &c.dec : &c.enc;
        LRESULT to = convert(&c, way_in, in, sizeof in, g_page, 8 * 4096, NULL), from = convert(&c, way_in, g_page, 8 * 4096, out, sizeof out, NULL);
        VirtualProtect(g_page, 8 * 4096, PAGE_READWRITE, &old);
        CHECK(to == 11 && from == 11, "%s: into a closed page %ld, out of it %ld", t[i].dll, (long)to, (long)from);
        g_stop = g_flips = 0;
        HANDLE th = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
        while (g_flips < 2) Sleep(0);   /* (on a busy machine it may start late) */
        int ok = 0, refused = 0, other = 0;
        g_armed = 1;
        /* at least 200 ms, and until the page was met both open and closed (a busy machine may not run the flipper for that long) */
        for (ULONGLONG t0 = GetTickCount64(), now = t0; now - t0 < 200 || (!(ok && refused) && now - t0 < 5000); now = GetTickCount64()) {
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

/* a thread that is ended inside a conversion leaves nothing locked: this stream and all others go on
 * (the old runtime passes this part: its one lock was a no-suspend region) */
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

/* MP3 to PCM: the same samples whether the stream comes whole or in pieces that cut its frames */
static void mp3_test(const char *file)
{
    enum { FRAMES = 50, FRAME = 96 };   /* 48 kHz, one channel, 32 kbit/s: 1152 samples each */
    static BYTE in[300000], whole[4 << 20], parts[4 << 20];
    DWORD len = 10 + FRAMES * FRAME, n = 0, used = 0, total = 0;
    if (file) {
        HANDLE f = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ReadFile(f, in, sizeof in, &len, NULL), "%s: error %lu", file, GetLastError());
        CloseHandle(f);
    } else {   /* silent frames behind the header of an empty tag */
        memcpy(in, "ID3\4\0\0\0\0\0\0", 10);
        for (int i = 0; i < FRAMES; i++) memcpy(in + 10 + i * FRAME, "\xFF\xFB\x14\xC4", 4);
    }
    codec c, d;
    if (!codec_open(&c, "l3codeca.acm", 0x55) || !codec_open(&d, "l3codeca.acm", 0x55)) return;
    LRESULT r = convert(&c, &c.dec, in, len, whole, sizeof whole, &n);
    int loud = 0;
    for (DWORD i = 0; i < n; i++) loud += whole[i] != 0;
    CHECK(r == 0 && (file ? loud > 0 : n == FRAMES * 1152 * 2), "MP3 in one piece: %ld, %lu bytes, %d not zero", (long)r, n, loud);
    for (DWORD at = 0; at < len && !r; at += 1000) {
        r = convert(&d, &d.dec, in + at, min(1000, len - at), parts + total, sizeof parts - total, &used);
        g_flags = 0;
        total += used;
    }
    g_flags = 0x10;
    CHECK(r == 0 && total == n && !memcmp(whole, parts, n), "MP3 in pieces: %ld, %lu bytes, whole %lu", (long)r, total, n);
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
    if (argc < 2 || !strcmp(argv[1], "mp3")) mp3_test(argc > 2 ? argv[2] : NULL);
    if (!g_fail) printf("test_acm_streams_1440: all OK\n");
    fflush(stdout);
    return g_fail != 0;
}
