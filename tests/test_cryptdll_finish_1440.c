/* Wave 1440 (CT-3): cryptdll.dll checksums. A Finish while another thread is inside Sum freed the state under it: the next
 * context got that memory, and the running Sum wrote into its checksum. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

typedef struct {
    ULONG type, size, attributes;
    LONG (WINAPI *init)(ULONG, void **);
    LONG (WINAPI *sum)(void *, ULONG, const BYTE *);
    LONG (WINAPI *final)(void *, BYTE *);
    LONG (WINAPI *finish)(void **);
} checksum;
typedef struct { checksum *cs; void *ctx; BYTE *data; ULONG len; volatile LONG state; LONG st; } job;

static DWORD WINAPI summer(void *p)
{
    job *j = p;
    j->state = 1;
    j->st = j->cs->sum(j->ctx, j->len, j->data);
    j->state = 2;
    return 0;
}

int main(void)
{
    static const struct { ULONG type; ULONG len; BYTE abc[16]; } t[] = {
        { 1, 4, { 0 } },                                                                                                       /* CRC-32 */
        { 7, 16, { 0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72 } },          /* MD5 */
        { 15, 12, { 0 } } };                                                                                                   /* HMAC-SHA1-96 */
    LONG (WINAPI *locate)(ULONG, checksum **) = (void *)GetProcAddress(LoadLibraryA("cryptdll.dll"), "CDLocateCheckSum");
    ULONG len = 96u << 20;
    BYTE *data = VirtualAlloc(NULL, len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(locate && data, "setup");
    if (g_fail) return 1;
    memset(data, 7, len);
    for (int i = 0; i < 3; i++) {
        checksum *cs = NULL;
        BYTE want[32] = { 0 }, got[32] = { 0 };
        void *c1 = NULL, *c2 = NULL;
        CHECK(locate(t[i].type, &cs) == 0 && cs, "type %lu", t[i].type);
        if (!cs) continue;
        CHECK(cs->init(0, &c1) == 0 && cs->sum(c1, 3, (const BYTE *)"abc") == 0 && cs->final(c1, want) == 0 && cs->finish(&c1) == 0 && !c1, "type %lu alone", t[i].type);
        if (i == 1) CHECK(!memcmp(want, t[i].abc, 16), "MD5(abc)");
        int during = 0;
        for (int k = 0; k < 3; k++) {
            CHECK(cs->init(0, &c1) == 0, "init");
            job j = { cs, c1, data, len, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, summer, &j, 0, NULL);
            while (!j.state) YieldProcessor();
            Sleep(3);
            LONG f = cs->finish(&c1);
            during += j.state == 1;
            CHECK(f == 0 && !c1, "type %lu: finish during a sum %#lx", t[i].type, f);
            CHECK(cs->init(0, &c2) == 0 && cs->sum(c2, 3, (const BYTE *)"abc") == 0, "second context");
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            CHECK(j.st == 0, "type %lu: the sum that was running %#lx", t[i].type, j.st);
            CHECK(cs->sum(c2, 0, NULL) == 0 && cs->final(c2, got) == 0 && !memcmp(got, want, t[i].len), "type %lu: another context's checksum is damaged", t[i].type);
            CHECK(cs->finish(&c2) == 0, "finish");
        }
        CHECK(during > 0, "type %lu: no finish came during a sum", t[i].type);
    }
    /* a buffer that goes away during the sum: an error, not the end of the process */
    checksum *cs = NULL;
    void *c = NULL;
    LONG bad = 0;
    locate(7, &cs);
    for (int k = 0; k < 20; k++) {
        DWORD old;
        cs->init(0, &c);
        job j = { cs, c, data, len, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, summer, &j, 0, NULL);
        while (!j.state) YieldProcessor();
        Sleep(1);
        VirtualProtect(data + len - 4096, 4096, PAGE_NOACCESS, &old);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualProtect(data + len - 4096, 4096, PAGE_READWRITE, &old);
        cs->finish(&c);
        if ((bad = j.st) != 0) break;
    }
    CHECK(bad == (LONG)0xC000000D, "a sum over memory that went away %#lx", bad);
    if (!g_fail) printf("test_cryptdll_finish_1440: all OK\n");
    fflush(stdout);
    return g_fail != 0;
}
