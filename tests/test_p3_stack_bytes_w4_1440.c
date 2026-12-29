/* Regression test for P3 gdi32 i386 __stdcall stack-pop arity parity (23 exports + 5 gdi32full + lpk!ftsWordBreak). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(c, ...) do { \
    if (c) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } \
} while (0)

#ifndef _WIN64
static __attribute__((noinline)) int call_zeros_pop_bytes(void *fn, ULONG_PTR *ret)
{
    int bytes;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        ".rept 12\n\tpushl $0\n\t.endr\n\t"
        "movl %%esp, %%edi\n\t"
        "call *%%ebx\n\t"
        "subl %%esp, %%edi\n\t"
        "negl %%edi\n\t"
        "movl %%esi, %%esp"
        : "=a"(*ret), "=D"(bytes)
        : "b"(fn)
        : "ecx", "edx", "esi", "memory", "cc");
    return bytes;
}
#define ESP_BEGIN() DWORD _esp0 = 0, _esp1 = 0; __asm__ volatile("movl %%esp, %0" : "=r"(_esp0))
#define ESP_END(label) do { \
    __asm__ volatile("movl %%esp, %0" : "=r"(_esp1)); \
    CHECK(_esp0 == _esp1, "i386 ESP imbalance in %s: before=%#lx after=%#lx", \
          (label), (unsigned long)_esp0, (unsigned long)_esp1); \
} while (0)
#else
static int call_zeros_pop_bytes(void *fn, ULONG_PTR *ret)
{
    typedef ULONG_PTR (WINAPI *f12_t)(
        ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
        ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    *ret = ((f12_t)fn)(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    return -1;
}
#define ESP_BEGIN() do {} while (0)
#define ESP_END(label) do { (void)(label); } while (0)
#endif

typedef struct {
    const char *dll;
    const char *name;
    int bytes;
    BOOL expect_zero;
} export_row_t;

static const export_row_t k_rows[] = {
    /* 17 DdEntry* KM thunks in src/gdi_ddi_local_ext.cpp */
    { "gdi32.dll", "DdEntry0",  24, TRUE },
    { "gdi32.dll", "DdEntry1",  16, TRUE },
    { "gdi32.dll", "DdEntry4",   4, TRUE },
    { "gdi32.dll", "DdEntry5",  28, TRUE },
    { "gdi32.dll", "DdEntry8",  12, TRUE },
    { "gdi32.dll", "DdEntry15",  4, TRUE },
    { "gdi32.dll", "DdEntry17", 32, TRUE },
    { "gdi32.dll", "DdEntry18",  8, TRUE },
    { "gdi32.dll", "DdEntry22",  8, TRUE },
    { "gdi32.dll", "DdEntry23",  8, TRUE },
    { "gdi32.dll", "DdEntry24",  4, TRUE },
    { "gdi32.dll", "DdEntry27",  8, TRUE },
    { "gdi32.dll", "DdEntry32", 12, TRUE },
    { "gdi32.dll", "DdEntry34",  8, TRUE },
    { "gdi32.dll", "DdEntry39", 12, TRUE },
    { "gdi32.dll", "DdEntry44",  4, TRUE },
    { "gdi32.dll", "DdEntry55", 12, TRUE },
    /* 3 internal GDI exports in src/gdi_ext.cpp */
    { "gdi32.dll", "GdipIsAssertEnabled", 4, TRUE },
    { "gdi32.dll", "GditPushCallerInfo",  4, FALSE },
    { "gdi32.dll", "InternalDeleteDC",    4, TRUE },
    /* 3 printer/font/text exports in src/gdi_font_emf_ext.cpp */
    { "gdi32.dll", "GdiPrinterThunk", 16, FALSE },
    { "gdi32.dll", "cGetTTFFromFOT",  28, TRUE },
    { "gdi32.dll", "ftsWordBreak",    20, TRUE },
    /* Shared gdi32full + lpk forwarders */
    { "gdi32full.dll", "GdiPrinterThunk",    16, FALSE },
    { "gdi32full.dll", "GditPushCallerInfo",  4, FALSE },
    { "gdi32full.dll", "InternalDeleteDC",    4, TRUE },
    { "gdi32full.dll", "cGetTTFFromFOT",     28, TRUE },
    { "gdi32full.dll", "ftsWordBreak",       20, TRUE },
    { "lpk.dll",       "ftsWordBreak",       20, TRUE },
};

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!gdi) return 1;

    typedef void (WINAPI *pop_caller_t)(void);
    pop_caller_t pPopCaller = (pop_caller_t)(void *)GetProcAddress(gdi, "GditPopCallerInfo");
    CHECK(pPopCaller != NULL, "GditPopCallerInfo export");

    /* 1. Exact i386 ESP stack-pop verification for all 23 gdi32 + 6 shared/forwarded exports */
    for (size_t i = 0; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
        HMODULE m = LoadLibraryA(k_rows[i].dll);
        CHECK(m != NULL, "LoadLibraryA(%s)", k_rows[i].dll);
        if (!m) continue;
        void *fn = (void *)GetProcAddress(m, k_rows[i].name);
        CHECK(fn != NULL, "GetProcAddress(%s, %s)", k_rows[i].dll, k_rows[i].name);
        if (!fn) continue;
        ULONG_PTR ret = 0;
        int popped = call_zeros_pop_bytes(fn, &ret);
        CHECK(popped < 0 || popped == k_rows[i].bytes,
              "%s!%s popped %d bytes, expected Win11 %d",
              k_rows[i].dll, k_rows[i].name, popped, k_rows[i].bytes);
        if (k_rows[i].expect_zero)
            CHECK(ret == 0, "%s!%s(0...) returned %#lx", k_rows[i].dll, k_rows[i].name, (unsigned long)ret);
        if (strcmp(k_rows[i].name, "GditPushCallerInfo") == 0 && pPopCaller)
            pPopCaller();
    }

    /* 2. Typed behavioral + probe + ESP-balance checks */
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* GdiPrinterThunk (@16) */
    {
        typedef ULONG_PTR (WINAPI *thunk_t)(void *, void *, ULONG, ULONG);
        typedef struct { ULONG cjSize; ULONG ulID; } UMTHDR_T;
        thunk_t fn = (thunk_t)(void *)GetProcAddress(gdi, "GdiPrinterThunk");
        CHECK(fn != NULL, "GdiPrinterThunk");
        if (fn) {
            ESP_BEGIN();
            UMTHDR_T hdr0 = { sizeof(UMTHDR_T), 0u };
            UMTHDR_T hdr1 = { sizeof(UMTHDR_T), 77u };
            BYTE out_b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECK(fn(&hdr0, out_b, sizeof(out_b), 0u) == 0u && out_b[0] == 0 && out_b[7] == 0,
                  "GdiPrinterThunk ping");
            CHECK(fn(&hdr1, NULL, 0u, 0x1234u) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk unknown id");
            CHECK(fn(NULL, NULL, 0u, 0u) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk NULL");
            if (noacc) {
                CHECK(fn(noacc, NULL, 0u, 0u) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk noacc in");
                CHECK(fn(&hdr0, noacc, 8u, 0u) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk noacc out");
            }
            ESP_END("GdiPrinterThunk");
        }
    }

    /* GdipIsAssertEnabled (@4) */
    {
        typedef BOOL (WINAPI *assert_t)(DWORD);
        assert_t fn = (assert_t)(void *)GetProcAddress(gdi, "GdipIsAssertEnabled");
        CHECK(fn != NULL, "GdipIsAssertEnabled");
        if (fn) {
            ESP_BEGIN();
            CHECK(fn(0u) == FALSE, "GdipIsAssertEnabled(0)");
            CHECK(fn(0xCAFEu) == FALSE, "GdipIsAssertEnabled(0xCAFE)");
            ESP_END("GdipIsAssertEnabled");
        }
    }

    /* GditPushCallerInfo (@4) + GditGetCallerTLStorage + GditPopCallerInfo */
    {
        typedef BOOL (WINAPI *push_t)(void *);
        typedef void *(WINAPI *get_t)(void);
        push_t pPush = (push_t)(void *)GetProcAddress(gdi, "GditPushCallerInfo");
        get_t pGet = (get_t)(void *)GetProcAddress(gdi, "GditGetCallerTLStorage");
        CHECK(pPush && pGet && pPopCaller, "Gdit caller info exports");
        if (pPush && pGet && pPopCaller) {
            ESP_BEGIN();
            void *tag = (void *)(ULONG_PTR)0x12345678u;
            CHECK(pPush(tag) == TRUE, "GditPushCallerInfo(tag)");
            CHECK(pGet() == tag, "GditGetCallerTLStorage == tag");
            pPopCaller();
            CHECK(pGet() == NULL, "GditGetCallerTLStorage restored NULL");
            ESP_END("GditPushCallerInfo");
        }
    }

    /* InternalDeleteDC (@4) + ModerncoreDeleteDC (@4) */
    {
        typedef BOOL (WINAPI *deldc_t)(HDC);
        deldc_t pDel = (deldc_t)(void *)GetProcAddress(gdi, "InternalDeleteDC");
        deldc_t pMcDel = (deldc_t)(void *)GetProcAddress(gdi, "ModerncoreDeleteDC");
        CHECK(pDel && pMcDel, "InternalDeleteDC / ModerncoreDeleteDC");
        if (pDel && pMcDel) {
            ESP_BEGIN();
            HDC dc1 = CreateCompatibleDC(NULL);
            CHECK(dc1 != NULL, "CreateCompatibleDC #1");
            if (dc1) {
                CHECK(pDel(dc1) == TRUE, "InternalDeleteDC(valid)");
                CHECK(pDel(dc1) == FALSE, "InternalDeleteDC(already deleted)");
            }
            CHECK(pDel(NULL) == FALSE, "InternalDeleteDC(NULL)");
            HDC dc2 = CreateCompatibleDC(NULL);
            CHECK(dc2 != NULL, "CreateCompatibleDC #2");
            if (dc2) CHECK(pMcDel(dc2) == TRUE, "ModerncoreDeleteDC(valid)");
            ESP_END("InternalDeleteDC");
        }
    }

    /* cGetTTFFromFOT (@28) */
    {
        typedef BOOL (WINAPI *cget_t)(const WCHAR *, DWORD, WCHAR *, void *, DWORD, WCHAR *, BOOL *);
        cget_t fn = (cget_t)(void *)GetProcAddress(gdi, "cGetTTFFromFOT");
        CHECK(fn != NULL, "cGetTTFFromFOT");
        if (fn) {
            ESP_BEGIN();
            WCHAR out[8] = { L'X', L'Y', 0 };
            BOOL rem = TRUE;
            SetLastError(0);
            BOOL ok1 = fn(L"a.fot", 0x80000000u, out, NULL, 0u, NULL, &rem);
            CHECK(!ok1 && GetLastError() == ERROR_INVALID_PARAMETER && rem == FALSE,
                  "cGetTTFFromFOT overflow ok=%d gle=%lu rem=%d", ok1, (unsigned long)GetLastError(), rem);

            rem = TRUE;
            SetLastError(0);
            BOOL ok2 = fn(L"a.fot", 8u, out, NULL, 0u, NULL, &rem);
            CHECK(!ok2 && GetLastError() == ERROR_FILE_NOT_FOUND && out[0] == 0 && rem == FALSE,
                  "cGetTTFFromFOT missing ok=%d gle=%lu out0=%u rem=%d",
                  ok2, (unsigned long)GetLastError(), (unsigned)out[0], rem);

            if (noacc) {
                SetLastError(0);
                BOOL ok3 = fn(L"a.fot", 8u, (WCHAR *)noacc, NULL, 0u, NULL, (BOOL *)noacc);
                CHECK(!ok3 && GetLastError() == ERROR_INVALID_PARAMETER,
                      "cGetTTFFromFOT noacc ok=%d gle=%lu", ok3, (unsigned long)GetLastError());
            }
            ESP_END("cGetTTFFromFOT");
        }
    }

    /* ftsWordBreak (@20) */
    {
        typedef int (WINAPI *fts_t)(const WCHAR *, int, int, int, DWORD);
        fts_t fn = (fts_t)(void *)GetProcAddress(gdi, "ftsWordBreak");
        CHECK(fn != NULL, "ftsWordBreak");
        if (fn) {
            ESP_BEGIN();
            const WCHAR sample[] = L"a b";
            CHECK(fn(sample, 0, 3, 1 /* WB_RIGHT */, 0u) == 2, "ftsWordBreak WB_RIGHT");
            CHECK(fn(sample, 1, 3, 2 /* WB_ISDELIMITER */, 0u) == 1, "ftsWordBreak WB_ISDELIMITER");
            CHECK(fn(sample, 0, 0x40000001, 1, 0u) == 0, "ftsWordBreak cch overflow");
            if (noacc)
                CHECK(fn((const WCHAR *)noacc, 0, 4, 1, 0u) == 0, "ftsWordBreak noacc");
            ESP_END("ftsWordBreak");
        }
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fail != 0) {
        fprintf(stderr, "TEST_P3_STACK_BYTES_W4_1440 FAILED (%d/%d)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("TEST_P3_STACK_BYTES_W4_1440 OK (%d checks)\n", g_pass);
    return 0;
}
