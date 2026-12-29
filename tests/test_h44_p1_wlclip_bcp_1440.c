/*
 * test_h44_p1_wlclip_bcp_1440.c — Dual-arch regression tests for Hunt 43 P1/P2 fixes:
 *   1. H43-CNS-10 (src/bcryptprimitives.cpp):
 *      - ProcessPrng / ProcessPrngGuid: fault-safe tt_poke_copy, RW->RO no partial clobber,
 *        KeepErrno preservation, and concurrent VirtualProtect TOCTOU safety.
 *      - MSCryptConvertRsaPrivateBlobToFullRsaBlob: tt_peek_copy input snapshot, pre-validation
 *        zero *res_len RW->RO clobber, TryBuf OOM-safe buffers + OPENSSL_cleanse, KeepErrno,
 *        and concurrent VirtualProtect TOCTOU safety on in_blob & out_blob.
 *   2. H43-GFX-06, H43-PLU-10, H43-PLU-11, CLIP-PASTE-1 (src/wayland_clipboard.cpp):
 *      - Off-lock drag_icon_prepare_fd (premultiplied ARGB shm memfd, fd close on NULL wl.shm)
 *      - KeepErrno across read_answer, set_nonblock, offer_gen, tt_wl_dnd_read, tt_wl_clip_read,
 *        drag_icon_prepare_fd, drag_icon_attach_locked
 *      - Under-lock STL OOM safety (offer_offer, dd_data_offer, dnd_dropped, tt_wl_clip_set)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } \
} while (0)

static jmp_buf g_jmp;
static volatile LONG g_arm = 0;
static volatile DWORD g_exc = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK h44_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_main_tid && InterlockedCompareExchange(&g_arm, 0, 1) == 1) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef BOOL (WINAPI *fn_ProcessPrng_t)(BYTE *, SIZE_T);
typedef BOOL (WINAPI *fn_ProcessPrngGuid_t)(GUID *);
typedef NTSTATUS (WINAPI *fn_ConvertRsa_t)(const void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *fn_BCryptGenerateKeyPair_t)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_BCryptFinalizeKeyPair_t)(BCRYPT_KEY_HANDLE, ULONG);
typedef NTSTATUS (WINAPI *fn_BCryptExportKey_t)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *fn_BCryptImportKeyPair_t)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_BCryptDestroyKey_t)(BCRYPT_KEY_HANDLE);
typedef LONG (WINAPI *fn_TitaniaClipTest_t)(int op, void *p);

struct flip_ctx {
    void *page;
    DWORD prot_alt;
    volatile LONG stop;
};

static DWORD WINAPI flip_prot_thread(void *arg)
{
    struct flip_ctx *c = (struct flip_ctx *)arg;
    DWORD oldp = 0;
    int toggle = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (toggle++ & 1) ? c->prot_alt : PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_bcryptprimitives_h43_cns_10(void)
{
    HMODULE bcp = LoadLibraryA("bcryptprimitives.dll");
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bcp != NULL && bc != NULL, "load bcryptprimitives + bcrypt");
    if (!bcp || !bc) return;

    fn_ProcessPrng_t pPrng = (fn_ProcessPrng_t)(void *)GetProcAddress(bcp, "ProcessPrng");
    fn_ProcessPrngGuid_t pGuid = (fn_ProcessPrngGuid_t)(void *)GetProcAddress(bcp, "ProcessPrngGuid");
    fn_ConvertRsa_t pConv = (fn_ConvertRsa_t)(void *)GetProcAddress(bcp, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    fn_BCryptGenerateKeyPair_t pGen = (fn_BCryptGenerateKeyPair_t)(void *)GetProcAddress(bc, "BCryptGenerateKeyPair");
    fn_BCryptFinalizeKeyPair_t pFin = (fn_BCryptFinalizeKeyPair_t)(void *)GetProcAddress(bc, "BCryptFinalizeKeyPair");
    fn_BCryptExportKey_t pExp = (fn_BCryptExportKey_t)(void *)GetProcAddress(bc, "BCryptExportKey");
    fn_BCryptImportKeyPair_t pImp = (fn_BCryptImportKeyPair_t)(void *)GetProcAddress(bc, "BCryptImportKeyPair");
    fn_BCryptDestroyKey_t pDest = (fn_BCryptDestroyKey_t)(void *)GetProcAddress(bc, "BCryptDestroyKey");
    CHECK(pPrng && pGuid && pConv && pGen && pFin && pExp && pImp && pDest, "resolve bcrypt/bcryptprimitives exports");
    if (!pPrng || !pGuid || !pConv || !pGen || !pFin || !pExp || !pImp || !pDest) return;

    /* 2-page RW + RO window for RW->RO partial-clobber & fault tests */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8KiB");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp) != 0, "VirtualProtect RO second page");

    /* 1. ProcessPrng: KeepErrno + RW->RO no partial clobber */
    memset(pages + 4096 - 16, 0x5A, 16);
    errno = 42;
    CHECK(pPrng(pages + 4096 - 8, 16) == FALSE, "ProcessPrng RW->RO returns FALSE");
    CHECK(errno == 42, "ProcessPrng RW->RO preserves errno (got %d)", errno);
    int prefix_intact = 1;
    for (int i = 0; i < 16; i++) if (pages[4096 - 16 + i] != 0x5A) prefix_intact = 0;
    CHECK(prefix_intact, "ProcessPrng RW->RO did not clobber RW prefix");

    BYTE rnd[32];
    memset(rnd, 0, sizeof rnd);
    errno = 77;
    CHECK(pPrng(rnd, sizeof rnd) == TRUE, "ProcessPrng RW succeeds");
    CHECK(errno == 77, "ProcessPrng RW preserves errno (got %d)", errno);

    /* 2. ProcessPrngGuid: KeepErrno, RW->RO AV without clobber, valid v4 GUID */
    GUID g;
    memset(&g, 0, sizeof g);
    errno = 55;
    CHECK(pGuid(&g) == TRUE && ((g.Data3 >> 12) & 0xF) == 4 && ((g.Data4[0] >> 6) & 3) == 2,
          "ProcessPrngGuid v4 valid");
    CHECK(errno == 55, "ProcessPrngGuid preserves errno (got %d)", errno);

    memset(pages + 4096 - 16, 0xA5, 16);
    g_exc = 0;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_arm, 1);
        (void)pGuid((GUID *)(pages + 4096 - 8));
        InterlockedExchange(&g_arm, 0);
    }
    CHECK(g_exc == STATUS_ACCESS_VIOLATION, "ProcessPrngGuid RW->RO raises AV (got %#lx)", (unsigned long)g_exc);
    prefix_intact = 1;
    for (int i = 0; i < 16; i++) if (pages[4096 - 16 + i] != 0xA5) prefix_intact = 0;
    CHECK(prefix_intact, "ProcessPrngGuid RW->RO did not clobber RW prefix");

    /* 3. ProcessPrngGuid concurrent TOCTOU stress (flipping RW <-> RO) */
    BYTE *race_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc race_pg");
    if (race_pg) {
        struct flip_ctx fc = { race_pg, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread guid flipper");
        int ok_cnt = 0, av_cnt = 0;
        for (int i = 0; i < 200; i++) {
            g_exc = 0;
            if (setjmp(g_jmp) == 0) {
                InterlockedExchange(&g_arm, 1);
                BOOL r = pGuid((GUID *)race_pg);
                InterlockedExchange(&g_arm, 0);
                if (r) ok_cnt++;
            } else if (g_exc == STATUS_ACCESS_VIOLATION) {
                av_cnt++;
            }
        }
        InterlockedExchange(&fc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(ok_cnt + av_cnt == 200, "ProcessPrngGuid TOCTOU survived 200/200 (ok=%d av=%d)", ok_cnt, av_cnt);
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }

    /* 4. MSCryptConvertRsaPrivateBlobToFullRsaBlob: RW->RO *res_len clobber, KeepErrno, TOCTOU */
    BCRYPT_KEY_HANDLE k = NULL;
    CHECK(pGen(BCRYPT_RSA_ALG_HANDLE, &k, 1024, 0) == 0 && pFin(k, 0) == 0, "RSA-1024 gen");
    if (k) {
        BYTE priv[2048], full[2048];
        ULONG cb_priv = 0, out_need = 0;
        CHECK(pExp(k, NULL, BCRYPT_RSAPRIVATE_BLOB, priv, sizeof priv, &cb_priv, 0) == 0 && cb_priv > 24, "RSA-1024 export");

        /* Size query */
        errno = 91;
        CHECK(pConv(priv, cb_priv, NULL, 0, &out_need) == 0 && out_need > cb_priv, "RSA2->RSA3 size query");
        CHECK(errno == 91, "MSCryptConvert size query preserves errno (got %d)", errno);

        /* Pre-validation RW->RO clobber: res_len=RW sentinel, out_blob=PAGE_READONLY -> MUST NOT clobber *res_len */
        ULONG sentinel = 0xDEADBEEFu;
        errno = 92;
        NTSTATUS st = pConv(priv, cb_priv, pages + 4096, out_need, &sentinel);
        CHECK(st == (NTSTATUS)0xC000000Du, "out_blob=RO returns STATUS_INVALID_PARAMETER (got %#lx)", (unsigned long)st);
        CHECK(sentinel == 0xDEADBEEFu, "out_blob=RO MUST NOT clobber *res_len (got %#lx)", (unsigned long)sentinel);
        CHECK(errno == 92, "MSCryptConvert RO fail preserves errno (got %d)", errno);

        /* Pre-validation RW->RO straddling boundary: neither *res_len nor RW prefix may be clobbered */
        memset(pages + 4096 - 64, 0x3C, 64);
        sentinel = 0xCAFEBABEu;
        st = pConv(priv, cb_priv, pages + 4096 - 32, out_need, &sentinel);
        CHECK(st == (NTSTATUS)0xC000000Du, "out_blob=RW->RO returns STATUS_INVALID_PARAMETER (got %#lx)", (unsigned long)st);
        CHECK(sentinel == 0xCAFEBABEu, "out_blob=RW->RO MUST NOT clobber *res_len (got %#lx)", (unsigned long)sentinel);
        prefix_intact = 1;
        for (int i = 0; i < 64; i++) if (pages[4096 - 64 + i] != 0x3C) prefix_intact = 0;
        CHECK(prefix_intact, "out_blob=RW->RO did not clobber RW prefix");

        /* res_len=RO, out_blob=RW: out_blob untouched */
        memset(full, 0x7E, sizeof full);
        st = pConv(priv, cb_priv, full, sizeof full, (ULONG *)(pages + 4096));
        CHECK(st == (NTSTATUS)0xC000000Du, "res_len=RO returns STATUS_INVALID_PARAMETER (got %#lx)", (unsigned long)st);
        int out_intact = 1;
        for (ULONG i = 0; i < out_need; i++) if (full[i] != 0x7E) { out_intact = 0; break; }
        CHECK(out_intact, "res_len=RO did not touch out_blob");

        /* Short out_len -> STATUS_BUFFER_TOO_SMALL + *res_len == out_need */
        sentinel = 0;
        st = pConv(priv, cb_priv, full, out_need - 1, &sentinel);
        CHECK(st == (NTSTATUS)0xC0000023u && sentinel == out_need, "short out_len -> BUFFER_TOO_SMALL + res_len");

        /* Valid conversion -> RSA3 + BCryptImportKeyPair roundtrip */
        ULONG got_len = 0;
        errno = 93;
        st = pConv(priv, cb_priv, full, sizeof full, &got_len);
        CHECK(st == 0 && got_len == out_need && *(const ULONG *)full == BCRYPT_RSAFULLPRIVATE_MAGIC, "valid RSA2->RSA3");
        CHECK(errno == 93, "valid MSCryptConvert preserves errno (got %d)", errno);
        BCRYPT_KEY_HANDLE k2 = NULL;
        CHECK(pImp(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, &k2, full, got_len, 0) == 0 && k2 != NULL,
              "BCryptImportKeyPair converted RSA3");
        if (k2) pDest(k2);

        /* Concurrent TOCTOU stress on in_blob (RW <-> NOACCESS) and out_blob (RW <-> RO) */
        BYTE *in_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *out_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(in_pg != NULL && out_pg != NULL, "VirtualAlloc TOCTOU pages");
        if (in_pg && out_pg) {
            memcpy(in_pg, priv, cb_priv);
            struct flip_ctx fc_in = { in_pg, PAGE_NOACCESS, 0 };
            struct flip_ctx fc_out = { out_pg, PAGE_READONLY, 0 };
            HANDLE t1 = CreateThread(NULL, 0, flip_prot_thread, &fc_in, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, flip_prot_thread, &fc_out, 0, NULL);
            int clean = 0;
            for (int i = 0; i < 120; i++) {
                ULONG rl = 0;
                NTSTATUS r = pConv(in_pg, cb_priv, out_pg, 4096, &rl);
                if (r == 0 || r == (NTSTATUS)0x80090005u || r == (NTSTATUS)0xC000000Du) clean++;
            }
            InterlockedExchange(&fc_in.stop, 1);
            InterlockedExchange(&fc_out.stop, 1);
            if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
            CHECK(clean == 120, "MSCryptConvert TOCTOU survived 120/120 (clean=%d)", clean);
        }
        if (in_pg) VirtualFree(in_pg, 0, MEM_RELEASE);
        if (out_pg) VirtualFree(out_pg, 0, MEM_RELEASE);

        pDest(k);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(bc);
    FreeLibrary(bcp);
}

static void test_wayland_clipboard_h43(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "load user32.dll");
    if (!u32) return;
    fn_TitaniaClipTest_t pClipTest = (fn_TitaniaClipTest_t)(void *)GetProcAddress(u32, "TitaniaClipTest");
    CHECK(pClipTest != NULL, "resolve TitaniaClipTest (TITANIA_TEST_HOOKS=1)");
    if (!pClipTest) return;

    /* Run existing headless H19B-5 checks (which=3) + new H43-GFX-06 / H43-PLU-10 / H43-PLU-11 checks (which=5) */
    LONG r3 = pClipTest(15, (void *)(intptr_t)3);
    CHECK(r3 == 0x14400007, "TitaniaClipTest(15, 3) headless H19B-5 -> %#lx (want 0x14400007)", (unsigned long)r3);

    LONG r5 = pClipTest(15, (void *)(intptr_t)5);
    CHECK((r5 & 0xFFFF0000) == 0x14400000, "TitaniaClipTest(15, 5) magic -> %#lx", (unsigned long)r5);
    CHECK((r5 & (1 << 0)) != 0, "H43-PLU-10/11: off-lock drag_icon_prepare_fd premultiply + fd close + KeepErrno");
    CHECK((r5 & (1 << 1)) != 0, "H43-PLU-11: KeepErrno across read_answer/set_nonblock/dnd_read/clip_read/offer_gen");
    CHECK((r5 & (1 << 2)) != 0, "H43-GFX-06: under-lock STL OOM rollback (offer_offer/dd_data_offer/dnd_dropped/clip_set)");
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    void *veh = AddVectoredExceptionHandler(1, h44_veh);
    test_bcryptprimitives_h43_cns_10();
    test_wayland_clipboard_h43();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        printf("TEST_H44_P1_WLCLIP_BCP_1440 FAILED (%d/%d)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("TEST_H44_P1_WLCLIP_BCP_1440 OK (%d checks)\n", g_pass);
    return 0;
}
