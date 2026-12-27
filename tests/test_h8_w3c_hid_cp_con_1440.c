/*
 * Hunt-8 Wave 3 Batch 3C regression test:
 *   H8LP-9:  HID hot-path gated condvar wake & SBO evdev_on_joy sanity
 *   H8LP-4:  Extended codepages (GB18030, EUC-JP, EUC-KR, ISO-2022, Johab, SBCS) TLS LRU + reset + thread exit + reverse SB table
 *   H8V-2:   Non-ConPTY TTY redraw (build_draw) UTF-16 surrogate pair combining & lone surrogate U+FFFD replacement
 *   H8LP-13: Console shared input queue InqLock cross-process futex lock contention sanity
 *   H8-J-2:  file_lock.cpp overlapped_done snapshots hEvent (masking bit 0) before publishing OVERLAPPED::Internal = 0
 *   H8LP-11: file_lock.cpp alignas(64) HintStripe concurrent multi-file locking sanity
 *   H8P-12:  Y-up / mirrored mapping modes (MM_LOMETRIC, MM_TWIPS, mirrored MM_ANISOTROPIC) in ExtTextOut EMF bounds & ScrollDC
 *   H8P-20:  ExtTextOutA huge n rejection & nothrow allocations with multibyte + ETO_PDY
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ================================================================== H8LP-4: Extended codepages */

static void check_ext_cp_roundtrips(void)
{
    /* 1. GB18030 (CP 54936, ICU): BMP CJK + 4-byte SMP surrogate pair U+1F600 + strict errors */
    const WCHAR w_gb[] = { L'A', 0x4E2D, 0x6587, 0xD83D, 0xDE00, L'Z' };
    char mb[64];
    WCHAR wb[64];
    int nmb = WideCharToMultiByte(54936, 0, w_gb, 6, NULL, 0, NULL, NULL);
    CHECK(nmb > 0 && nmb < (int)sizeof(mb), "GB18030 size query nmb=%d err=%lu", nmb, GetLastError());
    int nmb2 = WideCharToMultiByte(54936, 0, w_gb, 6, mb, nmb, NULL, NULL);
    CHECK(nmb2 == nmb, "GB18030 WCtoMB got %d want %d", nmb2, nmb);
    int nw = MultiByteToWideChar(54936, MB_ERR_INVALID_CHARS, mb, nmb, wb, 64);
    CHECK(nw == 6 && memcmp(wb, w_gb, sizeof(w_gb)) == 0, "GB18030 roundtrip nw=%d", nw);

    /* Strict GB18030 invalid lone high surrogate must fail with ERROR_NO_UNICODE_TRANSLATION */
    const WCHAR bad_surr[2] = { 0xD800, L'A' };
    SetLastError(0);
    int br = WideCharToMultiByte(54936, 0x80 /* WC_ERR_INVALID_CHARS */, bad_surr, 2, mb, sizeof(mb), NULL, NULL);
    CHECK(br == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
          "GB18030 strict lone surrogate br=%d err=%lu", br, GetLastError());

    /* 2. Stateful ISO-2022-JP (CP 50220, ICU): consecutive calls must reset shift state cleanly */
    const WCHAR w_jp[] = { 0x65E5, 0x672C, 0x8A9E };
    for (int iter = 0; iter < 4; iter++) {
        int l1 = WideCharToMultiByte(50220, 0, w_jp, 3, mb, sizeof(mb), NULL, NULL);
        CHECK(l1 > 3, "ISO-2022-JP iter %d l1=%d", iter, l1);
        int l2 = MultiByteToWideChar(50220, 0, mb, l1, wb, 64);
        CHECK(l2 == 3 && memcmp(wb, w_jp, sizeof(w_jp)) == 0,
              "ISO-2022-JP iter %d roundtrip l2=%d", iter, l2);
        /* Truncated shift sequence followed by fresh ASCII call must not corrupt next call */
        const char trunc_esc[] = { 0x1B, '$', 'B', 0x46 };
        (void)MultiByteToWideChar(50220, 0, trunc_esc, sizeof(trunc_esc), wb, 64);
        int l3 = MultiByteToWideChar(50220, 0, "OK", 2, wb, 64);
        CHECK(l3 == 2 && wb[0] == L'O' && wb[1] == L'K',
              "ISO-2022-JP post-truncated reset iter %d l3=%d wb=%04x,%04x", iter, l3, wb[0], wb[1]);
    }

    /* 3. Cycle >4 ICU codepages to exercise TLS LRU eviction (54936, 50220, 20932, 20949, 20936, 37) */
    const UINT icu_cps[] = { 20932, 20949, 20936, 51949, 37, 500, 54936, 50220 };
    for (size_t i = 0; i < sizeof(icu_cps) / sizeof(icu_cps[0]); i++) {
        const WCHAR ascii[] = L"Hello";
        int a = WideCharToMultiByte(icu_cps[i], 0, ascii, 5, mb, sizeof(mb), NULL, NULL);
        CHECK(a == 5, "ICU cp %u WCtoMB a=%d", icu_cps[i], a);
        int b = MultiByteToWideChar(icu_cps[i], 0, mb, a, wb, 64);
        CHECK(b == 5 && memcmp(wb, ascii, 10) == 0, "ICU cp %u roundtrip b=%d", icu_cps[i], b);
    }

    /* 4. iconv extended codepages: Johab (1361) + >4 iconv CPs for LRU eviction */
    const WCHAR w_kr[] = { L'A', 0xD55C, 0xAE00, L'!' };
    BOOL used = FALSE;
    int jn = WideCharToMultiByte(1361, 0, w_kr, 4, mb, sizeof(mb), NULL, &used);
    CHECK(jn == 6 && !used, "Johab 1361 WCtoMB jn=%d used=%d", jn, (int)used);
    int jw = MultiByteToWideChar(1361, 0, mb, jn, wb, 64);
    CHECK(jw == 4 && memcmp(wb, w_kr, sizeof(w_kr)) == 0, "Johab 1361 roundtrip jw=%d", jw);
    /* Custom defchar on unmapped char in Johab */
    const WCHAR w_unmap[] = { L'A', 0x05D0, L'B' };
    used = FALSE;
    jn = WideCharToMultiByte(1361, 0, w_unmap, 3, mb, sizeof(mb), "X", &used);
    CHECK(jn == 3 && used && mb[0] == 'A' && mb[1] == 'X' && mb[2] == 'B',
          "Johab 1361 custom defchar jn=%d used=%d mb=%c%c%c", jn, (int)used, mb[0], mb[1], mb[2]);
    const UINT icv_cps[] = { 1361, 20106, 20107, 20108, 20880, 20905, 1361 };
    for (size_t i = 0; i < sizeof(icv_cps) / sizeof(icv_cps[0]); i++) {
        const WCHAR ascii[] = L"ABC";
        int a = WideCharToMultiByte(icv_cps[i], 0, ascii, 3, mb, sizeof(mb), NULL, NULL);
        CHECK(a == 3, "iconv cp %u WCtoMB a=%d", icv_cps[i], a);
        int b = MultiByteToWideChar(icv_cps[i], 0, mb, a, wb, 64);
        CHECK(b == 3 && memcmp(wb, ascii, 6) == 0, "iconv cp %u roundtrip b=%d", icv_cps[i], b);
    }

    /* 5. SBCS e->sb reverse lookup tables: CP 10005 (Mac Hebrew), 10004, 20833, 55000 */
    /* In ext_sb_10005, 0x05B8 appears at both 0xCB and 0xDE -> lowest byte 0xCB must win;
     * 0x0000 maps to 0x00; 0x05D0 (Alef) maps to 0xE0; 0x4E2D is unmapped -> defchar & used=TRUE. */
    const WCHAR w_heb[] = { 0x0000, L'A', 0x05B8, 0x05D0, 0x4E2D };
    used = FALSE;
    int hn = WideCharToMultiByte(10005, 0, w_heb, 5, mb, sizeof(mb), "!", &used);
    CHECK(hn == 5 && used &&
          (unsigned char)mb[0] == 0x00 && mb[1] == 'A' &&
          (unsigned char)mb[2] == 0xCB && (unsigned char)mb[3] == 0xE0 && mb[4] == '!',
          "CP 10005 SBCS rev hn=%d used=%d bytes=%02x %02x %02x %02x %02x",
          hn, (int)used, (unsigned char)mb[0], (unsigned char)mb[1],
          (unsigned char)mb[2], (unsigned char)mb[3], (unsigned char)mb[4]);

    /* CP 20833 (EBCDIC Korean) roundtrip 'A' (0xC1) + 0xFFA0 (0x42) */
    const WCHAR w_eb[] = { 0x0000, L'A', 0xFFA0 };
    used = FALSE;
    int en = WideCharToMultiByte(20833, 0, w_eb, 3, mb, sizeof(mb), NULL, &used);
    CHECK(en == 3 && !used && (unsigned char)mb[0] == 0x00 &&
          (unsigned char)mb[1] == 0xC1 && (unsigned char)mb[2] == 0x42,
          "CP 20833 SBCS rev en=%d used=%d bytes=%02x %02x %02x",
          en, (int)used, (unsigned char)mb[0], (unsigned char)mb[1], (unsigned char)mb[2]);

    /* CP 55000 (GSM 7-bit) roundtrip */
    const WCHAR w_gsm[] = { L'H', L'i', 0x00A3 /* pound = 0x01 */ };
    int gn = WideCharToMultiByte(55000, 0, w_gsm, 3, mb, sizeof(mb), NULL, NULL);
    CHECK(gn == 3 && (unsigned char)mb[2] == 0x01, "CP 55000 SBCS rev gn=%d b2=%02x", gn, (unsigned char)mb[2]);
    int gw = MultiByteToWideChar(55000, 0, mb, gn, wb, 64);
    CHECK(gw == 3 && memcmp(wb, w_gsm, sizeof(w_gsm)) == 0, "CP 55000 roundtrip gw=%d", gw);
}

static DWORD WINAPI ext_cp_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 100; i++) {
        const WCHAR w[] = { 0x4E2D, 0x6587, 0x65E5, 0xD55C };
        char mb[32];
        WCHAR wb[32];
        int n = WideCharToMultiByte(54936, 0, w, 4, mb, sizeof(mb), NULL, NULL);
        if (n <= 0) return 1;
        if (MultiByteToWideChar(54936, 0, mb, n, wb, 32) != 4) return 2;
        n = WideCharToMultiByte(1361, 0, &w[3], 1, mb, sizeof(mb), NULL, NULL);
        if (n <= 0) return 3;
        if (MultiByteToWideChar(1361, 0, mb, n, wb, 32) != 1) return 4;
        n = WideCharToMultiByte(10005, 0, L"Hebrew", 6, mb, sizeof(mb), NULL, NULL);
        if (n != 6) return 5;
    }
    return 0;
}

static void test_h8lp4_codepage_cache(void)
{
    check_ext_cp_roundtrips();
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, ext_cp_worker, NULL, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread ext_cp_worker %d", i);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 5000) == WAIT_OBJECT_0, "ext_cp_worker wait");
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(ths[i], &ec);
        CHECK(ec == 0, "ext_cp_worker %d exit=%lu", i, ec);
        CloseHandle(ths[i]);
    }
}

/* ================================================================== H8-J-2 & H8LP-11: file_lock.cpp */

struct unlock_race_ctx {
    OVERLAPPED *ov;
    HANDLE wrong_ev;
    volatile LONG arm;
    volatile LONG stop;
    volatile LONG raced;
};

static DWORD WINAPI unlock_race_watcher(LPVOID arg)
{
    struct unlock_race_ctx *c = (struct unlock_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->arm, 0, 0)) continue;
        while (InterlockedCompareExchange(&c->arm, 0, 0)) {
            if (HasOverlappedIoCompleted(c->ov)) {
                /* Immediately clobber hEvent the instant Internal leaves STATUS_PENDING! */
                c->ov->hEvent = c->wrong_ev;
                InterlockedIncrement(&c->raced);
                InterlockedExchange(&c->arm, 0);
                break;
            }
        }
    }
    return 0;
}

struct stripe_ctx {
    WCHAR path[MAX_PATH];
    int id;
};

static DWORD WINAPI hint_stripe_worker(LPVOID arg)
{
    struct stripe_ctx *c = (struct stripe_ctx *)arg;
    HANDLE h = CreateFileW(c->path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD wr = 0;
    OVERLAPPED wov = {0};
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE buf[64] = {0};
    if (!WriteFile(h, buf, sizeof(buf), &wr, &wov)) {
        if (GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(h, &wov, &wr, TRUE);
    }
    for (int i = 0; i < 64; i++) {
        OVERLAPPED ov = {0};
        ov.Offset = (DWORD)(i & 15);
        ov.hEvent = wov.hEvent;
        ResetEvent(wov.hEvent);
        if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
            CloseHandle(wov.hEvent); CloseHandle(h); return 2;
        }
        ResetEvent(wov.hEvent);
        if (!UnlockFileEx(h, 0, 1, 0, &ov)) {
            CloseHandle(wov.hEvent); CloseHandle(h); return 3;
        }
    }
    CloseHandle(wov.hEvent);
    CloseHandle(h);
    DeleteFileW(c->path);
    return 0;
}

static void test_h8j2_h8lp11_file_lock(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmpdir, L"h8j", 0, path) != 0, "GetTempFileNameW");

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW err=%lu", GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    HANDLE good_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wrong_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(good_ev && wrong_ev, "CreateEventW");

    /* 1. H8-J-2 deterministic check: hEvent with bit 0 set (IOCP-suppress flag) must still signal event */
    OVERLAPPED ov = {0};
    ov.Offset = 0;
    ov.hEvent = (HANDLE)((uintptr_t)good_ev | 1);
    CHECK(LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov),
          "LockFileEx bit0 err=%lu", GetLastError());
    ResetEvent(good_ev);
    ov.Internal = (ULONG_PTR)0x103 /* STATUS_PENDING */;
    ov.hEvent = (HANDLE)((uintptr_t)good_ev | 1);
    CHECK(UnlockFileEx(h, 0, 16, 0, &ov), "UnlockFileEx bit0 err=%lu", GetLastError());
    CHECK(WaitForSingleObject(good_ev, 0) == WAIT_OBJECT_0,
          "H8-J-2 UnlockFileEx failed to signal hEvent with bit 0 set!");

    /* 2. H8-J-2 race check: watcher clobbers ov.hEvent the instant Internal leaves STATUS_PENDING */
    struct unlock_race_ctx rctx = { &ov, wrong_ev, 0, 0, 0 };
    HANDLE wth = CreateThread(NULL, 0, unlock_race_watcher, &rctx, 0, NULL);
    CHECK(wth != NULL, "CreateThread unlock_race_watcher");
    for (int i = 0; i < 64; i++) {
        OVERLAPPED lov = {0};
        lov.Offset = 0;
        CHECK(LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &lov),
              "LockFileEx race iter %d", i);
        ResetEvent(good_ev);
        ResetEvent(wrong_ev);
        memset(&ov, 0, sizeof(ov));
        ov.Offset = 0;
        ov.Internal = (ULONG_PTR)0x103 /* STATUS_PENDING */;
        ov.hEvent = good_ev;
        InterlockedExchange(&rctx.arm, 1);
        BOOL ok = UnlockFileEx(h, 0, 16, 0, &ov);
        CHECK(ok, "UnlockFileEx race iter %d err=%lu", i, GetLastError());
        while (InterlockedCompareExchange(&rctx.arm, 0, 0)) Sleep(0);
        CHECK(WaitForSingleObject(good_ev, 0) == WAIT_OBJECT_0,
              "H8-J-2 good_ev not signaled at iter %d", i);
        CHECK(WaitForSingleObject(wrong_ev, 0) == WAIT_TIMEOUT,
              "H8-J-2 wrong_ev was signaled (read hEvent after Internal=0) at iter %d!", i);
    }
    InterlockedExchange(&rctx.stop, 1);
    WaitForSingleObject(wth, 3000);
    CloseHandle(wth);
    CloseHandle(good_ev);
    CloseHandle(wrong_ev);
    CloseHandle(h);
    DeleteFileW(path);

    /* 3. H8LP-11: concurrent multi-file locking across HintStripe array */
    struct stripe_ctx sctx[4];
    HANDLE sth[4];
    for (int i = 0; i < 4; i++) {
        sctx[i].id = i;
        GetTempFileNameW(tmpdir, L"h8s", 0, sctx[i].path);
        sth[i] = CreateThread(NULL, 0, hint_stripe_worker, &sctx[i], 0, NULL);
        CHECK(sth[i] != NULL, "CreateThread hint_stripe_worker %d", i);
    }
    CHECK(WaitForMultipleObjects(4, sth, TRUE, 5000) == WAIT_OBJECT_0, "hint_stripe_worker wait");
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(sth[i], &ec);
        CHECK(ec == 0, "hint_stripe_worker %d exit=%lu", i, ec);
        CloseHandle(sth[i]);
    }
}

/* ================================================================== H8P-12 & H8P-20: GDI EMF + ScrollDC + ExtTextOutA */

struct emf_text_probe {
    int count;
    RECT bounds[4];
};

static int CALLBACK emf_enum_proc(HDC dc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)dc; (void)ht; (void)nobj;
    struct emf_text_probe *p = (struct emf_text_probe *)lp;
    if (rec->iType == EMR_EXTTEXTOUTW && p->count < 4) {
        const EMREXTTEXTOUTW *et = (const EMREXTTEXTOUTW *)rec;
        p->bounds[p->count].left = et->rclBounds.left;
        p->bounds[p->count].top = et->rclBounds.top;
        p->bounds[p->count].right = et->rclBounds.right;
        p->bounds[p->count].bottom = et->rclBounds.bottom;
        p->count++;
    }
    return 1;
}

static void test_h8p12_emf_yup_bounds(void)
{
    /* 1. MM_LOMETRIC (Y-up: top > bottom) ETO_OPAQUE | ETO_CLIPPED, ETO_OPAQUE-only, and empty clip */
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW MM_LOMETRIC");
    if (!emf) return;
    SetMapMode(emf, MM_LOMETRIC);
    RECT rc_yup = { 100, -100, 500, -300 }; /* valid Y-up rect: top (-100) > bottom (-300) */
    CHECK(ExtTextOutW(emf, 100, -100, ETO_OPAQUE | ETO_CLIPPED, &rc_yup, L"Hello", 5, NULL),
          "ExtTextOutW MM_LOMETRIC opaque+clipped");
    CHECK(ExtTextOutW(emf, 100, -100, ETO_OPAQUE, &rc_yup, L"", 0, NULL),
          "ExtTextOutW MM_LOMETRIC opaque empty string");
    RECT rc_zero = { 100, -100, 500, -100 }; /* zero-height rect: genuinely empty */
    CHECK(ExtTextOutW(emf, 100, -100, ETO_CLIPPED, &rc_zero, L"Cut", 3, NULL),
          "ExtTextOutW MM_LOMETRIC zero-height clip");
    HENHMETAFILE hmf = CloseEnhMetaFile(emf);
    CHECK(hmf != NULL, "CloseEnhMetaFile MM_LOMETRIC");
    if (hmf) {
        struct emf_text_probe pr = {0};
        RECT frame = { 0, 0, 1000, 1000 };
        EnumEnhMetaFile(NULL, hmf, emf_enum_proc, &pr, &frame);
        CHECK(pr.count == 3, "EMF MM_LOMETRIC record count=%d", pr.count);
        if (pr.count >= 3) {
            CHECK(pr.bounds[0].left <= pr.bounds[0].right && pr.bounds[0].top <= pr.bounds[0].bottom,
                  "H8P-12 MM_LOMETRIC ETO_OPAQUE|ETO_CLIPPED bounds empty: {%ld,%ld,%ld,%ld}",
                  pr.bounds[0].left, pr.bounds[0].top, pr.bounds[0].right, pr.bounds[0].bottom);
            CHECK(pr.bounds[1].left == 100 && pr.bounds[1].right == 499 &&
                  pr.bounds[1].top == -300 && pr.bounds[1].bottom == -101,
                  "H8P-12 MM_LOMETRIC ETO_OPAQUE-only bounds wrong: {%ld,%ld,%ld,%ld}",
                  pr.bounds[1].left, pr.bounds[1].top, pr.bounds[1].right, pr.bounds[1].bottom);
            CHECK(pr.bounds[2].right < pr.bounds[2].left || pr.bounds[2].bottom < pr.bounds[2].top,
                  "H8P-12 zero-height ETO_CLIPPED should stay empty: {%ld,%ld,%ld,%ld}",
                  pr.bounds[2].left, pr.bounds[2].top, pr.bounds[2].right, pr.bounds[2].bottom);
        }
        ENHMETAHEADER hdr = {0};
        CHECK(GetEnhMetaFileHeader(hmf, sizeof(hdr), &hdr) >= sizeof(hdr), "GetEnhMetaFileHeader");
        CHECK(hdr.rclBounds.right >= hdr.rclBounds.left && hdr.rclBounds.bottom >= hdr.rclBounds.top,
              "H8P-12 EMF header bounds empty: {%ld,%ld,%ld,%ld}",
              hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right, hdr.rclBounds.bottom);
        DeleteEnhMetaFile(hmf);
    }

    /* 2. MM_TWIPS + ETO_CLIPPED only (no ETO_OPAQUE) — text must intersect Y-up clip rect! */
    emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW MM_TWIPS");
    if (emf) {
        SetMapMode(emf, MM_TWIPS);
        RECT rc_tw = { 0, 1000, 3000, 0 }; /* top=1000 > bottom=0; text at (100, 900) extends downward in logical Y */
        CHECK(ExtTextOutW(emf, 100, 900, ETO_CLIPPED, &rc_tw, L"Twips", 5, NULL),
              "ExtTextOutW MM_TWIPS clipped");
        hmf = CloseEnhMetaFile(emf);
        CHECK(hmf != NULL, "CloseEnhMetaFile MM_TWIPS");
        if (hmf) {
            struct emf_text_probe pr = {0};
            RECT frame = { 0, 0, 1000, 1000 };
            EnumEnhMetaFile(NULL, hmf, emf_enum_proc, &pr, &frame);
            CHECK(pr.count == 1 &&
                  pr.bounds[0].left <= pr.bounds[0].right && pr.bounds[0].top <= pr.bounds[0].bottom,
                  "H8P-12 MM_TWIPS ETO_CLIPPED bounds empty: count=%d {%ld,%ld,%ld,%ld}",
                  pr.count, pr.bounds[0].left, pr.bounds[0].top, pr.bounds[0].right, pr.bounds[0].bottom);
            DeleteEnhMetaFile(hmf);
        }
    }

    /* 3. Mirrored X + Y-up MM_ANISOTROPIC: left > right && top > bottom */
    emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW mirrored");
    if (emf) {
        SetMapMode(emf, MM_ANISOTROPIC);
        SetWindowExtEx(emf, 100, 100, NULL);
        SetViewportExtEx(emf, -100, -100, NULL);
        RECT rc_mir = { 200, 200, 0, 0 }; /* left=200 > right=0, top=200 > bottom=0 */
        CHECK(ExtTextOutW(emf, 180, 180, ETO_CLIPPED, &rc_mir, L"Mir", 3, NULL),
              "ExtTextOutW mirrored clipped");
        hmf = CloseEnhMetaFile(emf);
        CHECK(hmf != NULL, "CloseEnhMetaFile mirrored");
        if (hmf) {
            struct emf_text_probe pr = {0};
            RECT frame = { 0, 0, 1000, 1000 };
            EnumEnhMetaFile(NULL, hmf, emf_enum_proc, &pr, &frame);
            CHECK(pr.count == 1 &&
                  pr.bounds[0].left <= pr.bounds[0].right && pr.bounds[0].top <= pr.bounds[0].bottom,
                  "H8P-12 mirrored ETO_CLIPPED bounds empty: count=%d {%ld,%ld,%ld,%ld}",
                  pr.count, pr.bounds[0].left, pr.bounds[0].top, pr.bounds[0].right, pr.bounds[0].bottom);
            DeleteEnhMetaFile(hmf);
        }
    }
}

static void fill_dib_halves(DWORD *bits, int w, int h)
{
    /* Top-down DIB: top half = red (0x00FF0000), bottom half = blue (0x000000FF) */
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
            bits[y * w + x] = (y < h / 2) ? 0x00FF0000u : 0x000000FFu;
}

static void test_h8p12_scrolldc_yup(void)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 100;
    bi.bmiHeader.biHeight = -100; /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void *pv = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &pv, NULL, 0);
    CHECK(dc && bmp && pv, "CreateDIBSection for ScrollDC");
    if (!dc || !bmp || !pv) return;
    HGDIOBJ old = SelectObject(dc, bmp);
    DWORD *bits = (DWORD *)pv;
    HRGN rgn = CreateRectRgn(0, 0, 0, 0);

    /* 1. Y-up 1:1 MM_ANISOTROPIC: logical (x, y) -> device (x, 100 - y) */
    fill_dib_halves(bits, 100, 100);
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 100, 100, NULL);
    SetViewportExtEx(dc, 100, -100, NULL);
    SetViewportOrgEx(dc, 0, 100, NULL);
    RECT rc_scroll = { 0, 100, 100, 0 }; /* valid Y-up rect: top=100 > bottom=0 */
    RECT rc_clip = { 0, 100, 100, 0 };
    RECT upd = {0};
    /* Scroll logical dy = -20 -> device ddy = +20 (downward): red top half [0..50) moves to [20..70) */
    CHECK(ScrollDC(dc, 0, -20, &rc_scroll, &rc_clip, rgn, &upd), "ScrollDC Y-up failed");
    CHECK(upd.left == 0 && upd.top == 0 && upd.right == 100 && upd.bottom == 20,
          "H8P-12 ScrollDC Y-up upd={%ld,%ld,%ld,%ld} want {0,0,100,20}",
          upd.left, upd.top, upd.right, upd.bottom);
    RECT rbox = {0};
    GetRgnBox(rgn, &rbox);
    CHECK(rbox.left == 0 && rbox.top == 0 && rbox.right == 100 && rbox.bottom == 20,
          "H8P-12 ScrollDC Y-up rgn={%ld,%ld,%ld,%ld} want {0,0,100,20}",
          rbox.left, rbox.top, rbox.right, rbox.bottom);
    CHECK((bits[60 * 100 + 50] & 0x00FFFFFFu) == 0x00FF0000u,
          "H8P-12 ScrollDC Y-up pixel(50,60)=0x%08lx want red 0x00FF0000",
          (unsigned long)bits[60 * 100 + 50]);
    CHECK((bits[80 * 100 + 50] & 0x00FFFFFFu) == 0x000000FFu,
          "H8P-12 ScrollDC Y-up pixel(50,80)=0x%08lx want blue 0x000000FF",
          (unsigned long)bits[80 * 100 + 50]);

    /* 2. MM_LOMETRIC (Y-up, scaled) */
    fill_dib_halves(bits, 100, 100);
    SetMapMode(dc, MM_LOMETRIC);
    SetViewportOrgEx(dc, 0, 0, NULL);
    /* Map device rect {0, 0, 100, 100} into logical MM_LOMETRIC via DPtoLP so top > bottom */
    RECT lm_rc = { 0, 0, 100, 100 };
    DPtoLP(dc, (POINT *)&lm_rc, 2);
    CHECK(lm_rc.top > lm_rc.bottom, "MM_LOMETRIC DPtoLP should give top > bottom (%ld vs %ld)", lm_rc.top, lm_rc.bottom);
    POINT d_step[2] = { { 0, 0 }, { 0, 20 } };
    DPtoLP(dc, d_step, 2);
    int lm_dy = d_step[1].y - d_step[0].y; /* negative logical dy -> +20 device pixels down */
    memset(&upd, 0, sizeof(upd));
    CHECK(ScrollDC(dc, 0, lm_dy, &lm_rc, &lm_rc, rgn, &upd), "ScrollDC MM_LOMETRIC failed");
    CHECK(upd.right > upd.left && upd.bottom > upd.top,
          "H8P-12 ScrollDC MM_LOMETRIC upd empty: {%ld,%ld,%ld,%ld}",
          upd.left, upd.top, upd.right, upd.bottom);
    CHECK((bits[60 * 100 + 50] & 0x00FFFFFFu) == 0x00FF0000u,
          "H8P-12 ScrollDC MM_LOMETRIC pixel(50,60)=0x%08lx want red",
          (unsigned long)bits[60 * 100 + 50]);

    /* 3. Mirrored X + Y-up MM_ANISOTROPIC: logical (x, y) -> device (100 - x, 100 - y) */
    for (int y = 0; y < 100; y++)
        for (int x = 0; x < 100; x++)
            bits[y * 100 + x] = (x < 50) ? 0x0000FF00u : 0x000000FFu; /* left green, right blue */
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 100, 100, NULL);
    SetViewportExtEx(dc, -100, -100, NULL);
    SetViewportOrgEx(dc, 100, 100, NULL);
    RECT mir_rc = { 100, 100, 0, 0 }; /* left > right && top > bottom */
    memset(&upd, 0, sizeof(upd));
    /* Logical dx = -20 -> device ddx = +20 (rightward): green [0..50) shifts to [20..70) */
    CHECK(ScrollDC(dc, -20, 0, &mir_rc, &mir_rc, rgn, &upd), "ScrollDC mirrored failed");
    CHECK(upd.left == 0 && upd.top == 0 && upd.right == 20 && upd.bottom == 100,
          "H8P-12 ScrollDC mirrored upd={%ld,%ld,%ld,%ld} want {0,0,20,100}",
          upd.left, upd.top, upd.right, upd.bottom);
    CHECK((bits[50 * 100 + 60] & 0x00FFFFFFu) == 0x0000FF00u,
          "H8P-12 ScrollDC mirrored pixel(60,50)=0x%08lx want green",
          (unsigned long)bits[50 * 100 + 60]);

    /* 4. Review finding #1: fractional 125% MM_ANISOTROPIC scale (LPtoDP rounds unit vectors to 1!) */
    fill_dib_halves(bits, 100, 100);
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 100, 100, NULL);
    SetViewportExtEx(dc, 125, 125, NULL);
    SetViewportOrgEx(dc, 0, 0, NULL);
    RECT rc_125 = { 0, 0, 80, 80 }; /* maps to device {0, 0, 100, 100} */
    memset(&upd, 0, sizeof(upd));
    /* Logical dy = 16 -> device ddy = +20: red [0..50) moves to [20..70), blue remains at [70..100) */
    CHECK(ScrollDC(dc, 0, 16, &rc_125, &rc_125, rgn, &upd), "ScrollDC 125%% failed");
    CHECK(upd.left == 0 && upd.top == 0 && upd.right == 100 && upd.bottom == 20,
          "H8P-12 ScrollDC 125%% upd={%ld,%ld,%ld,%ld} want {0,0,100,20}",
          upd.left, upd.top, upd.right, upd.bottom);
    CHECK((bits[60 * 100 + 50] & 0x00FFFFFFu) == 0x00FF0000u,
          "H8P-12 ScrollDC 125%% pixel(50,60)=0x%08lx want red",
          (unsigned long)bits[60 * 100 + 50]);
    CHECK((bits[80 * 100 + 50] & 0x00FFFFFFu) == 0x000000FFu,
          "H8P-12 ScrollDC 125%% pixel(50,80)=0x%08lx want blue (double-transform bug if red)",
          (unsigned long)bits[80 * 100 + 50]);

    /* 5. Review finding #2: LAYOUT_RTL must not shift rect/upd/rgn/blit left by 1 px */
    for (int y = 0; y < 100; y++)
        for (int x = 0; x < 100; x++)
            bits[y * 100 + x] = (x < 50) ? 0x0000FF00u : 0x000000FFu; /* left green [0..50), right blue [50..100) */
    SetMapMode(dc, MM_TEXT);
    SetViewportOrgEx(dc, 0, 0, NULL);
    SetWindowOrgEx(dc, 0, 0, NULL);
    SetLayout(dc, LAYOUT_RTL);
    RECT rc_rtl = { 0, 0, 100, 100 };
    memset(&upd, 0, sizeof(upd));
    /* Logical dx = +20 in RTL -> device ddx = -20 (leftward): blue [50..100) shifts to [30..80), upd = [80..100) */
    CHECK(ScrollDC(dc, 20, 0, &rc_rtl, &rc_rtl, rgn, &upd), "ScrollDC LAYOUT_RTL failed");
    CHECK(upd.left == 80 && upd.top == 0 && upd.right == 100 && upd.bottom == 100,
          "H8P-12 ScrollDC LAYOUT_RTL upd={%ld,%ld,%ld,%ld} want {80,0,100,100}",
          upd.left, upd.top, upd.right, upd.bottom);
    memset(&rbox, 0, sizeof(rbox));
    GetRgnBox(rgn, &rbox);
    CHECK(rbox.left == 80 && rbox.top == 0 && rbox.right == 100 && rbox.bottom == 100,
          "H8P-12 ScrollDC LAYOUT_RTL rgn={%ld,%ld,%ld,%ld} want {80,0,100,100}",
          rbox.left, rbox.top, rbox.right, rbox.bottom);
    CHECK((bits[50 * 100 + 40] & 0x00FFFFFFu) == 0x000000FFu,
          "H8P-12 ScrollDC LAYOUT_RTL pixel(40,50)=0x%08lx want blue",
          (unsigned long)bits[50 * 100 + 40]);
    CHECK((bits[50 * 100 + 20] & 0x00FFFFFFu) == 0x0000FF00u,
          "H8P-12 ScrollDC LAYOUT_RTL pixel(20,50)=0x%08lx want green",
          (unsigned long)bits[50 * 100 + 20]);
    SetLayout(dc, 0);

    DeleteObject(rgn);
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

static jmp_buf g_eto_av_jb;
static volatile int g_eto_av_armed = 0;
static volatile DWORD g_eto_av_code = 0;
static LONG CALLBACK eto_av_veh(EXCEPTION_POINTERS *e)
{
    if (!g_eto_av_armed || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_eto_av_armed = 0;
    g_eto_av_code = e->ExceptionRecord->ExceptionCode;
    longjmp(g_eto_av_jb, 1);
}

static void test_h8p20_exttextouta(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 64, 32);
    HGDIOBJ old = SelectObject(dc, bmp);

    /* Win11 26100 (RUN3-ANSWERS.md:11,22, 2b1296e4b): unreadable span raises 0xC0000005; > INT_MAX returns FALSE */
    PVOID vh = AddVectoredExceptionHandler(1, eto_av_veh);
    g_eto_av_code = 0;
    if (setjmp(g_eto_av_jb) == 0) {
        g_eto_av_armed = 1;
        (void)ExtTextOutA(dc, 0, 0, 0, NULL, "A", 16u * 1024u * 1024u + 1u, NULL);
        g_eto_av_armed = 0;
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    CHECK(g_eto_av_code == EXCEPTION_ACCESS_VIOLATION,
          "ExtTextOutA unreadable 16MiB+1 span must raise 0xC0000005 (got 0x%08lx)", (unsigned long)g_eto_av_code);
    CHECK(!ExtTextOutA(dc, 0, 0, 0, NULL, "A", 0x80000000u, NULL),
          "ExtTextOutA >INT_MAX must fail");
    /* Empty / NULL string */
    CHECK(ExtTextOutA(dc, 0, 0, 0, NULL, NULL, 0, NULL), "ExtTextOutA NULL,0");
    /* Multibyte UTF-8 / ACP + ETO_PDY dx pairs */
    const char *mb = "A\xC3\xA9" "B";
    int pdy_dx[8] = { 8, 0, 5, 1, 5, -1, 8, 0 };
    CHECK(ExtTextOutA(dc, 2, 2, ETO_PDY, NULL, mb, 4, pdy_dx), "ExtTextOutA ETO_PDY multibyte");
    /* Larger string (4096 chars > stack SBO 256) with ETO_PDY exercises heap path of guest_array cleanly */
    char *big = (char *)malloc(4096);
    int *big_dx = (int *)malloc(4096 * 2 * sizeof(int));
    CHECK(big && big_dx, "malloc 4096");
    if (big && big_dx) {
        memset(big, 'x', 4096);
        big[0] = (char)0xC3; big[1] = (char)0xA9; /* force len != n path */
        for (int i = 0; i < 4096; i++) { big_dx[i * 2] = 1; big_dx[i * 2 + 1] = 0; }
        CHECK(ExtTextOutA(dc, 0, 0, ETO_PDY, NULL, big, 4096, big_dx), "ExtTextOutA 4096 ETO_PDY");
    }
    free(big);
    free(big_dx);
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ================================================================== H8LP-13 & H8LP-9: Console InqLock & HID sanity */

struct con_stress_ctx {
    HANDLE hin;
    int id;
};

static DWORD WINAPI con_inq_worker(LPVOID arg)
{
    struct con_stress_ctx *c = (struct con_stress_ctx *)arg;
    for (int i = 0; i < 40; i++) {
        INPUT_RECORD ir;
        memset(&ir, 0, sizeof(ir));
        ir.EventType = KEY_EVENT;
        ir.Event.KeyEvent.bKeyDown = TRUE;
        ir.Event.KeyEvent.wRepeatCount = 1;
        ir.Event.KeyEvent.wVirtualKeyCode = 'A';
        ir.Event.KeyEvent.uChar.UnicodeChar = (WCHAR)('A' + (c->id & 3));
        DWORD wr = 0;
        if (!WriteConsoleInputW(c->hin, &ir, 1, &wr) || wr != 1) return 1;
        DWORD n = 0;
        if (!GetNumberOfConsoleInputEvents(c->hin, &n)) return 2;
        INPUT_RECORD got[4];
        DWORD rd = 0;
        PeekConsoleInputW(c->hin, got, 4, &rd);
    }
    return 0;
}

static void test_h8lp13_h8lp9_sanity(void)
{
    /* H8LP-13: Console InqLock multi-thread contention sanity */
    HANDLE hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hin != INVALID_HANDLE_VALUE) {
        FlushConsoleInputBuffer(hin);
        struct con_stress_ctx ctx[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].hin = hin; ctx[i].id = i;
            th[i] = CreateThread(NULL, 0, con_inq_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread con_inq_worker %d", i);
        }
        CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0, "con_inq_worker wait");
        for (int i = 0; i < 4; i++) {
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "con_inq_worker %d exit=%lu", i, ec);
            CloseHandle(th[i]);
        }
        DWORD n = 0;
        CHECK(GetNumberOfConsoleInputEvents(hin, &n) && n == 160,
              "H8LP-13 expected 160 queued events got %lu", n);
        FlushConsoleInputBuffer(hin);
        CloseHandle(hin);
    }

    /* H8LP-9: HID DLL load & GUID sanity */
    HMODULE hhid = LoadLibraryA("hid.dll");
    CHECK(hhid != NULL, "LoadLibraryA(hid.dll)");
    if (hhid) {
        typedef void (WINAPI *pfn_HidD_GetHidGuid)(GUID *);
        pfn_HidD_GetHidGuid pGet = (pfn_HidD_GetHidGuid)GetProcAddress(hhid, "HidD_GetHidGuid");
        CHECK(pGet != NULL, "GetProcAddress(HidD_GetHidGuid)");
        if (pGet) {
            GUID g = {0};
            pGet(&g);
            CHECK(g.Data1 == 0x4D1E55B2u, "HidD_GetHidGuid Data1=0x%08lx", (unsigned long)g.Data1);
        }
        FreeLibrary(hhid);
    }
}

/* ================================================================== H8V-2: Non-ConPTY TTY build_draw surrogate mode */

static int run_pty_surrogate_mode(void)
{
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hout == INVALID_HANDLE_VALUE || !hout) return 10;

    /* Row 0: [P1:<U+1F680 with split attrs 0x0A / 0x0C>] [P2:<lone hi 0xD83D>Z] [P3:<lone lo 0xDE80>Q] */
    CHAR_INFO row[32];
    memset(row, 0, sizeof(row));
    for (int i = 0; i < 32; i++) { row[i].Char.UnicodeChar = L' '; row[i].Attributes = 0x07; }

    /* [P1: */
    const WCHAR p1[] = L"[P1:";
    for (int i = 0; i < 4; i++) row[i].Char.UnicodeChar = p1[i];
    /* Surrogate pair U+1F680 (rocket) with DIFFERENT attributes on hi vs lo cell */
    row[4].Char.UnicodeChar = 0xD83D; row[4].Attributes = 0x0A;
    row[5].Char.UnicodeChar = 0xDE80; row[5].Attributes = 0x0C;
    row[6].Char.UnicodeChar = L']';   row[6].Attributes = 0x07;

    /* [P2:<lone high>Z] */
    const WCHAR p2[] = L"[P2:";
    for (int i = 0; i < 4; i++) row[8 + i].Char.UnicodeChar = p2[i];
    row[12].Char.UnicodeChar = 0xD83D; row[12].Attributes = 0x07;
    row[13].Char.UnicodeChar = L'Z';   row[13].Attributes = 0x07;
    row[14].Char.UnicodeChar = L']';   row[14].Attributes = 0x07;

    /* [P3:<lone low>Q] */
    const WCHAR p3[] = L"[P3:";
    for (int i = 0; i < 4; i++) row[16 + i].Char.UnicodeChar = p3[i];
    row[20].Char.UnicodeChar = 0xDE80; row[20].Attributes = 0x07;
    row[21].Char.UnicodeChar = L'Q';   row[21].Attributes = 0x07;
    row[22].Char.UnicodeChar = L']';   row[22].Attributes = 0x07;

    COORD sz = { 24, 1 }, orig = { 0, 0 };
    SMALL_RECT region = { 0, 0, 23, 0 };
    if (!WriteConsoleOutputW(hout, row, sz, orig, &region)) return 11;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "pty") == 0)
        return run_pty_surrogate_mode();

    test_h8lp4_codepage_cache();
    test_h8j2_h8lp11_file_lock();
    test_h8p12_emf_yup_bounds();
    test_h8p12_scrolldc_yup();
    test_h8p20_exttextouta();
    test_h8lp13_h8lp9_sanity();

    if (g_fails) {
        fprintf(stderr, "TEST_H8_W3C_HID_CP_CON_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H8_W3C_HID_CP_CON_1440 CORE OK (%d checks)\n", g_checks);
    return 0;
}
