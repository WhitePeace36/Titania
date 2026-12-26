/*
 * test_clip_paste_1440.c — Dual-arch regression tests for CLIP-PASTE-1..6 & H19B-5:
 *   - CLIP-PASTE-1 [P0] (src/wayland_clipboard.cpp): refused / unfocused-settled clip_source
 *     with no live confirmed source must not leave clip_source stuck silencing future foreign offers;
 *     live confirmed source preservation (two sets with one serial) stays intact.
 *   - CLIP-PASTE-2 [P0] (src/clipboard.cpp): cache & deduplicate foreign reads per (offer_id, mime)
 *     between bridge_worker / check_resend and GetClipboardData (one-shot offers, in-flight race,
 *     same-MIME resend cache), while keeping >4 MiB pastes uncapped (no artificial limit).
 *   - CLIP-PASTE-3 [P1] (src/clipboard.cpp): RFC 2046 "text/plain; charset=utf-8" (space after ';'),
 *     rank UTF-8 MIMEs above plain "text/plain", reject non-UTF-8 charsets, and retry fallback
 *     offered text MIMEs when primary fails or returns empty.
 *   - CLIP-PASTE-4 [P1] (src/clipboard.cpp): Win11 parity — first GetClipboardData on foreign
 *     selection returns GMEM_FIXED (GlobalLock(h) == h) for CF_UNICODETEXT, CF_TEXT, and CF_DIB.
 *   - CLIP-PASTE-5 [P1] (src/clipboard.cpp, src/wayland_clipboard.cpp): apply_foreign() re-applies
 *     when foreign_pending arrives during unlocked peek_shm_seq(); pending_gen != 0 with
 *     queued_foreign_hash == 0 drops stale queued set; tt_wl_clip_decide_pending uses fresh
 *     wl.last_serial instead of stale clip_await_serial.
 *   - CLIP-PASTE-6 [P2] (src/clipboard.cpp): wait_resend_locked() uses tt_cond_wait_look +
 *     !tt_process_only_exiter() so SuspendThread / ExitProcess never stall.
 *   - H19B-5 [P1] (src/wayland_clipboard.cpp): new (std::nothrow) OOM rollbacks (0 leaked FDs)
 *     and removing artificial 1024px drag-icon cap (1025x2 accepted; INT32_MAX overflow rejected).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

static void check_fail(int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL [test_clip_paste_1440:%d]: ", line);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__LINE__, __VA_ARGS__); } while (0)

typedef LONG (WINAPI *TitaniaClipTest_t)(int op, void *p);
static TitaniaClipTest_t pClipTest;

enum {
    MOCK_FAIL     = 1u << 0,
    MOCK_ONE_SHOT = 1u << 1,
    MOCK_LARGE_5M = 1u << 2,
};

typedef struct {
    const char *mime;
    const char *data;
    uint32_t len;
    uint32_t delay_ms;
    uint32_t flags;
    uint32_t reads;
} ClipMockEntry;

typedef struct {
    uint32_t count;
    uint32_t total_reads;
    ClipMockEntry entries[8];
} ClipMockCfg;

typedef struct {
    const char *mimes;
    uint32_t pending_gen;
    uint32_t out_decided;
    uint32_t out_take_foreign;
    uint32_t clear_queued_hash;
} ClipOfferArg;

static BOOL set_mock(ClipMockCfg *cfg)
{
    LONG r = pClipTest(10, cfg);
    CHECK(r == 0x14400010, "TitaniaClipTest(10) -> %#lx (want 0x14400010)", (unsigned long)r);
    return r == 0x14400010;
}

static void clear_mock(void)
{
    (void)pClipTest(10, NULL);
}

static BOOL get_mock_stats(ClipMockCfg *cfg)
{
    LONG r = pClipTest(16, cfg);
    CHECK(r == 0x14400016, "TitaniaClipTest(16) -> %#lx (want 0x14400016)", (unsigned long)r);
    return r == 0x14400016;
}

static BOOL send_offer(const char *mimes)
{
    ClipOfferArg a;
    memset(&a, 0, sizeof a);
    a.mimes = mimes;
    LONG r = pClipTest(11, &a);
    CHECK(r == 0x14400011, "TitaniaClipTest(11, %s) -> %#lx", mimes ? mimes : "", (unsigned long)r);
    return r == 0x14400011;
}

static void wait_bridge(int ms)
{
    LONG r = pClipTest(12, (void *)(intptr_t)ms);
    CHECK(r == 0x14400012, "TitaniaClipTest(12, %d) -> %#lx", ms, (unsigned long)r);
}

/* Minimal valid 1x1 24-bit BMP file (14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + 4-byte padded row = 58 bytes). */
static void make_tiny_bmp(uint8_t out[58])
{
    memset(out, 0, 58);
    out[0] = 'B'; out[1] = 'M';
    uint32_t fsz = 58, off = 54, bih = 40, bsz = 4;
    int32_t w = 1, h = 1;
    uint16_t planes = 1, bpp = 24;
    memcpy(out + 2, &fsz, 4);
    memcpy(out + 10, &off, 4);
    memcpy(out + 14, &bih, 4);
    memcpy(out + 18, &w, 4);
    memcpy(out + 22, &h, 4);
    memcpy(out + 26, &planes, 2);
    memcpy(out + 28, &bpp, 2);
    memcpy(out + 34, &bsz, 4);
    out[54] = 0x11; out[55] = 0x22; out[56] = 0x33;
}

/* ================================================================== CLIP-PASTE-4: GMEM_FIXED on first GetClipboardData */
static void test_clip_paste_4_gmem_fixed(void)
{
    uint8_t bmp[58];
    make_tiny_bmp(bmp);

    ClipMockCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.count = 2;
    cfg.entries[0].mime = "text/plain;charset=utf-8";
    cfg.entries[0].data = "hello\nworld";
    cfg.entries[0].len  = 11;
    cfg.entries[1].mime = "image/bmp";
    cfg.entries[1].data = (const char *)bmp;
    cfg.entries[1].len  = sizeof bmp;
    if (!set_mock(&cfg)) return;

    if (!send_offer("text/plain;charset=utf-8|image/bmp")) { clear_mock(); return; }
    wait_bridge(2000);

    CHECK(OpenClipboard(NULL), "CLIP-PASTE-4 OpenClipboard");
    HANDLE hu = GetClipboardData(CF_UNICODETEXT);
    CHECK(hu != NULL, "CLIP-PASTE-4 GetClipboardData(CF_UNICODETEXT) NULL (le=%lu)", (unsigned long)GetLastError());
    if (hu) {
        WCHAR *p = (WCHAR *)GlobalLock(hu);
        CHECK(p == (WCHAR *)hu, "CLIP-PASTE-4 first CF_UNICODETEXT must be GMEM_FIXED (GlobalLock=%p != handle=%p)", (void *)p, (void *)hu);
        if (p) {
            CHECK(wcscmp(p, L"hello\r\nworld") == 0, "CLIP-PASTE-4 CF_UNICODETEXT text mismatch");
            GlobalUnlock(hu);
        }
    }
    HANDLE ha = GetClipboardData(CF_TEXT);
    CHECK(ha != NULL, "CLIP-PASTE-4 GetClipboardData(CF_TEXT) NULL");
    if (ha) {
        char *p = (char *)GlobalLock(ha);
        CHECK(p == (char *)ha, "CLIP-PASTE-4 CF_TEXT must be GMEM_FIXED (GlobalLock=%p != handle=%p)", (void *)p, (void *)ha);
        if (p) {
            CHECK(strcmp(p, "hello\r\nworld") == 0, "CLIP-PASTE-4 CF_TEXT text mismatch: '%s'", p);
            GlobalUnlock(ha);
        }
    }
    HANDLE hd = GetClipboardData(CF_DIB);
    CHECK(hd != NULL, "CLIP-PASTE-4 GetClipboardData(CF_DIB) NULL");
    if (hd) {
        void *p = GlobalLock(hd);
        CHECK(p == hd, "CLIP-PASTE-4 first CF_DIB must be GMEM_FIXED (GlobalLock=%p != handle=%p)", p, (void *)hd);
        CHECK(GlobalSize(hd) >= 44, "CLIP-PASTE-4 CF_DIB size %zu < 44", (size_t)GlobalSize(hd));
        if (p) GlobalUnlock(hd);
    }
    CloseClipboard();
    clear_mock();
}

/* ================================================================== CLIP-PASTE-2: dedup + one-shot + >4 MiB uncapped */
static void test_clip_paste_2_dedup_and_large(void)
{
    /* 2a: One-shot offer after bridge_worker finishes (must issue exactly 1 receive) */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].data  = "one-shot-secret\nline2";
        cfg.entries[0].len   = 21;
        cfg.entries[0].flags = MOCK_ONE_SHOT;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8");
        wait_bridge(2000);

        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2a OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2a one-shot CF_UNICODETEXT stolen/NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"one-shot-secret\r\nline2") == 0, "CLIP-PASTE-2a text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        if (get_mock_stats(&cfg))
            CHECK(cfg.total_reads == 1, "CLIP-PASTE-2a expected 1 receive, got %u", cfg.total_reads);
        clear_mock();
    }

    /* 2b: Concurrent race — immediate GetClipboardData while bridge_worker is mid-read (50ms delay) */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime     = "text/plain;charset=utf-8";
        cfg.entries[0].data     = "inflight-dedup-ok";
        cfg.entries[0].len      = 17;
        cfg.entries[0].delay_ms = 50;
        cfg.entries[0].flags    = MOCK_ONE_SHOT;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8");
        /* Do NOT wait_bridge: race immediately while bridge_worker is reading! */
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2b OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2b in-flight dedup CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"inflight-dedup-ok") == 0, "CLIP-PASTE-2b text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        wait_bridge(2000);
        if (get_mock_stats(&cfg))
            CHECK(cfg.total_reads == 1, "CLIP-PASTE-2b concurrent race expected 1 receive, got %u", cfg.total_reads);
        clear_mock();
    }

    /* 2c: Same-MIME resend (check_resend) with new text must cache and not double-read */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].data  = "second-copy-same-mime";
        cfg.entries[0].len   = 21;
        cfg.entries[0].flags = MOCK_ONE_SHOT;
        if (!set_mock(&cfg)) return;

        /* Previous offer also had "text/plain;charset=utf-8" and foreign_text_hash != 0 -> enters check_resend */
        send_offer("text/plain;charset=utf-8");
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2c OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2c check_resend cached CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"second-copy-same-mime") == 0, "CLIP-PASTE-2c text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        wait_bridge(2000);
        if (get_mock_stats(&cfg))
            CHECK(cfg.total_reads == 1, "CLIP-PASTE-2c check_resend expected 1 receive, got %u", cfg.total_reads);
        clear_mock();
    }

    /* 2d: >4 MiB large paste (5 MiB) — NO ARTIFICIAL LIMIT! Must still paste completely */
    {
        const uint32_t big_len = 5u * 1024u * 1024u;
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].len   = big_len;
        cfg.entries[0].flags = MOCK_LARGE_5M;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8");
        wait_bridge(2000);

        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2d OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2d 5 MiB paste returned NULL (artificial limit?)");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p == (WCHAR *)hu, "CLIP-PASTE-2d 5 MiB paste not GMEM_FIXED");
            size_t sz = GlobalSize(hu);
            CHECK(sz >= (size_t)(big_len + 1) * sizeof(WCHAR), "CLIP-PASTE-2d size %zu < %zu",
                  sz, (size_t)(big_len + 1) * sizeof(WCHAR));
            if (p && sz >= (size_t)(big_len + 1) * sizeof(WCHAR)) {
                CHECK(p[0] == L'B' && p[1] == L'A' && p[big_len - 1] == L'Z' && p[big_len] == 0,
                      "CLIP-PASTE-2d 5 MiB content mismatch (first=%#x last=%#x nul=%#x)",
                      (unsigned)p[0], (unsigned)p[big_len - 1], (unsigned)p[big_len]);
            }
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 2e (R1 #1): Multi-format offer (text + BMP) — GetClipboardData(CF_DIB) before CF_UNICODETEXT
     * must neither evict cached text nor clobber bridge_worker's in-flight text dedup state */
    {
        uint8_t bmp[58];
        make_tiny_bmp(bmp);

        /* Post-bridge cache eviction check */
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].data  = "multi-cached-text";
        cfg.entries[0].len   = 17;
        cfg.entries[0].flags = MOCK_ONE_SHOT;
        cfg.entries[1].mime  = "image/bmp";
        cfg.entries[1].data  = (const char *)bmp;
        cfg.entries[1].len   = sizeof bmp;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|image/bmp");
        wait_bridge(2000);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2e(post) OpenClipboard");
        HANDLE hd = GetClipboardData(CF_DIB);
        CHECK(hd != NULL, "CLIP-PASTE-2e(post) CF_DIB NULL");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2e(post) CF_UNICODETEXT evicted/NULL after CF_DIB");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"multi-cached-text") == 0, "CLIP-PASTE-2e(post) text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        if (get_mock_stats(&cfg))
            CHECK(cfg.entries[0].reads == 1, "CLIP-PASTE-2e(post) expected 1 text read, got %u", cfg.entries[0].reads);
        clear_mock();

        /* In-flight bridge_worker clobber check (CF_DIB completes while bridge_worker is mid-read on text) */
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime     = "text/plain;charset=utf-8";
        cfg.entries[0].data     = "multi-inflight-text";
        cfg.entries[0].len      = 19;
        cfg.entries[0].delay_ms = 60;
        cfg.entries[0].flags    = MOCK_ONE_SHOT;
        cfg.entries[1].mime     = "image/bmp";
        cfg.entries[1].data     = (const char *)bmp;
        cfg.entries[1].len      = sizeof bmp;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|image/bmp");
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2e(inflight) OpenClipboard");
        hd = GetClipboardData(CF_DIB);
        CHECK(hd != NULL, "CLIP-PASTE-2e(inflight) CF_DIB NULL");
        hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2e(inflight) CF_UNICODETEXT clobbered/NULL after CF_DIB");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"multi-inflight-text") == 0, "CLIP-PASTE-2e(inflight) text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        wait_bridge(2000);
        if (get_mock_stats(&cfg))
            CHECK(cfg.entries[0].reads == 1, "CLIP-PASTE-2e(inflight) expected 1 text read, got %u", cfg.entries[0].reads);
        clear_mock();
    }
}

/* ================================================================== CLIP-PASTE-3: RFC 2046 MIME + ranking + fallback */
static void test_clip_paste_3_mime_ranking_and_fallback(void)
{
    /* 3a: RFC 2046 "text/plain; charset=utf-8" (whitespace after semicolon) */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime = "text/plain; charset=utf-8";
        cfg.entries[0].data = "caf\xC3\xA9\nline2";
        cfg.entries[0].len  = 11;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain; charset=utf-8");
        wait_bridge(2000);
        CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT), "CLIP-PASTE-3a 'text/plain; charset=utf-8' not recognized");
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-3a OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-3a CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            const WCHAR want[] = { 'c','a','f',0x00E9,'\r','\n','l','i','n','e','2',0 };
            CHECK(p && wcscmp(p, want) == 0, "CLIP-PASTE-3a UTF-8 text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 3b: Uppercase "text/plain;charset=UTF-8" must outrank earlier "text/plain" */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime = "text/plain";
        cfg.entries[0].data = "wrong-plain";
        cfg.entries[0].len  = 11;
        cfg.entries[1].mime = "text/plain;charset=UTF-8";
        cfg.entries[1].data = "right-utf8 \xC3\xBC";
        cfg.entries[1].len  = 13;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain|text/plain;charset=UTF-8");
        wait_bridge(2000);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-3b OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-3b CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            const WCHAR want[] = { 'r','i','g','h','t','-','u','t','f','8',' ',0x00FC,0 };
            CHECK(p && wcscmp(p, want) == 0, "CLIP-PASTE-3b did not rank text/plain;charset=UTF-8 above text/plain");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 3c: Primary MIME read failure must fall back to UTF8_STRING */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 3;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].flags = MOCK_FAIL;
        cfg.entries[1].mime  = "UTF8_STRING";
        cfg.entries[1].data  = "utf8-fallback-ok";
        cfg.entries[1].len   = 16;
        cfg.entries[2].mime  = "text/plain";
        cfg.entries[2].data  = "plain-backup";
        cfg.entries[2].len   = 12;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|UTF8_STRING|text/plain");
        wait_bridge(2000);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-3c OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-3c fallback returned NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"utf8-fallback-ok") == 0, "CLIP-PASTE-3c fallback text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 3d: Primary MIME returns 0 bytes (peer closed fd without writing) -> fall back to text/plain */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime = "text/plain;charset=utf-8";
        cfg.entries[0].data = "";
        cfg.entries[0].len  = 0;
        cfg.entries[1].mime = "text/plain";
        cfg.entries[1].data = "nonempty-fallback";
        cfg.entries[1].len  = 17;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|text/plain");
        wait_bridge(2000);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-3d OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-3d empty-primary fallback returned NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"nonempty-fallback") == 0, "CLIP-PASTE-3d empty-primary fallback mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 3e: Non-UTF-8 charset (text/plain;charset=utf-16) must not be accepted as UTF-8 text */
    {
        send_offer("text/plain;charset=utf-16");
        wait_bridge(2000);
        CHECK(!IsClipboardFormatAvailable(CF_UNICODETEXT),
              "CLIP-PASTE-3e text/plain;charset=utf-16 should not be treated as UTF-8 text");
    }

    /* 3f (R1 #2): 3+ fallback MIMEs must slice timeout fairly so candidate #3 is not starved */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 3;
        cfg.entries[0].mime     = "text/plain;charset=utf-8";
        cfg.entries[0].delay_ms = 600;
        cfg.entries[0].flags    = MOCK_FAIL;
        cfg.entries[1].mime     = "text/plain; charset=utf-8";
        cfg.entries[1].delay_ms = 600;
        cfg.entries[1].flags    = MOCK_FAIL;
        cfg.entries[2].mime     = "UTF8_STRING";
        cfg.entries[2].data     = "third-fallback-ok";
        cfg.entries[2].len      = 17;
        cfg.entries[2].flags    = MOCK_ONE_SHOT;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|text/plain; charset=utf-8|UTF8_STRING");
        wait_bridge(2500);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-3f OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-3f 3rd fallback MIME starved/NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"third-fallback-ok") == 0, "CLIP-PASTE-3f text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        if (get_mock_stats(&cfg))
            CHECK(cfg.entries[2].reads == 1, "CLIP-PASTE-3f expected bridge to reach candidate #3 once, got %u",
                  cfg.entries[2].reads);
        clear_mock();
    }
}

/* ================================================================== CLIP-PASTE-5a/5b: apply_foreign gap & pending_gen */
static void test_clip_paste_5_races(void)
{
    /* 5a: Concurrent foreign offer arriving during apply_foreign()'s unlocked peek_shm_seq() gap */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime = "text/plain";
        cfg.entries[0].data = "stale-before-gap";
        cfg.entries[0].len  = 16;
        cfg.entries[1].mime = "text/plain; charset=utf-8";
        cfg.entries[1].data = "fresh-after-gap";
        cfg.entries[1].len  = 15;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain");
        wait_bridge(2000);
        LONG r13 = pClipTest(13, (void *)"text/plain; charset=utf-8");
        CHECK(r13 == 0x14400013, "CLIP-PASTE-5a arm gap -> %#lx", (unsigned long)r13);

        CHECK(OpenClipboard(NULL), "CLIP-PASTE-5a OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-5a CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"fresh-after-gap") == 0, "CLIP-PASTE-5a saw stale offer instead of fresh-after-gap");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        pClipTest(13, NULL);
        wait_bridge(2000);
        clear_mock();
    }

    /* 5b: pending_gen != 0 with queued_foreign_hash == 0 and has_text must drop stale queued set (take_foreign=true) */
    {
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 1;
        cfg.entries[0].mime = "text/plain;charset=utf-8";
        cfg.entries[0].data = "newer-linux-copy";
        cfg.entries[0].len  = 16;
        if (!set_mock(&cfg)) return;

        ClipOfferArg a;
        memset(&a, 0, sizeof a);
        a.mimes = "text/plain;charset=utf-8";
        a.pending_gen = 7;
        a.clear_queued_hash = 1;
        LONG r14 = pClipTest(14, &a);
        CHECK(r14 == 0x14400014, "CLIP-PASTE-5b op 14 -> %#lx", (unsigned long)r14);
        CHECK(a.out_decided == 1 && a.out_take_foreign == 1,
              "CLIP-PASTE-5b queued_foreign_hash==0 must drop stale queued set (decided=%u take=%u)",
              a.out_decided, a.out_take_foreign);
        wait_bridge(2000);

        CHECK(OpenClipboard(NULL), "CLIP-PASTE-5b OpenClipboard");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-5b CF_UNICODETEXT NULL");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"newer-linux-copy") == 0, "CLIP-PASTE-5b text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        clear_mock();
    }

    /* 2e (R1 #1): Multi-format offer (text + BMP) — GetClipboardData(CF_DIB) before CF_UNICODETEXT
     * must neither evict cached text nor clobber bridge_worker's in-flight text dedup state */
    {
        uint8_t bmp[58];
        make_tiny_bmp(bmp);

        /* Post-bridge cache eviction check */
        ClipMockCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime  = "text/plain;charset=utf-8";
        cfg.entries[0].data  = "multi-cached-text";
        cfg.entries[0].len   = 17;
        cfg.entries[0].flags = MOCK_ONE_SHOT;
        cfg.entries[1].mime  = "image/bmp";
        cfg.entries[1].data  = (const char *)bmp;
        cfg.entries[1].len   = sizeof bmp;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|image/bmp");
        wait_bridge(2000);
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2e(post) OpenClipboard");
        HANDLE hd = GetClipboardData(CF_DIB);
        CHECK(hd != NULL, "CLIP-PASTE-2e(post) CF_DIB NULL");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2e(post) CF_UNICODETEXT evicted/NULL after CF_DIB");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"multi-cached-text") == 0, "CLIP-PASTE-2e(post) text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        if (get_mock_stats(&cfg))
            CHECK(cfg.entries[0].reads == 1, "CLIP-PASTE-2e(post) expected 1 text read, got %u", cfg.entries[0].reads);
        clear_mock();

        /* In-flight bridge_worker clobber check (CF_DIB completes while bridge_worker is mid-read on text) */
        memset(&cfg, 0, sizeof cfg);
        cfg.count = 2;
        cfg.entries[0].mime     = "text/plain;charset=utf-8";
        cfg.entries[0].data     = "multi-inflight-text";
        cfg.entries[0].len      = 19;
        cfg.entries[0].delay_ms = 60;
        cfg.entries[0].flags    = MOCK_ONE_SHOT;
        cfg.entries[1].mime     = "image/bmp";
        cfg.entries[1].data     = (const char *)bmp;
        cfg.entries[1].len      = sizeof bmp;
        if (!set_mock(&cfg)) return;

        send_offer("text/plain;charset=utf-8|image/bmp");
        CHECK(OpenClipboard(NULL), "CLIP-PASTE-2e(inflight) OpenClipboard");
        hd = GetClipboardData(CF_DIB);
        CHECK(hd != NULL, "CLIP-PASTE-2e(inflight) CF_DIB NULL");
        hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "CLIP-PASTE-2e(inflight) CF_UNICODETEXT clobbered/NULL after CF_DIB");
        if (hu) {
            WCHAR *p = (WCHAR *)GlobalLock(hu);
            CHECK(p && wcscmp(p, L"multi-inflight-text") == 0, "CLIP-PASTE-2e(inflight) text mismatch");
            if (p) GlobalUnlock(hu);
        }
        CloseClipboard();
        wait_bridge(2000);
        if (get_mock_stats(&cfg))
            CHECK(cfg.entries[0].reads == 1, "CLIP-PASTE-2e(inflight) expected 1 text read, got %u", cfg.entries[0].reads);
        clear_mock();
    }
}

/* ================================================================== CLIP-PASTE-6: wait_resend_locked suspend safety */
typedef struct {
    HANDLE entered;
    BOOL ok;
    WCHAR got[64];
} ResendWaitArg;

static DWORD WINAPI resend_wait_worker(void *p)
{
    ResendWaitArg *a = (ResendWaitArg *)p;
    SetEvent(a->entered);
    if (OpenClipboard(NULL)) {
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        if (hu) {
            WCHAR *s = (WCHAR *)GlobalLock(hu);
            if (s) {
                wcsncpy(a->got, s, 63);
                a->got[63] = 0;
                a->ok = TRUE;
                GlobalUnlock(hu);
            }
        }
        CloseClipboard();
    }
    return 0;
}

static void test_clip_paste_6_wait_resend_suspend(void)
{
    /* Seed foreign_mimes & foreign_text_hash != 0 first */
    ClipMockCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.count = 1;
    cfg.entries[0].mime = "text/plain;charset=utf-8";
    cfg.entries[0].data = "seed-for-resend";
    cfg.entries[0].len  = 15;
    if (!set_mock(&cfg)) return;
    send_offer("text/plain;charset=utf-8");
    wait_bridge(2000);

    /* Now trigger a slow same-MIME resend (300 ms) so OpenClipboard blocks in wait_resend_locked() */
    memset(&cfg, 0, sizeof cfg);
    cfg.count = 1;
    cfg.entries[0].mime     = "text/plain;charset=utf-8";
    cfg.entries[0].data     = "after-slow-resend";
    cfg.entries[0].len      = 17;
    cfg.entries[0].delay_ms = 300;
    if (!set_mock(&cfg)) return;
    send_offer("text/plain;charset=utf-8");

    ResendWaitArg wa;
    memset(&wa, 0, sizeof wa);
    wa.entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, resend_wait_worker, &wa, 0, NULL);
    CHECK(th != NULL, "CLIP-PASTE-6 CreateThread");
    if (th) {
        WaitForSingleObject(wa.entered, 2000);
        Sleep(30);   /* worker is now inside wait_resend_locked() */
        DWORD t0 = GetTickCount();
        DWORD sc = SuspendThread(th);
        DWORD dt = GetTickCount() - t0;
        CHECK(sc != (DWORD)-1, "CLIP-PASTE-6 SuspendThread failed le=%lu", (unsigned long)GetLastError());
        CHECK(dt < 150, "CLIP-PASTE-6 SuspendThread stalled %lu ms inside wait_resend_locked", (unsigned long)dt);
        if (sc != (DWORD)-1) ResumeThread(th);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "CLIP-PASTE-6 worker join timed out");
        CloseHandle(th);
        CHECK(wa.ok && wcscmp(wa.got, L"after-slow-resend") == 0, "CLIP-PASTE-6 worker text mismatch");
    }
    CloseHandle(wa.entered);
    wait_bridge(2000);
    clear_mock();
}

/* ================================================================== H19B-5 headless + Weston tests */
static void test_h19b5_headless(void)
{
    LONG r = pClipTest(15, (void *)3);
    CHECK(r == 0x14400007, "H19B-5 headless test hook -> %#lx (want 0x14400007)", (unsigned long)r);
}

static void pump(int ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (ms) Sleep(5);
    } while (GetTickCount() - t0 < (DWORD)ms);
}

static int run_weston(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ClipPaste1440Wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"ClipPaste1440", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                20, 20, 160, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "weston CreateWindowExW failed");
    if (hwnd) {
        ShowWindow(hwnd, SW_SHOW);
        pump(120);
    }

    /* CLIP-PASTE-1 (all 5 real Wayland state-machine scenarios) + CLIP-PASTE-5c (fresh wl.last_serial) */
    LONG r1 = pClipTest(15, (void *)1);
    CHECK(r1 == 0x1440003F, "CLIP-PASTE-1/5c weston hook -> %#lx (want 0x1440003F)", (unsigned long)r1);

    /* H19B-5 on real Weston wl_shm: 1025x2 > 1024px drag icon + overflow bounds + nothrow OOM rollback */
    LONG r2 = pClipTest(15, (void *)2);
    CHECK(r2 == 0x1440001F, "H19B-5 weston hook -> %#lx (want 0x1440001F)", (unsigned long)r2);

    /* Also exercise CLIP-PASTE-4 & CLIP-PASTE-3 with live Wayland seat active */
    test_clip_paste_4_gmem_fixed();
    test_clip_paste_3_mime_ranking_and_fallback();

    if (hwnd) DestroyWindow(hwnd);
    if (g_fails) {
        fprintf(stderr, "TEST_CLIP_PASTE_WESTON_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_CLIP_PASTE_WESTON_1440 OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pClipTest = (TitaniaClipTest_t)(void *)GetProcAddress(u32, "TitaniaClipTest");
    CHECK(pClipTest != NULL, "TitaniaClipTest export missing");
    if (!pClipTest) return 1;

    if (argc >= 2 && strcmp(argv[1], "--weston") == 0)
        return run_weston();

    test_clip_paste_4_gmem_fixed();
    test_clip_paste_2_dedup_and_large();
    test_clip_paste_3_mime_ranking_and_fallback();
    test_clip_paste_5_races();
    test_clip_paste_6_wait_resend_suspend();
    test_h19b5_headless();

    if (g_fails) {
        fprintf(stderr, "TEST_CLIP_PASTE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_CLIP_PASTE_1440 OK\n");
    return 0;
}
