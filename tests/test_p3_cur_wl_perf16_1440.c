/*
 * Regression test for Bug Hunt 33 H33-PERF-16 (animated Wayland cursor caching
 * in ccur.cache with zero artificial frame-count cap and -fno-exceptions OOM
 * safety, plus clean invalidation on DestroyCursor / LR_COPYDELETEORG).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static void wr32(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFF);
    p[1] = (BYTE)((v >> 8) & 0xFF);
    p[2] = (BYTE)((v >> 16) & 0xFF);
    p[3] = (BYTE)((v >> 24) & 0xFF);
}
static void wr16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v & 0xFF);
    p[1] = (BYTE)((v >> 8) & 0xFF);
}

/* Build a single embedded .cur image (icondir + 1 icondirentry + 32bpp DIB + AND mask). */
static BYTE *make_cur_file(int dim, DWORD fill_argb, WORD hx, WORD hy, DWORD *out_sz)
{
    int and_stride = ((dim + 31) / 32) * 4;
    DWORD dib_sz = 40u + (DWORD)(dim * dim * 4) + (DWORD)(and_stride * dim);
    DWORD total = 6u + 16u + dib_sz;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    wr16(b + 0, 0);
    wr16(b + 2, 2); /* type = cursor */
    wr16(b + 4, 1); /* count = 1 */
    b[6] = (BYTE)(dim == 256 ? 0 : dim);
    b[7] = (BYTE)(dim == 256 ? 0 : dim);
    wr16(b + 10, hx);
    wr16(b + 12, hy);
    wr32(b + 14, dib_sz);
    wr32(b + 18, 22u);
    BYTE *dib = b + 22;
    wr32(dib + 0, 40u);
    wr32(dib + 4, (DWORD)dim);
    wr32(dib + 8, (DWORD)(dim * 2));
    wr16(dib + 12, 1);
    wr16(dib + 14, 32);
    DWORD *px = (DWORD *)(dib + 40);
    for (int i = 0; i < dim * dim; i++) px[i] = fill_argb;
    *out_sz = total;
    return b;
}

/* Build an in-memory RIFF ACON (.ani) cursor with nframes distinct .cur frames. */
static BYTE *make_ani_blob(int nframes, const int *seq, int seq_len, int jiffies, int dim, DWORD *out_sz)
{
    DWORD cur_sz = 0;
    BYTE *probe = make_cur_file(dim, 0xFF0000FFu, 0, 0, &cur_sz);
    if (!probe) return NULL;
    free(probe);

    DWORD icon_chunk = 8u + cur_sz + (cur_sz & 1u);
    DWORD list_body = 4u + (DWORD)nframes * icon_chunk;
    DWORD anih_sz = 36u;
    DWORD seq_sz = seq ? (DWORD)seq_len * 4u : 0u;
    DWORD rate_sz = (DWORD)seq_len * 4u;
    DWORD riff_body = 4u + (8u + anih_sz) + (seq ? (8u + seq_sz) : 0u) + (8u + rate_sz) + (8u + list_body);
    DWORD total = 8u + riff_body;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;

    DWORD p = 0;
    memcpy(b + p, "RIFF", 4); wr32(b + p + 4, riff_body); p += 8;
    memcpy(b + p, "ACON", 4); p += 4;

    memcpy(b + p, "anih", 4); wr32(b + p + 4, anih_sz); p += 8;
    wr32(b + p + 0, 36u);
    wr32(b + p + 4, (DWORD)nframes);
    wr32(b + p + 8, (DWORD)seq_len);
    wr32(b + p + 12, (DWORD)dim);
    wr32(b + p + 16, (DWORD)dim);
    wr32(b + p + 20, 32u);
    wr32(b + p + 24, 1u);
    wr32(b + p + 28, (DWORD)jiffies);
    wr32(b + p + 32, 1u | (seq ? 2u : 0u)); /* AF_ICON | AF_SEQUENCE */
    p += anih_sz;

    if (seq) {
        memcpy(b + p, "seq ", 4); wr32(b + p + 4, seq_sz); p += 8;
        for (int i = 0; i < seq_len; i++) { wr32(b + p, (DWORD)seq[i]); p += 4; }
    }

    memcpy(b + p, "rate", 4); wr32(b + p + 4, rate_sz); p += 8;
    for (int i = 0; i < seq_len; i++) { wr32(b + p, (DWORD)jiffies); p += 4; }

    memcpy(b + p, "LIST", 4); wr32(b + p + 4, list_body); p += 8;
    memcpy(b + p, "fram", 4); p += 4;
    for (int i = 0; i < nframes; i++) {
        DWORD col = 0xFF000000u | (DWORD)(((i * 37) & 0xFF) << 16) | (DWORD)(((i * 73) & 0xFF) << 8) | (DWORD)((i * 113 + 31) & 0xFF);
        WORD hx = (WORD)(i % dim);
        WORD hy = (WORD)((i * 3) % dim);
        DWORD fsz = 0;
        BYTE *cur = make_cur_file(dim, col, hx, hy, &fsz);
        if (!cur || fsz != cur_sz) { free(cur); free(b); return NULL; }
        memcpy(b + p, "icon", 4); wr32(b + p + 4, fsz); p += 8;
        memcpy(b + p, cur, fsz); p += fsz + (fsz & 1u);
        free(cur);
    }

    *out_sz = p;
    return b;
}

static HCURSOR make_static_cursor(DWORD fill_argb, WORD hx, WORD hy)
{
    int dim = 16;
    int and_stride = ((dim + 31) / 32) * 4;
    DWORD sz = 4u + 40u + (DWORD)(dim * dim * 4) + (DWORD)(and_stride * dim);
    BYTE *b = (BYTE *)calloc(1, sz);
    if (!b) return NULL;
    wr16(b + 0, hx);
    wr16(b + 2, hy);
    BYTE *dib = b + 4;
    wr32(dib + 0, 40u);
    wr32(dib + 4, (DWORD)dim);
    wr32(dib + 8, (DWORD)(dim * 2));
    wr16(dib + 12, 1);
    wr16(dib + 14, 32);
    DWORD *px = (DWORD *)(dib + 40);
    for (int i = 0; i < dim * dim; i++) px[i] = fill_argb;
    HCURSOR c = (HCURSOR)CreateIconFromResourceEx(b, sz, FALSE, 0x30000, 0, 0, 0);
    free(b);
    return c;
}

typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);

static void test_repeated_seq_anim(gcfi_t gcfi, HCURSOR arrow)
{
    static const int seq[6] = { 0, 1, 2, 1, 3, 2 };
    DWORD sz = 0;
    BYTE *ani = make_ani_blob(4, seq, 6, 1, 16, &sz);
    CHECK(ani != NULL);
    if (!ani) return;

    HCURSOR h = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
    free(ani);
    CHECK(h != NULL);
    if (!h) return;

    ICONINFO ii;
    CHECK(GetIconInfo(h, &ii) && !ii.fIcon && ii.xHotspot == 0 && ii.yHotspot == 0);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);

    DWORD rate = 0, steps = 0;
    HCURSOR f0 = gcfi ? gcfi(h, 0, 0, &rate, &steps) : NULL;
    CHECK(f0 != NULL && f0 != h && steps == 6 && rate == 1);
    HCURSOR f1 = gcfi ? gcfi(h, 0, 1, &rate, &steps) : NULL;
    HCURSOR f3 = gcfi ? gcfi(h, 0, 3, &rate, &steps) : NULL;
    CHECK(f1 != NULL && f1 != f0 && f1 == f3);

    HCURSOR prev = SetCursor(h);
    CHECK(GetCursor() == h);
    Sleep(180); /* >1 full cycle through all 6 steps */
    SetCursor(arrow);
    CHECK(GetCursor() == arrow);
    SetCursor(h); /* re-show cached animated cursor */
    CHECK(GetCursor() == h);
    Sleep(120);
    SetCursor(prev);

    CHECK(DestroyCursor(h));
    SetLastError(0xdeadbeef);
    CHECK(!DestroyCursor(h) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
}

static void test_large_48frame_anim(gcfi_t gcfi, HCURSOR arrow)
{
    int seq[48];
    for (int i = 0; i < 48; i++) seq[i] = i;
    DWORD sz = 0;
    BYTE *ani = make_ani_blob(48, seq, 48, 1, 16, &sz);
    CHECK(ani != NULL);
    if (!ani) return;

    HCURSOR hbig = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
    free(ani);
    CHECK(hbig != NULL);
    if (!hbig) return;

    DWORD rate = 0, steps = 0;
    HCURSOR f0 = gcfi ? gcfi(hbig, 0, 0, &rate, &steps) : NULL;
    HCURSOR f31 = gcfi ? gcfi(hbig, 0, 31, &rate, &steps) : NULL;
    HCURSOR f32 = gcfi ? gcfi(hbig, 0, 32, &rate, &steps) : NULL;
    HCURSOR f47 = gcfi ? gcfi(hbig, 0, 47, &rate, &steps) : NULL;
    CHECK(steps == 48 && rate == 1);
    CHECK(f0 && f31 && f32 && f47 && f0 != f31 && f31 != f32 && f32 != f47);

    HCURSOR hstatic = make_static_cursor(0xFF22AA44u, 3, 5);
    CHECK(hstatic != NULL);

    HCURSOR prev = SetCursor(hbig);
    CHECK(GetCursor() == hbig);
    Sleep(950); /* >1 full 48-frame cycle (~768ms at 16ms/frame), crossing 32-entry boundary + wrap */
    SetCursor(hstatic);
    CHECK(GetCursor() == hstatic);
    SetCursor(hbig);
    Sleep(80);
    SetCursor(arrow);
    SetCursor(prev);

    CHECK(DestroyCursor(hbig));
    CHECK(DestroyCursor(hstatic));
}

static void test_active_destroy_and_copydelete(HCURSOR arrow)
{
    static const int seq[4] = { 0, 1, 2, 3 };
    DWORD sz = 0;
    BYTE *ani = make_ani_blob(4, seq, 4, 1, 16, &sz);
    CHECK(ani != NULL);
    if (!ani) return;

    /* Destroy while animating: returns FALSE, LastError untouched, no UAF/re-cache */
    HCURSOR hact = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
    CHECK(hact != NULL);
    if (hact) {
        HCURSOR prev = SetCursor(hact);
        Sleep(50);
        SetLastError(0xdeadbeef);
        CHECK(!DestroyCursor(hact) && GetLastError() == 0xdeadbeef);
        Sleep(50); /* let animation thread tick after destroy */
        CHECK(SetCursor(prev) == NULL && GetCursor() == prev);
    }

    /* CopyImage with scaling + LR_COPYDELETEORG while animating */
    HCURSOR horig = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
    free(ani);
    CHECK(horig != NULL);
    if (horig) {
        HCURSOR prev = SetCursor(horig);
        Sleep(40);
        HCURSOR hscaled = (HCURSOR)CopyImage(horig, IMAGE_CURSOR, 8, 8, LR_COPYDELETEORG);
        CHECK(hscaled != NULL && hscaled != horig);
        ICONINFO ii;
        CHECK(!GetIconInfo(horig, &ii));
        if (hscaled) {
            CHECK(GetIconInfo(hscaled, &ii));
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            SetCursor(hscaled);
            Sleep(60);
            SetCursor(arrow);
            CHECK(DestroyCursor(hscaled));
        }
        SetCursor(prev);
    }
}

static void test_reuse_and_no_leak(HCURSOR arrow)
{
    static const int seq[4] = { 0, 1, 2, 3 };
    DWORD sz = 0;
    BYTE *ani = make_ani_blob(4, seq, 4, 1, 16, &sz);
    CHECK(ani != NULL);
    if (!ani) return;

    DWORD h_before = 0, h_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_before);

    HCURSOR first_h = NULL;
    int reused = 0;
    for (int i = 0; i < 40; i++) {
        HCURSOR h = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
        CHECK(h != NULL);
        if (!h) break;
        if (i == 0) first_h = h;
        else if (h == first_h) reused = 1;
        SetCursor(h);
        if ((i & 7) == 0) Sleep(20);
        SetCursor(arrow);
        CHECK(DestroyCursor(h));
    }
    free(ani);

    Sleep(40);
    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    CHECK(reused != 0);
    CHECK(h_after <= h_before + 4);
}

struct race_ctx {
    volatile HCURSOR cur;
    volatile LONG stop;
    HCURSOR arrow;
};
static DWORD WINAPI race_destroy_thread(LPVOID p)
{
    struct race_ctx *ctx = (struct race_ctx *)p;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HCURSOR h = (HCURSOR)InterlockedExchangePointer((PVOID volatile *)&ctx->cur, NULL);
        if (h) DestroyCursor(h);
        else Sleep(1);
    }
    return 0;
}

static void test_concurrent_destroy_race(HCURSOR arrow)
{
    static const int seq[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
    DWORD sz = 0;
    BYTE *ani = make_ani_blob(8, seq, 8, 1, 16, &sz);
    CHECK(ani != NULL);
    if (!ani) return;

    struct race_ctx ctx;
    ctx.cur = NULL;
    ctx.stop = 0;
    ctx.arrow = arrow;
    HANDLE th = CreateThread(NULL, 0, race_destroy_thread, &ctx, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        for (int i = 0; i < 24; i++) {
            HCURSOR h = (HCURSOR)CreateIconFromResourceEx(ani, sz, FALSE, 0x30000, 0, 0, 0);
            CHECK(h != NULL);
            if (!h) break;
            SetCursor(h);
            InterlockedExchangePointer((PVOID volatile *)&ctx.cur, h);
            Sleep(25); /* overlap animate() ticks with concurrent DestroyCursor(h) */
            HCURSOR rem = (HCURSOR)InterlockedExchangePointer((PVOID volatile *)&ctx.cur, NULL);
            SetCursor(arrow);
            if (rem) DestroyCursor(rem);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    free(ani);
}

int main(void)
{
    /* Creating a minimal window initializes Wayland when a compositor is present,
     * exercising live ccur.cache shm buffer caching & invalidation as well as headless mode. */
    HWND w = CreateWindowExA(0, "STATIC", "cur_wl_perf16", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             CW_USEDEFAULT, CW_USEDEFAULT, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (w) { ShowWindow(w, SW_SHOW); UpdateWindow(w); }
    gcfi_t gcfi = (gcfi_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetCursorFrameInfo");
    CHECK(gcfi != NULL);
    HCURSOR arrow = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    CHECK(arrow != NULL);

    test_repeated_seq_anim(gcfi, arrow);
    test_large_48frame_anim(gcfi, arrow);
    test_active_destroy_and_copydelete(arrow);
    test_concurrent_destroy_race(arrow);
    test_reuse_and_no_leak(arrow);

    if (w) DestroyWindow(w);

    if (fails) {
        printf("TEST_P3_CUR_WL_PERF16_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_CUR_WL_PERF16_1440 OK\n");
    return 0;
}
