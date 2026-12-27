/* Wave 1440: who holds the GDI lock and for how long, and copies of a DIB section onto itself. With arguments only the named parts run. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { if (InterlockedIncrement(&fails) <= 60) printf("FAIL line %d: %s (last error %lu)\n", __LINE__, #c, GetLastError()); } } while (0)

static HDC dib_dc(int w, int h, int bpp, DWORD **px)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, h, 1, (WORD)bpp, BI_RGB } };
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)px, NULL, 0);
    CHECK(dc && b && SelectObject(dc, b));
    return dc;
}
static void dib_dc_free(HDC dc)
{
    HGDIOBJ b = GetCurrentObject(dc, OBJ_BITMAP);
    CHECK(DeleteDC(dc)); CHECK(DeleteObject(b));
}

static volatile LONG stop, ready, reads[64];
static DWORD WINAPI reader(void *p)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = CreateFontW(-18, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial"), old = SelectObject(dc, f);
    SIZE sz;
    CHECK(GetTextExtentPoint32W(dc, L"The quick brown fox", 19, &sz));   /* the font is realized: from here on parallel */
    InterlockedIncrement(&ready);
    while (!stop) { CHECK(GetTextExtentPoint32W(dc, L"The quick brown fox", 19, &sz) && sz.cx > 0); reads[(INT_PTR)p]++; }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    return 0;
}
static volatile LONG writes[4];
static LONGLONG longest[4];
static DWORD WINAPI writer(void *p)
{
    HDC dc = dib_dc(8, 8, 32, &(DWORD *){ NULL });
    LARGE_INTEGER a, b;
    while (!stop) {
        QueryPerformanceCounter(&a); SetPixel(dc, 1, 1, 5); QueryPerformanceCounter(&b);
        if (b.QuadPart - a.QuadPart > longest[(INT_PTR)p]) longest[(INT_PTR)p] = b.QuadPart - a.QuadPart;
        writes[(INT_PTR)p]++;
    }
    dib_dc_free(dc);
    return 0;
}
/* Many threads measure text, a few draw. Bug: the thread that gave the GDI lock back woke the readers first; with more of them than CPUs they
 * ran at once in its place while it still had half of the lock, and nobody drew. Counted in calls, not in time: 1 call that draws for
 * 150000 that measure, now 1 for about 100 */
static void part_turns(void)
{
    enum { NR = 60, NW = 4 };
    HANDLE th[NR + NW]; LONG r = 0, w = 0; LONGLONG m = 0; LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < NR; i++) CHECK((th[i] = CreateThread(NULL, 0, reader, (void *)(INT_PTR)i, 0, NULL)) != NULL);
    while (ready < NR) Sleep(1);
    for (int i = 0; i < NW; i++) CHECK((th[NR + i] = CreateThread(NULL, 0, writer, (void *)(INT_PTR)i, 0, NULL)) != NULL);
    Sleep(350);
    stop = 1;
    for (int i = 0; i < NR + NW; i++) { CHECK(WaitForSingleObject(th[i], 60000) == WAIT_OBJECT_0); CloseHandle(th[i]); }
    for (int i = 0; i < NR; i++) r += reads[i];
    for (int i = 0; i < NW; i++) { w += writes[i]; if (longest[i] > m) m = longest[i]; }
    printf("%d threads measured %ld times, %d drew %ld times, longest call %.2f ms\n", NR, r, NW, w, 1e3 * (double)m / (double)f.QuadPart);
    CHECK(r / 1000 < w);
}

/* A call with a large bitmap must not keep the others from drawing. During the call another thread draws all the time; the longest of its
 * calls is most of the time of the large one when that has the lock all along. The middle of many rounds: a thread that loses its CPU now and
 * then changes nothing */
static volatile LONG busy, pen_stop;
static volatile LONGLONG worst;
static DWORD WINAPI pen(void *p)
{
    HDC dc = dib_dc(8, 8, 32, &(DWORD *){ NULL });
    (void)p;
    while (!pen_stop) {
        LONG in = busy;
        LONGLONG t = (LONGLONG)__rdtsc();
        SetPixel(dc, 1, 1, 5);
        t = (LONGLONG)__rdtsc() - t;
        if (in && t > worst) worst = t;
        InterlockedIncrement(&ready);
    }
    dib_dc_free(dc);
    return 0;
}
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static void part_bits(void)
{
    enum { N = 21, W = 4096, H = 2048 };
    static const char *const what[] = { "DeleteObject of a section", "DeleteObject of a bitmap", "SetBitmapBits", "GetBitmapBits", "DeleteDC with a deleted section", "SelectObject over a deleted section" };
    void *buf = VirtualAlloc(NULL, W * H * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL);
    memset(buf, 7, W * H * 4);
    HDC screen = GetDC(NULL);
    pen_stop = 0;
    HANDLE th = CreateThread(NULL, 0, pen, NULL, 0, NULL);
    CHECK(th != NULL);
    for (int c = 0; c < 6; c++) {
        int part[N];
        for (int i = 0; i < N; i++) {
            BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), W, -H, 1, 32, BI_RGB } };
            DWORD *px = NULL;
            HDC dc = CreateCompatibleDC(NULL);
            HBITMAP b = c >= 1 && c <= 3 ? CreateCompatibleBitmap(screen, W, H) : CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
            HGDIOBJ old = NULL;
            CHECK(dc && b);
            if (px) memset(px, 1, W * H * 4); else CHECK(SetBitmapBits(b, W * H * 4, buf) == W * H * 4);
            if (c >= 4) { CHECK((old = SelectObject(dc, b)) != NULL); CHECK(DeleteObject(b)); }   /* Win11 26100 (S120-GSA-12): selected HBITMAP survives DeleteObject */
            LONG n = ready;
            while (ready - n < 3) Sleep(0);
            worst = 0; busy = 1;
            LONGLONG t = (LONGLONG)__rdtsc();
            if (c < 2) CHECK(DeleteObject(b));
            else if (c == 2) CHECK(SetBitmapBits(b, W * H * 4, buf) == W * H * 4);
            else if (c == 3) CHECK(GetBitmapBits(b, W * H * 4, buf) == W * H * 4);
            else if (c == 4) {
                /* Win11 26100 (S120-GSA-12: bmp=1/7/7): selected HBITMAP survives DeleteDC until post-deselect DeleteObject */
                CHECK(DeleteDC(dc));
                CHECK(GetObjectType(b) == OBJ_BITMAP);
                if (i == 0) { MEMORY_BASIC_INFORMATION m0; CHECK(VirtualQuery(px, &m0, sizeof m0) && m0.State == MEM_COMMIT); }
                CHECK(DeleteObject(b));
            } else {
                CHECK(SelectObject(dc, old) == b);
                CHECK(GetObjectType(b) == OBJ_BITMAP);
                if (i == 0) { MEMORY_BASIC_INFORMATION m0; CHECK(VirtualQuery(px, &m0, sizeof m0) && m0.State == MEM_COMMIT); }
                CHECK(DeleteObject(b));
            }
            t = (LONGLONG)__rdtsc() - t;
            busy = 0;
            n = ready;
            while (ready - n < 3) Sleep(0);   /* the call that waited is over */
            part[i] = (int)(100 * worst / (t ? t : 1));
            MEMORY_BASIC_INFORMATION mbi;
            if (px) CHECK(VirtualQuery(px, &mbi, sizeof mbi) && mbi.State == MEM_FREE);   /* gone when the call returns */
            if (c == 2 || c == 3) CHECK(DeleteObject(b));
            if (c != 4) CHECK(DeleteDC(dc));
        }
        qsort(part, N, sizeof *part, cmp);
        printf("%s: another thread waited for %d %% of it (middle of %d)\n", what[c], part[N / 2], N);
        CHECK(part[N / 2] < 50);
    }
    pen_stop = 1;
    CHECK(WaitForSingleObject(th, 60000) == WAIT_OBJECT_0); CloseHandle(th);
    ReleaseDC(NULL, screen); VirtualFree(buf, 0, MEM_RELEASE);
}

/* GetDIBits into the bits of its own section, recorded (sweep147, q1440.dibits.*, x64 and x86 the same): the target is cleared first, then the lines are
 * copied from the top of the picture down. A pixel's value is its place, from the first line that is read; -1: cleared */
static void part_own(void)
{
    static const struct { int top, shift, right, at[11]; } rows[] = {
        { 0, 1, 1, { 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 0, 4, 4, { 0, 1, 2, 3, -1, -1, -1, -1, -1, -1, -1 } },
        { 0, 16, 16, { 0, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1 } }, { 0, 64, 64, { 0, 1, 2, 3, 4, 5, 16, -1, -1, -1, -1 } },
        { 0, -1, 1, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 0, -4, 4, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } },
        { 0, -16, 16, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 0, -64, 64, { 192, 193, 194, 195, 196, 197, 208, 192, 240, 224, 208 } },
        { 1, 1, 1, { 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 1, 4, 4, { 0, 1, 2, 3, -1, -1, -1, -1, -1, -1, -1 } },
        { 1, 16, 16, { 0, 1, 2, 3, 4, 5, -1, -1, -1, -1, -1 } }, { 1, 64, 64, { 0, 1, 2, 3, 4, 5, 16, 0, 48, 32, 16 } },
        { 1, -1, 1, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 1, -4, 4, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } },
        { 1, -16, 16, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 } }, { 1, -64, 64, { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 208 } },
    };
    static const int places[11] = { 0, 1, 2, 3, 4, 5, 16, 64, 112, 160, 208 };
    static DWORD tmp[64 * 16];
    for (int k = 0; k < 16; k++) {
        BITMAPINFO b = { { sizeof(BITMAPINFOHEADER), 64, rows[k].top ? -16 : 16, 1, 32, BI_RGB } };
        DWORD *q = NULL;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateDIBSection(dc, &b, DIB_RGB_COLORS, (void **)&q, NULL, 0);
        CHECK(dc && bm);
        for (int i = 0; i < 1024; i++) q[i] = (DWORD)i;
        CHECK(GetDIBits(dc, bm, 4, 4, tmp, &b, DIB_RGB_COLORS) == 4);
        int base = (int)(tmp[0] & 0x3FF), right = 0, same = 1;
        CHECK(base == (rows[k].top ? 512 : 256));
        SetLastError(0xdeadbeef);
        CHECK(GetDIBits(dc, bm, 4, 4, q + base + rows[k].shift, &b, DIB_RGB_COLORS) == 4 && GetLastError() == 0xdeadbeef);
        for (int i = 0; i < 256; i++) right += q[base + rows[k].shift + i] == tmp[i];
        for (int i = 0; i < 11; i++) same &= q[base + rows[k].shift + places[i]] == (rows[k].at[i] < 0 ? 0 : (DWORD)(base + rows[k].at[i]));
        if (right != rows[k].right || !same) { printf("FAIL GetDIBits %s shift %d: %d right, not %d, places %s\n", rows[k].top ? "top down" : "bottom up", rows[k].shift, right, rows[k].right, same ? "right" : "wrong"); fails++; }
        DeleteObject(bm); DeleteDC(dc);
    }
    /* to where the lines already are: the picture stays (bug: it was cleared first) */
    static const int from_to[4][2] = { { 32, 32 }, { 24, 24 }, { 8, 8 }, { 32, 24 } };
    for (int k = 0; k < 16; k++) {
        const int from = from_to[k / 4][0], to = from_to[k / 4][1], down = k & 1, first = k & 2 ? 4 : 0, lines = first ? 4 : 16, size = lines * 64 * to / 8;
        struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } b = { { sizeof(BITMAPINFOHEADER), 64, down ? -16 : 16, 1, (WORD)from, BI_RGB } };
        BYTE *q = NULL;
        for (int i = 0; i < 256; i++) b.c[i].rgbRed = b.c[i].rgbGreen = b.c[i].rgbBlue = (BYTE)i;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, (void **)&q, NULL, 0);
        CHECK(dc && bm);
        for (int i = 0; i < 64 * 16 * from / 8; i++) q[i] = (BYTE)(i * 7 + i / 256 + 1);
        b.h.biBitCount = (WORD)to;
        CHECK(GetDIBits(dc, bm, first, lines, tmp, (BITMAPINFO *)&b, DIB_RGB_COLORS) == lines);
        BYTE *at = q + (first ? down ? 8 : 4 : 0) * 64 * from / 8;   /* line 4 from the bottom; top down the lines 8 to 11 */
        if (from == to) CHECK(!memcmp(at, tmp, size));
        CHECK(GetDIBits(dc, bm, first, lines, at, (BITMAPINFO *)&b, DIB_RGB_COLORS) == lines);
        if (memcmp(at, tmp, size)) { printf("FAIL GetDIBits in place, %d to %d bpp, %s, from line %d: the picture is lost\n", from, to, down ? "top down" : "bottom up", first); fails++; }
        DeleteObject(bm); DeleteDC(dc);
    }
}

/* A program moves the picture in its own section by giving the section's bits as the source: the result is that of a copy of them (recorded for 32 bpp:
 * sweep144, q1440.overlap.*). Bug: moved by one line against the order of the lines it smeared. scale: the speed next to a move in one bitmap */
static void part_scroll(void)
{
    enum { W = 32, H = 16 };
    static const int depths[] = { 32, 24, 16, 8 };
    for (int d = 0; d < 4; d++) for (int up = 0; up < 2; up++) for (int call = 0; call < 2; call++) for (int by = -2; by <= 2; by++) for (int across = -3; across <= 3; across += 3) for (int clip = 0; clip < 2; clip++) {
        if (!by && !across) continue;
        struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi = { { sizeof(BITMAPINFOHEADER), W, up ? H : -H, 1, (WORD)depths[d], BI_RGB } };
        const int stride = (W * depths[d] / 8 + 3) & ~3, lines = H - abs(by), cw = W - abs(across), bytes = depths[d] / 8;
        BYTE *px = NULL, was[W * 4 * H], want[W * 4 * H];
        if (depths[d] == 8) for (int i = 0; i < 256; i++) bi.c[i].rgbBlue = (BYTE)i;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        CHECK(dc && bm);
        HGDIOBJ old = SelectObject(dc, bm);
        for (int i = 0; i < stride * H; i++) px[i] = (BYTE)((i * 2654435761u) >> 24);
        if (depths[d] == 16) for (int i = 1; i < stride * H; i += 2) px[i] &= 0x7F;
        memcpy(was, px, stride * H); memcpy(want, px, stride * H);
        /* lines from .. from + lines - 1 in memory go to "to" and on */
        int from = by < 0 ? -by : 0, to = by > 0 ? by : 0, xs = across < 0 ? -across : 0, xd = across > 0 ? across : 0;
        for (int y = 0; y < lines; y++) for (int x = 0; x < cw; x++) if (!clip || xd + x < 8 || xd + x >= 20)
            memcpy(want + (to + y) * stride + (xd + x) * bytes, was + (from + y) * stride + (xs + x) * bytes, bytes);
        if (clip) ExcludeClipRect(dc, 8, 0, 20, H);   /* the picture moves in two parts */
        bi.h.biHeight = up ? lines : -lines;
        int yd = up ? H - lines - to : to, ret;
        if (call) ret = StretchDIBits(dc, xd, yd, cw, lines, xs, 0, cw, lines, px + from * stride, (BITMAPINFO *)&bi, DIB_RGB_COLORS, SRCCOPY);
        else ret = SetDIBitsToDevice(dc, xd, yd, cw, lines, xs, 0, 0, lines, px + from * stride, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
        GdiFlush();
        if (ret != lines || memcmp(px, want, stride * H)) { if (InterlockedIncrement(&fails) <= 60) printf("FAIL %s %d bpp %s by %d lines and %d pixels%s: %d\n", call ? "StretchDIBits" : "SetDIBitsToDevice", depths[d], up ? "bottom up" : "top down", by, across, clip ? ", clipped" : "", ret); }
        SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    }
}
static void speed(int which, int rounds)   /* for perf stat: the difference of two numbers of rounds */
{
    DWORD *px; HDC dc = dib_dc(512, -512, 32, &px);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 512, -511, 1, 32, BI_RGB } };
    LARGE_INTEGER f, a, b; LONGLONG best = 1ll << 60;
    HDC dc2 = dib_dc(8, 8, 32, &(DWORD *){ NULL });
    QueryPerformanceFrequency(&f);
    for (int k = 0; k < rounds; k++) {
        QueryPerformanceCounter(&a);
        for (int i = 0; i < (which ? 20000 : 100); i++) {
            if (which == 0) SetDIBitsToDevice(dc, 0, 0, 508, 511, 4, 0, 0, 511, px + 512, &bi, DIB_RGB_COLORS);
            else if (which == 1) SetPixel(dc2, 1, 1, 5);
            else DeleteObject(CreateSolidBrush(5));
        }
        QueryPerformanceCounter(&b);
        if (b.QuadPart - a.QuadPart < best) best = b.QuadPart - a.QuadPart;
    }
    printf("speed %d: %.3f us a call\n", which, 1e6 * (double)best / (double)f.QuadPart / (which ? 20000 : 100));
}

/* recorded (sweep187, q1440.mark.*.RestoreDC_without_SaveDC): a DC that records an enhanced metafile keeps the last error, on x64 a memory DC gets 87 */
static void part_restore(void)
{
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), mem = CreateCompatibleDC(NULL);
    CHECK(emf && mem);
    SetLastError(0xdeadbeef);
    CHECK(!RestoreDC(emf, -1) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!RestoreDC(mem, -1) && GetLastError() == (sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : 0xdeadbeef));
    CHECK(SaveDC(emf) == 1 && RestoreDC(emf, -1));
    DeleteDC(mem); DeleteEnhMetaFile(CloseEnhMetaFile(emf));
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = { { "turns", part_turns }, { "bits", part_bits }, { "own", part_own }, { "scroll", part_scroll }, { "restore", part_restore } };
    if (argc > 2 && !strcmp(argv[1], "speed")) { speed(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 20); return 0; }
    for (int k = 0; k < 5; k++) {
        int run = argc < 2;
        for (int i = 1; i < argc; i++) run |= !strcmp(argv[i], parts[k].name);
        if (run) parts[k].fn();
    }
    if (fails) printf("TEST_GDI_LOCKS_1440 %ld failures\n", fails); else printf("TEST_GDI_LOCKS_1440 OK\n");
    return fails != 0;
}
