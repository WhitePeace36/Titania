/* Wave 1141: regression tests for ASan/UBSan bugs caught by Wave 2 libFuzzer pass + sibling scan:
 *  1. vfw_codecs (msrle32.dll):
 *     - BI_RLE8 with biBitCount==4 bypassed msrle_decompress_ok and overflowed the 4bpp output
 *       buffer inside rle8_decode (ASan heap-buffer-overflow); BI_RLE4 with biBitCount==8 also
 *       bypassed validation.
 *     - ICM_DECOMPRESS_GET_FORMAT clamped biClrUsed to 256 even for 4bpp (16-color) DIBs,
 *       overrunning exact-sized 4-bit BITMAPINFO buffers by up to 960 bytes; copied palette from
 *       unvalidated arbitrary biSize (e.g. 41); and used memcpy instead of memmove on lp1==lp2.
 *     - rle8_decode / rle4_decode guard stride and saturate x/y coordinates on delta/EOL escapes.
 *  2. msvfw32 (msvfw32.dll sibling scan):
 *     - dib_color_count capped biClrUsed at 256 instead of (1 << biBitCount) for 1bpp/4bpp DIBs,
 *       causing dib_header_bytes / ICM_DECOMPRESS_GET_FORMAT to read/write up to 1016 bytes OOB.
 *     - mrle_driver_proc ICM_DECOMPRESS_GET_FORMAT accepted mismatched RLE bitCount/top-down RLE
 *       and used memcpy instead of memmove without probing biIn/biOut.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s (line %d)\n", msg, __LINE__); g_fail++; } \
} while (0)

#ifndef ICM_DECOMPRESS_GET_FORMAT
#define ICM_COMPRESS_GET_FORMAT   0x4004
#define ICM_DECOMPRESS_GET_FORMAT 0x400A
#define ICM_DECOMPRESS_QUERY      0x400B
#define ICM_DECOMPRESS            0x400D
#endif
#ifndef ICERR_OK
#define ICERR_OK        0
#define ICERR_BADFORMAT (-2)
#endif
#ifndef DRV_OPEN
#define DRV_OPEN  0x0003
#define DRV_CLOSE 0x0004
#endif

typedef struct {
    DWORD              dwFlags;
    BITMAPINFOHEADER  *lpbiInput;
    void              *lpInput;
    BITMAPINFOHEADER  *lpbiOutput;
    void              *lpOutput;
    DWORD              ckid;
} T_ICDECOMPRESS;

typedef LRESULT (WINAPI *pDriverProc_t)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
typedef HANDLE  (WINAPI *pICOpen_t)(DWORD, DWORD, UINT);
typedef LRESULT (WINAPI *pICClose_t)(HANDLE);
typedef LRESULT (WINAPI *pICSendMessage_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);

static void test_msrle32_driver_proc(void)
{
    HMODULE hmod = LoadLibraryA("msrle32.dll");
    CHECK(hmod != NULL, "LoadLibrary msrle32.dll");
    if (!hmod) return;
    pDriverProc_t dp = (pDriverProc_t)(void *)GetProcAddress(hmod, "DriverProc");
    CHECK(dp != NULL, "GetProcAddress msrle32!DriverProc");
    if (!dp) { FreeLibrary(hmod); return; }

    DWORD_PTR id = (DWORD_PTR)dp(0, NULL, DRV_OPEN, 0, 0);
    CHECK(id != 0, "msrle32 DRV_OPEN");

    /* 1. BI_RLE8 with biBitCount==4 MUST fail query and decompress (previously heap OOB in rle8_decode) */
    BITMAPINFOHEADER bi_in, bi_out;
    memset(&bi_in, 0, sizeof bi_in);
    bi_in.biSize = sizeof(BITMAPINFOHEADER);
    bi_in.biWidth = 10;
    bi_in.biHeight = 1;
    bi_in.biPlanes = 1;
    bi_in.biBitCount = 4;
    bi_in.biCompression = BI_RLE8;
    bi_in.biSizeImage = 4;

    bi_out = bi_in;
    bi_out.biCompression = BI_RGB;

    CHECK(dp(id, NULL, ICM_DECOMPRESS_QUERY, (LPARAM)&bi_in, 0) == ICERR_BADFORMAT,
          "msrle32 rejects BI_RLE8+4bpp query(null)");
    CHECK(dp(id, NULL, ICM_DECOMPRESS_QUERY, (LPARAM)&bi_in, (LPARAM)&bi_out) == ICERR_BADFORMAT,
          "msrle32 rejects BI_RLE8+4bpp query(out)");
    CHECK(dp(id, NULL, ICM_DECOMPRESS_GET_FORMAT, (LPARAM)&bi_in, 0) == ICERR_BADFORMAT,
          "msrle32 rejects BI_RLE8+4bpp get_format");

    {
        uint8_t rle_src[4] = { 10, 0xAA, 0, 1 };
        uint8_t dst4[8];
        memset(dst4, 0, sizeof dst4);
        T_ICDECOMPRESS icd;
        memset(&icd, 0, sizeof icd);
        icd.lpbiInput = &bi_in;
        icd.lpInput = rle_src;
        icd.lpbiOutput = &bi_out;
        icd.lpOutput = dst4;
        CHECK(dp(id, NULL, ICM_DECOMPRESS, (LPARAM)&icd, sizeof icd) == ICERR_BADFORMAT,
              "msrle32 rejects BI_RLE8+4bpp decompress");
    }

    /* 2. BI_RLE4 with biBitCount==8 MUST also fail */
    bi_in.biBitCount = 8;
    bi_in.biCompression = BI_RLE4;
    bi_out.biBitCount = 8;
    CHECK(dp(id, NULL, ICM_DECOMPRESS_QUERY, (LPARAM)&bi_in, (LPARAM)&bi_out) == ICERR_BADFORMAT,
          "msrle32 rejects BI_RLE4+8bpp query");

    /* 3. 4-bit BI_RLE4 with biClrUsed=256 MUST cap palette to 16 entries (104 bytes, not 1064) */
    {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[16]; uint32_t canary; } in4, out4;
        memset(&in4, 0, sizeof in4);
        memset(&out4, 0, sizeof out4);
        in4.h.biSize = sizeof(BITMAPINFOHEADER);
        in4.h.biWidth = 8;
        in4.h.biHeight = 4;
        in4.h.biPlanes = 1;
        in4.h.biBitCount = 4;
        in4.h.biCompression = BI_RLE4;
        in4.h.biClrUsed = 256;
        in4.pal[0].rgbRed = 0x11;
        in4.pal[15].rgbBlue = 0xEE;
        in4.canary = 0xCAFEBABEu;
        out4.canary = 0xDEADBEEFu;

        LRESULT sz = dp(id, NULL, ICM_DECOMPRESS_GET_FORMAT, (LPARAM)&in4.h, 0);
        CHECK(sz == (LRESULT)(sizeof(BITMAPINFOHEADER) + 16 * sizeof(RGBQUAD)),
              "msrle32 4bpp biClrUsed=256 get_format size == 104");
        LRESULT r = dp(id, NULL, ICM_DECOMPRESS_GET_FORMAT, (LPARAM)&in4.h, (LPARAM)&out4.h);
        CHECK(r == ICERR_OK, "msrle32 4bpp biClrUsed=256 get_format OK");
        CHECK(out4.h.biClrUsed == 16, "msrle32 4bpp out.biClrUsed clamped to 16");
        CHECK(out4.pal[0].rgbRed == 0x11 && out4.pal[15].rgbBlue == 0xEE, "msrle32 4bpp palette copied");
        CHECK(out4.canary == 0xDEADBEEFu, "msrle32 4bpp canary intact (no OOB)");

        /* In-place query (lp1 == lp2) must succeed safely via memmove */
        CHECK(dp(id, NULL, ICM_DECOMPRESS_GET_FORMAT, (LPARAM)&out4.h, (LPARAM)&out4.h) == ICERR_OK,
              "msrle32 in-place get_format OK");
        CHECK(out4.pal[0].rgbRed == 0x11 && out4.pal[15].rgbBlue == 0xEE && out4.canary == 0xDEADBEEFu,
              "msrle32 in-place palette and canary intact");
    }

    /* 4. Non-standard biSize=41 must not copy past standard BITMAPINFO */
    {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } in8, out8;
        memset(&in8, 0, sizeof in8);
        memset(&out8, 0, sizeof out8);
        in8.h.biSize = 41;
        in8.h.biWidth = 8;
        in8.h.biHeight = 4;
        in8.h.biPlanes = 1;
        in8.h.biBitCount = 8;
        in8.h.biCompression = BI_RLE8;
        CHECK(dp(id, NULL, ICM_DECOMPRESS_GET_FORMAT, (LPARAM)&in8.h, (LPARAM)&out8.h) == ICERR_OK,
              "msrle32 biSize=41 get_format does not crash");
        CHECK(out8.h.biSize == sizeof(BITMAPINFOHEADER), "msrle32 biSize=41 output biSize normalized");
    }

    /* 5. Valid 8bpp BI_RLE8 & 4bpp BI_RLE4 decompress still work accurately */
    {
        BITMAPINFOHEADER r8_in, r8_out;
        memset(&r8_in, 0, sizeof r8_in);
        r8_in.biSize = sizeof(BITMAPINFOHEADER);
        r8_in.biWidth = 4; r8_in.biHeight = 2; r8_in.biPlanes = 1;
        r8_in.biBitCount = 8; r8_in.biCompression = BI_RLE8;
        uint8_t src8[] = { 4, 0x5A, 0, 0, 4, 0xC3, 0, 1 };
        r8_in.biSizeImage = sizeof src8;
        r8_out = r8_in; r8_out.biCompression = BI_RGB;
        uint8_t dst8[8];
        memset(dst8, 0, sizeof dst8);
        T_ICDECOMPRESS icd;
        memset(&icd, 0, sizeof icd);
        icd.lpbiInput = &r8_in; icd.lpInput = src8;
        icd.lpbiOutput = &r8_out; icd.lpOutput = dst8;
        CHECK(dp(id, NULL, ICM_DECOMPRESS, (LPARAM)&icd, sizeof icd) == ICERR_OK, "msrle32 valid RLE8 decompress");
        CHECK(dst8[0] == 0x5A && dst8[3] == 0x5A && dst8[4] == 0xC3 && dst8[7] == 0xC3, "msrle32 RLE8 pixels");

        BITMAPINFOHEADER r4_in, r4_out;
        memset(&r4_in, 0, sizeof r4_in);
        r4_in.biSize = sizeof(BITMAPINFOHEADER);
        r4_in.biWidth = 4; r4_in.biHeight = 1; r4_in.biPlanes = 1;
        r4_in.biBitCount = 4; r4_in.biCompression = BI_RLE4;
        uint8_t src4[] = { 4, 0xA5, 0, 1 };
        r4_in.biSizeImage = sizeof src4;
        r4_out = r4_in; r4_out.biCompression = BI_RGB;
        uint8_t dst4[4];
        memset(dst4, 0, sizeof dst4);
        icd.lpbiInput = &r4_in; icd.lpInput = src4;
        icd.lpbiOutput = &r4_out; icd.lpOutput = dst4;
        CHECK(dp(id, NULL, ICM_DECOMPRESS, (LPARAM)&icd, sizeof icd) == ICERR_OK, "msrle32 valid RLE4 decompress");
        CHECK(dst4[0] == 0xA5 && dst4[1] == 0xA5, "msrle32 RLE4 pixels");
    }

    dp(id, NULL, DRV_CLOSE, 0, 0);
    FreeLibrary(hmod);
}

static void test_msvfw32_mrle_siblings(void)
{
    HMODULE hmod = LoadLibraryA("msvfw32.dll");
    CHECK(hmod != NULL, "LoadLibrary msvfw32.dll");
    if (!hmod) return;
    pICOpen_t pICOpen = (pICOpen_t)(void *)GetProcAddress(hmod, "ICOpen");
    pICClose_t pICClose = (pICClose_t)(void *)GetProcAddress(hmod, "ICClose");
    pICSendMessage_t pICSendMessage = (pICSendMessage_t)(void *)GetProcAddress(hmod, "ICSendMessage");
    CHECK(pICOpen && pICClose && pICSendMessage, "msvfw32 exports");
    if (!pICOpen || !pICClose || !pICSendMessage) { FreeLibrary(hmod); return; }

    DWORD fcc_vidc = 0x63646976u; /* 'vidc' */
    DWORD fcc_mrle = 0x454C524Du; /* 'MRLE' */
    HANDLE hic = pICOpen(fcc_vidc, fcc_mrle, 2 /* ICMODE_DECOMPRESS */);
    CHECK(hic != NULL, "ICOpen MRLE");
    if (!hic) { FreeLibrary(hmod); return; }

    /* 1. 4bpp BI_RGB with biClrUsed=256 -> header size must be capped at 40 + 16*4 = 104 */
    {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[16]; uint32_t canary; } in4, out4;
        memset(&in4, 0, sizeof in4);
        memset(&out4, 0, sizeof out4);
        in4.h.biSize = sizeof(BITMAPINFOHEADER);
        in4.h.biWidth = 8; in4.h.biHeight = 4; in4.h.biPlanes = 1;
        in4.h.biBitCount = 4; in4.h.biCompression = BI_RGB; in4.h.biClrUsed = 256;
        in4.pal[0].rgbGreen = 0x33;
        in4.pal[15].rgbRed = 0x77;
        out4.canary = 0x55AA1234u;

        LRESULT sz = pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&in4.h, 0);
        CHECK(sz == (LRESULT)(sizeof(BITMAPINFOHEADER) + 16 * sizeof(RGBQUAD)),
              "msvfw32 4bpp biClrUsed=256 header size == 104");
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&in4.h, (DWORD_PTR)&out4.h) == ICERR_OK,
              "msvfw32 4bpp get_format OK");
        CHECK(out4.canary == 0x55AA1234u, "msvfw32 4bpp canary intact (no OOB)");
        /* In-place get_format */
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&out4.h, (DWORD_PTR)&out4.h) == ICERR_OK,
              "msvfw32 4bpp in-place get_format OK");
        CHECK(out4.pal[0].rgbGreen == 0x33 && out4.pal[15].rgbRed == 0x77 && out4.canary == 0x55AA1234u,
              "msvfw32 4bpp in-place palette and canary intact");
    }

    /* 2. 1bpp BI_RGB with biClrUsed=256 -> header size must be capped at 40 + 2*4 = 48 */
    {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[2]; uint32_t canary; } in1, out1;
        memset(&in1, 0, sizeof in1);
        memset(&out1, 0, sizeof out1);
        in1.h.biSize = sizeof(BITMAPINFOHEADER);
        in1.h.biWidth = 8; in1.h.biHeight = 4; in1.h.biPlanes = 1;
        in1.h.biBitCount = 1; in1.h.biCompression = BI_RGB; in1.h.biClrUsed = 256;
        out1.canary = 0x99887766u;

        LRESULT sz = pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&in1.h, 0);
        CHECK(sz == (LRESULT)(sizeof(BITMAPINFOHEADER) + 2 * sizeof(RGBQUAD)),
              "msvfw32 1bpp biClrUsed=256 header size == 48");
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&in1.h, (DWORD_PTR)&out1.h) == ICERR_OK,
              "msvfw32 1bpp get_format OK");
        CHECK(out1.canary == 0x99887766u, "msvfw32 1bpp canary intact");
    }

    /* 3. Mismatched RLE bitCount & top-down RLE rejected by ICM_DECOMPRESS_GET_FORMAT */
    {
        BITMAPINFOHEADER bad;
        memset(&bad, 0, sizeof bad);
        bad.biSize = sizeof(BITMAPINFOHEADER);
        bad.biWidth = 8; bad.biHeight = 4; bad.biPlanes = 1;
        bad.biBitCount = 4; bad.biCompression = BI_RLE8;
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&bad, 0) == ICERR_BADFORMAT,
              "msvfw32 rejects BI_RLE8+4bpp get_format");

        bad.biBitCount = 8; bad.biCompression = BI_RLE4;
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&bad, 0) == ICERR_BADFORMAT,
              "msvfw32 rejects BI_RLE4+8bpp get_format");

        bad.biBitCount = 8; bad.biCompression = BI_RLE8; bad.biHeight = -4;
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&bad, 0) == ICERR_BADFORMAT,
              "msvfw32 rejects top-down BI_RLE8 get_format");

        bad.biHeight = 4;
        CHECK(pICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT, (DWORD_PTR)&bad, 0) == (LRESULT)(sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD)),
              "msvfw32 accepts valid bottom-up BI_RLE8+8bpp get_format");
    }

    pICClose(hic);
    FreeLibrary(hmod);
}

int main(void)
{
    test_msrle32_driver_proc();
    test_msvfw32_mrle_siblings();
    if (g_fail) {
        printf("WAVE_1141 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1141 OK\n");
    return 0;
}
