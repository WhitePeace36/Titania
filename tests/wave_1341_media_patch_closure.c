/*
 * Wave 1341 regression test: Win11 10.0.26100 Media & Patch Conformance Closure
 * Covers:
 *   1. mspatcha: PA19 CRC32 inversion, old_sz = patched + delta, ignore/retain ranges,
 *      LZXD 16-bit chunk framing & E8 header, TestApplyPatch header-only & filetime,
 *      ApplyPatchToFileByHandles non-zero offset rewind, APPLY_OPTION_FAIL_IF_EXACT,
 *      ERROR_PATH_NOT_FOUND on missing output directory.
 *   2. msvfw32: Exact FourCC case matching ('cvid' vs 'CVID', 'MSVC' vs 'msvc'),
 *      MSVC 8/16-bit ICM_DECOMPRESS_GET_FORMAT (& ~3 alignment), ICInfo zeroing &
 *      ICInstall(ICINSTALL_FUNCTION) callback, ICGetDisplayFormat dx/dy<=0 fallback &
 *      lower-bound bpp negotiation.
 *   3. mp3dmod: IMediaObject GetInputStreamInfo/GetOutputStreamInfo/GetInputSizeInfo/
 *      GetOutputSizeInfo, GetInputType/GetOutputType, SetInputType/SetOutputType
 *      (wFormatTag==0, GUID_NULL, 8/16/32-bit PCM, sr/2 & sr/4, bad blockAlign),
 *      ProcessInput refcount, ProcessOutput NULL buffer (O_INCOMPLETE) & Flush.
 *   4. dmusic: CreatePort before SetDirectSound (DMUS_E_DSOUND_NOT_SET), EnumMasterClock (2),
 *      IDirectMusicPort QI(IDirectMusicThru)==E_NOINTERFACE, Read/Compact/GetCaps/GetFormat,
 *      SetDirectSound + Activate refcount parity, IKsControl Volume Id=0/1 on Port vs Synth,
 *      Buffer::PackStructured invalid event & 3-byte packing, Collection ParseDescriptor
 *      (non-DLS & empty DLS), 235 default GM patches, GetInstrument caching, Download/Unload.
 *   5. mfreadwrite + mfbuffer + mftransform: MFCreate2DMediaBuffer IMFGetService (E_NOTIMPL),
 *      SourceReader attrs refcount, MF_SOURCE_READER_CURRENT_TYPE_INDEX, non-native PCM
 *      rejection, ANY_STREAM timestamp ordering, async ReadSample E_INVALIDARG / async error /
 *      Flush(invalid) sticky MF_E_NOTACCEPTING, vp/adv VideoProcessorMFT matrix + PAR rescaling,
 *      SinkWriter GetTransformForStream / GetServiceForStream (AudioRenderer + MP4 H264).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <objbase.h>
#include <mmreg.h>
#include <vfw.h>
#include <dsound.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

static int g_fail = 0;
static const GUID kGuidNull = { 0 };
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. mspatcha */

typedef BOOL (WINAPI *pApplyPatchToFileW)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG);
typedef BOOL (WINAPI *pTestApplyPatchToFileW)(LPCWSTR, LPCWSTR, ULONG);
typedef BOOL (WINAPI *pApplyPatchToFileByHandles)(HANDLE, HANDLE, HANDLE, ULONG);
typedef BOOL (WINAPI *pGetFilePatchSignatureW)(LPCWSTR, ULONG, PVOID, ULONG, PVOID, ULONG, PVOID, ULONG, LPWSTR);

static uint32_t crc32_win(const uint8_t *buf, size_t len)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int b = 0; b < 8; b++)
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
    }
    return c ^ 0xFFFFFFFFu;
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

static void write_bin(const WCHAR *path, const uint8_t *data, size_t len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)len, &w, NULL);
        CloseHandle(h);
    }
}

static void test_mspatcha(void)
{
    HMODULE hm = LoadLibraryA("mspatcha.dll");
    CHECK(hm != NULL);
    if (!hm) return;
    pApplyPatchToFileW pApply = (pApplyPatchToFileW)GetProcAddress(hm, "ApplyPatchToFileW");
    pTestApplyPatchToFileW pTest = (pTestApplyPatchToFileW)GetProcAddress(hm, "TestApplyPatchToFileW");
    pApplyPatchToFileByHandles pApplyH = (pApplyPatchToFileByHandles)GetProcAddress(hm, "ApplyPatchToFileByHandles");
    CHECK(pApply && pTest && pApplyH);
    if (!pApply || !pTest || !pApplyH) return;

    WCHAR tmp[MAX_PATH], f_old[MAX_PATH], f_patch[MAX_PATH], f_out[MAX_PATH], f_bad[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(f_old, L"%sw1341_old.bin", tmp);
    wsprintfW(f_patch, L"%sw1341_p.pat", tmp);
    wsprintfW(f_out, L"%sw1341_out.bin", tmp);
    wsprintfW(f_bad, L"%sw1341_no_such_dir\\out.bin", tmp);

    /* Construct a valid minimal PA19 uncompressed-block LZXD patch:
     * old = "ABCDEFGH" (8 bytes), new = "12345678" (8 bytes).
     * PA19 layout: "PA19", options(4)=PATCH_OPT_NO_REBASE_(0x40000),
     * patched_size(uvli)=8|0x80, patched_crc(4), input_count(1)=1,
     * delta(svli)=0|0x80, old_crc(4), n_ig(1)=0, n_ret(1)=0, unknown_count(uvli)=0|0x80,
     * stream_sz(uvli)=26|0x80, lzxd_stream(26 bytes), crc_fixup(4) = ~crc32_win(all).
     */
    const uint8_t old_data[8] = { 'A','B','C','D','E','F','G','H' };
    const uint8_t new_data[8] = { '1','2','3','4','5','6','7','8' };
    uint8_t patch[128];
    size_t n = 0;
    memcpy(patch + n, "PA19", 4); n += 4;
    put_le32(patch + n, 0x00040000u); n += 4;    /* PATCH_OPT_NO_REBASE_ */
    patch[n++] = 0x80u | 8u;                     /* uvli patched_size = 8 */
    put_le32(patch + n, crc32_win(new_data, 8)); n += 4;
    patch[n++] = 1;                              /* input_count = 1 */
    patch[n++] = 0x80u | 0u;                     /* svli delta = 0 -> old_sz = 8 */
    put_le32(patch + n, crc32_win(old_data, 8)); n += 4;
    patch[n++] = 0;                              /* n_ig = 0 */
    patch[n++] = 0;                              /* n_ret = 0 */
    patch[n++] = 0x80u | 0u;                     /* uvli unknown_count = 0 */
    patch[n++] = 0x80u | 26u;                    /* uvli stream_sz = 26 */
    /* LZXD chunk: 2-byte chunk_len(24) + 2x16-bit words (E8=0, btype=3, rem=8: 0x3000, 0x0080)
     * + R0(4)=1 + R1(4)=1 + R2(4)=1 + 8 bytes payload = 26 bytes total */
    put_le16(patch + n, 24); n += 2;
    put_le16(patch + n, 0x3000u); n += 2;        /* E8=0 (1b), btype=3 (3b), rem[23:12]=0 (12b) */
    put_le16(patch + n, 0x0080u); n += 2;        /* rem[11:0]=8 (12b), pad=0 (4b) */
    put_le32(patch + n, 1); n += 4;
    put_le32(patch + n, 1); n += 4;
    put_le32(patch + n, 1); n += 4;
    memcpy(patch + n, new_data, 8); n += 8;
    uint32_t file_crc = ~crc32_win(patch, n);
    put_le32(patch + n, file_crc); n += 4;

    write_bin(f_old, old_data, 8);
    write_bin(f_patch, patch, n);

    /* TestApplyPatchToFileW succeeds */
    CHECK(pTest(f_patch, f_old, 0) == TRUE);

    /* ApplyPatchToFileW succeeds and produces exact bytes */
    DeleteFileW(f_out);
    CHECK(pApply(f_patch, f_old, f_out, 0) == TRUE);
    HANDLE ho = CreateFileW(f_out, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE);
    if (ho != INVALID_HANDLE_VALUE) {
        uint8_t got[16] = { 0 }; DWORD rd = 0;
        CHECK(ReadFile(ho, got, sizeof(got), &rd, NULL) && rd == 8 && memcmp(got, new_data, 8) == 0);
        CloseHandle(ho);
    }

    /* another program keeps the output file to itself: it is not replaced */
    ho = CreateFileW(f_out, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0);
    CHECK(pApply(f_patch, f_old, f_out, 0) == FALSE);
    CHECK(GetLastError() == ERROR_SHARING_VIOLATION);
    CloseHandle(ho);
    CHECK(pApply(f_patch, f_old, f_out, 0) == TRUE);
    /* what the file to write may be (win26100 sweep176 q1440.patch.ApplyPatchToFileW.*); on purpose not as recorded: where Windows
     * leaves an empty file behind (held_read_share_read_write with a wrong old file, same_file_as_the_old_one), it stays as it was */
    enum { NO_FILE, FILE_, READ_ONLY, READ_ONLY_HIDDEN, HELD_ALL, HELD_READ, HELD_READ_WRITE, HELD_0, FOLDER, NO_FOLDER, SAME, SAME_READ_ONLY };
    static const DWORD err[2][12] = { { 0, 0, 5, 5, 0, 32, 0, 32, 5, 3, 32, 5 }, { 0xC00E4104, 0xC00E4104, 5, 5, 0xC00E4104, 32, 32, 32, 5, 3, 32, 5 } }, share[] = { 7, 1, 3, 0 };
    WCHAR dir[MAX_PATH];
    wcscpy(dir, tmp);
    dir[wcslen(dir) - 1] = 0;   /* without the backslash */
    for (int w = 0; w < 2; w++) for (int i = 0; i < 12; i++) {
        const uint8_t *old = w ? (const uint8_t *)"ABCDEFGX" : old_data;
        const WCHAR *to = i == FOLDER ? dir : i == NO_FOLDER ? f_bad : i >= SAME ? f_old : f_out;
        HANDLE h = NULL;
        DeleteFileW(f_out);
        write_bin(f_old, old, 8);
        if (i >= FILE_ && i <= HELD_0) write_bin(f_out, (const uint8_t *)"before", 6);
        DWORD at = i == READ_ONLY || i == SAME_READ_ONLY ? FILE_ATTRIBUTE_READONLY : i == READ_ONLY_HIDDEN ? FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN : FILE_ATTRIBUTE_ARCHIVE;
        if (at != FILE_ATTRIBUTE_ARCHIVE) CHECK(SetFileAttributesW(to, at));
        if (i >= HELD_ALL && i <= HELD_0) CHECK((h = CreateFileW(f_out, GENERIC_READ, share[i - HELD_ALL], NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE);
        SetLastError(0);
        BOOL ok = pApply(f_patch, f_old, to, 0);
        DWORD e = GetLastError(), left = GetFileAttributesW(f_out);
        if (h) { CloseHandle(h); left = GetFileAttributesW(f_out); }
        BOOL rows = ok == !err[w][i] && e == err[w][i];
        uint8_t got[16] = { 0 }; DWORD rd = 0;
        if (i <= HELD_0) {
            BOOL gone = err[w][i] == 0xC00E4104;
            rows = rows && left == (gone ? INVALID_FILE_ATTRIBUTES : at);
            if (!gone) {
                ho = CreateFileW(f_out, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
                rows = rows && ReadFile(ho, got, sizeof got, &rd, NULL) && (ok ? rd == 8 && !memcmp(got, new_data, 8) : rd == 6 && !memcmp(got, "before", 6));
                CloseHandle(ho);
            }
        }
        ho = CreateFileW(f_old, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        rows = rows && ReadFile(ho, got, sizeof got, &rd, NULL) && rd == 8 && !memcmp(got, old, 8);
        CloseHandle(ho);
        if (!rows) printf("patch %d, new file %d: %d, error %lu, attributes %lx\n", w, i, ok, (unsigned long)e, (unsigned long)left);
        CHECK(rows);
        SetFileAttributesW(f_out, FILE_ATTRIBUTE_NORMAL); SetFileAttributesW(f_old, FILE_ATTRIBUTE_NORMAL);
    }
    write_bin(f_old, old_data, 8);
    CHECK(pApply(f_patch, f_old, f_out, 0) == TRUE);
    /* a patch that is none (win26100 sweep191 q1440.patch.ApplyPatchToFileW.*); as above the old file is not emptied (n 4) */
    static const char *const bad[] = { "garbage", "empty", "only_the_mark", "half", "last_byte_changed", "middle_byte_changed", "byte_12_changed", "missing", "a_folder", "NULL", "held_share_0" };
    for (int i = 0; i < 11; i++) for (int k = 0; k < 5; k++) {   /* the new file: missing, there, read-only, held, the old one */
        WCHAR f_p2[MAX_PATH]; uint8_t x[128]; size_t len = n; HANDLE hp = NULL, hn = NULL;
        const WCHAR *to = k == 4 ? f_old : f_out;
        wsprintfW(f_p2, L"%sw1341_p2.pat", tmp);
        memcpy(x, patch, sizeof x);
        if (i == 0) for (len = 0; len < 64; len++) x[len] = (uint8_t)(len * 37 + 11);
        if (i == 1) len = 0;
        if (i == 2) len = 4;
        if (i == 3) len = n / 2;
        if (i == 4) x[n - 1] ^= 1;
        if (i == 5) x[n / 2] ^= 0x10;
        if (i == 6) x[12] ^= 1;
        if (i == 8) CHECK(CreateDirectoryW(f_p2, NULL)); else if (i != 7) write_bin(f_p2, x, len);
        if (i == 10) hp = CreateFileW(f_p2, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        DeleteFileW(f_old); DeleteFileW(f_out);
        write_bin(f_old, old_data, 8);
        if (k && k < 4) write_bin(f_out, (const uint8_t *)"before", 6);
        if (k == 2) SetFileAttributesW(f_out, FILE_ATTRIBUTE_READONLY);
        if (k == 3) hn = CreateFileW(f_out, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(0);
        BOOL ok = pApply(i == 9 ? NULL : f_p2, f_old, to, 0);
        DWORD e = GetLastError(), rd = 0;
        DWORD want = i == 7 ? 2 : i == 8 ? 5 : i == 9 ? 3 : i == 10 ? 32 : k == 2 ? 5 : k > 2 ? 32 : i == 1 ? 487 : 0xC00E4102;
        if (hp) CloseHandle(hp);
        if (hn) CloseHandle(hn);
        BOOL stays = k > 1 || (k && i > 6);
        uint8_t got[16] = { 0 };
        ho = CreateFileW(to, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (ho != INVALID_HANDLE_VALUE) { ReadFile(ho, got, sizeof got, &rd, NULL); CloseHandle(ho); }
        BOOL rows = !ok && e == want && (stays ? k == 4 ? rd == 8 && !memcmp(got, old_data, 8) : rd == 6 && !memcmp(got, "before", 6) : ho == INVALID_HANDLE_VALUE) &&
                    GetFileAttributesW(to) == (!stays ? INVALID_FILE_ATTRIBUTES : k == 2 ? FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_ARCHIVE);
        if (!rows) printf("patch %s, new file %d: %d, error %lu, not %lu; %lu bytes in it, attributes %lx\n", bad[i], k, ok, (unsigned long)e, (unsigned long)want, (unsigned long)rd, (unsigned long)GetFileAttributesW(to));
        CHECK(rows);
        SetFileAttributesW(f_out, FILE_ATTRIBUTE_NORMAL);
        if (i == 8) RemoveDirectoryW(f_p2); else DeleteFileW(f_p2);
    }
    write_bin(f_old, old_data, 8);
    CHECK(pApply(f_patch, f_old, f_out, 0) == TRUE);

    /* Missing output directory -> ERROR_PATH_NOT_FOUND */
    SetLastError(0);
    CHECK(pApply(f_patch, f_old, f_bad, 0) == FALSE);
    CHECK(GetLastError() == ERROR_PATH_NOT_FOUND);

    /* ApplyPatchToFileByHandles rewinds non-zero file pointers */
    DeleteFileW(f_out);
    HANDLE hp = CreateFileW(f_patch, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hs = CreateFileW(f_old, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hd = CreateFileW(f_out, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE && hs != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE);
    if (hp != INVALID_HANDLE_VALUE && hs != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE) {
        SetFilePointer(hp, 4, NULL, FILE_BEGIN);
        SetFilePointer(hs, 4, NULL, FILE_BEGIN);
        CHECK(pApplyH(hp, hs, hd, 0) == TRUE);
        SetFilePointer(hd, 0, NULL, FILE_BEGIN);
        uint8_t got[16] = { 0 }; DWORD rd = 0;
        CHECK(ReadFile(hd, got, sizeof(got), &rd, NULL) && rd == 8 && memcmp(got, new_data, 8) == 0);
    }
    if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

    /* Exact match (already-patched file) with APPLY_OPTION_FAIL_IF_EXACT (1) fails with ERROR_PATCH_NOT_NECESSARY */
    SetLastError(0);
    CHECK(pTest(f_patch, f_out, 1u /* APPLY_OPTION_FAIL_IF_EXACT */) == FALSE);
    CHECK(GetLastError() == 0xC00E4105u /* ERROR_PATCH_NOT_NECESSARY */);
    CHECK(pTest(f_patch, f_out, 0) == TRUE);

    DeleteFileW(f_old); DeleteFileW(f_patch); DeleteFileW(f_out);
}

/* ================================================================== 2. msvfw32 */

static int g_ic_info_calls = 0;
static LRESULT CALLBACK dummy_ic_proc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM l1, LPARAM l2)
{
    if (msg == ICM_GETINFO) {
        g_ic_info_calls++;
        ICINFO *ii = (ICINFO *)l1;
        if (ii && (size_t)l2 >= sizeof(ICINFO)) {
            ii->dwFlags = 0x1234;
            wcscpy(ii->szName, L"W1341Test");
        }
        return sizeof(ICINFO);
    }
    if (msg == DRV_OPEN) return 1;
    if (msg == DRV_CLOSE) return 1;
    return 0;
}

static void test_msvfw32(void)
{
    /* Exact FourCC case matching in ICM_DECOMPRESS_QUERY */
    HIC hic_cvid = ICOpen(ICTYPE_VIDEO, mmioFOURCC('c','v','i','d'), ICMODE_DECOMPRESS);
    CHECK(hic_cvid != NULL);
    if (hic_cvid) {
        BITMAPINFOHEADER q_ok = { sizeof(q_ok), 32, 24, 1, 24, mmioFOURCC('c','v','i','d'), 0, 0, 0, 0, 0 };
        BITMAPINFOHEADER q_bad = q_ok;
        q_bad.biCompression = mmioFOURCC('C','V','I','D');
        CHECK(ICDecompressQuery(hic_cvid, &q_ok, NULL) == ICERR_OK);
        CHECK(ICDecompressQuery(hic_cvid, &q_bad, NULL) != ICERR_OK);
        ICClose(hic_cvid);
    }

    HIC hic_msvc_hi = ICOpen(ICTYPE_VIDEO, mmioFOURCC('M','S','V','C'), ICMODE_DECOMPRESS);
    CHECK(hic_msvc_hi != NULL);
    if (hic_msvc_hi) {
        BITMAPINFOHEADER q_bad = { sizeof(q_bad), 16, 16, 1, 16, mmioFOURCC('m','s','v','c'), 0, 0, 0, 0, 0 };
        CHECK(ICDecompressQuery(hic_msvc_hi, &q_bad, NULL) != ICERR_OK);
        /* MSVC ICM_DECOMPRESS_GET_FORMAT rounds w/h down to multiple of 4 and preserves 8/16-bit */
        BITMAPINFOHEADER in_bih = { sizeof(in_bih), 19, 15, 1, 16, mmioFOURCC('M','S','V','C'), 0, 0, 0, 0, 0 };
        BITMAPINFOHEADER out_bih = { 0 };
        CHECK(ICDecompressGetFormat(hic_msvc_hi, &in_bih, &out_bih) == ICERR_OK);
        CHECK(out_bih.biWidth == 16 && out_bih.biHeight == 12 && out_bih.biBitCount == 16 && out_bih.biCompression == BI_RGB);
        /* 24-bit MSVC rejected */
        in_bih.biBitCount = 24;
        CHECK(ICDecompressGetFormat(hic_msvc_hi, &in_bih, &out_bih) != ICERR_OK);
        /* ICGetDisplayFormat falls back BOTH dx and dy when either <= 0 */
        in_bih.biBitCount = 16; in_bih.biWidth = 32; in_bih.biHeight = 24;
        memset(&out_bih, 0, sizeof(out_bih));
        HIC disp = ICGetDisplayFormat(hic_msvc_hi, &in_bih, &out_bih, 0, 0, 48);
        CHECK(disp == hic_msvc_hi);
        CHECK(out_bih.biWidth == 32 && out_bih.biHeight == 24 && out_bih.biBitCount >= 16);

        /* 8-bit MSVC ICDecompress writes strictly 1 bpp (16 bytes for 4x4) without overflowing trailing canary */
        struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } in8 = { 0 }, out8 = { 0 };
        in8.h.biSize = sizeof(BITMAPINFOHEADER);
        in8.h.biWidth = 4; in8.h.biHeight = 4; in8.h.biPlanes = 1; in8.h.biBitCount = 8;
        in8.h.biCompression = mmioFOURCC('M','S','V','C');
        in8.h.biSizeImage = 6;
        out8.h.biSize = sizeof(BITMAPINFOHEADER);
        out8.h.biWidth = 4; out8.h.biHeight = 4; out8.h.biPlanes = 1; out8.h.biBitCount = 8;
        out8.h.biCompression = BI_RGB;
        out8.h.biSizeImage = 16;
        uint8_t msvc_8bit_frame[6] = { 0xAA, 0x55, 0x01, 0x02, 0x00, 0x00 };
        uint8_t out_pix[64];
        memset(out_pix, 0xCC, sizeof(out_pix));
        CHECK(ICDecompress(hic_msvc_hi, 0, &in8.h, msvc_8bit_frame, &out8.h, out_pix) == ICERR_OK);
        CHECK(out_pix[0] == 0x01 || out_pix[0] == 0x02);
        int canary_ok = 1;
        for (int i = 16; i < 64; i++) if (out_pix[i] != 0xCC) canary_ok = 0;
        CHECK(canary_ok);
        ICClose(hic_msvc_hi);
    }

    /* ICInfo zeroing + ICInstall(ICINSTALL_FUNCTION) callback + bad function pointer rejection */
    DWORD fcc = mmioFOURCC('w','1','3','4');
    CHECK(ICInstall(ICTYPE_VIDEO, fcc, (LPARAM)dummy_ic_proc, NULL, ICINSTALL_FUNCTION) == TRUE);
    ICINFO ii;
    memset(&ii, 0xAA, sizeof(ii));
    g_ic_info_calls = 0;
    CHECK(ICInfo(ICTYPE_VIDEO, fcc, &ii) == TRUE);
    CHECK(g_ic_info_calls == 1);
    CHECK(ii.dwSize == sizeof(ICINFO) && ii.dwFlags == 0x1234 && wcscmp(ii.szName, L"W1341Test") == 0);
    CHECK(ICRemove(ICTYPE_VIDEO, fcc, 0) == TRUE);
    memset(&ii, 0xAA, sizeof(ii));
    CHECK(ICInfo(ICTYPE_VIDEO, fcc, &ii) == FALSE);
    CHECK(ii.fccType == ICTYPE_VIDEO && ii.fccHandler == fcc);

    DWORD fcc_bad = mmioFOURCC('w','1','b','d');
    CHECK(ICInstall(ICTYPE_VIDEO, fcc_bad, (LPARAM)0x1234, NULL, ICINSTALL_FUNCTION) == TRUE);
    memset(&ii, 0xAA, sizeof(ii));
    CHECK(ICInfo(ICTYPE_VIDEO, fcc_bad, &ii) == FALSE);
    CHECK(ICRemove(ICTYPE_VIDEO, fcc_bad, 0) == TRUE);
}

/* ================================================================== 3. mp3dmod */

DEFINE_GUID(CLSID_CMP3Dec_t, 0xbbeea841, 0x0a63, 0x4f52, 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a);
DEFINE_GUID(IID_IMediaObject_t, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(MEDIATYPE_Audio_t, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_MP3_t, 0x00000055, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_PCM_t, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_WaveFormatEx_t, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_t;

typedef struct IMediaBuffer_t IMediaBuffer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaBuffer_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMediaBuffer_t *);
    ULONG (WINAPI *Release)(IMediaBuffer_t *);
    HRESULT (WINAPI *SetLength)(IMediaBuffer_t *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(IMediaBuffer_t *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(IMediaBuffer_t *, BYTE **, DWORD *);
} IMediaBufferVtbl_t;
struct IMediaBuffer_t { const IMediaBufferVtbl_t *lpVtbl; LONG ref; BYTE *data; DWORD len, max; };

static HRESULT WINAPI mb_qi(IMediaBuffer_t *self, REFIID iid, void **out) { *out = self; self->lpVtbl->AddRef(self); return S_OK; }
static ULONG WINAPI mb_addref(IMediaBuffer_t *self) { return (ULONG)InterlockedIncrement(&self->ref); }
static ULONG WINAPI mb_release(IMediaBuffer_t *self) { return (ULONG)InterlockedDecrement(&self->ref); }
static HRESULT WINAPI mb_setlen(IMediaBuffer_t *self, DWORD l) { self->len = l; return S_OK; }
static HRESULT WINAPI mb_getmax(IMediaBuffer_t *self, DWORD *m) { *m = self->max; return S_OK; }
static HRESULT WINAPI mb_getbuf(IMediaBuffer_t *self, BYTE **p, DWORD *l) { if (p) *p = self->data; if (l) *l = self->len; return S_OK; }
static const IMediaBufferVtbl_t mb_vtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_getmax, mb_getbuf };

typedef struct {
    IMediaBuffer_t *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp, rtTimelength;
} DMO_ODB_t;

typedef struct IMediaObject_t IMediaObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObject_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMediaObject_t *);
    ULONG (WINAPI *Release)(IMediaObject_t *);
    HRESULT (WINAPI *GetStreamCount)(IMediaObject_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMediaObject_t *, DWORD, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetOutputType)(IMediaObject_t *, DWORD, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *SetInputType)(IMediaObject_t *, DWORD, const DMO_MT_t *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMediaObject_t *, DWORD, const DMO_MT_t *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(IMediaObject_t *, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetOutputCurrentType)(IMediaObject_t *, DWORD, DMO_MT_t *);
    HRESULT (WINAPI *GetInputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(IMediaObject_t *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(IMediaObject_t *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(IMediaObject_t *);
    HRESULT (WINAPI *Discontinuity)(IMediaObject_t *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(IMediaObject_t *);
    HRESULT (WINAPI *FreeStreamingResources)(IMediaObject_t *);
    HRESULT (WINAPI *GetInputStatus)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(IMediaObject_t *, DWORD, IMediaBuffer_t *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(IMediaObject_t *, DWORD, DWORD, DMO_ODB_t *, DWORD *);
    HRESULT (WINAPI *Lock)(IMediaObject_t *, LONG);
} IMediaObjectVtbl_t;
struct IMediaObject_t { const IMediaObjectVtbl_t *lpVtbl; };

static void test_mp3dmod(void)
{
    IMediaObject_t *dmo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CMP3Dec_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_t, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL);
    if (!dmo) return;

    DWORD fl = 0xDEADBEEF;
    CHECK(dmo->lpVtbl->GetInputStreamInfo(dmo, 0, &fl) == S_OK && fl == 0);
    fl = 0xDEADBEEF;
    CHECK(dmo->lpVtbl->GetOutputStreamInfo(dmo, 0, &fl) == S_OK && fl == 0);

    MPEGLAYER3WAVEFORMAT mp3w = { 0 };
    mp3w.wfx.wFormatTag = 0; /* test wFormatTag==0 acceptance */
    mp3w.wfx.nChannels = 2;
    mp3w.wfx.nSamplesPerSec = 44100;
    mp3w.wfx.nAvgBytesPerSec = 16000;
    mp3w.wfx.nBlockAlign = 1;
    mp3w.wfx.cbSize = MPEGLAYER3_WFX_EXTRA_BYTES;
    mp3w.wID = MPEGLAYER3_ID_MPEG;
    mp3w.nBlockSize = 417;
    mp3w.nFramesPerBlock = 1;

    DMO_MT_t in_mt = { 0 };
    in_mt.majortype = MEDIATYPE_Audio_t;
    in_mt.subtype = MEDIASUBTYPE_MP3_t;
    in_mt.formattype = FORMAT_WaveFormatEx_t;
    in_mt.cbFormat = sizeof(mp3w);
    in_mt.pbFormat = (BYTE *)&mp3w;
    CHECK(dmo->lpVtbl->SetInputType(dmo, 0, &in_mt, 0) == S_OK);

    /* Output accepts 32-bit PCM and sr/2, rejects bad nBlockAlign with E_INVALIDARG */
    WAVEFORMATEX out_wfx = { WAVE_FORMAT_PCM, 2, 22050, 22050 * 8, 8, 32, 0 };
    DMO_MT_t out_mt = { 0 };
    out_mt.formattype = FORMAT_WaveFormatEx_t; /* GUID_NULL major/subtype allowed */
    out_mt.cbFormat = sizeof(out_wfx);
    out_mt.pbFormat = (BYTE *)&out_wfx;
    CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &out_mt, 0) == S_OK);

    out_wfx.nBlockAlign = 7;
    CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &out_mt, 0) == E_INVALIDARG);
    out_wfx.nBlockAlign = 8;

    /* Huge sample rate 32-bit wraparound (sr*2 wraps to 44100, and sr*ba wraps) must be rejected */
    WAVEFORMATEX wrap_wfx = { WAVE_FORMAT_PCM, 1, 0x80000000u + 22050u, 0x80000000u + 22050u, 1, 8, 0 };
    DMO_MT_t wrap_mt = out_mt;
    wrap_mt.cbFormat = sizeof(wrap_wfx);
    wrap_mt.pbFormat = (BYTE *)&wrap_wfx;
    CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &wrap_mt, 0) == (HRESULT)0x80040205);
    WAVEFORMATEX wrap_abps = { WAVE_FORMAT_PCM, 2, 0x80000000u + 22050u, (0x80000000u + 22050u) * 4u, 4, 16, 0 };
    wrap_mt.pbFormat = (BYTE *)&wrap_abps;
    CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &wrap_mt, 0) == E_INVALIDARG);

    DWORD sz = 0xDEADBEEF, align = 0xDEADBEEF, look = 0xCAFEBABE;
    CHECK(dmo->lpVtbl->GetInputSizeInfo(dmo, 0, &sz, &look, &align) == S_OK);
    CHECK(sz == 0 && align == 1 && look == 0xCAFEBABE);
    CHECK(dmo->lpVtbl->GetOutputSizeInfo(dmo, 0, &sz, &align) == S_OK);
    CHECK(sz == 2 * 1152 * 4 && align == 1);

    /* Valid silent MPEG-1 Layer III 44.1kHz stereo 128kbps frame (417 bytes): header FF FB 90 00 */
    BYTE mp3_frame[417];
    memset(mp3_frame, 0, sizeof(mp3_frame));
    mp3_frame[0] = 0xFF; mp3_frame[1] = 0xFB; mp3_frame[2] = 0x90; mp3_frame[3] = 0x00;
    IMediaBuffer_t inbuf = { &mb_vtbl, 1, mp3_frame, sizeof(mp3_frame), sizeof(mp3_frame) };
    CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &inbuf, 2 /* TIME */, 10000, 0) == S_OK);
    CHECK(inbuf.ref == 2); /* DMO holds ref until drained or flushed */

    /* ProcessOutput with NULL pBuffer returns S_OK with O_INCOMPLETE if data pending or S_FALSE */
    DMO_ODB_t odb = { NULL, 0, 0, 0 };
    DWORD st = 0;
    hr = dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &odb, &st);
    CHECK(hr == S_OK || hr == S_FALSE);

    /* Flush releases held input buffer */
    CHECK(dmo->lpVtbl->Flush(dmo) == S_OK);
    CHECK(inbuf.ref == 1);
    dmo->lpVtbl->Release(dmo);
}

/* ================================================================== 4. dmusic */

DEFINE_GUID(CLSID_DirectMusic_t, 0x636b9f10, 0x0c7d, 0x11d1, 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21);
DEFINE_GUID(CLSID_DirectMusicCollection_t, 0x480ff4b0, 0x28b2, 0x11d1, 0xbe, 0xf7, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
DEFINE_GUID(CLSID_DirectMusicSynth_t, 0x58c2b4d0, 0x46e7, 0x11d1, 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
DEFINE_GUID(IID_IDirectMusic_t, 0x6536115a, 0x7b2d, 0x11d2, 0xba, 0x18, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
DEFINE_GUID(IID_IDirectMusicThru_t, 0xced153e7, 0x3606, 0x11d2, 0xb9, 0xf9, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);
DEFINE_GUID(IID_IKsControl_t, 0x28f54685, 0x06fd, 0x11d2, 0xb2, 0x7a, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96);
DEFINE_GUID(IID_IDirectMusicCollection_t, 0xd2ac287c, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(IID_IDirectMusicObject_t, 0xd2ac28b5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(GUID_DMUS_PROP_Volume_t, 0xfedfae25, 0xe46e, 0x11d1, 0xaa, 0xce, 0x00, 0x00, 0xf8, 0x75, 0xac, 0x12);

typedef struct { DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags; BOOL fShare; } DM_PP7_t;
typedef struct { DWORD dwSize, ctType; GUID guidClock; WCHAR wszDescription[128]; DWORD dwFlags; } DM_CI8_t;
typedef struct { DWORD dwSize, dwFlags; GUID guidBufferFormat; DWORD cbBuffer; } DM_BD_t;
typedef struct { GUID Set; ULONG Id, Flags; } KS_PROP_t;

typedef struct IDM_t IDM_t;
typedef struct IDMPort_t IDMPort_t;
typedef struct IDMBuf_t IDMBuf_t;
typedef struct IKsCtrl_t IKsCtrl_t;
typedef struct IDMCol_t IDMCol_t;
typedef struct IDMObj_t IDMObj_t;

typedef struct {
    HRESULT (WINAPI *QI)(IDM_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDM_t *);
    ULONG (WINAPI *Release)(IDM_t *);
    HRESULT (WINAPI *EnumPort)(IDM_t *, DWORD, void *);
    HRESULT (WINAPI *CreateMusicBuffer)(IDM_t *, DM_BD_t *, IDMBuf_t **, IUnknown *);
    HRESULT (WINAPI *CreatePort)(IDM_t *, REFCLSID, DM_PP7_t *, IDMPort_t **, IUnknown *);
    HRESULT (WINAPI *EnumMasterClock)(IDM_t *, DWORD, DM_CI8_t *);
    HRESULT (WINAPI *GetMasterClock)(IDM_t *, GUID *, void **);
    HRESULT (WINAPI *SetMasterClock)(IDM_t *, REFGUID);
    HRESULT (WINAPI *Activate)(IDM_t *, BOOL);
    HRESULT (WINAPI *GetDefaultPort)(IDM_t *, GUID *);
    HRESULT (WINAPI *SetDirectSound)(IDM_t *, IUnknown *, HWND);
} IDMVtbl_t;
struct IDM_t { const IDMVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IDMPort_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMPort_t *);
    ULONG (WINAPI *Release)(IDMPort_t *);
    HRESULT (WINAPI *PlayBuffer)(IDMPort_t *, IDMBuf_t *);
    HRESULT (WINAPI *SetReadNotificationHandle)(IDMPort_t *, HANDLE);
    HRESULT (WINAPI *Read)(IDMPort_t *, IDMBuf_t *);
    HRESULT (WINAPI *DownloadInstrument)(IDMPort_t *, IUnknown *, IUnknown **, void *, DWORD);
    HRESULT (WINAPI *UnloadInstrument)(IDMPort_t *, IUnknown *);
    HRESULT (WINAPI *GetLatencyClock)(IDMPort_t *, void **);
    HRESULT (WINAPI *GetRunningStats)(IDMPort_t *, void *);
    HRESULT (WINAPI *Compact)(IDMPort_t *);
    HRESULT (WINAPI *GetCaps)(IDMPort_t *, void *);
    HRESULT (WINAPI *DeviceIoControl)(IDMPort_t *, DWORD, void *, DWORD, void *, DWORD, DWORD *, OVERLAPPED *);
    HRESULT (WINAPI *SetNumChannelGroups)(IDMPort_t *, DWORD);
    HRESULT (WINAPI *GetNumChannelGroups)(IDMPort_t *, DWORD *);
    HRESULT (WINAPI *Activate)(IDMPort_t *, BOOL);
    HRESULT (WINAPI *SetChannelPriority)(IDMPort_t *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetChannelPriority)(IDMPort_t *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *SetDirectSound)(IDMPort_t *, IUnknown *, IUnknown *);
    HRESULT (WINAPI *GetFormat)(IDMPort_t *, WAVEFORMATEX *, DWORD *, DWORD *);
} IDMPortVtbl_t;
struct IDMPort_t { const IDMPortVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IDMBuf_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMBuf_t *);
    ULONG (WINAPI *Release)(IDMBuf_t *);
    HRESULT (WINAPI *Flush)(IDMBuf_t *);
    HRESULT (WINAPI *TotalTime)(IDMBuf_t *, LONGLONG *);
    HRESULT (WINAPI *PackStructured)(IDMBuf_t *, LONGLONG, DWORD, DWORD);
    HRESULT (WINAPI *PackUnstructured)(IDMBuf_t *, LONGLONG, DWORD, DWORD, BYTE *);
    HRESULT (WINAPI *ResetReadPtr)(IDMBuf_t *);
    HRESULT (WINAPI *GetNextEvent)(IDMBuf_t *, LONGLONG *, DWORD *, DWORD *, BYTE **);
    HRESULT (WINAPI *GetRawBufferPtr)(IDMBuf_t *, BYTE **);
    HRESULT (WINAPI *GetStartTime)(IDMBuf_t *, LONGLONG *);
    HRESULT (WINAPI *GetUsedBytes)(IDMBuf_t *, DWORD *);
    HRESULT (WINAPI *GetMaxBytes)(IDMBuf_t *, DWORD *);
    HRESULT (WINAPI *GetBufferFormat)(IDMBuf_t *, GUID *);
    HRESULT (WINAPI *SetStartTime)(IDMBuf_t *, LONGLONG);
    HRESULT (WINAPI *SetUsedBytes)(IDMBuf_t *, DWORD);
} IDMBufVtbl_t;
struct IDMBuf_t { const IDMBufVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IKsCtrl_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IKsCtrl_t *);
    ULONG (WINAPI *Release)(IKsCtrl_t *);
    HRESULT (WINAPI *KsProperty)(IKsCtrl_t *, KS_PROP_t *, ULONG, void *, ULONG, ULONG *);
} IKsCtrlVtbl_t;
struct IKsCtrl_t { const IKsCtrlVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IDMCol_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMCol_t *);
    ULONG (WINAPI *Release)(IDMCol_t *);
    HRESULT (WINAPI *GetInstrument)(IDMCol_t *, DWORD, IUnknown **);
    HRESULT (WINAPI *EnumInstrument)(IDMCol_t *, DWORD, DWORD *, WCHAR *, DWORD);
} IDMColVtbl_t;
struct IDMCol_t { const IDMColVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IDMObj_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMObj_t *);
    ULONG (WINAPI *Release)(IDMObj_t *);
    HRESULT (WINAPI *GetDescriptor)(IDMObj_t *, void *);
    HRESULT (WINAPI *SetDescriptor)(IDMObj_t *, void *);
    HRESULT (WINAPI *ParseDescriptor)(IDMObj_t *, IStream *, void *);
} IDMObjVtbl_t;
struct IDMObj_t { const IDMObjVtbl_t *lpVtbl; };

typedef struct { IUnknownVtbl *lpVtbl; LONG ref; } DummyDs_t;
static HRESULT WINAPI dds_qi(IUnknown *s, REFIID iid, void **o) {
    if (IsEqualIID(iid, &IID_IUnknown)) { *o = s; IUnknown_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dds_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyDs_t *)s)->ref); }
static ULONG WINAPI dds_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyDs_t *)s)->ref); }
static IUnknownVtbl dds_vtbl = { dds_qi, dds_ar, dds_rel };

static void test_dmusic(void)
{
    IDM_t *dm = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusic_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic_t, (void **)&dm) == S_OK && dm);
    if (!dm) return;

    /* CreatePort before SetDirectSound -> DMUS_E_DSOUND_NOT_SET */
    DM_PP7_t pp = { sizeof(pp), 0 };
    IDMPort_t *port = NULL;
    CHECK(dm->lpVtbl->CreatePort(dm, &kGuidNull, &pp, &port, NULL) == (HRESULT)0x88781139u);

    /* EnumMasterClock exposes 2 clocks */
    DM_CI8_t ci = { sizeof(ci) };
    CHECK(dm->lpVtbl->EnumMasterClock(dm, 0, &ci) == S_OK);
    CHECK(dm->lpVtbl->EnumMasterClock(dm, 1, &ci) == S_OK);
    CHECK(dm->lpVtbl->EnumMasterClock(dm, 2, &ci) == S_FALSE);

    /* SetDirectSound + Activate refcount parity */
    DummyDs_t ds1 = { &dds_vtbl, 1 }, ds2 = { &dds_vtbl, 1 };
    CHECK(dm->lpVtbl->SetDirectSound(dm, (IUnknown *)&ds1, NULL) == S_OK);
    CHECK(ds1.ref == 2);
    CHECK(dm->lpVtbl->CreatePort(dm, &kGuidNull, &pp, &port, NULL) == S_OK && port);
    CHECK(ds1.ref == 2);
    CHECK(port->lpVtbl->Activate(port, TRUE) == S_OK);
    CHECK(ds1.ref == 4);
    CHECK(dm->lpVtbl->SetDirectSound(dm, NULL, NULL) == (HRESULT)0x8878113eu); /* ALREADY_SET while active */
    CHECK(port->lpVtbl->Activate(port, TRUE) == S_FALSE);
    CHECK(port->lpVtbl->Activate(port, FALSE) == S_OK);
    CHECK(ds1.ref == 2);
    CHECK(dm->lpVtbl->SetDirectSound(dm, (IUnknown *)&ds2, NULL) == S_OK);
    CHECK(ds1.ref == 1 && ds2.ref == 2);
    CHECK(port->lpVtbl->SetDirectSound(port, (IUnknown *)&ds1, NULL) == S_OK);
    CHECK(ds1.ref == 2 && ds2.ref == 2);
    CHECK(port->lpVtbl->SetDirectSound(port, (IUnknown *)&ds1, NULL) == S_OK);
    CHECK(ds1.ref == 3 && ds2.ref == 1);
    /* H14P6B-5: do not replicate Windows's double-Release UAF on ds2 across Activate(TRUE)/(FALSE) */
    CHECK(port->lpVtbl->Activate(port, TRUE) == S_OK && ds1.ref == 4 && ds2.ref == 1);
    CHECK(port->lpVtbl->Activate(port, FALSE) == S_OK && ds1.ref == 3 && ds2.ref == 1);

    /* Port QI / Read / Compact / GetCaps / GetFormat */
    void *thru = (void *)0x1;
    CHECK(port->lpVtbl->QI(port, &IID_IDirectMusicThru_t, &thru) == E_NOINTERFACE && !thru);
    CHECK(port->lpVtbl->Read(port, NULL) == E_POINTER);
    CHECK(port->lpVtbl->Compact(port) == E_NOTIMPL);
    CHECK(port->lpVtbl->GetCaps(port, NULL) == E_INVALIDARG);
    WAVEFORMATEX wf = { 0 }; DWORD wfsz = 0, bsz = 0;
    CHECK(port->lpVtbl->GetFormat(port, &wf, &wfsz, &bsz) == S_OK && bsz == wf.nSamplesPerSec * wf.nChannels * 4);

    /* IKsControl Volume Id=0/1 on Port vs Synth */
    IKsCtrl_t *ks = NULL;
    CHECK(port->lpVtbl->QI(port, &IID_IKsControl_t, (void **)&ks) == S_OK && ks);
    if (ks) {
        KS_PROP_t prop = { GUID_DMUS_PROP_Volume_t, 0, 1 /* GET */ };
        LONG vol = 0; ULONG br = 0;
        CHECK(ks->lpVtbl->KsProperty(ks, &prop, sizeof(prop), &vol, sizeof(vol), &br) == (HRESULT)0x88781124u); /* GET_UNSUPPORTED */
        prop.Flags = 2 /* SET */; prop.Id = 0;
        CHECK(ks->lpVtbl->KsProperty(ks, &prop, sizeof(prop), &vol, sizeof(vol), &br) == S_OK);
        prop.Id = 1;
        CHECK(ks->lpVtbl->KsProperty(ks, &prop, sizeof(prop), &vol, sizeof(vol), &br) == (HRESULT)0x88781122u); /* UNKNOWN_PROPERTY on port */
        ks->lpVtbl->Release(ks);
    }
    IKsCtrl_t *sks = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicSynth_t, NULL, CLSCTX_INPROC_SERVER, &IID_IKsControl_t, (void **)&sks) == S_OK && sks);
    if (sks) {
        KS_PROP_t prop = { GUID_DMUS_PROP_Volume_t, 1, 2 /* SET */ };
        LONG vol = 600; ULONG br = 0;
        CHECK(sks->lpVtbl->KsProperty(sks, &prop, sizeof(prop), &vol, sizeof(vol), &br) == S_OK); /* Id=1 OK on synth */
        sks->lpVtbl->Release(sks);
    }

    /* DirectMusicBuffer PackStructured validation */
    DM_BD_t bd = { sizeof(bd), 0, {0}, 30 };
    IDMBuf_t *buf = NULL;
    CHECK(dm->lpVtbl->CreateMusicBuffer(dm, &bd, &buf, NULL) == S_OK && buf);
    if (buf) {
        DWORD maxb = 0, used = 0;
        CHECK(buf->lpVtbl->GetMaxBytes(buf, &maxb) == S_OK && maxb == 32);
        CHECK(buf->lpVtbl->PackStructured(buf, 0, 0, 0) == (HRESULT)0x8878113fu); /* INVALID_EVENT */
        CHECK(buf->lpVtbl->PackStructured(buf, 0, 0, 0x00403C90u) == S_OK);
        CHECK(buf->lpVtbl->GetUsedBytes(buf, &used) == S_OK && used == 24);
        buf->lpVtbl->Release(buf);
    }

    /* DirectMusicCollection: 235 default GM patches, GetInstrument caching, Download/Unload, ParseDescriptor */
    IDMCol_t *col = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectMusicCollection_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicCollection_t, (void **)&col) == S_OK && col);
    if (col) {
        DWORD patch = 0; WCHAR nm[64] = { 0 };
        DWORD cnt = 0;
        while (col->lpVtbl->EnumInstrument(col, cnt, &patch, nm, 64) == S_OK) cnt++;
        CHECK(cnt == 235);
        IUnknown *i1 = NULL, *i2 = NULL, *d1 = NULL, *d2 = NULL;
        CHECK(col->lpVtbl->GetInstrument(col, 0, &i1) == S_OK && i1);
        CHECK(col->lpVtbl->GetInstrument(col, 0, &i2) == S_OK && i2 == i1);
        CHECK(port->lpVtbl->DownloadInstrument(port, i1, &d1, NULL, 0) == S_OK && d1);
        CHECK(port->lpVtbl->DownloadInstrument(port, i1, &d2, NULL, 0) == S_OK && d2 == d1);
        CHECK(port->lpVtbl->UnloadInstrument(port, d1) == S_FALSE);
        CHECK(port->lpVtbl->UnloadInstrument(port, d2) == S_OK);
        CHECK(port->lpVtbl->UnloadInstrument(port, d1) == (HRESULT)0x88781120u); /* NOT_DOWNLOADED_TO_PORT */
        IUnknown_Release(d2); IUnknown_Release(d1);
        IUnknown_Release(i2); IUnknown_Release(i1);

        IDMObj_t *dmo_obj = NULL;
        CHECK(col->lpVtbl->QI(col, &IID_IDirectMusicObject_t, (void **)&dmo_obj) == S_OK && dmo_obj);
        if (dmo_obj) {
            IStream *stm = NULL;
            BYTE bad_riff[12] = { 'R','I','F','F', 4,0,0,0, 'W','A','V','E' };
            BYTE empty_dls[12] = { 'R','I','F','F', 4,0,0,0, 'D','L','S',' ' };
            BYTE desc[1024]; memset(desc, 0, sizeof(desc)); *(DWORD *)desc = 840;
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
            memcpy(GlobalLock(hg), bad_riff, 12); GlobalUnlock(hg);
            CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK);
            CHECK(dmo_obj->lpVtbl->ParseDescriptor(dmo_obj, stm, desc) == (HRESULT)0x88781108u); /* NOTADLSCOL */
            IStream_Release(stm);

            hg = GlobalAlloc(GMEM_MOVEABLE, 12);
            memcpy(GlobalLock(hg), empty_dls, 12); GlobalUnlock(hg);
            CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK);
            CHECK(dmo_obj->lpVtbl->ParseDescriptor(dmo_obj, stm, desc) == (HRESULT)0x88781117u); /* CHUNKNOTFOUND (Win11) */
            IStream_Release(stm);
            dmo_obj->lpVtbl->Release(dmo_obj);
        }
        col->lpVtbl->Release(col);
    }
    port->lpVtbl->Release(port);
    dm->lpVtbl->Release(dm);
}

/* ================================================================== 5. mfreadwrite + mfbuffer */

typedef struct {
    IMFMediaStream IMFMediaStream_iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    LONGLONG dur, time;
    BOOL is_new;
} W1341Stream;

typedef struct {
    IMFMediaSource IMFMediaSource_iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    W1341Stream *st[2];
    int nst;
} W1341Source;

static HRESULT WINAPI ws_qi(IMFMediaStream *i, REFIID iid, void **o) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaStream)) {
        *o = i; IMFMediaStream_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ws_ar(IMFMediaStream *i) { return (ULONG)InterlockedIncrement(&((W1341Stream *)i)->ref); }
static ULONG WINAPI ws_rel(IMFMediaStream *i) { return (ULONG)InterlockedDecrement(&((W1341Stream *)i)->ref); }
static HRESULT WINAPI ws_ge(IMFMediaStream *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((W1341Stream *)i)->q, f, e); }
static HRESULT WINAPI ws_bge(IMFMediaStream *i, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((W1341Stream *)i)->q, c, s); }
static HRESULT WINAPI ws_ege(IMFMediaStream *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((W1341Stream *)i)->q, r, e); }
static HRESULT WINAPI ws_qe(IMFMediaStream *i, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((W1341Stream *)i)->q, t, g, hr, v); }
static HRESULT WINAPI ws_gms(IMFMediaStream *i, IMFMediaSource **s) { *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ws_gsd(IMFMediaStream *i, IMFStreamDescriptor **sd) { *sd = ((W1341Stream *)i)->sd; IMFStreamDescriptor_AddRef(*sd); return S_OK; }
static HRESULT WINAPI ws_req(IMFMediaStream *i, IUnknown *tok) {
    W1341Stream *s = (W1341Stream *)i;
    IMFSample *smp = NULL; IMFMediaBuffer *b = NULL;
    MFCreateSample(&smp);
    IMFSample_SetSampleTime(smp, s->time);
    IMFSample_SetSampleDuration(smp, s->dur);
    s->time += s->dur;
    MFCreateMemoryBuffer(8, &b); IMFSample_AddBuffer(smp, b); IMFMediaBuffer_Release(b);
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MEMediaSample, &kGuidNull, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return S_OK;
}
static IMFMediaStreamVtbl ws_vtbl = { ws_qi, ws_ar, ws_rel, ws_ge, ws_bge, ws_ege, ws_qe, ws_gms, ws_gsd, ws_req };

static HRESULT WINAPI wsrc_qi(IMFMediaSource *i, REFIID iid, void **o) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEventGenerator) || IsEqualIID(iid, &IID_IMFMediaSource)) {
        *o = i; IMFMediaSource_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wsrc_ar(IMFMediaSource *i) { return (ULONG)InterlockedIncrement(&((W1341Source *)i)->ref); }
static ULONG WINAPI wsrc_rel(IMFMediaSource *i) { return (ULONG)InterlockedDecrement(&((W1341Source *)i)->ref); }
static HRESULT WINAPI wsrc_ge(IMFMediaSource *i, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((W1341Source *)i)->q, f, e); }
static HRESULT WINAPI wsrc_bge(IMFMediaSource *i, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((W1341Source *)i)->q, c, s); }
static HRESULT WINAPI wsrc_ege(IMFMediaSource *i, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((W1341Source *)i)->q, r, e); }
static HRESULT WINAPI wsrc_qe(IMFMediaSource *i, MediaEventType t, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((W1341Source *)i)->q, t, g, hr, v); }
static HRESULT WINAPI wsrc_gc(IMFMediaSource *i, DWORD *c) { *c = MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI wsrc_cpd(IMFMediaSource *i, IMFPresentationDescriptor **pd) { *pd = ((W1341Source *)i)->pd; IMFPresentationDescriptor_AddRef(*pd); return S_OK; }
static HRESULT WINAPI wsrc_start(IMFMediaSource *i, IMFPresentationDescriptor *pd, const GUID *tf, const PROPVARIANT *pos) {
    W1341Source *src = (W1341Source *)i;
    IMFMediaEventQueue_QueueEventParamVar(src->q, MESourceStarted, &kGuidNull, S_OK, NULL);
    for (int k = 0; k < src->nst; k++) {
        BOOL sel = FALSE; IMFStreamDescriptor *sd = NULL;
        if (SUCCEEDED(IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, k, &sel, &sd))) IMFStreamDescriptor_Release(sd);
        if (!sel) continue;
        PROPVARIANT v; PropVariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&src->st[k]->IMFMediaStream_iface;
        IMFMediaEventQueue_QueueEventParamVar(src->q, src->st[k]->is_new ? MENewStream : MEUpdatedStream, &kGuidNull, S_OK, &v);
        src->st[k]->is_new = FALSE;
        IMFMediaEventQueue_QueueEventParamVar(src->st[k]->q, MEStreamStarted, &kGuidNull, S_OK, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI wsrc_stop(IMFMediaSource *i) { return S_OK; }
static HRESULT WINAPI wsrc_pause(IMFMediaSource *i) { return S_OK; }
static HRESULT WINAPI wsrc_shut(IMFMediaSource *i) {
    W1341Source *src = (W1341Source *)i;
    IMFMediaEventQueue_Shutdown(src->q);
    for (int k = 0; k < src->nst; k++) IMFMediaEventQueue_Shutdown(src->st[k]->q);
    return S_OK;
}
static IMFMediaSourceVtbl wsrc_vtbl = { wsrc_qi, wsrc_ar, wsrc_rel, wsrc_ge, wsrc_bge, wsrc_ege, wsrc_qe, wsrc_gc, wsrc_cpd, wsrc_start, wsrc_stop, wsrc_pause, wsrc_shut };

typedef struct {
    IMFSourceReaderCallback cb;
    LONG ref;
    HANDLE ev;
    HRESULT last_hr;
    DWORD last_idx;
} W1341Cb;
static HRESULT WINAPI wcb_qi(IMFSourceReaderCallback *i, REFIID iid, void **o) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFSourceReaderCallback)) {
        *o = i; IMFSourceReaderCallback_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wcb_ar(IMFSourceReaderCallback *i) { return (ULONG)InterlockedIncrement(&((W1341Cb *)i)->ref); }
static ULONG WINAPI wcb_rel(IMFSourceReaderCallback *i) { return (ULONG)InterlockedDecrement(&((W1341Cb *)i)->ref); }
static HRESULT WINAPI wcb_read(IMFSourceReaderCallback *i, HRESULT hr, DWORD idx, DWORD sf, LONGLONG ts, IMFSample *s) {
    W1341Cb *c = (W1341Cb *)i;
    c->last_hr = hr; c->last_idx = idx;
    SetEvent(c->ev);
    return S_OK;
}
static HRESULT WINAPI wcb_flush(IMFSourceReaderCallback *i, DWORD idx) { SetEvent(((W1341Cb *)i)->ev); return S_OK; }
static HRESULT WINAPI wcb_ev(IMFSourceReaderCallback *i, DWORD idx, IMFMediaEvent *e) { return S_OK; }
static IMFSourceReaderCallbackVtbl wcb_vtbl = { wcb_qi, wcb_ar, wcb_rel, wcb_read, wcb_flush, wcb_ev };

static void test_mfreadwrite_and_buffer(void)
{
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);

    /* 5a. MFCreate2DMediaBuffer exposes IMFGetService -> E_NOTIMPL */
    IMFMediaBuffer *b2d = NULL;
    CHECK(MFCreate2DMediaBuffer(16, 16, MAKEFOURCC('N','V','1','2'), FALSE, &b2d) == S_OK && b2d);
    if (b2d) {
        IMFGetService *gs = NULL;
        CHECK(IMFMediaBuffer_QueryInterface(b2d, &IID_IMFGetService, (void **)&gs) == S_OK && gs);
        if (gs) {
            static const GUID kMrBufferService = { 0xa562248c, 0x9ac6, 0x4ffc, { 0x9f, 0xba, 0x3a, 0xf8, 0xf8, 0xad, 0x1a, 0x4d } };
            void *u = (void *)1;
            CHECK(IMFGetService_GetService(gs, &kMrBufferService, &IID_IUnknown, &u) == E_NOTIMPL && !u);
            IMFGetService_Release(gs);
        }
        IMFMediaBuffer_Release(b2d);
    }

    /* 5b. GenericSourceReader: ANY_STREAM timestamp order + non-native PCM reject + async semantics + attrs refcount */
    IMFMediaType *amt = NULL; IMFStreamDescriptor *asd[2] = { 0 };
    MFCreateMediaType(&amt);
    IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
    MFCreateStreamDescriptor(0, 1, &amt, &asd[0]);
    MFCreateStreamDescriptor(1, 1, &amt, &asd[1]);
    IMFMediaType_Release(amt);

    W1341Stream s0 = { { &ws_vtbl }, 1, NULL, asd[0], 100000, 0, TRUE };
    W1341Stream s1 = { { &ws_vtbl }, 1, NULL, asd[1], 400000, 0, TRUE };
    MFCreateEventQueue(&s0.q); MFCreateEventQueue(&s1.q);
    W1341Source src = { { &wsrc_vtbl }, 1, NULL, NULL, { &s0, &s1 }, 2 };
    MFCreateEventQueue(&src.q);
    MFCreatePresentationDescriptor(2, asd, &src.pd);

    IMFSourceReader *rdr = NULL;
    CHECK(MFCreateSourceReaderFromMediaSource(&src.IMFMediaSource_iface, NULL, &rdr) == S_OK && rdr);
    /* MF_SOURCE_READER_CURRENT_TYPE_INDEX */
    IMFMediaType *nat = NULL;
    CHECK(IMFSourceReader_GetNativeMediaType(rdr, 0, MF_SOURCE_READER_CURRENT_TYPE_INDEX, &nat) == S_OK && nat);
    if (nat) IMFMediaType_Release(nat);
    /* Non-native 16-bit PCM rejected */
    IMFMediaType *pcm16 = NULL;
    MFCreateMediaType(&pcm16);
    IMFMediaType_SetGUID(pcm16, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(pcm16, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(pcm16, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    CHECK(IMFSourceReader_SetCurrentMediaType(rdr, 0, NULL, pcm16) == MF_E_TOPO_CODEC_NOT_FOUND);
    IMFMediaType_Release(pcm16);
    /* ANY_STREAM timestamp order: {0,0,1,1,0,0,0,0,1,0} */
    IMFSourceReader_SetStreamSelection(rdr, 0, TRUE);
    IMFSourceReader_SetStreamSelection(rdr, 1, TRUE);
    static const DWORD exp_ord[10] = { 0, 0, 1, 1, 0, 0, 0, 0, 1, 0 };
    for (int k = 0; k < 10; k++) {
        DWORD act = 99, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK(IMFSourceReader_ReadSample(rdr, MF_SOURCE_READER_ANY_STREAM, 0, &act, &sf, &ts, &smp) == S_OK);
        CHECK(act == exp_ord[k]);
        if (smp) IMFSample_Release(smp);
    }
    IMFSourceReader_Release(rdr);

    /* Async mode: attrs refcount, E_INVALIDARG on out args, async INVALIDSTREAMNUMBER, sticky Flush(invalid) */
    W1341Cb cb = { { &wcb_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), S_OK, 0 };
    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&cb.cb);
    IMFAttributes_AddRef(attrs); ULONG before_ref = IMFAttributes_Release(attrs);
    CHECK(MFCreateSourceReaderFromMediaSource(&src.IMFMediaSource_iface, attrs, &rdr) == S_OK && rdr);
    IMFAttributes_AddRef(attrs); ULONG after_ref = IMFAttributes_Release(attrs);
    CHECK(after_ref > before_ref);
    DWORD act = 0, sf = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
    CHECK(IMFSourceReader_ReadSample(rdr, 0, 0, &act, &sf, &ts, &smp) == E_INVALIDARG);
    CHECK(IMFSourceReader_ReadSample(rdr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL) == S_OK);
    CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0);
    CHECK(cb.last_hr == MF_E_INVALIDSTREAMNUMBER && cb.last_idx == MF_SOURCE_READER_FIRST_VIDEO_STREAM);
    CHECK(IMFSourceReader_Flush(rdr, 123) == MF_E_INVALIDSTREAMNUMBER);
    CHECK(IMFSourceReader_ReadSample(rdr, 0, 0, NULL, NULL, NULL, NULL) == MF_E_NOTACCEPTING);
    IMFSourceReader_Release(rdr);
    IMFAttributes_Release(attrs);
    for (int w = 0; w < 200 && InterlockedCompareExchange(&cb.ref, 0, 0) != 1; w++) Sleep(10);
    CHECK(InterlockedCompareExchange(&cb.ref, 0, 0) == 1);
    CloseHandle(cb.ev);
    IMFPresentationDescriptor_Release(src.pd);
    IMFMediaEventQueue_Release(src.q); IMFMediaEventQueue_Release(s0.q); IMFMediaEventQueue_Release(s1.q);
    IMFStreamDescriptor_Release(asd[0]); IMFStreamDescriptor_Release(asd[1]);

    /* 5c. GenericSourceReader vp/adv VideoProcessorMFT + H264 PAR rescaling */
    IMFMediaType *h264_mt = NULL; IMFStreamDescriptor *vsd = NULL;
    MFCreateMediaType(&h264_mt);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(h264_mt, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT64(h264_mt, &MF_MT_FRAME_SIZE, ((UINT64)128 << 32) | 96);
    IMFMediaType_SetUINT64(h264_mt, &MF_MT_PIXEL_ASPECT_RATIO, ((UINT64)3 << 32) | 4);
    MFCreateStreamDescriptor(0, 1, &h264_mt, &vsd);
    IMFMediaType_Release(h264_mt);

    W1341Stream vs = { { &ws_vtbl }, 1, NULL, vsd, 333333, 0, TRUE };
    MFCreateEventQueue(&vs.q);
    W1341Source vsrc = { { &wsrc_vtbl }, 1, NULL, NULL, { &vs, NULL }, 1 };
    MFCreateEventQueue(&vsrc.q);
    MFCreatePresentationDescriptor(1, &vsd, &vsrc.pd);

    /* adv=1: H264 128x96 PAR 3:4 -> ARGB32 rescales to 128x128, no PAR, no DEFAULT_STRIDE, exposes dec + vp */
    IMFAttributes *vattrs = NULL;
    MFCreateAttributes(&vattrs, 1);
    IMFAttributes_SetUINT32(vattrs, &MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, TRUE);
    CHECK(MFCreateSourceReaderFromMediaSource(&vsrc.IMFMediaSource_iface, vattrs, &rdr) == S_OK && rdr);
    IMFTransform *tr = NULL;
    CHECK(IMFSourceReader_GetServiceForStream(rdr, 0, &kGuidNull, &IID_IMFTransform, (void **)&tr) == E_NOINTERFACE);
    IMFMediaType *argb = NULL;
    MFCreateMediaType(&argb);
    IMFMediaType_SetGUID(argb, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(argb, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
    CHECK(IMFSourceReader_SetCurrentMediaType(rdr, 0, NULL, argb) == S_OK);
    IMFMediaType_Release(argb);
    IMFMediaType *cur = NULL;
    CHECK(IMFSourceReader_GetCurrentMediaType(rdr, 0, &cur) == S_OK && cur);
    UINT64 fs = 0, par = 0; UINT32 stride = 0, comp = 99;
    CHECK(IMFMediaType_GetUINT64(cur, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == (((UINT64)128 << 32) | 128));
    CHECK(IMFMediaType_GetUINT64(cur, &MF_MT_PIXEL_ASPECT_RATIO, &par) == MF_E_ATTRIBUTENOTFOUND);
    CHECK(IMFMediaType_GetUINT32(cur, &MF_MT_DEFAULT_STRIDE, &stride) == MF_E_ATTRIBUTENOTFOUND);
    CHECK(IMFMediaType_GetUINT32(cur, &MF_MT_COMPRESSED, &comp) == S_OK && comp == 0);
    IMFMediaType_Release(cur);
    IMFSourceReaderEx *rex = NULL;
    CHECK(IMFSourceReader_QueryInterface(rdr, &IID_IMFSourceReaderEx, (void **)&rex) == S_OK && rex);
    GUID cat = { 0 };
    CHECK(IMFSourceReaderEx_GetTransformForStream(rex, 0, 0, &cat, &tr) == S_OK && tr);
    if (tr) IMFTransform_Release(tr);
    CHECK(IMFSourceReaderEx_GetTransformForStream(rex, 0, 1, &cat, &tr) == S_OK && tr);
    if (tr) IMFTransform_Release(tr);
    CHECK(IMFSourceReaderEx_GetTransformForStream(rex, 0, 2, &cat, &tr) == MF_E_INVALIDINDEX);
    IMFSourceReaderEx_Release(rex);
    IMFSourceReader_Release(rdr);

    /* vp=1, adv=0: H264 -> NV12 preserves native PAR 3:4 & 128x96 */
    IMFAttributes_SetUINT32(vattrs, &MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, FALSE);
    IMFAttributes_SetUINT32(vattrs, &MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);
    CHECK(MFCreateSourceReaderFromMediaSource(&vsrc.IMFMediaSource_iface, vattrs, &rdr) == S_OK && rdr);
    IMFMediaType *nv12 = NULL;
    MFCreateMediaType(&nv12);
    IMFMediaType_SetGUID(nv12, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nv12, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK(IMFSourceReader_SetCurrentMediaType(rdr, 0, NULL, nv12) == S_OK);
    IMFMediaType_Release(nv12);
    CHECK(IMFSourceReader_GetCurrentMediaType(rdr, 0, &cur) == S_OK && cur);
    CHECK(IMFMediaType_GetUINT64(cur, &MF_MT_FRAME_SIZE, &fs) == S_OK && fs == (((UINT64)128 << 32) | 96));
    CHECK(IMFMediaType_GetUINT64(cur, &MF_MT_PIXEL_ASPECT_RATIO, &par) == S_OK && par == (((UINT64)3 << 32) | 4));
    IMFMediaType_Release(cur);
    IMFSourceReader_Release(rdr);

    /* vp=0, adv=0: H264 -> RGB32 rejected with MF_E_INVALIDMEDIATYPE */
    IMFAttributes_SetUINT32(vattrs, &MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, FALSE);
    CHECK(MFCreateSourceReaderFromMediaSource(&vsrc.IMFMediaSource_iface, vattrs, &rdr) == S_OK && rdr);
    IMFMediaType *rgb = NULL;
    MFCreateMediaType(&rgb);
    IMFMediaType_SetGUID(rgb, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(rgb, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    CHECK(IMFSourceReader_SetCurrentMediaType(rdr, 0, NULL, rgb) == MF_E_INVALIDMEDIATYPE);
    IMFMediaType_Release(rgb);
    IMFSourceReader_Release(rdr);

    IMFAttributes_Release(vattrs);
    IMFPresentationDescriptor_Release(vsrc.pd);
    IMFMediaEventQueue_Release(vsrc.q); IMFMediaEventQueue_Release(vs.q);
    IMFStreamDescriptor_Release(vsd);

    /* 5d. SinkWriter GetTransformForStream / GetServiceForStream (AudioRenderer PCM->Float + MP4 H264 when muxer present) */
    IMFMediaSink *asink = NULL;
    IMFSinkWriter *sw = NULL; IMFSinkWriterEx *swex = NULL;
    HRESULT hr_asink = MFCreateAudioRenderer(NULL, &asink);
    CHECK(hr_asink == S_OK && asink);
    if (asink) {
        CHECK(MFCreateSinkWriterFromMediaSink(asink, NULL, &sw) == S_OK && sw);
        if (sw) {
            CHECK(IMFSinkWriter_QueryInterface(sw, &IID_IMFSinkWriterEx, (void **)&swex) == S_OK && swex);
            IMFMediaType *in_pcm = NULL;
            MFCreateMediaType(&in_pcm);
            IMFMediaType_SetGUID(in_pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(in_pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(in_pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
            IMFMediaType_SetUINT32(in_pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
            IMFMediaType_SetUINT32(in_pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            IMFMediaType_SetUINT32(in_pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
            IMFMediaType_SetUINT32(in_pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 48000 * 4);
            CHECK(IMFSinkWriter_SetInputMediaType(sw, 0, in_pcm, NULL) == S_OK);
            IMFMediaType_Release(in_pcm);
            CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 0, &cat, &tr) == S_OK && IsEqualGUID(&cat, &MFT_CATEGORY_AUDIO_EFFECT));
            if (tr) IMFTransform_Release(tr);
            CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 1, &cat, &tr) == MF_E_INVALIDINDEX);
            if (swex) { IMFSinkWriterEx_Release(swex); swex = NULL; }
            IMFSinkWriter_Release(sw); sw = NULL;
        }
        IMFMediaSink_Release(asink);
    }

    WCHAR tmp[MAX_PATH], mp4[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(mp4, L"%sw1341_sw.mp4", tmp);
    HRESULT hr_mp4 = MFCreateSinkWriterFromURL(mp4, NULL, NULL, &sw);
    CHECK(hr_mp4 == S_OK || hr_mp4 == MF_E_TOPO_CODEC_NOT_FOUND);
    if (hr_mp4 == S_OK && sw) {
        CHECK(IMFSinkWriter_QueryInterface(sw, &IID_IMFSinkWriterEx, (void **)&swex) == S_OK && swex);
        IMFMediaType *out_h264 = NULL, *in_rgb = NULL, *in_nv12 = NULL;
        MFCreateMediaType(&out_h264);
        IMFMediaType_SetGUID(out_h264, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(out_h264, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
        IMFMediaType_SetUINT64(out_h264, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
        IMFMediaType_SetUINT64(out_h264, &MF_MT_FRAME_RATE, ((UINT64)30000 << 32) | 1001);
        IMFMediaType_SetUINT32(out_h264, &MF_MT_AVG_BITRATE, 193540);
        IMFMediaType_SetUINT32(out_h264, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        DWORD idx = 0;
        CHECK(IMFSinkWriter_AddStream(sw, out_h264, &idx) == S_OK);
        IMFMediaType_Release(out_h264);

        MFCreateMediaType(&in_rgb);
        IMFMediaType_SetGUID(in_rgb, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_rgb, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(in_rgb, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
        IMFMediaType_SetUINT64(in_rgb, &MF_MT_FRAME_RATE, ((UINT64)30000 << 32) | 1001);
        CHECK(IMFSinkWriter_SetInputMediaType(sw, 0, in_rgb, NULL) == S_OK);
        IMFMediaType_Release(in_rgb);

        CHECK(IMFSinkWriter_GetServiceForStream(sw, 0, &kGuidNull, &IID_IMFTransform, (void **)&tr) == S_OK && tr);
        if (tr) IMFTransform_Release(tr);
        CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 0, &cat, &tr) == S_OK && IsEqualGUID(&cat, &MFT_CATEGORY_VIDEO_PROCESSOR));
        if (tr) IMFTransform_Release(tr);
        CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 1, &cat, &tr) == S_OK && IsEqualGUID(&cat, &MFT_CATEGORY_VIDEO_ENCODER));
        if (tr) IMFTransform_Release(tr);
        CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 2, &cat, &tr) == MF_E_INVALIDINDEX);

        MFCreateMediaType(&in_nv12);
        IMFMediaType_SetGUID(in_nv12, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(in_nv12, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(in_nv12, &MF_MT_FRAME_SIZE, ((UINT64)96 << 32) | 96);
        IMFMediaType_SetUINT64(in_nv12, &MF_MT_FRAME_RATE, ((UINT64)30000 << 32) | 1001);
        CHECK(IMFSinkWriter_SetInputMediaType(sw, 0, in_nv12, NULL) == S_OK);
        IMFMediaType_Release(in_nv12);

        CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 0, &cat, &tr) == S_OK && IsEqualGUID(&cat, &MFT_CATEGORY_VIDEO_ENCODER));
        if (tr) IMFTransform_Release(tr);
        CHECK(IMFSinkWriterEx_GetTransformForStream(swex, 0, 1, &cat, &tr) == MF_E_INVALIDINDEX);

        if (swex) IMFSinkWriterEx_Release(swex);
        IMFSinkWriter_Release(sw);
        DeleteFileW(mp4);
    }

    CHECK(MFShutdown() == S_OK);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    test_mspatcha();
    test_msvfw32();
    test_mp3dmod();
    test_dmusic();
    test_mfreadwrite_and_buffer();
    CoUninitialize();
    if (g_fail) {
        printf("WAVE_1341_MEDIA_PATCH_CLOSURE FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1341_MEDIA_PATCH_CLOSURE OK\n");
    return 0;
}
