/*
 * Regression test for Final P0 Stub (#37/37 src/msi_patch.cpp binary-delta .msp)
 * + Critical i386 ABI fix (S141-OPEN-1 src/cryptnet.cpp)
 * + Sweep 141 Wave 1 & Slice 3/4 P1 stubs:
 *   1. src/msi_patch.cpp    : PA30 & PA19 binary-delta .msp, StreamRef_, size/MD5 verify,
 *                             vital vs msidbPatchAttributesNonVital, fresh install PATCH=
 *   2. src/cryptnet.cpp     : S141-OPEN-1 exact Win11 26100 4-arg ABI, NTE_BUFFER_TOO_SMALL,
 *                             flag mapping (0->0x02000000, 1->0x00020000), IDN conversion
 *   3. src/comdlg_print.cpp : S141-OPEN-3 PrintDlgExW(hwndOwner=NULL)->E_HANDLE,
 *                             IPrintDialogCallback, PageSetupDlgW PSD_ENABLEPAGEPAINTHOOK
 *   4. src/winrt_classes_ext.cpp : S141-OPEN-4 Calendar::SetToNow, DataWriter UINT32_MAX,
 *                                  CoreTextEditContext, MediaTranscoder, MediaPlayer
 *   5. src/shlwapi_assoc.cpp: S141-OPEN-5 AssocQueryStringByKeyW/W missing verb -> 0x80070483
 *   6. src/oledlg.cpp       : S141-OPEN-6 OleUIAddVerbMenuW(lphMenu=NULL) inserts item,
 *                             OleUICanConvertOrActivateAs, OleUIUpdateLinksW
 *   7. src/rtl_ext.cpp      : S141-OPEN-8 RtlDuplicateUnicodeString(NULL) -> STATUS_SUCCESS
 *   8. src/user32_display.cpp: S141-OPEN-11 GetSystemMetrics(SM_CXSCREEN) preserves LastError
 */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#define COBJMACROS
#include <windows.h>
#include <prsht.h>
#include <commdlg.h>
#include <msi.h>
#include <msiquery.h>
#include <objbase.h>
#include <ole2.h>
#include <shlwapi.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * Helpers: CRC32, PA19 builder, stored-CAB builder, MD5 (via advapi32), MSI/MSP
 * ============================================================================ */
static uint32_t test_crc32(uint32_t init, const uint8_t *buf, size_t len)
{
    uint32_t c = ~init;
    for (size_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(c & 1u));
    }
    return ~c;
}

static size_t append_uvli(uint8_t *p, uint64_t v)
{
    size_t n = 0;
    while (v >= 0x80u) {
        p[n++] = (uint8_t)(v & 0x7Fu);
        v >>= 7;
    }
    p[n++] = (uint8_t)(v | 0x80u);
    return n;
}

static size_t append_svli(uint8_t *p, int64_t v)
{
    int neg = (v < 0);
    uint64_t u = neg ? (uint64_t)(-v) : (uint64_t)v;
    uint8_t b0 = (uint8_t)((u & 0x3Fu) | (neg ? 0x40u : 0u));
    u >>= 6;
    if (u == 0) { p[0] = (uint8_t)(b0 | 0x80u); return 1; }
    p[0] = b0;
    return 1 + append_uvli(p + 1, u);
}

/* Build a valid PA19 binary delta transforming old_data -> new_data */
static size_t build_pa19_patch(uint8_t *out, const uint8_t *old_data, size_t old_len,
                               const uint8_t *new_data, size_t new_len)
{
    uint8_t lzx[2048];
    memset(lzx, 0, sizeof lzx);
    uint16_t w0 = (uint16_t)((3u << 13) | ((new_len >> 11) & 0x1FFFu));
    uint16_t w1 = (uint16_t)((new_len & 0x7FFu) << 5);
    uint32_t bits = ((uint32_t)w0 << 16 | w1) >> 1;
    w0 = (uint16_t)(bits >> 16);
    w1 = (uint16_t)bits;
    size_t chunk = 4 + 12 + new_len + (new_len & 1);
    size_t lp = 0;
    lzx[lp++] = (uint8_t)chunk; lzx[lp++] = (uint8_t)(chunk >> 8);
    lzx[lp++] = (uint8_t)(w0 & 0xFF); lzx[lp++] = (uint8_t)(w0 >> 8);
    lzx[lp++] = (uint8_t)(w1 & 0xFF); lzx[lp++] = (uint8_t)(w1 >> 8);
    uint32_t r[3] = { 1, 1, 1 };
    memcpy(lzx + lp, r, 12); lp += 12;
    memcpy(lzx + lp, new_data, new_len); lp += new_len;
    if (new_len & 1) lzx[lp++] = 0;

    size_t pos = 0;
    memcpy(out + pos, "PA19", 4); pos += 4;
    uint32_t opts = 0x00000001u | 0x00040000u | 0x00400000u | 0x00800000u;
    memcpy(out + pos, &opts, 4); pos += 4;
    uint32_t ts = 0x5CBAA5C5u;
    memcpy(out + pos, &ts, 4); pos += 4;
    pos += append_uvli(out + pos, new_len);
    uint32_t new_crc = test_crc32(0, new_data, new_len);
    memcpy(out + pos, &new_crc, 4); pos += 4;
    out[pos++] = 1;
    pos += append_svli(out + pos, (int64_t)old_len - (int64_t)new_len);
    uint32_t old_crc = test_crc32(0, old_data, old_len);
    memcpy(out + pos, &old_crc, 4); pos += 4;
    out[pos++] = 0;
    out[pos++] = 0;
    pos += append_uvli(out + pos, 0);
    pos += append_uvli(out + pos, lp);
    memcpy(out + pos, lzx, lp); pos += lp;
    uint32_t fix = ~test_crc32(0, out, pos);
    memcpy(out + pos, &fix, 4); pos += 4;
    return pos;
}

typedef struct {
    const char *name;
    const uint8_t *data;
    size_t size;
} CabEntry;

static uint8_t *build_stored_cab(const CabEntry *entries, size_t nentries, size_t *out_size)
{
    size_t files_hdr_sz = 0, total_data = 0;
    for (size_t i = 0; i < nentries; i++) {
        files_hdr_sz += 16 + strlen(entries[i].name) + 1;
        total_data += entries[i].size;
    }
    size_t nblocks = total_data ? (total_data + 32767) / 32768 : 1;
    uint32_t files_off = 36 + 8;
    uint32_t data_off = (uint32_t)(files_off + files_hdr_sz);
    size_t cab_sz = data_off + nblocks * 8 + total_data;
    uint8_t *buf = (uint8_t *)calloc(1, cab_sz);
    if (!buf) return NULL;

    /* CFHEADER (36B) */
    memcpy(buf, "MSCF", 4);
    *(uint32_t *)(buf + 8) = (uint32_t)cab_sz;
    *(uint32_t *)(buf + 16) = files_off;
    buf[24] = 3; buf[25] = 1;
    *(uint16_t *)(buf + 26) = 1;
    *(uint16_t *)(buf + 28) = (uint16_t)nentries;

    /* CFFOLDER (8B) */
    *(uint32_t *)(buf + 36) = data_off;
    *(uint16_t *)(buf + 40) = (uint16_t)nblocks;
    *(uint16_t *)(buf + 42) = 0; /* tcompTYPE_NONE */

    /* CFFILE entries */
    size_t p = files_off;
    uint32_t uoff = 0;
    for (size_t i = 0; i < nentries; i++) {
        *(uint32_t *)(buf + p) = (uint32_t)entries[i].size;
        *(uint32_t *)(buf + p + 4) = uoff;
        *(uint16_t *)(buf + p + 8) = 0;
        *(uint16_t *)(buf + p + 10) = 0x5421;
        *(uint16_t *)(buf + p + 12) = 0;
        *(uint16_t *)(buf + p + 14) = 0xA0; /* _A_ARCH | _A_NAME_IS_UTF */
        size_t nl = strlen(entries[i].name) + 1;
        memcpy(buf + p + 16, entries[i].name, nl);
        p += 16 + nl;
        uoff += (uint32_t)entries[i].size;
    }

    /* Concatenated folder payload into CFDATA blocks (<= 32768 B each) */
    uint8_t *flat = total_data ? (uint8_t *)malloc(total_data) : NULL;
    size_t fp = 0;
    for (size_t i = 0; i < nentries; i++) {
        if (entries[i].size) { memcpy(flat + fp, entries[i].data, entries[i].size); fp += entries[i].size; }
    }
    p = data_off;
    size_t off = 0;
    for (size_t b = 0; b < nblocks; b++) {
        size_t chunk = total_data - off;
        if (chunk > 32768) chunk = 32768;
        *(uint32_t *)(buf + p) = 0;
        *(uint16_t *)(buf + p + 4) = (uint16_t)chunk;
        *(uint16_t *)(buf + p + 6) = (uint16_t)chunk;
        if (chunk) memcpy(buf + p + 8, flat + off, chunk);
        p += 8 + chunk;
        off += chunk;
    }
    free(flat);
    *out_size = cab_sz;
    return buf;
}

static bool write_all_file(const WCHAR *path, const void *data, size_t len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = (len == 0) || (WriteFile(h, data, (DWORD)len, &wr, NULL) && wr == (DWORD)len);
    CloseHandle(h);
    return ok != FALSE;
}

static bool read_all_file(const WCHAR *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)cap, &rd, NULL);
    CloseHandle(h);
    if (out_len) *out_len = rd;
    return ok != FALSE;
}

static UINT db_exec(MSIHANDLE db, const WCHAR *sql)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewW(db, sql, &v);
    if (r != ERROR_SUCCESS) return r;
    r = MsiViewExecute(v, 0);
    MsiViewClose(v);
    MsiCloseHandle(v);
    return r;
}

static UINT db_add_stream(MSIHANDLE db, const WCHAR *name, const WCHAR *file_path)
{
    MSIHANDLE v = 0, rec = 0;
    UINT r = MsiDatabaseOpenViewW(db, L"SELECT `Name`, `Data` FROM `_Streams`", &v);
    if (r != ERROR_SUCCESS) return r;
    r = MsiViewExecute(v, 0);
    if (r == ERROR_SUCCESS) {
        rec = MsiCreateRecord(2);
        MsiRecordSetStringW(rec, 1, name);
        r = MsiRecordSetStreamW(rec, 2, file_path);
        if (r == ERROR_SUCCESS) r = MsiViewModify(v, MSIMODIFY_INSERT, rec);
        MsiCloseHandle(rec);
    }
    MsiViewClose(v);
    MsiCloseHandle(v);
    return r;
}

static bool create_base_msi(const WCHAR *msi_path, const WCHAR *cab_tmp, const WCHAR *prod_code,
                            const WCHAR *pkg_code, const uint8_t *f1, size_t f1_len,
                            const uint8_t *f2, size_t f2_len, const WCHAR *inst_dir_name, const WCHAR *f1_key)
{
    DeleteFileW(msi_path);
    char f1_utf8[64];
    WideCharToMultiByte(CP_UTF8, 0, f1_key, -1, f1_utf8, sizeof f1_utf8, NULL, NULL);
    CabEntry ents[2] = { { f1_utf8, f1, f1_len }, { "F2", f2, f2_len } };
    size_t cab_sz = 0;
    uint8_t *cab = build_stored_cab(ents, 2, &cab_sz);
    if (!cab) return false;
    bool wok = write_all_file(cab_tmp, cab, cab_sz);
    free(cab);
    if (!wok) return false;

    MSIHANDLE db = 0;
    if (MsiOpenDatabaseW(msi_path, (LPCWSTR)MSIDBOPEN_CREATE, &db) != ERROR_SUCCESS) return false;

    db_exec(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    db_exec(db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    db_exec(db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    db_exec(db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    db_exec(db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    db_exec(db, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    db_exec(db, L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    db_exec(db, L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

    WCHAR sql[512];
    swprintf(sql, 512, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%ls')", prod_code);
    if (db_exec(db, sql) != ERROR_SUCCESS) { MsiCloseHandle(db); return false; }
    db_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'DeltaPatchTest')");
    db_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    db_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    db_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    db_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");

    db_exec(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    swprintf(sql, 512, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '%ls')", inst_dir_name);
    db_exec(db, sql);

    swprintf(sql, 512, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C1', '{A1000001-1111-4111-8111-111111111101}', 'INSTALLDIR', 0, '%ls')", f1_key);
    db_exec(db, sql);
    db_exec(db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C2', '{A1000001-1111-4111-8111-111111111102}', 'INSTALLDIR', 0, 'F2')");
    db_exec(db, L"INSERT INTO `Feature` (`Feature`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', 'Main', 'Main', 1, 1, 'INSTALLDIR', 0)");
    db_exec(db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C1')");
    db_exec(db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C2')");

    swprintf(sql, 512, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('%ls', 'C1', 'f1.bin', %u, 0, 1)", f1_key, (unsigned)f1_len);
    db_exec(db, sql);
    swprintf(sql, 512, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('F2', 'C2', 'f2.bin', %u, 0, 2)", (unsigned)f2_len);
    db_exec(db, sql);
    db_exec(db, L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 2, '#base.cab')");

    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PatchFiles', 4100)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)");
    db_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)");

    db_add_stream(db, L"base.cab", cab_tmp);

    MSIHANDLE si = 0;
    if (MsiGetSummaryInformationW(db, NULL, 10, &si) == ERROR_SUCCESS) {
        MsiSummaryInfoSetPropertyW(si, 2, VT_LPSTR, 0, NULL, L"DeltaBase");
        MsiSummaryInfoSetPropertyW(si, 7, VT_LPSTR, 0, NULL, L";1033");
        MsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, pkg_code);
        MsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL);
        MsiSummaryInfoSetPropertyW(si, 15, VT_I4, 2, NULL, NULL); /* compressed */
        MsiSummaryInfoPersist(si);
        MsiCloseHandle(si);
    }
    UINT cr = MsiDatabaseCommit(db);
    MsiCloseHandle(db);
    return cr == ERROR_SUCCESS;
}

typedef struct {
    const WCHAR *file_key;
    int seq;
    int new_file_size;
    int patch_attrs;
    const WCHAR *stream_ref; /* NULL to use file_key */
    const uint8_t *delta_bytes;
    size_t delta_size;
} DeltaSpec;

static bool copy_storage_to(IStorage *src, IStorage *dst)
{
    return SUCCEEDED(IStorage_CopyTo(src, 0, NULL, NULL, dst));
}

static bool create_delta_msp(const WCHAR *tmp_dir, const WCHAR *base_msi, const WCHAR *msp_path,
                             const WCHAR *prod_code, const WCHAR *patch_code, const WCHAR *seq_str,
                             const DeltaSpec *specs, size_t nspecs)
{
    WCHAR tgt_msi[MAX_PATH], pt_msi[MAX_PATH], t1_mst[MAX_PATH], pt1_mst[MAX_PATH], cab_path[MAX_PATH];
    swprintf(tgt_msi, MAX_PATH, L"%ls\\tgt.msi", tmp_dir);
    swprintf(pt_msi, MAX_PATH, L"%ls\\pt.msi", tmp_dir);
    swprintf(t1_mst, MAX_PATH, L"%ls\\t1.mst", tmp_dir);
    swprintf(pt1_mst, MAX_PATH, L"%ls\\pt1.mst", tmp_dir);
    swprintf(cab_path, MAX_PATH, L"%ls\\patch.cab", tmp_dir);
    CopyFileW(base_msi, tgt_msi, FALSE);
    CopyFileW(base_msi, pt_msi, FALSE);
    DeleteFileW(t1_mst); DeleteFileW(pt1_mst); DeleteFileW(msp_path);

    /* T1: update File.FileSize */
    MSIHANDLE hBase = 0, hTgt = 0, hPt = 0;
    if (MsiOpenDatabaseW(base_msi, (LPCWSTR)MSIDBOPEN_READONLY, &hBase) != ERROR_SUCCESS) return false;
    if (MsiOpenDatabaseW(tgt_msi, (LPCWSTR)MSIDBOPEN_TRANSACT, &hTgt) != ERROR_SUCCESS) { MsiCloseHandle(hBase); return false; }
    for (size_t i = 0; i < nspecs; i++) {
        if (specs[i].new_file_size > 0) {
            WCHAR sql[256];
            swprintf(sql, 256, L"UPDATE `File` SET `FileSize` = %d WHERE `File` = '%ls'",
                     specs[i].new_file_size, specs[i].file_key);
            db_exec(hTgt, sql);
        }
    }
    MsiDatabaseCommit(hTgt);
    UINT r1 = MsiDatabaseGenerateTransformW(hTgt, hBase, t1_mst, 0, 0);
    if (r1 == ERROR_SUCCESS) MsiCreateTransformSummaryInfoW(hTgt, hBase, t1_mst, 0x3F, 0);
    MsiCloseHandle(hTgt);

    /* #T1: add Media, PatchPackage, Patch tables + rows */
    if (MsiOpenDatabaseW(pt_msi, (LPCWSTR)MSIDBOPEN_TRANSACT, &hPt) != ERROR_SUCCESS) { MsiCloseHandle(hBase); return false; }
    db_exec(hPt, L"CREATE TABLE `PatchPackage` (`PatchId` CHAR(38) NOT NULL, `Media_` SHORT NOT NULL PRIMARY KEY `PatchId`)");
    db_exec(hPt, L"CREATE TABLE `Patch` (`File_` CHAR(72) NOT NULL, `Sequence` SHORT NOT NULL, `PatchSize` LONG NOT NULL, `Attributes` SHORT NOT NULL, `Header` OBJECT, `StreamRef_` CHAR(72) PRIMARY KEY `File_`, `Sequence`)");
    int max_seq = 10;
    for (size_t i = 0; i < nspecs; i++) if (specs[i].seq > max_seq) max_seq = specs[i].seq;
    WCHAR sql[512];
    swprintf(sql, 512, L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`, `Source`) VALUES (2, %d, '#PCW_CAB_DELTA', 'MSPSRC')", max_seq);
    db_exec(hPt, sql);
    swprintf(sql, 512, L"INSERT INTO `PatchPackage` (`PatchId`, `Media_`) VALUES ('%ls', 2)", patch_code);
    db_exec(hPt, sql);
    for (size_t i = 0; i < nspecs; i++) {
        if (specs[i].stream_ref) {
            swprintf(sql, 512, L"INSERT INTO `Patch` (`File_`, `Sequence`, `PatchSize`, `Attributes`, `StreamRef_`) VALUES ('%ls', %d, %u, %d, '%ls')",
                     specs[i].file_key, specs[i].seq, (unsigned)specs[i].delta_size, specs[i].patch_attrs, specs[i].stream_ref);
        } else {
            swprintf(sql, 512, L"INSERT INTO `Patch` (`File_`, `Sequence`, `PatchSize`, `Attributes`) VALUES ('%ls', %d, %u, %d)",
                     specs[i].file_key, specs[i].seq, (unsigned)specs[i].delta_size, specs[i].patch_attrs);
        }
        db_exec(hPt, sql);
    }
    MsiDatabaseCommit(hPt);
    UINT r2 = MsiDatabaseGenerateTransformW(hPt, hBase, pt1_mst, 0, 0);
    if (r2 == ERROR_SUCCESS) MsiCreateTransformSummaryInfoW(hPt, hBase, pt1_mst, 0x3F, 0);
    MsiCloseHandle(hPt);
    MsiCloseHandle(hBase);
    if (r1 != ERROR_SUCCESS || r2 != ERROR_SUCCESS) {
        printf("DBG create_delta_msp: r1=%u r2=%u\n", r1, r2);
        return false;
    }

    /* Build CAB stream containing delta blobs */
    CabEntry cents[4];
    char names[4][64];
    for (size_t i = 0; i < nspecs && i < 4; i++) {
        const WCHAR *wn = specs[i].stream_ref ? specs[i].stream_ref : specs[i].file_key;
        WideCharToMultiByte(CP_UTF8, 0, wn, -1, names[i], 64, NULL, NULL);
        cents[i].name = names[i];
        cents[i].data = specs[i].delta_bytes;
        cents[i].size = specs[i].delta_size;
    }
    size_t cab_sz = 0;
    uint8_t *cab = build_stored_cab(cents, nspecs, &cab_sz);
    if (!cab) return false;
    bool cok = write_all_file(cab_path, cab, cab_sz);
    free(cab);
    if (!cok) return false;

    /* Create .msp MSI database (sets MsiPatchSequence + SummaryInfo + embedded CAB stream) */
    MSIHANDLE hMsp = 0;
    if (MsiOpenDatabaseW(msp_path, (LPCWSTR)MSIDBOPEN_CREATE, &hMsp) != ERROR_SUCCESS) return false;
    db_exec(hMsp, L"CREATE TABLE `MsiPatchSequence` (`PatchFamily` CHAR(72) NOT NULL, `ProductCode` CHAR(38), `Sequence` CHAR(72) NOT NULL, `Attributes` LONG PRIMARY KEY `PatchFamily`, `ProductCode`)");
    swprintf(sql, 512, L"INSERT INTO `MsiPatchSequence` (`PatchFamily`, `ProductCode`, `Sequence`, `Attributes`) VALUES ('DeltaFam', '%ls', '%ls', 0)", prod_code, seq_str);
    db_exec(hMsp, sql);
    db_add_stream(hMsp, L"PCW_CAB_DELTA", cab_path);
    MSIHANDLE si = 0;
    if (MsiGetSummaryInformationW(hMsp, NULL, 10, &si) == ERROR_SUCCESS) {
        MsiSummaryInfoSetPropertyW(si, 2, VT_LPSTR, 0, NULL, L"DeltaPatch");
        MsiSummaryInfoSetPropertyW(si, 7, VT_LPSTR, 0, NULL, prod_code);
        MsiSummaryInfoSetPropertyW(si, 8, VT_LPSTR, 0, NULL, L":T1;:#T1");
        MsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, patch_code);
        MsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL);
        MsiSummaryInfoPersist(si);
        MsiCloseHandle(si);
    }
    MsiDatabaseCommit(hMsp);
    MsiCloseHandle(hMsp);

    /* Set CLSID_MSI_PATCH and embed :T1 and :#T1 substorages via OLE Structured Storage */
    static const GUID CLSID_MSI_PATCH = { 0x000C1086, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    IStorage *pMsp = NULL, *pSrc1 = NULL, *pSrc2 = NULL, *pSub1 = NULL, *pSub2 = NULL;
    HRESULT hr = StgOpenStorage(msp_path, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &pMsp);
    if (FAILED(hr) || !pMsp) return false;
    IStorage_SetClass(pMsp, &CLSID_MSI_PATCH);
    if (SUCCEEDED(StgOpenStorage(t1_mst, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &pSrc1))) {
        if (SUCCEEDED(IStorage_CreateStorage(pMsp, L"T1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &pSub1))) {
            copy_storage_to(pSrc1, pSub1);
            IStorage_Release(pSub1);
        }
        IStorage_Release(pSrc1);
    }
    if (SUCCEEDED(StgOpenStorage(pt1_mst, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &pSrc2))) {
        if (SUCCEEDED(IStorage_CreateStorage(pMsp, L"#T1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &pSub2))) {
            copy_storage_to(pSrc2, pSub2);
            IStorage_Release(pSub2);
        }
        IStorage_Release(pSrc2);
    }
    IStorage_Commit(pMsp, STGC_DEFAULT);
    IStorage_Release(pMsp);
    return true;
}

/* ============================================================================
 * 1. src/msi_patch.cpp — FINAL P0 STUB #37/37 (PA30 & PA19 binary-delta .msp)
 * ============================================================================ */
typedef struct {
    const void *lpcStart;
    SIZE_T uSize;
    BOOL Editable;
} DELTA_INPUT_T;
typedef struct {
    void *lpStart;
    SIZE_T uSize;
} DELTA_OUTPUT_T;

static void test_msi_binary_delta_msp(void)
{
    HMODULE hMd = LoadLibraryA("msdelta.dll");
    CHECK(hMd != NULL, "1: LoadLibrary(msdelta.dll)");
    if (!hMd) return;

    typedef BOOL (WINAPI *create_delta_b_t)(int64_t, int64_t, int64_t, DELTA_INPUT_T, DELTA_INPUT_T,
                                            DELTA_INPUT_T, DELTA_INPUT_T, DELTA_INPUT_T, const FILETIME *,
                                            DWORD, DELTA_OUTPUT_T *);
    typedef BOOL (WINAPI *delta_free_t)(void *);
    create_delta_b_t pCreateB = (create_delta_b_t)(void *)GetProcAddress(hMd, "CreateDeltaB");
    delta_free_t pFree = (delta_free_t)(void *)GetProcAddress(hMd, "DeltaFree");
    CHECK(pCreateB && pFree, "1: msdelta exports");
    if (!pCreateB || !pFree) { FreeLibrary(hMd); return; }

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wcscat(tmp, L"tt_p0_delta_1440");
    CreateDirectoryW(tmp, NULL);

    static const uint8_t f1_v1[] = "TITANIA_DELTA_PA30_BASE_PAYLOAD_00001111222233334444555566667777";
    static const uint8_t f1_v2[] = "TITANIA_DELTA_PA30_PATCHED_V2_PAYLOAD_99998888777766665555444433332222!";
    static const uint8_t f2_v1[] = "TITANIA_DELTA_PA19_OLD_DATA_AAAABBBBCCCCDDDDEEEEFFFF";
    static const uint8_t f2_v2[] = "TITANIA_DELTA_PA19_NEW_DATA_XXXXYYYYZZZZ_UPDATED_0123456789";

    /* Create real PA30 delta for f1_v1 -> f1_v2 */
    DELTA_INPUT_T src_in = { f1_v1, sizeof(f1_v1) - 1, FALSE };
    DELTA_INPUT_T tgt_in = { f1_v2, sizeof(f1_v2) - 1, FALSE };
    DELTA_INPUT_T empty_in = { NULL, 0, FALSE };
    DELTA_OUTPUT_T pa30 = { NULL, 0 };
    BOOL dok = pCreateB(1 /* DELTA_FILE_TYPE_RAW */, 0, 0, src_in, tgt_in, empty_in, empty_in, empty_in, NULL, 0, &pa30);
    CHECK(dok && pa30.lpStart && pa30.uSize >= 4 && memcmp(pa30.lpStart, "PA30", 4) == 0, "1: CreateDeltaB PA30");

    /* Build real PA19 delta for f2_v1 -> f2_v2 */
    uint8_t pa19[2048];
    size_t pa19_sz = build_pa19_patch(pa19, f2_v1, sizeof(f2_v1) - 1, f2_v2, sizeof(f2_v2) - 1);
    CHECK(pa19_sz > 16 && memcmp(pa19, "PA19", 4) == 0, "1: build PA19");

    WCHAR base_msi[MAX_PATH], cab_tmp[MAX_PATH], msp_ok[MAX_PATH], msp_vit[MAX_PATH], msp_nv[MAX_PATH];
    swprintf(base_msi, MAX_PATH, L"%ls\\base.msi", tmp);
    swprintf(cab_tmp, MAX_PATH, L"%ls\\base.cab", tmp);
    swprintf(msp_ok, MAX_PATH, L"%ls\\delta_ok.msp", tmp);
    swprintf(msp_vit, MAX_PATH, L"%ls\\delta_vital_bad.msp", tmp);
    swprintf(msp_nv, MAX_PATH, L"%ls\\delta_nonvital.msp", tmp);

    static const WCHAR *PROD1 = L"{B1410001-1111-4111-8111-111111111101}";
    static const WCHAR *PKG1  = L"{B1410002-1111-4111-8111-111111111101}";
    CHECK(create_base_msi(base_msi, cab_tmp, PROD1, PKG1, f1_v1, sizeof(f1_v1) - 1, f2_v1, sizeof(f2_v1) - 1, L"tt_delta_app1", L"F1"),
          "1: create base.msi");

    WCHAR inst_dir[MAX_PATH], cmd[MAX_PATH + 64], f1_path[MAX_PATH], f2_path[MAX_PATH];
    swprintf(inst_dir, MAX_PATH, L"C:\\tt_delta_app1");
    swprintf(cmd, MAX_PATH + 64, L"INSTALLDIR=\"%ls\"", inst_dir);
    swprintf(f1_path, MAX_PATH, L"%ls\\f1.bin", inst_dir);
    swprintf(f2_path, MAX_PATH, L"%ls\\f2.bin", inst_dir);

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    UINT r = MsiInstallProductW(base_msi, cmd);
    CHECK(r == ERROR_SUCCESS, "1: install base.msi r=%u", r);

    uint8_t rbuf[512]; size_t rlen = 0;
    CHECK(read_all_file(f1_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f1_v1) - 1 && memcmp(rbuf, f1_v1, rlen) == 0,
          "1: base f1.bin installed");
    CHECK(read_all_file(f2_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f2_v1) - 1 && memcmp(rbuf, f2_v1, rlen) == 0,
          "1: base f2.bin installed");

    /* 1a. Vital corrupt delta must FAIL and keep installed files 100% intact */
    static const uint8_t bad_delta[] = "PA30_CORRUPT_GARBAGE_BYTES_0123456789";
    DeltaSpec vit_specs[1] = {
        { L"F1", 3, (int)(sizeof(f1_v2) - 1), 0 /* vital */, NULL, bad_delta, sizeof(bad_delta) - 1 }
    };
    CHECK(create_delta_msp(tmp, base_msi, msp_vit, PROD1, L"{B1410099-1111-4111-8111-111111111199}", L"1.0.1", vit_specs, 1),
          "1a: create vital bad .msp");
    r = MsiApplyPatchW(msp_vit, NULL, INSTALLTYPE_DEFAULT, L"");
    CHECK(r != ERROR_SUCCESS, "1a: vital corrupt delta must fail (got %u)", r);
    CHECK(read_all_file(f1_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f1_v1) - 1 && memcmp(rbuf, f1_v1, rlen) == 0,
          "1a: f1.bin intact after vital delta failure");

    /* 1b. Non-vital corrupt delta on F2 (Attributes=1) + valid PA30 delta on F1 -> SUCCEEDS! */
    DeltaSpec nv_specs[2] = {
        { L"F1", 3, (int)(sizeof(f1_v2) - 1), 0, NULL, (const uint8_t *)pa30.lpStart, pa30.uSize },
        { L"F2", 4, (int)(sizeof(f2_v2) - 1), 1 /* msidbPatchAttributesNonVital */, L"F2_BAD_STREAM", bad_delta, sizeof(bad_delta) - 1 }
    };
    CHECK(create_delta_msp(tmp, base_msi, msp_nv, PROD1, L"{B1410010-1111-4111-8111-111111111110}", L"1.0.1", nv_specs, 2),
          "1b: create non-vital + PA30 .msp");
    r = MsiApplyPatchW(msp_nv, NULL, INSTALLTYPE_DEFAULT, L"");
    CHECK(r == ERROR_SUCCESS, "1b: PA30 + non-vital .msp apply r=%u", r);
    CHECK(read_all_file(f1_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f1_v2) - 1 && memcmp(rbuf, f1_v2, rlen) == 0,
          "1b: f1.bin patched by PA30 delta (len=%u)", (unsigned)rlen);
    CHECK(read_all_file(f2_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f2_v1) - 1 && memcmp(rbuf, f2_v1, rlen) == 0,
          "1b: f2.bin preserved when non-vital delta failed");

    /* 1c. PA19 delta with custom StreamRef_ on F2 -> patches f2.bin v1 -> v2! */
    DeltaSpec p19_specs[1] = {
        { L"F2", 5, (int)(sizeof(f2_v2) - 1), 0, L"STREAM_F2_PA19", pa19, pa19_sz }
    };
    CHECK(create_delta_msp(tmp, base_msi, msp_ok, PROD1, L"{B1410011-1111-4111-8111-111111111111}", L"1.0.2", p19_specs, 1),
          "1c: create PA19 .msp");
    r = MsiApplyPatchW(msp_ok, NULL, INSTALLTYPE_DEFAULT, L"");
    CHECK(r == ERROR_SUCCESS, "1c: PA19 .msp apply r=%u", r);
    CHECK(read_all_file(f2_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f2_v2) - 1 && memcmp(rbuf, f2_v2, rlen) == 0,
          "1c: f2.bin patched by PA19 delta (len=%u)", (unsigned)rlen);

    /* 1c2 (R1 #1): read-only MsiOpenProductW must NOT prematurely mutate user-modified disk files,
     * and MsiInstallProductW(base_msi, PATCH=...) on already-installed product must succeed cleanly. */
    static const uint8_t user_mod[] = "USER_LOCAL_EDIT_KEEP_ME";
    CHECK(write_all_file(f1_path, user_mod, sizeof(user_mod) - 1), "1c2: write user-modified f1.bin");
    MSIHANDLE hOpen = 0;
    CHECK(MsiOpenProductW(PROD1, &hOpen) == ERROR_SUCCESS && hOpen != 0, "1c2: MsiOpenProductW");
    if (hOpen) MsiCloseHandle(hOpen);
    CHECK(read_all_file(f1_path, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(user_mod) - 1 && memcmp(rbuf, user_mod, rlen) == 0,
          "1c2: MsiOpenProductW did not mutate f1.bin on disk");
    WCHAR repatch_cmd[MAX_PATH * 2 + 64];
    swprintf(repatch_cmd, MAX_PATH * 2 + 64, L"PATCH=\"%ls\"", msp_ok);
    r = MsiInstallProductW(base_msi, repatch_cmd);
    CHECK(r == ERROR_SUCCESS, "1c2: MsiInstallProductW(PATCH=...) on installed product r=%u", r);

    /* Uninstall PROD1 */
    MsiInstallProductW(base_msi, L"REMOVE=ALL");

    /* 1d. Fresh install with PATCH= combining PA30 (non-ASCII UTF-8 File key F_é, R1 #2) + PA19 directly! */
    static const WCHAR *PROD2 = L"{B1410003-1111-4111-8111-111111111103}";
    static const WCHAR *PKG2  = L"{B1410004-1111-4111-8111-111111111103}";
    WCHAR base2_msi[MAX_PATH], msp_fresh[MAX_PATH], inst2[MAX_PATH], cmd2[MAX_PATH * 2 + 64], f1_p2[MAX_PATH], f2_p2[MAX_PATH];
    swprintf(base2_msi, MAX_PATH, L"%ls\\base2.msi", tmp);
    swprintf(msp_fresh, MAX_PATH, L"%ls\\fresh_delta.msp", tmp);
    swprintf(inst2, MAX_PATH, L"C:\\tt_delta_app2");
    swprintf(f1_p2, MAX_PATH, L"%ls\\f1.bin", inst2);
    swprintf(f2_p2, MAX_PATH, L"%ls\\f2.bin", inst2);
    CHECK(create_base_msi(base2_msi, cab_tmp, PROD2, PKG2, f1_v1, sizeof(f1_v1) - 1, f2_v1, sizeof(f2_v1) - 1, L"tt_delta_app2", L"F_\u00e9"),
          "1d: create base2.msi");
    DeltaSpec both_specs[2] = {
        { L"F_\u00e9", 3, (int)(sizeof(f1_v2) - 1), 0, NULL, (const uint8_t *)pa30.lpStart, pa30.uSize },
        { L"F2", 4, (int)(sizeof(f2_v2) - 1), 0, L"F2_P19", pa19, pa19_sz }
    };
    CHECK(create_delta_msp(tmp, base2_msi, msp_fresh, PROD2, L"{B1410012-1111-4111-8111-111111111112}", L"1.0.1", both_specs, 2),
          "1d: create fresh_delta.msp");
    swprintf(cmd2, MAX_PATH * 2 + 64, L"INSTALLDIR=\"%ls\" PATCH=\"%ls\"", inst2, msp_fresh);
    r = MsiInstallProductW(base2_msi, cmd2);
    CHECK(r == ERROR_SUCCESS, "1d: fresh install with PA30+PA19 PATCH= r=%u", r);
    CHECK(read_all_file(f1_p2, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f1_v2) - 1 && memcmp(rbuf, f1_v2, rlen) == 0,
          "1d: fresh f1.bin patched by PA30");
    CHECK(read_all_file(f2_p2, rbuf, sizeof rbuf, &rlen) && rlen == sizeof(f2_v2) - 1 && memcmp(rbuf, f2_v2, rlen) == 0,
          "1d: fresh f2.bin patched by PA19");
    MsiInstallProductW(base2_msi, L"REMOVE=ALL");

    if (pa30.lpStart) pFree(pa30.lpStart);
    FreeLibrary(hMd);
}

/* ============================================================================
 * 2. src/cryptnet.cpp — S141-OPEN-1 (exact Win11 26100 4-arg ABI)
 * ============================================================================ */
static void test_cryptnet_iri_abi(void)
{
    HMODULE h = LoadLibraryA("cryptnet.dll");
    CHECK(h != NULL, "2: LoadLibrary(cryptnet.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *iri_t)(BOOL, LPCWSTR, DWORD *, LPWSTR);
    typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
    iri_t pIri = (iri_t)(void *)GetProcAddress(h, "I_CryptConvertIriToAsciiOrUnicode");
    iri_fl_t pIriFl = (iri_fl_t)(void *)GetProcAddress(h, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    CHECK(pIri && pIriFl, "2: cryptnet IRI exports");
    if (!pIri || !pIriFl) { FreeLibrary(h); return; }

    WCHAR buf[128];
    DWORD cch = 128;
    SetLastError(0x13572468u);
    CHECK(pIriFl(0, L"https://example.com/a", &cch, buf) && GetLastError() == 0x13572468u &&
          cch == 128 && wcscmp(buf, L"https://example.com/a") == 0,
          "2: WithFlags(0) copy + keep LastError + keep *pcchOut");

    /* Size query (NULL output) & short buffer -> FALSE + NTE_BUFFER_TOO_SMALL (0x80090028) + *pcchOut=22 */
    cch = 0;
    SetLastError(0);
    CHECK(!pIriFl(0, L"https://example.com/a", &cch, NULL) && GetLastError() == 0x80090028u && cch == 22,
          "2: WithFlags(0, NULL out) -> NTE_BUFFER_TOO_SMALL cch=%lu gle=0x%lx", (unsigned long)cch, (unsigned long)GetLastError());

    cch = 4;
    SetLastError(0);
    CHECK(!pIriFl(0, L"https://example.com/a", &cch, buf) && GetLastError() == 0x80090028u && cch == 22,
          "2: WithFlags(0, short buf) -> NTE_BUFFER_TOO_SMALL cch=%lu gle=0x%lx", (unsigned long)cch, (unsigned long)GetLastError());

    /* fToUnicode=0 (0x02000000) on URL with non-ASCII -> FALSE + ERROR_INVALID_NAME (123) */
    cch = 128;
    SetLastError(0);
    CHECK(!pIri(FALSE, L"https://b\u00fccher.example/a", &cch, buf) && GetLastError() == ERROR_INVALID_NAME,
          "2: I_CryptConvertIriToAsciiOrUnicode(0, URL with umlaut) -> ERROR_INVALID_NAME (gle=%lu)", (unsigned long)GetLastError());

    /* fToUnicode=1 (0x00020000) on ASCII xn-- URL -> TRUE + unchanged + keep LastError */
    cch = 128;
    SetLastError(0x13572468u);
    CHECK(pIri(TRUE, L"https://xn--bcher-kva.example/a", &cch, buf) && GetLastError() == 0x13572468u &&
          cch == 128 && wcscmp(buf, L"https://xn--bcher-kva.example/a") == 0,
          "2: I_CryptConvertIriToAsciiOrUnicode(1, xn-- URL) round-trip");

    /* Win11 26100 (S147-RP-01): bare non-ASCII host -> FALSE + ERROR_INVALID_NAME (cch kept);
     * bare xn-- host with fToUnicode=TRUE -> TRUE + unchanged verbatim */
    cch = 128;
    SetLastError(0);
    CHECK(!pIri(FALSE, L"m\u00fcnchen.de", &cch, buf) && GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "2: bare non-ASCII host -> ERROR_INVALID_NAME");
    cch = 128;
    SetLastError(0x13572468u);
    CHECK(pIri(TRUE, L"xn--mnchen-3ya.de", &cch, buf) && GetLastError() == 0x13572468u &&
          wcscmp(buf, L"xn--mnchen-3ya.de") == 0,
          "2: bare Punycode host kept verbatim");

    FreeLibrary(h);
}

/* ============================================================================
 * 3. src/comdlg_print.cpp — S141-OPEN-3 + IPrintDialogCallback + PagePaintHook
 * ============================================================================ */
static int g_cb_initdone = 0, g_cb_handlemsg = 0, g_paint_hook_calls = 0;
static int g_paint_fullpage_calls = 0, g_paint_suppress = 0;
static LPARAM g_cb_init_lp = 0;

typedef struct {
    void **vtbl;
    LONG refs;
} MockPrintCb;

static HRESULT WINAPI mpc_qi(MockPrintCb *s, REFIID riid, void **ppv)
{
    static const GUID IID_IPrintDialogCallback_ = { 0x5852A2C3, 0x6530, 0x11D1, { 0xB6,0xA3,0x00,0x00,0xF8,0x75,0x7B,0xF9 } };
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IPrintDialogCallback_)) {
        s->refs++;
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpc_ar(MockPrintCb *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mpc_rl(MockPrintCb *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mpc_initdone(MockPrintCb *s) { (void)s; g_cb_initdone++; return S_OK; }
static HRESULT WINAPI mpc_selchange(MockPrintCb *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpc_handlemsg(MockPrintCb *s, HWND hDlg, UINT uMsg, WPARAM wParam, LPARAM lParam, LRESULT *pResult)
{
    (void)s; (void)wParam;
    g_cb_handlemsg++;
    if (uMsg == WM_INITDIALOG) {
        g_cb_init_lp = lParam;
        if (pResult) *pResult = 0;
        PostMessageW(hDlg, WM_COMMAND, IDCANCEL, 0);
        return S_OK;
    }
    return S_FALSE;
}
static void *g_mpc_vtbl[6] = { (void *)mpc_qi, (void *)mpc_ar, (void *)mpc_rl, (void *)mpc_initdone, (void *)mpc_selchange, (void *)mpc_handlemsg };

static UINT_PTR CALLBACK psd_setup_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) PostMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
    return 0;
}
static UINT_PTR CALLBACK psd_paint_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)wp; (void)lp;
    if (msg >= WM_PSD_PAGESETUPDLG && msg <= WM_PSD_GREEKTEXTRECT) g_paint_hook_calls++;
    if (msg == WM_PSD_FULLPAGERECT) g_paint_fullpage_calls++;
    if (msg == WM_PSD_PAGESETUPDLG && g_paint_suppress) return 1;
    return 0;
}

static void test_comdlg_print(void)
{
    /* S141-OPEN-3: PrintDlgExW(hwndOwner=NULL, PD_RETURNDEFAULT) -> E_HANDLE */
    PRINTDLGEXW px;
    memset(&px, 0, sizeof px);
    px.lStructSize = sizeof px;
    px.hwndOwner = NULL;
    px.Flags = PD_RETURNDEFAULT;
    px.nStartPage = START_PAGE_GENERAL;
    HRESULT hr = PrintDlgExW(&px);
    CHECK(hr == E_HANDLE, "3: PrintDlgExW(hwndOwner=NULL, PD_RETURNDEFAULT) -> E_HANDLE (got 0x%lx)", (unsigned long)hr);

    HWND owner = CreateWindowW(L"STATIC", L"p0_print_owner", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL, "3: create owner window");
    if (owner) {
        memset(&px, 0, sizeof px);
        px.lStructSize = sizeof px;
        px.hwndOwner = owner;
        px.Flags = PD_RETURNDEFAULT;
        px.nStartPage = START_PAGE_GENERAL;
        hr = PrintDlgExW(&px);
        CHECK(hr == S_OK && px.hDevMode && px.hDevNames, "3: PrintDlgExW(valid owner, PD_RETURNDEFAULT) -> S_OK");
        if (px.hDevMode) GlobalFree(px.hDevMode);
        if (px.hDevNames) GlobalFree(px.hDevNames);

        /* S34 P1 #11 + R1 #3: IPrintDialogCallback invoked with guest (LPARAM)&px (not host print_state *) */
        MockPrintCb cb = { g_mpc_vtbl, 1 };
        g_cb_initdone = 0; g_cb_handlemsg = 0; g_cb_init_lp = 0;
        memset(&px, 0, sizeof px);
        px.lStructSize = sizeof px;
        px.hwndOwner = owner;
        px.Flags = PD_NOPAGENUMS;
        px.nMinPage = 1; px.nMaxPage = 5; px.nCopies = 1;
        px.nStartPage = START_PAGE_GENERAL;
        px.lpCallback = (LPUNKNOWN)&cb;
        hr = PrintDlgExW(&px);
        CHECK(hr == S_OK && px.dwResultAction == PD_RESULT_CANCEL && g_cb_initdone >= 1 &&
              g_cb_handlemsg >= 1 && g_cb_init_lp == (LPARAM)&px && cb.refs == 1,
              "3: PrintDlgExW IPrintDialogCallback hr=0x%lx init=%d msg=%d lp_eq=%d refs=%ld",
              (unsigned long)hr, g_cb_initdone, g_cb_handlemsg, g_cb_init_lp == (LPARAM)&px, (long)cb.refs);

        /* R1 #4 & #5: PrintDlgExW PD_ENABLEPRINTTEMPLATEHANDLE (truncated <18B HGLOBAL rejected safely + lock released) */
        HGLOBAL hSmall = GlobalAlloc(GHND, 8);
        if (hSmall) {
            g_cb_initdone = 0; g_cb_handlemsg = 0;
            memset(&px, 0, sizeof px);
            px.lStructSize = sizeof px;
            px.hwndOwner = owner;
            px.hInstance = (HINSTANCE)hSmall;
            px.Flags = PD_NOPAGENUMS | PD_ENABLEPRINTTEMPLATEHANDLE;
            px.nMinPage = 1; px.nMaxPage = 5; px.nCopies = 1;
            px.nStartPage = START_PAGE_GENERAL;
            px.lpCallback = (LPUNKNOWN)&cb;
            hr = PrintDlgExW(&px);
            CHECK(hr == S_OK && (GlobalFlags(hSmall) & GMEM_LOCKCOUNT) == 0,
                  "3: PrintDlgExW truncated HGLOBAL template safe & unlocked (hr=0x%lx locks=%u)",
                  (unsigned long)hr, (unsigned)(GlobalFlags(hSmall) & GMEM_LOCKCOUNT));
            GlobalFree(hSmall);
        }
        HGLOBAL hTmpl = GlobalAlloc(GHND, 64);
        if (hTmpl) {
            DLGTEMPLATE *dt = (DLGTEMPLATE *)GlobalLock(hTmpl);
            if (dt) {
                dt->style = WS_POPUP | WS_CAPTION;
                dt->cdit = 0; dt->cx = 100; dt->cy = 60;
                GlobalUnlock(hTmpl);
            }
            g_cb_initdone = 0; g_cb_handlemsg = 0;
            memset(&px, 0, sizeof px);
            px.lStructSize = sizeof px;
            px.hwndOwner = owner;
            px.hInstance = (HINSTANCE)hTmpl;
            px.Flags = PD_NOPAGENUMS | PD_ENABLEPRINTTEMPLATEHANDLE;
            px.nMinPage = 1; px.nMaxPage = 5; px.nCopies = 1;
            px.nStartPage = START_PAGE_GENERAL;
            px.lpCallback = (LPUNKNOWN)&cb;
            hr = PrintDlgExW(&px);
            CHECK(hr == S_OK && g_cb_initdone >= 1 && (GlobalFlags(hTmpl) & GMEM_LOCKCOUNT) == 0,
                  "3: PrintDlgExW valid HGLOBAL template invoked & unlocked (hr=0x%lx locks=%u)",
                  (unsigned long)hr, (unsigned)(GlobalFlags(hTmpl) & GMEM_LOCKCOUNT));
            GlobalFree(hTmpl);
        }

        /* S34 P1 #11 + R1 #8: PageSetupDlgW PSD_ENABLEPAGEPAINTHOOK & WM_PSD_PAGESETUPDLG suppression */
        g_paint_hook_calls = 0; g_paint_fullpage_calls = 0; g_paint_suppress = 0;
        PAGESETUPDLGW ps;
        memset(&ps, 0, sizeof ps);
        ps.lStructSize = sizeof ps;
        ps.hwndOwner = owner;
        ps.Flags = PSD_ENABLEPAGESETUPHOOK | PSD_ENABLEPAGEPAINTHOOK | PSD_INHUNDREDTHSOFMILLIMETERS;
        ps.lpfnPageSetupHook = psd_setup_hook;
        ps.lpfnPagePaintHook = psd_paint_hook;
        BOOL bok = PageSetupDlgW(&ps);
        CHECK(!bok && g_paint_hook_calls >= 2 && g_paint_fullpage_calls == 1,
              "3: PageSetupDlgW PSD_ENABLEPAGEPAINTHOOK calls=%d full=%d", g_paint_hook_calls, g_paint_fullpage_calls);

        g_paint_hook_calls = 0; g_paint_fullpage_calls = 0; g_paint_suppress = 1;
        bok = PageSetupDlgW(&ps);
        CHECK(!bok && g_paint_hook_calls == 1 && g_paint_fullpage_calls == 0,
              "3: PageSetupDlgW WM_PSD_PAGESETUPDLG nonzero suppresses FULLPAGERECT (calls=%d full=%d)",
              g_paint_hook_calls, g_paint_fullpage_calls);

        DestroyWindow(owner);
    }
}

/* ============================================================================
 * 4. src/winrt_classes_ext.cpp — Calendar::SetToNow + DataWriter UINT32_MAX + S34 #38
 * ============================================================================ */
/* R1 #6: MediaPlayer handler removing sibling handler + releasing caller's last ref during SetUriSource */
typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    int32_t seen_state;
    void *mp_to_release;
    void *mp_to_remove;
    int64_t tok_to_remove;
} MockMpHandler;
static HRESULT WINAPI mph_qi(MockMpHandler *s, REFIID r, void **p) { (void)s;(void)r;*p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI mph_ar(MockMpHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mph_rl(MockMpHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mph_inv(MockMpHandler *s, void *sender, void *arg)
{
    (void)arg;
    s->calls++;
    if (sender) {
        typedef HRESULT (WINAPI *gs_t)(void *, int32_t *);
        ((gs_t)(*(void ***)sender)[12])(sender, &s->seen_state);
    }
    if (s->mp_to_remove && s->tok_to_remove) {
        typedef HRESULT (WINAPI *rem_t)(void *, int64_t);
        ((rem_t)(*(void ***)s->mp_to_remove)[26])(s->mp_to_remove, s->tok_to_remove);
        s->tok_to_remove = 0;
    }
    if (s->mp_to_release) {
        typedef ULONG (WINAPI *rel_t)(void *);
        void *p = s->mp_to_release;
        s->mp_to_release = NULL;
        ((rel_t)(*(void ***)p)[2])(p);
    }
    return S_OK;
}
static void *g_mph_vtbl[4] = { (void *)mph_qi, (void *)mph_ar, (void *)mph_rl, (void *)mph_inv };

static void test_winrt_ext(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "4: LoadLibrary(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *ra_t)(void *, void **);
    typedef HRESULT (WINAPI *gaf_t)(void *, const GUID *, void **);
    wcs_t pWcs = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    ra_t pRa = (ra_t)(void *)GetProcAddress(cb, "RoActivateInstance");
    gaf_t pGaf = (gaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pRa && pGaf, "4: combase WinRT exports");
    if (!pWcs || !pWds || !pRa || !pGaf) { FreeLibrary(cb); return; }

    /* 4a. S141-OPEN-4: Windows.Globalization.Calendar::SetToNow */
    {
        static const GUID IID_ICalendar = { 0xCA30221D, 0x86D9, 0x40FB, { 0xA2,0x6B,0xD4,0x4E,0xB7,0xCF,0x08,0xEA } };
        void *hs = NULL, *insp = NULL, *cal = NULL;
        pWcs(L"Windows.Globalization.Calendar", 30, &hs);
        HRESULT hr = pRa(hs, &insp);
        pWds(hs);
        CHECK(hr == S_OK && insp != NULL, "4a: RoActivateInstance(Calendar) hr=0x%lx", (unsigned long)hr);
        if (insp) {
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *setmin_t)(void *);
            typedef HRESULT (WINAPI *getdt_t)(void *, int64_t *);
            typedef HRESULT (WINAPI *setnow_t)(void *);
            void **vt = *(void ***)insp;
            hr = ((qi_t)vt[0])(insp, &IID_ICalendar, &cal);
            if (hr == S_OK && cal) {
                void **cvt = *(void ***)cal;
                int64_t dt0 = 0, dt_min = -1, dt_now = 0;
                /* ICalendar vtable: 6=Clone, 7=SetToMin, 8=SetToMax, 9..15=props/getters, 16=GetDateTime, 17=SetDateTime, 18=SetToNow */
                CHECK(((getdt_t)cvt[16])(cal, &dt0) == S_OK && dt0 > 130000000000000000LL,
                      "4a: initial Calendar::GetDateTime > 0 (got %lld)", (long long)dt0);
                CHECK(((setmin_t)cvt[7])(cal) == S_OK && ((getdt_t)cvt[16])(cal, &dt_min) == S_OK && dt_min == -504911232000000000LL,
                      "4a: Calendar::SetToMin -> Gregorian 0001-01-01Z (got %lld)", (long long)dt_min);
                FILETIME ft; GetSystemTimeAsFileTime(&ft);
                int64_t sys_ft = ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
                CHECK(((setnow_t)cvt[18])(cal) == S_OK && ((getdt_t)cvt[16])(cal, &dt_now) == S_OK &&
                      dt_now >= sys_ft - 600000000LL && dt_now <= sys_ft + 600000000LL,
                      "4a: Calendar::SetToNow updates dt_ to current UTC (got %lld, sys %lld)",
                      (long long)dt_now, (long long)sys_ft);
                ((rel_t)cvt[2])(cal);
            }
            ((rel_t)vt[2])(insp);
        }
    }

    /* 4b. triage-p177 #4: DataWriter can_append_locked UINT32_MAX check */
    {
        static const GUID IID_IDataWriter = { 0x64B89265, 0xD341, 0x4922, { 0xB3,0x8A,0xDD,0x4A,0xF8,0x80,0x8C,0x4E } };
        void *hs = NULL, *insp = NULL, *dw = NULL;
        pWcs(L"Windows.Storage.Streams.DataWriter", 34, &hs);
        HRESULT hr = pRa(hs, &insp);
        pWds(hs);
        if (hr == S_OK && insp) {
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *wb_t)(void *, uint8_t);
            typedef HRESULT (WINAPI *wbs_t)(void *, uint32_t, const uint8_t *);
            void **vt = *(void ***)insp;
            if (((qi_t)vt[0])(insp, &IID_IDataWriter, &dw) == S_OK && dw) {
                void **dvt = *(void ***)dw;
                /* IDataWriter: 11=WriteByte, 12=WriteBytes */
                uint8_t dummy = 1;
                CHECK(((wb_t)dvt[11])(dw, 0xAA) == S_OK, "4b: DataWriter WriteByte(1)");
                HRESULT ohr = ((wbs_t)dvt[12])(dw, 0xFFFFFFFFu, &dummy);
                CHECK(ohr == E_POINTER || ohr == E_OUTOFMEMORY, "4b: DataWriter WriteBytes(UINT32_MAX, 1B) rejected safely (got 0x%lx)", (unsigned long)ohr);
                ((rel_t)dvt[2])(dw);
            }
            ((rel_t)vt[2])(insp);
        }
    }

    /* 4c. S34 P1 #38: MediaTranscoder effects + MediaPlayer SetUriSource/state/events */
    {
        static const GUID IID_IMediaPlayer = { 0x381A83CB, 0x6FFF, 0x499B, { 0x8D,0x64,0x28,0x85,0xDF,0xC1,0x24,0x9E } };
        void *hs = NULL, *mp_insp = NULL, *mp = NULL;
        pWcs(L"Windows.Media.Playback.MediaPlayer", 34, &hs);
        if (pRa(hs, &mp_insp) == S_OK && mp_insp) {
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *get_i32_t)(void *, int32_t *);
            typedef HRESULT (WINAPI *set_uri_t)(void *, void *);
            void **vt = *(void ***)mp_insp;
            if (((qi_t)vt[0])(mp_insp, &IID_IMediaPlayer, &mp) == S_OK && mp) {
                void **mvt = *(void ***)mp;
                /* Create Windows.Foundation.Uri("https://example.com/clip.mp4") */
                static const GUID IID_IUriRuntimeClassFactory = { 0x44A9796F, 0x723E, 0x4FDF, { 0xA2,0x18,0x03,0x3E,0x75,0xB0,0xC0,0x84 } };
                void *uhs = NULL, *uf = NULL, *raw = NULL, *uri_obj = NULL;
                pWcs(L"Windows.Foundation.Uri", 22, &uhs);
                if (pGaf(uhs, &IID_IUriRuntimeClassFactory, &uf) == S_OK && uf) {
                    typedef HRESULT (WINAPI *mk_uri_t)(void *, void *, void **);
                    pWcs(L"https://example.com/clip.mp4", 28, &raw);
                    ((mk_uri_t)(*(void ***)uf)[6])(uf, raw, &uri_obj);
                    pWds(raw);
                    ((rel_t)(*(void ***)uf)[2])(uf);
                }
                pWds(uhs);
                CHECK(uri_obj != NULL, "4c: create Windows.Foundation.Uri");
                if (uri_obj) {
                    /* IMediaPlayer: 12=get_CurrentState, 25=add_MediaOpened, 26=remove_MediaOpened, 45=Play, 46=Pause, 47=SetUriSource */
                    typedef HRESULT (WINAPI *add_ev_t)(void *, void *, int64_t *);
                    MockMpHandler h1 = { g_mph_vtbl, 1, 0, -1, NULL, NULL, 0 };
                    MockMpHandler h2 = { g_mph_vtbl, 1, 0, -1, NULL, NULL, 0 };
                    int64_t tok1 = 0, tok2 = 0;
                    CHECK(((add_ev_t)mvt[25])(mp, &h1, &tok1) == S_OK && tok1 != 0, "4c: add_MediaOpened h1");
                    CHECK(((add_ev_t)mvt[25])(mp, &h2, &tok2) == S_OK && tok2 != 0, "4c: add_MediaOpened h2");
                    /* R1 #6: h1 removes h2 AND releases caller's last ref on mp/mp_insp during SetUriSource */
                    ((rel_t)vt[2])(mp_insp);
                    mp_insp = NULL;
                    h1.mp_to_remove = mp;
                    h1.tok_to_remove = tok2;
                    h1.mp_to_release = mp;
                    CHECK(((set_uri_t)mvt[47])(mp, uri_obj) == S_OK, "4c: MediaPlayer::SetUriSource with re-entrant remove+release");
                    mp = NULL;
                    CHECK(h1.calls == 1 && h2.calls == 1 && (h1.seen_state == 3 || h1.seen_state == 4) && h1.refs == 1 && h2.refs == 1,
                          "4c: MediaPlayer re-entrant handlers safe (h1=%d/st=%d/%ld h2=%d/%ld)",
                          h1.calls, h1.seen_state, (long)h1.refs, h2.calls, (long)h2.refs);
                    ((rel_t)(*(void ***)uri_obj)[2])(uri_obj);
                }
                if (mp) ((rel_t)mvt[2])(mp);
            }
            if (mp_insp) ((rel_t)vt[2])(mp_insp);
        }
        pWds(hs);
    }

    FreeLibrary(cb);
}

/* ============================================================================
 * 5. src/shlwapi_assoc.cpp — S141-OPEN-5 (missing verb -> 0x80070483)
 * ============================================================================ */
static void test_shlwapi_assoc(void)
{
    HKEY k = NULL, kc = NULL;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaP0AssocTest\\shell\\open\\command", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kc, NULL);
    if (kc) {
        const WCHAR *cmd = L"\"C:\\p0app.exe\" \"%1\"";
        RegSetValueExW(kc, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)));
        RegCloseKey(kc);
    }
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaP0AssocTest", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        WCHAR out[128]; DWORD n = 128;
        HRESULT hr = AssocQueryStringByKeyW(0, ASSOCSTR_COMMAND, k, L"no_such_verb_1440", out, &n);
        CHECK(hr == (HRESULT)0x80070483u, "5: AssocQueryStringByKeyW missing verb -> 0x80070483 (got 0x%lx)", (unsigned long)hr);
        RegCloseKey(k);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaP0AssocTest");
}

/* ============================================================================
 * 6. src/oledlg.cpp — S141-OPEN-6 + OleUICanConvertOrActivateAs + OleUIUpdateLinksW
 * ============================================================================ */
static int g_links_updated = 0;
typedef struct { void **vtbl; LONG refs; DWORD next_idx; } MockLinkCntr;
static HRESULT WINAPI mlc_qi(MockLinkCntr *s, REFIID r, void **p) { (void)s;(void)r;*p=NULL; return E_NOINTERFACE; }
static ULONG WINAPI mlc_ar(MockLinkCntr *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mlc_rl(MockLinkCntr *s) { return (ULONG)--s->refs; }
static DWORD WINAPI mlc_next(MockLinkCntr *s, DWORD dwLink)
{
    (void)s;
    if (dwLink == 0) return 10;
    if (dwLink == 10) return 20;
    return 0;
}
static HRESULT WINAPI mlc_stub(MockLinkCntr *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mlc_update(MockLinkCntr *s, DWORD dwLink, BOOL bErr, BOOL bUpd)
{
    (void)s; (void)bErr; (void)bUpd;
    if (dwLink == 10 || dwLink == 20) { g_links_updated++; return S_OK; }
    return E_FAIL;
}
static void *g_mlc_vtbl[12] = {
    (void *)mlc_qi, (void *)mlc_ar, (void *)mlc_rl,
    (void *)mlc_next,   /* slot 3: GetNextLink */
    (void *)mlc_stub,   /* 4: SetLinkUpdateOptions */
    (void *)mlc_stub,   /* 5: GetLinkUpdateOptions */
    (void *)mlc_stub,   /* 6: SetLinkSource */
    (void *)mlc_stub,   /* 7: GetLinkSource */
    (void *)mlc_stub,   /* 8: OpenLinkSource */
    (void *)mlc_update, /* 9: UpdateLink */
    (void *)mlc_stub,   /* 10: CancelLink */
    (void *)mlc_stub
};

static void test_oledlg(void)
{
    HMODULE h = LoadLibraryA("oledlg.dll");
    CHECK(h != NULL, "6: LoadLibrary(oledlg.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *add_verb_w_t)(void *, LPCWSTR, HMENU, UINT, UINT, UINT, BOOL, UINT, HMENU *);
    typedef BOOL (WINAPI *can_conv_t)(const GUID *, BOOL, WORD);
    typedef BOOL (WINAPI *upd_links_t)(void *, HWND, LPWSTR, int);
    add_verb_w_t pAdd = (add_verb_w_t)(void *)GetProcAddress(h, "OleUIAddVerbMenuW");
    can_conv_t pCan = (can_conv_t)(void *)GetProcAddress(h, "OleUICanConvertOrActivateAs");
    upd_links_t pUpd = (upd_links_t)(void *)GetProcAddress(h, "OleUIUpdateLinksW");
    CHECK(pAdd && pCan && pUpd, "6: oledlg exports");

    /* S141-OPEN-6: lphMenu == NULL still inserts disabled item into hMenu */
    if (pAdd) {
        HMENU hm = CreatePopupMenu();
        BOOL r = pAdd(NULL, NULL, hm, 0, 100, 200, FALSE, 0, NULL);
        CHECK(!r && GetMenuItemCount(hm) == 1, "6: OleUIAddVerbMenuW(lphMenu=NULL) inserts disabled item (r=%d cnt=%d)",
              r, GetMenuItemCount(hm));
        DestroyMenu(hm);
    }

    /* S34 P1 #40: OleUICanConvertOrActivateAs reads Conversion\Readwritable\Main */
    if (pCan) {
        static const GUID kTestClsid = { 0xD1410099, 0x1234, 0x4567, { 0x89,0xAB,0xCD,0xEF,0x01,0x23,0x45,0x67 } };
        HKEY hk = NULL;
        RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{D1410099-1234-4567-89AB-CDEF01234567}\\Conversion\\Readwritable\\Main",
                        0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        if (hk) {
            const WCHAR *fmts = L"1,13"; /* CF_TEXT, CF_UNICODETEXT */
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)fmts, (DWORD)((wcslen(fmts) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);
        }
        CHECK(pCan(&kTestClsid, FALSE, CF_UNICODETEXT) == TRUE, "6: OleUICanConvertOrActivateAs matches CF_UNICODETEXT");
        CHECK(pCan(&kTestClsid, FALSE, 9999) == FALSE, "6: OleUICanConvertOrActivateAs rejects unmatched format");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{D1410099-1234-4567-89AB-CDEF01234567}");
    }

    /* S34 P1 #40: OleUIUpdateLinksW invokes GetNextLink + UpdateLink */
    if (pUpd) {
        MockLinkCntr cntr = { g_mlc_vtbl, 1, 0 };
        g_links_updated = 0;
        CHECK(pUpd(&cntr, NULL, L"Links", 2) == TRUE && g_links_updated == 2,
              "6: OleUIUpdateLinksW updated %d links (want 2)", g_links_updated);
    }

    FreeLibrary(h);
}

/* ============================================================================
 * 7. src/rtl_ext.cpp — S141-OPEN-8 (RtlDuplicateUnicodeString(NULL) -> STATUS_SUCCESS)
 * ============================================================================ */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_T;

static void test_rtl_dup_null(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *dup_t)(ULONG, const USTR_T *, USTR_T *);
    typedef void (WINAPI *free_t)(USTR_T *);
    dup_t pDup = (dup_t)(void *)GetProcAddress(nt, "RtlDuplicateUnicodeString");
    free_t pFree = (free_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pDup && pFree, "7: RtlDuplicateUnicodeString exports");
    if (!pDup || !pFree) return;

    USTR_T d = { 9, 9, (WCHAR *)(uintptr_t)0x1234 };
    LONG st = pDup(0, NULL, &d);
    CHECK(st == 0 && d.Length == 0 && d.MaximumLength == 0 && d.Buffer == NULL,
          "7: RtlDuplicateUnicodeString(0, NULL) st=0x%lx", (unsigned long)st);

    memset(&d, 0, sizeof d);
    st = pDup(3, NULL, &d);
    CHECK(st == 0 && d.Length == 0 && d.MaximumLength == 2 && d.Buffer != NULL && d.Buffer[0] == 0,
          "7: RtlDuplicateUnicodeString(3, NULL) st=0x%lx max=%u", (unsigned long)st, d.MaximumLength);
    if (d.Buffer) pFree(&d);
}

/* ============================================================================
 * 8. src/user32_display.cpp — S141-OPEN-11 (GetSystemMetrics(0) preserves LastError)
 * ============================================================================ */
static void test_getsystemmetrics_gle(void)
{
    SetLastError(0x13572468u);
    int cx = GetSystemMetrics(SM_CXSCREEN);
    DWORD gle = GetLastError();
    CHECK(cx > 0 && gle == 0x13572468u, "8: GetSystemMetrics(0)=%d gle=0x%lx (want 0x13572468)", cx, (unsigned long)gle);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_msi_binary_delta_msp();
    test_cryptnet_iri_abi();
    test_comdlg_print();
    test_winrt_ext();
    test_shlwapi_assoc();
    test_oledlg();
    test_rtl_dup_null();
    test_getsystemmetrics_gle();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_P0_FINAL_S141_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P0_FINAL_S141_1440 OK\n");
    return 0;
}
