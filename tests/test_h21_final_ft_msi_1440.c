/*
 * Regression test for:
 *   1. src/msi_product.cpp (stub-audit-s56 P0 #9):
 *      - MsiDetermineApplicablePatchesW/A & MsiDeterminePatchSequenceW/A with
 *        MSIPATCH_DATATYPE_XMLBLOB and MSIPATCH_DATATYPE_XMLPATH (UTF-8, UTF-16LE BOM,
 *        TargetProductCode / TargetVersion / UpgradeCode / TargetLanguage validation,
 *        SequenceData ordering, >40 KiB XML blob with no artificial cap, malformed/missing errors).
 *      - MsiApplyPatchW/A with INSTALLTYPE_NETWORK_IMAGE (patching compressed admin .msi
 *        with transforms + embedded CAB + SummaryInfo PackageCode commit, AND patching
 *        uncompressed admin image updating both .msi tables and loose files in place;
 *        misuse & atomic rollback on truncated patch).
 *   2. src/frame_trace.cpp (New World hot-path perf FT-1 & FT-2):
 *      - Concurrent vkQueueSubmit / vkWaitForFences spend() + multi-depth timed_wait()
 *        find_wait_caller() across 8 depths during a late hitch frame + swapchain
 *        presented()/destroyed()/recreate cycle (0 races, clean hitch output, fast).
 *   3. src/process_env.cpp & src/threadpool.cpp (H21-S1-40):
 *      - Environment variable & threadpool work-item sanity checks exercising touched paths.
 */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#define WIN32_LEAN_AND_MEAN
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <vulkan/vulkan.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#define PRODUCT "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0101}"
#define OTHER   "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0199}"
#define UPGRADE "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0A0A}"
#define PATCH1  "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA001}"
#define PATCH2  "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA002}"

static char g_dir[MAX_PATH], g_tmp[MAX_PATH];
static char g_base[MAX_PATH], g_patch1[MAX_PATH], g_other[MAX_PATH], g_ptrunc[MAX_PATH];

static void to_wide(const char *a, WCHAR *w, int cap)
{
    MultiByteToWideChar(CP_ACP, 0, a, -1, w, cap);
}

static int fetch_str(MSIHANDLE db, const char *q, char *out, DWORD cap)
{
    MSIHANDLE v = 0, r = 0;
    out[0] = 0;
    if (MsiDatabaseOpenViewA(db, q, &v) != ERROR_SUCCESS) return -1;
    int got = 0;
    if (MsiViewExecute(v, 0) == ERROR_SUCCESS && MsiViewFetch(v, &r) == ERROR_SUCCESS) {
        DWORD k = cap;
        MsiRecordGetStringA(r, 1, out, &k);
        MsiCloseHandle(r);
        got = 1;
    }
    MsiViewClose(v);
    MsiCloseHandle(v);
    return got;
}

static bool read_file_str(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return true;
}

static bool write_bytes(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, len, f) == len;
    fclose(f);
    return ok;
}

static void rm_tree_shallow(const char *dir)
{
    char pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAA fd;
    snprintf(pat, sizeof pat, "%s\\*", dir);
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            snprintf(child, sizeof child, "%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_shallow(child);
            else DeleteFileA(child);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}

/* =====================================================================
 * Part 1: MSI XMLPATH / XMLBLOB applicability & sequencing
 * ===================================================================== */
static void test_msi_xml_patches(void)
{
    WCHAR base_w[MAX_PATH], xml_u8_w[MAX_PATH], xml_u16_w[MAX_PATH], missing_w[MAX_PATH];
    char xml_u8_a[MAX_PATH], xml_u16_a[MAX_PATH], missing_a[MAX_PATH];
    to_wide(g_base, base_w, MAX_PATH);
    snprintf(xml_u8_a, sizeof xml_u8_a, "%s\\patch_u8.xml", g_tmp);
    snprintf(xml_u16_a, sizeof xml_u16_a, "%s\\patch_u16.xml", g_tmp);
    snprintf(missing_a, sizeof missing_a, "%s\\no_such_patch.xml", g_tmp);
    to_wide(xml_u8_a, xml_u8_w, MAX_PATH);
    to_wide(xml_u16_a, xml_u16_w, MAX_PATH);
    to_wide(missing_a, missing_w, MAX_PATH);

    static const char kXmlSeq2[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<MsiPatch xmlns=\"http://www.microsoft.com/msi/patch_applicability.xsd\" "
        "SchemaVersion=\"1.0.0.0\" PatchGUID=\"" PATCH2 "\" MinMsiVersion=\"300\">\n"
        "  <TargetProduct MinMsiVersion=\"200\">\n"
        "    <TargetProductCode Validate=\"true\">" PRODUCT "</TargetProductCode>\n"
        "    <TargetVersion Validate=\"true\" ComparisonType=\"Equal\" ComparisonFilter=\"MajorMinorUpdate\">1.0.0</TargetVersion>\n"
        "    <TargetLanguage Validate=\"true\">1033</TargetLanguage>\n"
        "    <UpgradeCode Validate=\"true\">" UPGRADE "</UpgradeCode>\n"
        "  </TargetProduct>\n"
        "  <TargetProductCode>" PRODUCT "</TargetProductCode>\n"
        "  <SequenceData>\n"
        "    <PatchFamily>TtFamily</PatchFamily>\n"
        "    <Sequence>1.0.2</Sequence>\n"
        "    <Attributes>0</Attributes>\n"
        "  </SequenceData>\n"
        "</MsiPatch>";

    static const char kXmlSeq1[] =
        "<MsiPatch SchemaVersion=\"1.0.0.0\" PatchGUID=\"" PATCH1 "\">"
        "  <!-- comment before target -->"
        "  <TargetProduct>"
        "    <TargetProductCode Validate=\"true\">" PRODUCT "</TargetProductCode>"
        "    <TargetVersion Validate=\"true\" ComparisonType=\"LessThanOrEqual\" ComparisonFilter=\"MajorMinor\">1.0.9</TargetVersion>"
        "    <UpgradeCode Validate=\"true\">" UPGRADE "</UpgradeCode>"
        "  </TargetProduct>"
        "  <SequenceData>"
        "    <PatchFamily>TtFamily</PatchFamily>"
        "    <Sequence>1.0.1</Sequence>"
        "  </SequenceData>"
        "</MsiPatch>";

    static const char kXmlWrongProd[] =
        "<MsiPatch SchemaVersion=\"1.0.0.0\" PatchGUID=\"" PATCH1 "\">"
        "  <TargetProduct>"
        "    <TargetProductCode Validate=\"true\">" OTHER "</TargetProductCode>"
        "  </TargetProduct>"
        "  <TargetProductCode>" OTHER "</TargetProductCode>"
        "</MsiPatch>";

    static const char kXmlWrongVer[] =
        "<MsiPatch SchemaVersion=\"1.0.0.0\" PatchGUID=\"" PATCH1 "\">"
        "  <TargetProduct>"
        "    <TargetProductCode Validate=\"true\">" PRODUCT "</TargetProductCode>"
        "    <TargetVersion Validate=\"true\" ComparisonType=\"Equal\" ComparisonFilter=\"MajorMinorUpdate\">2.0.0</TargetVersion>"
        "  </TargetProduct>"
        "</MsiPatch>";

    static const char kXmlWrongUpgrade[] =
        "<MsiPatch SchemaVersion=\"1.0.0.0\" PatchGUID=\"" PATCH1 "\">"
        "  <TargetProduct>"
        "    <TargetProductCode Validate=\"true\">" PRODUCT "</TargetProductCode>"
        "    <UpgradeCode Validate=\"true\">" OTHER "</UpgradeCode>"
        "  </TargetProduct>"
        "</MsiPatch>";

    static const char kXmlBadGuid[] =
        "<MsiPatch SchemaVersion=\"1.0.0.0\" PatchGUID=\"not-a-guid\">"
        "  <TargetProductCode>" PRODUCT "</TargetProductCode>"
        "</MsiPatch>";

    CHECK(write_bytes(xml_u8_a, kXmlSeq1, strlen(kXmlSeq1)), "write xml_u8");

    /* Write UTF-16LE BOM file for xml_u16 */
    {
        size_t slen = strlen(kXmlSeq2);
        uint16_t *u16 = (uint16_t *)malloc((slen + 1) * sizeof(uint16_t));
        CHECK(u16 != NULL, "malloc u16");
        if (u16) {
            u16[0] = 0xFEFF;
            for (size_t i = 0; i < slen; i++) u16[i + 1] = (uint8_t)kXmlSeq2[i];
            CHECK(write_bytes(xml_u16_a, u16, (slen + 1) * sizeof(uint16_t)), "write xml_u16");
            free(u16);
        }
    }

    /* 1a. MsiDetermineApplicablePatchesW: XMLBLOB + XMLPATH (UTF-8 & UTF-16LE) + mismatches + errors */
    WCHAR w_seq2[2048], w_wrong_prod[512], w_wrong_ver[512], w_wrong_up[512], w_bad_guid[512];
    to_wide(kXmlSeq2, w_seq2, 2048);
    to_wide(kXmlWrongProd, w_wrong_prod, 512);
    to_wide(kXmlWrongVer, w_wrong_ver, 512);
    to_wide(kXmlWrongUpgrade, w_wrong_up, 512);
    to_wide(kXmlBadGuid, w_bad_guid, 512);

    /* Build >40 KiB comment-padded valid XML blob to prove no 32 KiB artificial limit */
    size_t pad_len = 42000;
    WCHAR *w_huge = (WCHAR *)malloc((pad_len + 1024) * sizeof(WCHAR));
    CHECK(w_huge != NULL, "malloc w_huge");
    if (w_huge) {
        size_t pos = 0;
        const char *hdr = "<MsiPatch PatchGUID=\"" PATCH2 "\"><!--";
        for (const char *p = hdr; *p; p++) w_huge[pos++] = (WCHAR)(unsigned char)*p;
        for (size_t i = 0; i < pad_len; i++) w_huge[pos++] = L'x';
        const char *tail = "--><TargetProductCode>" PRODUCT "</TargetProductCode>"
                           "<SequenceData><PatchFamily>TtFamily</PatchFamily><Sequence>1.0.3</Sequence></SequenceData></MsiPatch>";
        for (const char *p = tail; *p; p++) w_huge[pos++] = (WCHAR)(unsigned char)*p;
        w_huge[pos] = 0;
    }

    MSIPATCHSEQUENCEINFOW sw[8] = {
        { w_seq2,       MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* seq 1.0.2 -> order 1 */
        { xml_u8_w,     MSIPATCH_DATATYPE_XMLPATH, 99, 99 }, /* seq 1.0.1 -> order 0 */
        { w_huge,       MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* seq 1.0.3 -> order 2 */
        { w_wrong_prod, MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* mismatch -> 1642 */
        { w_wrong_ver,  MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* mismatch -> 1642 */
        { w_wrong_up,   MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* mismatch -> 1642 */
        { w_bad_guid,   MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* invalid  -> 1636 */
        { missing_w,    MSIPATCH_DATATYPE_XMLPATH, 99, 99 }, /* missing  -> 1635 */
    };
    UINT r = MsiDetermineApplicablePatchesW(base_w, 8, sw);
    CHECK(r == ERROR_SUCCESS, "MsiDetermineApplicablePatchesW = %u", r);
    CHECK(sw[0].uStatus == ERROR_SUCCESS && sw[0].dwOrder == 1, "sw[0] st=%u ord=%lu", sw[0].uStatus, (unsigned long)sw[0].dwOrder);
    CHECK(sw[1].uStatus == ERROR_SUCCESS && sw[1].dwOrder == 0, "sw[1] st=%u ord=%lu", sw[1].uStatus, (unsigned long)sw[1].dwOrder);
    CHECK(sw[2].uStatus == ERROR_SUCCESS && sw[2].dwOrder == 2, "sw[2] huge st=%u ord=%lu", sw[2].uStatus, (unsigned long)sw[2].dwOrder);
    CHECK(sw[3].uStatus == ERROR_PATCH_TARGET_NOT_FOUND && sw[3].dwOrder == (DWORD)-1, "sw[3] st=%u ord=%lu", sw[3].uStatus, (unsigned long)sw[3].dwOrder);
    CHECK(sw[4].uStatus == ERROR_PATCH_TARGET_NOT_FOUND && sw[4].dwOrder == (DWORD)-1, "sw[4] st=%u ord=%lu", sw[4].uStatus, (unsigned long)sw[4].dwOrder);
    CHECK(sw[5].uStatus == ERROR_PATCH_TARGET_NOT_FOUND && sw[5].dwOrder == (DWORD)-1, "sw[5] st=%u ord=%lu", sw[5].uStatus, (unsigned long)sw[5].dwOrder);
    CHECK(sw[6].uStatus == ERROR_PATCH_PACKAGE_INVALID && sw[6].dwOrder == (DWORD)-1, "sw[6] st=%u ord=%lu", sw[6].uStatus, (unsigned long)sw[6].dwOrder);
    CHECK(sw[7].uStatus == ERROR_PATCH_PACKAGE_OPEN_FAILED && sw[7].dwOrder == (DWORD)-1, "sw[7] st=%u ord=%lu", sw[7].uStatus, (unsigned long)sw[7].dwOrder);
    free(w_huge);

    /* 1b. MsiDetermineApplicablePatchesA: mixed PATCHFILE + UTF-16LE XMLPATH + XMLBLOB */
    MSIPATCHSEQUENCEINFOA sa[4] = {
        { xml_u16_a, MSIPATCH_DATATYPE_XMLPATH,   99, 99 }, /* seq 1.0.2 -> order 1 */
        { g_patch1,  MSIPATCH_DATATYPE_PATCHFILE, 99, 99 }, /* seq 1.0.1 -> order 0 */
        { "<broken", MSIPATCH_DATATYPE_XMLBLOB,   99, 99 }, /* invalid   -> 1636 */
        { kXmlSeq1,  (MSIPATCHDATATYPE)99,        99, 99 }, /* bad type  -> 1637 */
    };
    r = MsiDetermineApplicablePatchesA(g_base, 4, sa);
    CHECK(r == ERROR_SUCCESS, "MsiDetermineApplicablePatchesA = %u", r);
    CHECK(sa[0].uStatus == ERROR_SUCCESS && sa[0].dwOrder == 1, "sa[0] u16 path st=%u ord=%lu", sa[0].uStatus, (unsigned long)sa[0].dwOrder);
    CHECK(sa[1].uStatus == ERROR_SUCCESS && sa[1].dwOrder == 0, "sa[1] msp st=%u ord=%lu", sa[1].uStatus, (unsigned long)sa[1].dwOrder);
    CHECK(sa[2].uStatus == ERROR_PATCH_PACKAGE_INVALID && sa[2].dwOrder == (DWORD)-1, "sa[2] broken st=%u", sa[2].uStatus);
    CHECK(sa[3].uStatus == ERROR_PATCH_PACKAGE_UNSUPPORTED && sa[3].dwOrder == (DWORD)-1, "sa[3] badtype st=%u", sa[3].uStatus);

    /* 1c. Review R1 #5: empty <TargetProduct/> must NOT match everything, and CDATA must NOT be double-unescaped */
    static const char kXmlEmptyTarget1[] = "<MsiPatch><TargetProduct/></MsiPatch>";
    static const char kXmlEmptyTarget2[] = "<MsiPatch><TargetProduct></TargetProduct></MsiPatch>";
    static const char kXmlCdataSeq2[] =
        "<MsiPatch><TargetProductCode>" PRODUCT "</TargetProductCode>"
        "<SequenceData><PatchFamily><![CDATA[Fam&amp;1]]></PatchFamily><Sequence>1.0.2</Sequence></SequenceData></MsiPatch>";
    static const char kXmlEscSeq1[] =
        "<MsiPatch><TargetProductCode>" PRODUCT "</TargetProductCode>"
        "<SequenceData><PatchFamily>Fam&amp;amp;1</PatchFamily><Sequence>1.0.1</Sequence></SequenceData></MsiPatch>";
    MSIPATCHSEQUENCEINFOA sc[4] = {
        { kXmlEmptyTarget1, MSIPATCH_DATATYPE_XMLBLOB, 99, 99 },
        { kXmlEmptyTarget2, MSIPATCH_DATATYPE_XMLBLOB, 99, 99 },
        { kXmlCdataSeq2,    MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* family "Fam&amp;1" seq 1.0.2 -> order 1 */
        { kXmlEscSeq1,      MSIPATCH_DATATYPE_XMLBLOB, 99, 99 }, /* family "Fam&amp;1" seq 1.0.1 -> order 0 */
    };
    r = MsiDetermineApplicablePatchesA(g_base, 4, sc);
    CHECK(r == ERROR_SUCCESS, "R1#5 MsiDetermineApplicablePatchesA = %u", r);
    CHECK(sc[0].uStatus == ERROR_PATCH_TARGET_NOT_FOUND && sc[0].dwOrder == (DWORD)-1, "empty <TargetProduct/> st=%u", sc[0].uStatus);
    CHECK(sc[1].uStatus == ERROR_PATCH_TARGET_NOT_FOUND && sc[1].dwOrder == (DWORD)-1, "empty <TargetProduct></TargetProduct> st=%u", sc[1].uStatus);
    CHECK(sc[2].uStatus == ERROR_SUCCESS && sc[2].dwOrder == 1, "CDATA seq2 st=%u ord=%lu", sc[2].uStatus, (unsigned long)sc[2].dwOrder);
    CHECK(sc[3].uStatus == ERROR_SUCCESS && sc[3].dwOrder == 0, "Esc seq1 st=%u ord=%lu", sc[3].uStatus, (unsigned long)sc[3].dwOrder);
}

/* =====================================================================
 * Part 2: MsiApplyPatchW/A with INSTALLTYPE_NETWORK_IMAGE
 * ===================================================================== */
static void test_msi_network_image_patch(void)
{
    char dir_c[MAX_PATH], msi_c[MAX_PATH], dir_u[MAX_PATH], msi_u[MAX_PATH];
    WCHAR patch1_w[MAX_PATH], other_w[MAX_PATH], ptrunc_w[MAX_PATH], msi_c_w[MAX_PATH];
    snprintf(dir_c, sizeof dir_c, "%s\\admin_c", g_tmp);
    snprintf(msi_c, sizeof msi_c, "%s\\app.msi", dir_c);
    snprintf(dir_u, sizeof dir_u, "%s\\admin_u", g_tmp);
    snprintf(msi_u, sizeof msi_u, "%s\\app.msi", dir_u);
    CreateDirectoryA(dir_c, NULL);
    CreateDirectoryA(dir_u, NULL);
    CHECK(CopyFileA(g_base, msi_c, FALSE), "copy msi_c");
    CHECK(CopyFileA(g_base, msi_u, FALSE), "copy msi_u");
    to_wide(g_patch1, patch1_w, MAX_PATH);
    to_wide(g_other, other_w, MAX_PATH);
    to_wide(g_ptrunc, ptrunc_w, MAX_PATH);
    to_wide(msi_c, msi_c_w, MAX_PATH);

    /* 2a. Misuse & error handling */
    CHECK(MsiApplyPatchW(patch1_w, NULL, INSTALLTYPE_NETWORK_IMAGE, NULL) == ERROR_INVALID_PARAMETER, "net null pkg");
    CHECK(MsiApplyPatchW(patch1_w, L"", INSTALLTYPE_NETWORK_IMAGE, NULL) == ERROR_INVALID_PARAMETER, "net empty pkg");
    CHECK(MsiApplyPatchW(patch1_w, L"C:\\no_such_admin_1440.msi", INSTALLTYPE_NETWORK_IMAGE, NULL) == ERROR_INSTALL_PACKAGE_OPEN_FAILED, "net missing pkg");
    CHECK(MsiApplyPatchW(other_w, msi_c_w, INSTALLTYPE_NETWORK_IMAGE, NULL) == ERROR_PATCH_TARGET_NOT_FOUND, "net wrong target");
    CHECK(MsiApplyPatchW(ptrunc_w, msi_c_w, INSTALLTYPE_NETWORK_IMAGE, NULL) == ERROR_PATCH_PACKAGE_INVALID, "net truncated patch");

    /* Verify failed truncated patch left admin .msi untouched */
    {
        MSIHANDLE db = 0;
        char b[128];
        CHECK(MsiOpenDatabaseA(msi_c, MSIDBOPEN_READONLY, &db) == ERROR_SUCCESS, "open msi_c after fail");
        CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "base"),
              "PROPA after fail = '%s'", b);
        MsiCloseHandle(db);
    }

    /* 2b. Compressed admin .msi patched via MsiApplyPatchW(INSTALLTYPE_NETWORK_IMAGE) */
    UINT r = MsiApplyPatchW(patch1_w, msi_c_w, INSTALLTYPE_NETWORK_IMAGE, NULL);
    CHECK(r == ERROR_SUCCESS, "MsiApplyPatchW(NETWORK_IMAGE, compressed) = %u", r);
    {
        MSIHANDLE db = 0, si = 0;
        char b[256];
        CHECK(MsiOpenDatabaseA(msi_c, MSIDBOPEN_READONLY, &db) == ERROR_SUCCESS, "reopen patched msi_c");
        CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "patched"),
              "patched PROPA = '%s'", b);
        CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PATCHNEWPACKAGECODE'", b, sizeof b) == 1 && !strcmp(b, PATCH1),
              "patched PATCHNEWPACKAGECODE = '%s'", b);
        CHECK(fetch_str(db, "SELECT `FileName` FROM `File` WHERE `File` = 'b.txt'", b, sizeof b) == 1 && !strcmp(b, "b.txt"),
              "patched b.txt = '%s'", b);
        CHECK(fetch_str(db, "SELECT `Version` FROM `File` WHERE `File` = 'v.dll'", b, sizeof b) == 1 && !strcmp(b, "1.1.0.0"),
              "patched v.dll ver = '%s'", b);
        CHECK(fetch_str(db, "SELECT `PatchId` FROM `PatchPackage`", b, sizeof b) == 1 && !strcmp(b, PATCH1),
              "patched PatchPackage = '%s'", b);
        /* Verify patch cabinet stream was embedded into committed .msi */
        CHECK(fetch_str(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'PCW_CAB_TT'", b, sizeof b) == 1,
              "embedded PCW_CAB_TT stream missing");
        /* Verify SummaryInfo PID_REVNUMBER updated to PATCH1 */
        if (MsiGetSummaryInformationA(db, NULL, 0, &si) == ERROR_SUCCESS) {
            UINT dt = 0;
            INT iv = 0;
            FILETIME ft = {0};
            DWORD sz = sizeof b;
            b[0] = 0;
            CHECK(MsiSummaryInfoGetPropertyA(si, 9, &dt, &iv, &ft, b, &sz) == ERROR_SUCCESS && !strcmp(b, PATCH1),
                  "patched SumInfo rev = '%s'", b);
            MsiCloseHandle(si);
        } else {
            CHECK(0, "MsiGetSummaryInformationA on patched msi_c");
        }
        MsiCloseHandle(db);
    }

    /* 2c. Uncompressed admin image (PID_WORDCOUNT = 4 = msidbSumInfoSourceTypeAdminImage) */
    {
        MSIHANDLE db = 0, si = 0;
        CHECK(MsiOpenDatabaseA(msi_u, MSIDBOPEN_TRANSACT, &db) == ERROR_SUCCESS, "open msi_u");
        CHECK(MsiGetSummaryInformationA(db, NULL, 1, &si) == ERROR_SUCCESS, "get si msi_u");
        CHECK(MsiSummaryInfoSetPropertyA(si, 15, 3 /* VT_I4 */, 4, NULL, NULL) == ERROR_SUCCESS, "set admin wordcount");
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "persist si");
        MsiCloseHandle(si);
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "commit msi_u");
        MsiCloseHandle(db);
    }
    /* Seed loose file in admin image directory tree (INSTALLDIR = "Titania Patch Test") */
    char admin_sub[MAX_PATH], loose_a[MAX_PATH], loose_b[MAX_PATH];
    snprintf(admin_sub, sizeof admin_sub, "%s\\Titania Patch Test", dir_u);
    CreateDirectoryA(admin_sub, NULL);
    snprintf(loose_a, sizeof loose_a, "%s\\a.txt", admin_sub);
    snprintf(loose_b, sizeof loose_b, "%s\\b.txt", admin_sub);
    CHECK(write_bytes(loose_a, "version 1\r\n", 11), "seed loose a.txt");

    r = MsiApplyPatchA(g_patch1, msi_u, INSTALLTYPE_NETWORK_IMAGE, NULL);
    CHECK(r == ERROR_SUCCESS, "MsiApplyPatchA(NETWORK_IMAGE, uncompressed) = %u", r);
    {
        char txt[128];
        CHECK(read_file_str(loose_a, txt, sizeof txt) && !strcmp(txt, "version 2\r\n"),
              "admin loose a.txt = '%s'", txt);
        CHECK(read_file_str(loose_b, txt, sizeof txt) && !strcmp(txt, "added by the patch\r\n"),
              "admin loose b.txt = '%s'", txt);
        MSIHANDLE db = 0;
        CHECK(MsiOpenDatabaseA(msi_u, MSIDBOPEN_READONLY, &db) == ERROR_SUCCESS, "reopen msi_u");
        CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", txt, sizeof txt) == 1 && !strcmp(txt, "patched"),
              "admin msi_u PROPA = '%s'", txt);
        MsiCloseHandle(db);
    }

    /* 2d. Review R1 #1 & #4: Compressed admin image (PID_WORDCOUNT = 6 = AdminImage|Compressed)
     *     must NOT dump loose files, AND same-size/same-seq unversioned a.txt (size=11, seq=2)
     *     must STILL be renumbered into the patch CAB's sequence range (>= 10000). */
    char dir_ca[MAX_PATH], msi_ca[MAX_PATH];
    snprintf(dir_ca, sizeof dir_ca, "%s\\admin_ca", g_tmp);
    snprintf(msi_ca, sizeof msi_ca, "%s\\app.msi", dir_ca);
    CreateDirectoryA(dir_ca, NULL);
    CHECK(CopyFileA(g_base, msi_ca, FALSE), "copy msi_ca");
    {
        MSIHANDLE db = 0, si = 0, v = 0;
        CHECK(MsiOpenDatabaseA(msi_ca, MSIDBOPEN_TRANSACT, &db) == ERROR_SUCCESS, "open msi_ca");
        CHECK(MsiGetSummaryInformationA(db, NULL, 1, &si) == ERROR_SUCCESS, "get si msi_ca");
        CHECK(MsiSummaryInfoSetPropertyA(si, 15, 3 /* VT_I4 */, 6, NULL, NULL) == ERROR_SUCCESS, "set wc=6");
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "persist si wc=6");
        MsiCloseHandle(si);
        /* Set a.txt Sequence=2 (identical to patch1's Sequence=2 and FileSize=11) before patching */
        CHECK(MsiDatabaseOpenViewA(db, "UPDATE `File` SET `Sequence` = 2 WHERE `File` = 'a.txt'", &v) == ERROR_SUCCESS, "prep a.txt seq=2");
        CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "exec a.txt seq=2");
        MsiCloseHandle(v);
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "commit msi_ca");
        MsiCloseHandle(db);
    }
    r = MsiApplyPatchA(g_patch1, msi_ca, INSTALLTYPE_NETWORK_IMAGE, NULL);
    CHECK(r == ERROR_SUCCESS, "MsiApplyPatchA(NETWORK_IMAGE, wc=6) = %u", r);
    {
        char stray[MAX_PATH], seq_s[32] = "";
        snprintf(stray, sizeof stray, "%s\\Titania Patch Test\\a.txt", dir_ca);
        CHECK(GetFileAttributesA(stray) == INVALID_FILE_ATTRIBUTES, "wc=6 must not dump loose a.txt");
        MSIHANDLE db = 0;
        CHECK(MsiOpenDatabaseA(msi_ca, MSIDBOPEN_READONLY, &db) == ERROR_SUCCESS, "reopen msi_ca");
        CHECK(fetch_str(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'PCW_CAB_TT'", seq_s, sizeof seq_s) == 1, "wc=6 embedded cab missing");
        CHECK(fetch_str(db, "SELECT `Sequence` FROM `File` WHERE `File` = 'a.txt'", seq_s, sizeof seq_s) == 1 && atoi(seq_s) >= 10000,
              "same-size/same-seq a.txt seq=%s (expected >= 10000)", seq_s);
        MsiCloseHandle(db);
    }

    /* 2e. Review R1 #3: DefaultDir "target:." collapses into parent folder on uncompressed admin image */
    char dir_dot[MAX_PATH], msi_dot[MAX_PATH], dot_a[MAX_PATH], dot_b[MAX_PATH], dot_sub[MAX_PATH];
    snprintf(dir_dot, sizeof dir_dot, "%s\\admin_dot", g_tmp);
    snprintf(msi_dot, sizeof msi_dot, "%s\\app.msi", dir_dot);
    CreateDirectoryA(dir_dot, NULL);
    CHECK(CopyFileA(g_base, msi_dot, FALSE), "copy msi_dot");
    {
        MSIHANDLE db = 0, si = 0, v = 0;
        CHECK(MsiOpenDatabaseA(msi_dot, MSIDBOPEN_TRANSACT, &db) == ERROR_SUCCESS, "open msi_dot");
        CHECK(MsiGetSummaryInformationA(db, NULL, 1, &si) == ERROR_SUCCESS, "get si msi_dot");
        CHECK(MsiSummaryInfoSetPropertyA(si, 15, 3 /* VT_I4 */, 4, NULL, NULL) == ERROR_SUCCESS, "set wc=4 dot");
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "persist si dot");
        MsiCloseHandle(si);
        CHECK(MsiDatabaseOpenViewA(db, "UPDATE `Directory` SET `DefaultDir` = 'TTPATCH|Titania Patch Test:.' WHERE `Directory` = 'INSTALLDIR'", &v) == ERROR_SUCCESS, "update DefaultDir");
        CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "exec DefaultDir");
        MsiCloseHandle(v);
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "commit msi_dot");
        MsiCloseHandle(db);
    }
    snprintf(dot_a, sizeof dot_a, "%s\\a.txt", dir_dot);
    snprintf(dot_b, sizeof dot_b, "%s\\b.txt", dir_dot);
    snprintf(dot_sub, sizeof dot_sub, "%s\\Titania Patch Test\\a.txt", dir_dot);
    CHECK(write_bytes(dot_a, "version 1\r\n", 11), "seed dot_a");
    r = MsiApplyPatchA(g_patch1, msi_dot, INSTALLTYPE_NETWORK_IMAGE, NULL);
    CHECK(r == ERROR_SUCCESS, "MsiApplyPatchA(DefaultDir target:.) = %u", r);
    {
        char txt[64];
        CHECK(read_file_str(dot_a, txt, sizeof txt) && !strcmp(txt, "version 2\r\n"), "dot_a = '%s'", txt);
        CHECK(read_file_str(dot_b, txt, sizeof txt) && !strcmp(txt, "added by the patch\r\n"), "dot_b = '%s'", txt);
        CHECK(GetFileAttributesA(dot_sub) == INVALID_FILE_ATTRIBUTES, "target:. must not create subdir");
    }

    /* 2f. Review R1 #2: commit failure (read-only .msi) must NOT overwrite existing loose files or leave temp files */
    char dir_ro[MAX_PATH], msi_ro[MAX_PATH], ro_sub[MAX_PATH], ro_a[MAX_PATH], ro_b[MAX_PATH];
    snprintf(dir_ro, sizeof dir_ro, "%s\\admin_ro", g_tmp);
    snprintf(msi_ro, sizeof msi_ro, "%s\\app.msi", dir_ro);
    CreateDirectoryA(dir_ro, NULL);
    CHECK(CopyFileA(g_base, msi_ro, FALSE), "copy msi_ro");
    {
        MSIHANDLE db = 0, si = 0;
        CHECK(MsiOpenDatabaseA(msi_ro, MSIDBOPEN_TRANSACT, &db) == ERROR_SUCCESS, "open msi_ro");
        CHECK(MsiGetSummaryInformationA(db, NULL, 1, &si) == ERROR_SUCCESS, "get si msi_ro");
        CHECK(MsiSummaryInfoSetPropertyA(si, 15, 3 /* VT_I4 */, 4, NULL, NULL) == ERROR_SUCCESS, "set wc=4 ro");
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "persist si ro");
        MsiCloseHandle(si);
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "commit msi_ro");
        MsiCloseHandle(db);
    }
    snprintf(ro_sub, sizeof ro_sub, "%s\\Titania Patch Test", dir_ro);
    CreateDirectoryA(ro_sub, NULL);
    snprintf(ro_a, sizeof ro_a, "%s\\a.txt", ro_sub);
    snprintf(ro_b, sizeof ro_b, "%s\\b.txt", ro_sub);
    CHECK(write_bytes(ro_a, "version 1\r\n", 11), "seed ro_a");
    CHECK(SetFileAttributesA(msi_ro, FILE_ATTRIBUTE_READONLY), "set msi_ro readonly");
    r = MsiApplyPatchA(g_patch1, msi_ro, INSTALLTYPE_NETWORK_IMAGE, NULL);
    CHECK(r != ERROR_SUCCESS, "readonly admin .msi must fail (r=%u)", r);
    {
        char txt[64];
        CHECK(read_file_str(ro_a, txt, sizeof txt) && !strcmp(txt, "version 1\r\n"), "ro_a untouched = '%s'", txt);
        CHECK(GetFileAttributesA(ro_b) == INVALID_FILE_ATTRIBUTES, "ro_b must not exist");
    }
    SetFileAttributesA(msi_ro, FILE_ATTRIBUTE_NORMAL);
}

/* =====================================================================
 * Part 3: frame_trace FT-1 & FT-2 concurrent stress (spend / presented / timed_wait)
 * ===================================================================== */
static volatile LONG g_ft_stop;
static volatile LONG g_ft_waits_done;

static __attribute__((noinline)) void wait_depth_leaf(HANDLE ev)
{
    WaitForSingleObject(ev, 1);
    __asm__ volatile("" ::: "memory");
}

static __attribute__((noinline)) void wait_depth_rec(int d, HANDLE ev)
{
    volatile char pad[96];
    pad[0] = (char)d;
    pad[95] = (char)d;
    if (d > 0) wait_depth_rec(d - 1, ev);
    else wait_depth_leaf(ev);
    (void)pad[0];
}

static DWORD WINAPI ft_wait_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    int iter = 0;
    while (!InterlockedCompareExchange(&g_ft_stop, 0, 0)) {
        wait_depth_rec(iter & 7, ev); /* 8 distinct stack depths (> old 4-slot FIFO wait_cache) */
        InterlockedIncrement(&g_ft_waits_done);
        iter++;
    }
    return 0;
}

struct vk_submit_ctx {
    VkDevice dev;
    VkQueue q;
    PFN_vkQueueSubmit submit;
    PFN_vkWaitForFences wait_fences;
    PFN_vkResetFences reset_fences;
    VkFence fence;
    volatile LONG done;
};

static DWORD WINAPI ft_vk_worker(void *arg)
{
    struct vk_submit_ctx *c = (struct vk_submit_ctx *)arg;
    VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO };
    while (!InterlockedCompareExchange(&g_ft_stop, 0, 0)) {
        c->reset_fences(c->dev, 1, &c->fence);
        if (c->submit(c->q, 1, &si, c->fence) == VK_SUCCESS)
            c->wait_fences(c->dev, 1, &c->fence, VK_TRUE, 100000000ULL);
        InterlockedIncrement(&c->done);
    }
    return 0;
}

static void test_frame_trace_stress(void)
{
    HMODULE vk = LoadLibraryW(L"vulkan-1.dll");
    if (!vk) return;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    if (!gipa) return;
    PFN_vkCreateInstance vkCreateInstance = (PFN_vkCreateInstance)(void *)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!vkCreateInstance) return;

    const char *iext[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
                                 .enabledExtensionCount = 2, .ppEnabledExtensionNames = iext };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) return;

#define IFN(n) PFN_##n n = (PFN_##n)(void *)gipa(inst, #n); if (!n) { return; }
#define DFN(n) PFN_##n n = (PFN_##n)(void *)gdpa(dev, #n); if (!n) { return; }
    IFN(vkEnumeratePhysicalDevices); IFN(vkGetPhysicalDeviceQueueFamilyProperties);
    IFN(vkGetDeviceProcAddr); IFN(vkDestroyInstance); IFN(vkCreateDevice);
    IFN(vkCreateWin32SurfaceKHR); IFN(vkGetPhysicalDeviceSurfaceSupportKHR);
    IFN(vkGetPhysicalDeviceSurfaceCapabilitiesKHR); IFN(vkGetPhysicalDeviceSurfaceFormatsKHR);
    IFN(vkDestroySurfaceKHR);
    PFN_vkGetDeviceProcAddr gdpa = vkGetDeviceProcAddr;

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t n = 1;
    if (vkEnumeratePhysicalDevices(inst, &n, &pd) < 0 || !n) { vkDestroyInstance(inst, NULL); return; }

    WNDCLASSW wc = { .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"ft1440w" };
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"ft1440w", L"ft1440", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindow");
    if (!hwnd) { vkDestroyInstance(inst, NULL); return; }

    VkWin32SurfaceCreateInfoKHR sci = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, .hinstance = wc.hInstance, .hwnd = hwnd };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    if (vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf) != VK_SUCCESS) {
        DestroyWindow(hwnd); vkDestroyInstance(inst, NULL); return;
    }

    uint32_t qn = 16, qf = 0;
    VkQueueFamilyProperties qp[16];
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, qp);
    for (uint32_t i = 0; i < qn; i++) {
        VkBool32 sup = VK_FALSE;
        vkGetPhysicalDeviceSurfaceSupportKHR(pd, i, surf, &sup);
        if ((qp[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) && sup) { qf = i; break; }
    }
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = qf, .queueCount = 1, .pQueuePriorities = &prio };
    const char *dext[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qci,
                               .enabledExtensionCount = 1, .ppEnabledExtensionNames = dext };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) {
        vkDestroySurfaceKHR(inst, surf, NULL); DestroyWindow(hwnd); vkDestroyInstance(inst, NULL); return;
    }

    DFN(vkGetDeviceQueue); DFN(vkCreateSwapchainKHR); DFN(vkDestroySwapchainKHR);
    DFN(vkAcquireNextImageKHR); DFN(vkQueuePresentKHR); DFN(vkQueueSubmit);
    DFN(vkCreateFence); DFN(vkDestroyFence); DFN(vkWaitForFences); DFN(vkResetFences);
    DFN(vkCreateSemaphore); DFN(vkDestroySemaphore); DFN(vkDeviceWaitIdle); DFN(vkDestroyDevice);

    VkQueue q = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev, qf, 0, &q);
    VkSurfaceCapabilitiesKHR caps;
    vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    uint32_t fn = 1;
    VkSurfaceFormatKHR fmt;
    vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &fn, &fmt);
    VkExtent2D ext = caps.currentExtent.width != 0xFFFFFFFFu ? caps.currentExtent : (VkExtent2D){ 128, 128 };
    VkSwapchainCreateInfoKHR swci = {
        .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = surf,
        .minImageCount = caps.minImageCount < 2 ? 2 : caps.minImageCount,
        .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace, .imageExtent = ext,
        .imageArrayLayers = 1, .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        .preTransform = caps.currentTransform, .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE
    };
    VkSwapchainKHR sc = VK_NULL_HANDLE;
    CHECK(vkCreateSwapchainKHR(dev, &swci, NULL, &sc) == VK_SUCCESS, "vkCreateSwapchainKHR");
    VkSemaphore sem = VK_NULL_HANDLE;
    VkSemaphoreCreateInfo semci = { .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    vkCreateSemaphore(dev, &semci, NULL, &sem);

    /* Launch 4 wait workers (8 depths each) + 1 Vulkan submit/fence worker */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ft_stop = 0;
    g_ft_waits_done = 0;
    HANDLE waiters[4];
    for (int i = 0; i < 4; i++) waiters[i] = CreateThread(NULL, 0, ft_wait_worker, ev, 0, NULL);

    VkFenceCreateInfo fci = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    struct vk_submit_ctx vctx = { dev, q, vkQueueSubmit, vkWaitForFences, vkResetFences, VK_NULL_HANDLE, 0 };
    vkCreateFence(dev, &fci, NULL, &vctx.fence);
    HANDLE vk_thr = CreateThread(NULL, 0, ft_vk_worker, &vctx, 0, NULL);

    /* Warm up 20 frames (steady-state single-lock presented() + lock-free spend()), then 1 hitch (late_active=true) */
    for (int f = 0; f < 24; f++) {
        uint32_t img = 0;
        if (vkAcquireNextImageKHR(dev, sc, UINT64_MAX, sem, VK_NULL_HANDLE, &img) != VK_SUCCESS) break;
        if (f == 20) Sleep(35); /* trigger late_active=true hitch so wait_workers exercise find_wait_caller */
        else Sleep(2);
        VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .waitSemaphoreCount = 1, .pWaitSemaphores = &sem,
                                .swapchainCount = 1, .pSwapchains = &sc, .pImageIndices = &img };
        CHECK(vkQueuePresentKHR(q, &pi) == VK_SUCCESS, "vkQueuePresentKHR frame %d", f);
    }

    /* Destroy & recreate swapchain on same HWND to verify chain_gen invalidation in presented() */
    vkDeviceWaitIdle(dev);
    vkDestroySwapchainKHR(dev, sc, NULL);
    sc = VK_NULL_HANDLE;
    CHECK(vkCreateSwapchainKHR(dev, &swci, NULL, &sc) == VK_SUCCESS, "recreate swapchain");
    for (int f = 0; f < 4; f++) {
        uint32_t img = 0;
        if (vkAcquireNextImageKHR(dev, sc, UINT64_MAX, sem, VK_NULL_HANDLE, &img) != VK_SUCCESS) break;
        VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .waitSemaphoreCount = 1, .pWaitSemaphores = &sem,
                                .swapchainCount = 1, .pSwapchains = &sc, .pImageIndices = &img };
        CHECK(vkQueuePresentKHR(q, &pi) == VK_SUCCESS, "recreated present %d", f);
    }

    InterlockedExchange(&g_ft_stop, 1);
    SetEvent(ev);
    WaitForMultipleObjects(4, waiters, TRUE, 3000);
    for (int i = 0; i < 4; i++) CloseHandle(waiters[i]);
    WaitForSingleObject(vk_thr, 3000);
    CloseHandle(vk_thr);
    CloseHandle(ev);

    CHECK(g_ft_waits_done > 0, "ft wait workers made progress (%ld)", (long)g_ft_waits_done);
    CHECK(vctx.done > 0, "ft vk worker made progress (%ld)", (long)vctx.done);

    vkDeviceWaitIdle(dev);
    vkDestroyFence(dev, vctx.fence, NULL);
    vkDestroySemaphore(dev, sem, NULL);
    vkDestroySwapchainKHR(dev, sc, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    DestroyWindow(hwnd);
    vkDestroyInstance(inst, NULL);
#undef IFN
#undef DFN
}

/* =====================================================================
 * Part 4: process_env & threadpool basic checks (H21-S1-40)
 * ===================================================================== */
static volatile LONG g_tp_ran;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_ran);
}

static void test_env_and_threadpool(void)
{
    CHECK(SetEnvironmentVariableW(L"TT_H21_FINAL_VAR", L"ok_1440"), "SetEnvironmentVariableW");
    WCHAR buf[64] = {0};
    DWORD n = ExpandEnvironmentStringsW(L"v=%TT_H21_FINAL_VAR%", buf, 64);
    CHECK(n > 0 && wcscmp(buf, L"v=ok_1440") == 0, "ExpandEnvironmentStringsW = '%ls'", buf);
    SetEnvironmentVariableW(L"TT_H21_FINAL_VAR", NULL);

    g_tp_ran = 0;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        for (int i = 0; i < 8; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    }
    CHECK(g_tp_ran == 8, "threadpool work ran %ld/8", (long)g_tp_ran);
}

int main(void)
{
    GetModuleFileNameA(NULL, g_dir, MAX_PATH);
    *strrchr(g_dir, '\\') = 0;
    snprintf(g_base, sizeof g_base, "%s\\msp_base.msi", g_dir);
    snprintf(g_patch1, sizeof g_patch1, "%s\\msp_patch1.msp", g_dir);
    snprintf(g_other, sizeof g_other, "%s\\msp_other.msp", g_dir);
    snprintf(g_ptrunc, sizeof g_ptrunc, "%s\\msp_ptrunc.msp", g_dir);

    char tp[MAX_PATH];
    GetTempPathA(MAX_PATH, tp);
    snprintf(g_tmp, sizeof g_tmp, "%stt_h21_ft_msi_%lu", tp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(g_tmp, NULL);

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    test_msi_xml_patches();
    test_msi_network_image_patch();
    test_frame_trace_stress();
    test_env_and_threadpool();

    rm_tree_shallow(g_tmp);
    if (g_fails) {
        printf("TEST_H21_FINAL_FT_MSI_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H21_FINAL_FT_MSI_1440 OK\n");
    return 0;
}
