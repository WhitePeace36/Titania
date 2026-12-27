/*
 * Regression test for Bug Hunt 20 Slice 5 Net/Cab/LZ/Cred/EVTX P2 fixes
 * (H20-S5-05, 08, 09, 10, 18, 19, 20, 21, 31, 32):
 *   H20-S5-05 (ws2_32.cpp):   recvmsg_no_ww_slow() stk[2048] stack + heap fallback
 *   H20-S5-08 (cab.cpp):      >64-cabinet chain (66 vols via MSI) + 0-folder CAB with folder >= 0xFFFD rejected
 *   H20-S5-09 (lzms.cpp):     tt_lzms_compress() rev[2048] multi-chunk round-trip
 *   H20-S5-10 (lzexpand.cpp): OpenFile/full_path dynamic heap buffers + LZCopy buf[2048]
 *   H20-S5-18 (winhttp.cpp):  fetch_pac_url() >1 MiB PAC script + chunk[2048] crossing
 *   H20-S5-19 (dnsapi.cpp):   mDNS query/responder smoke
 *   H20-S5-20 (wpcap.cpp):    pcap_ether_hostton ("re") smoke
 *   H20-S5-21 (credman.cpp):  CredWriteW/CredReadW/CredDeleteW (session + local machine)
 *   H20-S5-31 (dhcpcsvc.cpp): DhcpRequestParams (read_small_file buf[2048])
 *   H20-S5-32 (wevtapi.cpp):  EvtExportLog -> write_empty_evtx_file() heap 4 KiB header + EvtOpenLog
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF); p[3] = (uint8_t)((v >> 24) & 0xFF);
}

/* ============================================================================
 * H20-S5-08 Part 1: 0-folder CAB with file folder >= 0xFFFD MUST fail FDICopy
 * ============================================================================ */
typedef struct { int erfOper; int erfType; BOOL fError; } ERF_;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs;
    USHORT setID, iCabinet, iFolder;
    int fdie;
} FDINOTIFICATION_;

typedef void *(__cdecl *PFNALLOC_)(ULONG);
typedef void  (__cdecl *PFNFREE_)(void *);
typedef INT_PTR (__cdecl *PFNOPEN_)(char *, int, int);
typedef UINT (__cdecl *PFNREAD_)(INT_PTR, void *, UINT);
typedef UINT (__cdecl *PFNWRITE_)(INT_PTR, void *, UINT);
typedef int  (__cdecl *PFNCLOSE_)(INT_PTR);
typedef LONG (__cdecl *PFNSEEK_)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *PFNNOTIFY_)(int, FDINOTIFICATION_ *);

typedef void *(__cdecl *fn_FDICreate)(PFNALLOC_, PFNFREE_, PFNOPEN_, PFNREAD_, PFNWRITE_, PFNCLOSE_, PFNSEEK_, int, ERF_ *);
typedef BOOL  (__cdecl *fn_FDICopy)(void *, char *, char *, int, PFNNOTIFY_, void *, void *);
typedef BOOL  (__cdecl *fn_FDIDestroy)(void *);

static const uint8_t *g_mem_cab = NULL;
static size_t g_mem_cab_len = 0;
static size_t g_mem_cab_pos = 0;
static char g_mem_out[256];
static size_t g_mem_out_len = 0;

static void *__cdecl fdi_alloc(ULONG cb) { return malloc(cb); }
static void  __cdecl fdi_free(void *p) { free(p); }
static INT_PTR __cdecl fdi_open(char *pszFile, int oflag, int pmode)
{
    (void)pszFile; (void)oflag; (void)pmode;
    g_mem_cab_pos = 0;
    return 1001;
}
static UINT __cdecl fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    if (hf != 1001 || g_mem_cab_pos >= g_mem_cab_len) return 0;
    size_t avail = g_mem_cab_len - g_mem_cab_pos;
    size_t take = cb < avail ? cb : avail;
    memcpy(pv, g_mem_cab + g_mem_cab_pos, take);
    g_mem_cab_pos += take;
    return (UINT)take;
}
static UINT __cdecl fdi_write(INT_PTR hf, void *pv, UINT cb)
{
    if (hf == 2002) {
        size_t room = sizeof(g_mem_out) - g_mem_out_len;
        size_t take = cb < room ? cb : room;
        memcpy(g_mem_out + g_mem_out_len, pv, take);
        g_mem_out_len += take;
        return cb;
    }
    return 0;
}
static int __cdecl fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl fdi_seek(INT_PTR hf, LONG dist, int seektype)
{
    if (hf != 1001) return -1;
    LONG np = (seektype == 0) ? dist : (seektype == 1) ? (LONG)g_mem_cab_pos + dist : (LONG)g_mem_cab_len + dist;
    if (np < 0) return -1;
    g_mem_cab_pos = (size_t)np;
    return np;
}
static INT_PTR __cdecl fdi_notify(int fdint, FDINOTIFICATION_ *pfdin)
{
    if (fdint == 2 /* fdintCOPY_FILE */) return 2002;
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) return 1;
    (void)pfdin;
    return 0;
}

static size_t build_0folder_cab(uint8_t *buf, uint16_t file_folder, int with_file)
{
    const char *fname = "cont.txt";
    size_t nlen = strlen(fname) + 1;
    size_t files_off = 36;
    size_t total = with_file ? (files_off + 16 + nlen) : files_off;
    memset(buf, 0, total);
    memcpy(buf, "MSCF", 4);
    wr32(buf + 8, (uint32_t)total);
    wr32(buf + 16, (uint32_t)files_off);
    buf[24] = 3; buf[25] = 1; /* version 1.3 */
    wr16(buf + 26, 0);        /* cFolders = 0 */
    wr16(buf + 28, (uint16_t)(with_file ? 1 : 0)); /* cFiles */
    if (with_file) {
        uint8_t *f = buf + files_off;
        wr32(f + 0, 5);
        wr32(f + 4, 0);
        wr16(f + 8, file_folder);
        memcpy(f + 16, fname, nlen);
    }
    return total;
}

static size_t build_1folder_stored_cab(uint8_t *buf, uint16_t set_id, uint16_t cab_idx,
                                       uint16_t flags, const char *prev_cab, const char *next_cab,
                                       const char *fname, const void *payload, size_t plen)
{
    size_t off = 36;
    size_t prev_sz = (flags & 1) ? (strlen(prev_cab) + 1 + 2) : 0; /* cab\0 + "d\0" */
    size_t next_sz = (flags & 2) ? (strlen(next_cab) + 1 + 2) : 0;
    size_t folder_off = off + prev_sz + next_sz;
    size_t files_off = folder_off + 8;
    size_t fn_len = strlen(fname) + 1;
    size_t data_off = files_off + 16 + fn_len;
    size_t total = data_off + 8 + plen;

    memset(buf, 0, total);
    memcpy(buf, "MSCF", 4);
    wr32(buf + 8, (uint32_t)total);
    wr32(buf + 16, (uint32_t)files_off);
    buf[24] = 3; buf[25] = 1;
    wr16(buf + 26, 1); /* cFolders */
    wr16(buf + 28, 1); /* cFiles */
    wr16(buf + 30, flags);
    wr16(buf + 32, set_id);
    wr16(buf + 34, cab_idx);

    size_t p = 36;
    if (flags & 1) {
        size_t l = strlen(prev_cab) + 1;
        memcpy(buf + p, prev_cab, l); p += l;
        buf[p++] = 'd'; buf[p++] = 0;
    }
    if (flags & 2) {
        size_t l = strlen(next_cab) + 1;
        memcpy(buf + p, next_cab, l); p += l;
        buf[p++] = 'd'; buf[p++] = 0;
    }
    /* CFFOLDER */
    wr32(buf + folder_off + 0, (uint32_t)data_off);
    wr16(buf + folder_off + 4, 1); /* cCFData */
    wr16(buf + folder_off + 6, 0); /* typeCompress = NONE */
    /* CFFILE */
    wr32(buf + files_off + 0, (uint32_t)plen);
    wr32(buf + files_off + 4, 0);
    wr16(buf + files_off + 8, 0);
    memcpy(buf + files_off + 16, fname, fn_len);
    /* CFDATA */
    wr32(buf + data_off + 0, 0);
    wr16(buf + data_off + 4, (uint16_t)plen);
    wr16(buf + data_off + 6, (uint16_t)plen);
    memcpy(buf + data_off + 8, payload, plen);
    return total;
}

static void test_cab_empty_folder_cont(void)
{
    HMODULE m = LoadLibraryA("cabinet.dll");
    CHECK(m != NULL, "LoadLibrary(cabinet.dll)");
    if (!m) return;
    fn_FDICreate pCreate = (fn_FDICreate)GetProcAddress(m, "FDICreate");
    fn_FDICopy pCopy = (fn_FDICopy)GetProcAddress(m, "FDICopy");
    fn_FDIDestroy pDestroy = (fn_FDIDestroy)GetProcAddress(m, "FDIDestroy");
    CHECK(pCreate && pCopy && pDestroy, "FDI exports");
    if (!pCreate || !pCopy || !pDestroy) return;

    static const uint16_t cont_folders[3] = { 0xFFFD, 0xFFFE, 0xFFFF };
    uint8_t buf[256];
    for (int i = 0; i < 3; i++) {
        ERF_ erf = { 0, 0, FALSE };
        void *hfdi = pCreate(fdi_alloc, fdi_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, -1, &erf);
        CHECK(hfdi != NULL, "FDICreate(%d)", i);
        if (!hfdi) continue;
        g_mem_cab = buf;
        g_mem_cab_len = build_0folder_cab(buf, cont_folders[i], 1);
        g_mem_out_len = 0;
        BOOL ok = pCopy(hfdi, (char *)"test.cab", (char *)"", 0, fdi_notify, NULL, NULL);
        CHECK(!ok && erf.erfOper == 4 /* FDIERROR_CORRUPT_CABINET */,
              "0-folder CAB with iFolder=0x%04X must fail (ok=%d erfOper=%d)",
              cont_folders[i], (int)ok, erf.erfOper);
        pDestroy(hfdi);
    }

    /* Valid 0-folder, 0-file CAB should still succeed */
    {
        ERF_ erf = { 0, 0, FALSE };
        void *hfdi = pCreate(fdi_alloc, fdi_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, -1, &erf);
        g_mem_cab = buf;
        g_mem_cab_len = build_0folder_cab(buf, 0, 0);
        BOOL ok = pCopy(hfdi, (char *)"empty.cab", (char *)"", 0, fdi_notify, NULL, NULL);
        CHECK(ok, "0-folder 0-file CAB succeeds (erf=%d)", erf.erfOper);
        pDestroy(hfdi);
    }

    /* Valid 1-folder stored CAB still extracts */
    {
        ERF_ erf = { 0, 0, FALSE };
        void *hfdi = pCreate(fdi_alloc, fdi_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, -1, &erf);
        const char *msg = "CAB-STORED-OK";
        g_mem_cab = buf;
        g_mem_cab_len = build_1folder_stored_cab(buf, 1, 0, 0, NULL, NULL, "ok.txt", msg, strlen(msg));
        g_mem_out_len = 0;
        memset(g_mem_out, 0, sizeof g_mem_out);
        BOOL ok = pCopy(hfdi, (char *)"ok.cab", (char *)"", 0, fdi_notify, NULL, NULL);
        CHECK(ok && g_mem_out_len == strlen(msg) && memcmp(g_mem_out, msg, strlen(msg)) == 0,
              "1-folder stored CAB extracts cleanly (ok=%d len=%u)", (int)ok, (unsigned)g_mem_out_len);
        pDestroy(hfdi);
    }
}

/* ============================================================================
 * H20-S5-08 Part 2: >64-cabinet chain (66 volumes) via MSI open_chain()
 * ============================================================================ */
typedef ULONG MSIHANDLE_;
typedef UINT (WINAPI *fn_MsiOpenDatabaseA)(LPCSTR, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiDatabaseOpenViewA)(MSIHANDLE_, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiViewClose)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiDatabaseCommit)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiCloseHandle)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiSetInternalUI)(UINT, HWND *);
typedef UINT (WINAPI *fn_MsiInstallProductA)(LPCSTR, LPCSTR);

static fn_MsiDatabaseOpenViewA g_pMsiView;
static fn_MsiViewExecute g_pMsiExec;
static fn_MsiViewClose g_pMsiViewClose;
static fn_MsiCloseHandle g_pMsiClose;

static int msi_sql(MSIHANDLE_ db, const char *q)
{
    MSIHANDLE_ v = 0;
    if (g_pMsiView(db, q, &v) != 0) return 0;
    UINT r = g_pMsiExec(v, 0);
    g_pMsiViewClose(v);
    g_pMsiClose(v);
    return r == 0;
}

static void write_bytes_file(const char *path, const void *data, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)len, &w, NULL);
        CloseHandle(h);
    }
}

static void test_cab_chain_gt64(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "LoadLibrary(msi.dll)");
    if (!m) return;
    fn_MsiOpenDatabaseA pOpenDb = (fn_MsiOpenDatabaseA)GetProcAddress(m, "MsiOpenDatabaseA");
    g_pMsiView = (fn_MsiDatabaseOpenViewA)GetProcAddress(m, "MsiDatabaseOpenViewA");
    g_pMsiExec = (fn_MsiViewExecute)GetProcAddress(m, "MsiViewExecute");
    g_pMsiViewClose = (fn_MsiViewClose)GetProcAddress(m, "MsiViewClose");
    fn_MsiDatabaseCommit pCommit = (fn_MsiDatabaseCommit)GetProcAddress(m, "MsiDatabaseCommit");
    g_pMsiClose = (fn_MsiCloseHandle)GetProcAddress(m, "MsiCloseHandle");
    fn_MsiSetInternalUI pSetUI = (fn_MsiSetInternalUI)GetProcAddress(m, "MsiSetInternalUI");
    fn_MsiInstallProductA pInstall = (fn_MsiInstallProductA)GetProcAddress(m, "MsiInstallProductA");
    CHECK(pOpenDb && g_pMsiView && g_pMsiExec && g_pMsiViewClose && pCommit && g_pMsiClose && pSetUI && pInstall,
          "msi.dll exports");
    if (!pOpenDb || !g_pMsiView || !pCommit || !pInstall) return;

    char tmp[MAX_PATH], dir[MAX_PATH], dstdir[MAX_PATH], msi[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%sh20_s5_cab66_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(dstdir, sizeof dstdir, "%s\\out", dir);
    CreateDirectoryA(dir, NULL);
    CreateDirectoryA(dstdir, NULL);

    /* Create 66 chained cabinets (c00.cab .. c65.cab): 65 hops > old 64 cap */
    const int kVols = 66;
    const char *tail_payload = "H20-S5-08-CHAIN-66-OK!";
    uint8_t cabbuf[512];
    for (int i = 0; i < kVols; i++) {
        char cname[32], prev_n[32], next_n[32], fkey[32], fullp[MAX_PATH];
        snprintf(cname, sizeof cname, "c%02d.cab", i);
        snprintf(prev_n, sizeof prev_n, "c%02d.cab", i - 1);
        snprintf(next_n, sizeof next_n, "c%02d.cab", i + 1);
        snprintf(fullp, sizeof fullp, "%s\\%s", dir, cname);
        uint16_t fl = 0;
        if (i > 0) fl |= 1;
        if (i + 1 < kVols) fl |= 2;
        const char *pl = (i == kVols - 1) ? tail_payload : "ok";
        snprintf(fkey, sizeof fkey, (i == kVols - 1) ? "f_tail" : "f%02d", i);
        size_t sz = build_1folder_stored_cab(cabbuf, 0x1234, (uint16_t)i, fl,
                                             prev_n, next_n, fkey, pl, strlen(pl));
        write_bytes_file(fullp, cabbuf, sz);
    }

    snprintf(msi, sizeof msi, "%s\\chain66.msi", dir);
    DeleteFileA(msi);
    MSIHANDLE_ db = 0;
    UINT r = pOpenDb(msi, (LPCSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == 0, "MsiOpenDatabaseA create (%u)", r);
    if (r == 0) {
        int ok = 1;
        ok &= msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)");
        ok &= msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)");
        ok &= msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
        ok &= msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
        ok &= msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
        ok &= msi_sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
        ok &= msi_sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
        ok &= msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{14405508-0001-4000-8000-000000000066}')");
        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H20 Cab66 Test')");
        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        ok &= msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
        ok &= msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        ok &= msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '.')");
        ok &= msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C1', '{14405508-0002-4000-8000-000000000066}', 'INSTALLDIR', 0, 'f_tail')");
        ok &= msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        ok &= msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C1')");
        ok &= msi_sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_tail', 'C1', 'tail.txt', 22, 16384, 1)");
        ok &= msi_sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, 'c00.cab')");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 900)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 1000)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 1400)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFiles', '', 4000)");
        ok &= msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)");
        CHECK(ok && pCommit(db) == 0, "MSI schema+commit for 66-cab chain");
        g_pMsiClose(db);

        pSetUI(2 /* INSTALLUILEVEL_NONE */, NULL);
        char props[MAX_PATH * 2];
        snprintf(props, sizeof props, "TARGETDIR=\"%s\" INSTALLDIR=\"%s\"", dstdir, dstdir);
        UINT ir = pInstall(msi, props);
        CHECK(ir == 0, "MsiInstallProductA 66-cab chain succeeded (rc=%u)", ir);

        char outf[MAX_PATH];
        snprintf(outf, sizeof outf, "%s\\tail.txt", dstdir);
        HANDLE hf = CreateFileA(outf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "tail.txt extracted from c65.cab");
        if (hf != INVALID_HANDLE_VALUE) {
            char got[64] = { 0 };
            DWORD rd = 0;
            ReadFile(hf, got, sizeof(got) - 1, &rd, NULL);
            CloseHandle(hf);
            CHECK(rd == strlen(tail_payload) && memcmp(got, tail_payload, rd) == 0,
                  "tail.txt content matches (rd=%lu got='%s')", (unsigned long)rd, got);
        }
        DeleteFileA(outf);
    }

    DeleteFileA(msi);
    for (int i = 0; i < kVols; i++) {
        char fullp[MAX_PATH];
        snprintf(fullp, sizeof fullp, "%s\\c%02d.cab", dir, i);
        DeleteFileA(fullp);
    }
    RemoveDirectoryA(dstdir);
    RemoveDirectoryA(dir);
}

/* ============================================================================
 * H20-S5-18: WinHttpGetProxyForUrl > 1 MiB PAC script + chunk[2048] crossing
 * ============================================================================ */
typedef struct {
    DWORD dwFlags;
    DWORD dwAutoDetectFlags;
    LPCWSTR lpszAutoConfigUrl;
    LPVOID lpvReserved;
    DWORD dwReserved;
    BOOL fAutoLogonIfChallenged;
} WH_AUTOPROXY_OPTS_;

typedef struct {
    DWORD dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} WH_PROXY_INFO_;

typedef void *(WINAPI *fn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL  (WINAPI *fn_WinHttpCloseHandle)(void *);
typedef BOOL  (WINAPI *fn_WinHttpGetProxyForUrl)(void *, LPCWSTR, WH_AUTOPROXY_OPTS_ *, WH_PROXY_INFO_ *);

typedef struct {
    SOCKET lsock;
    HANDLE ready_ev;
} pac_srv_ctx;

static void send_all_sock(SOCKET s, const char *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        int r = send(s, p + off, (int)((n - off) > 65536 ? 65536 : (n - off)), 0);
        if (r <= 0) break;
        off += (size_t)r;
    }
}

static DWORD WINAPI pac_server_thread(void *arg)
{
    pac_srv_ctx *ctx = (pac_srv_ctx *)arg;
    SetEvent(ctx->ready_ev);
    for (int req_i = 0; req_i < 3; req_i++) {
        SOCKET c = accept(ctx->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024] = { 0 };
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            const char *prefix = "function FindProxyForURL(url, host) {\n/* ";
            const char *suffix_large = " */\nreturn \"PROXY 127.0.0.1:8080\";\n}\n";
            const char *suffix_med   = " */\nreturn \"PROXY 10.0.0.1:3128\";\n}\n";
            const char *small_body   = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n";
            if (strstr(req, "GET /large.pac ")) {
                size_t pad_len = 1310720; /* 1.25 MiB > old 1 MiB cap */
                size_t total = strlen(prefix) + pad_len + strlen(suffix_large);
                char hdr[256];
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                                  (unsigned)total);
                send_all_sock(c, hdr, (size_t)hl);
                send_all_sock(c, prefix, strlen(prefix));
                char blk[4096];
                memset(blk, 'A', sizeof blk);
                size_t rem = pad_len;
                while (rem > 0) {
                    size_t chunk = rem < sizeof(blk) ? rem : sizeof(blk);
                    send_all_sock(c, blk, chunk);
                    rem -= chunk;
                }
                send_all_sock(c, suffix_large, strlen(suffix_large));
            } else if (strstr(req, "GET /med.pac ")) {
                size_t pad_len = 4500; /* crosses chunk[2048] multiple times */
                size_t total = strlen(prefix) + pad_len + strlen(suffix_med);
                char hdr[256];
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                                  (unsigned)total);
                send_all_sock(c, hdr, (size_t)hl);
                send_all_sock(c, prefix, strlen(prefix));
                char blk[4500];
                memset(blk, 'B', sizeof blk);
                send_all_sock(c, blk, pad_len);
                send_all_sock(c, suffix_med, strlen(suffix_med));
            } else {
                char hdr[256];
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                                  (unsigned)strlen(small_body));
                send_all_sock(c, hdr, (size_t)hl);
                send_all_sock(c, small_body, strlen(small_body));
            }
        }
        shutdown(c, SD_SEND);
        closesocket(c);
    }
    return 0;
}

static void test_winhttp_large_pac(void)
{
    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "LoadLibrary(winhttp.dll)");
    if (!m) return;
    fn_WinHttpOpen pOpen = (fn_WinHttpOpen)GetProcAddress(m, "WinHttpOpen");
    fn_WinHttpCloseHandle pClose = (fn_WinHttpCloseHandle)GetProcAddress(m, "WinHttpCloseHandle");
    fn_WinHttpGetProxyForUrl pGetProxy = (fn_WinHttpGetProxyForUrl)GetProcAddress(m, "WinHttpGetProxyForUrl");
    CHECK(pOpen && pClose && pGetProxy, "winhttp exports");
    if (!pOpen || !pClose || !pGetProxy) return;

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "PAC server socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "PAC server bind+listen");
    int salen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &salen);
    unsigned short port = ntohs(sa.sin_port);

    pac_srv_ctx ctx = { ls, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, pac_server_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 5000);

    void *ses = pOpen(L"H20PacTest/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    if (ses) {
        WCHAR url[128];
        WH_AUTOPROXY_OPTS_ opts;
        WH_PROXY_INFO_ pi;

        /* 1) >1 MiB PAC script (1.25 MiB) */
        swprintf(url, 128, L"http://127.0.0.1:%u/large.pac", (unsigned)port);
        memset(&opts, 0, sizeof opts);
        opts.dwFlags = 2 /* WINHTTP_AUTOPROXY_CONFIG_URL */;
        opts.lpszAutoConfigUrl = url;
        memset(&pi, 0, sizeof pi);
        BOOL ok1 = pGetProxy(ses, L"http://example.com/test", &opts, &pi);
        DWORD e1 = GetLastError();
        CHECK(ok1 && pi.dwAccessType == 3 && pi.lpszProxy && wcscmp(pi.lpszProxy, L"127.0.0.1:8080") == 0,
              "WinHttpGetProxyForUrl >1 MiB PAC (ok=%d err=%lu type=%lu proxy=%ls)",
              (int)ok1, (unsigned long)e1, (unsigned long)pi.dwAccessType, pi.lpszProxy ? pi.lpszProxy : L"(null)");
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

        /* 2) 4.5 KiB PAC script (crosses chunk[2048]) */
        swprintf(url, 128, L"http://127.0.0.1:%u/med.pac", (unsigned)port);
        opts.lpszAutoConfigUrl = url;
        memset(&pi, 0, sizeof pi);
        BOOL ok2 = pGetProxy(ses, L"http://example.com/test", &opts, &pi);
        CHECK(ok2 && pi.dwAccessType == 3 && pi.lpszProxy && wcscmp(pi.lpszProxy, L"10.0.0.1:3128") == 0,
              "WinHttpGetProxyForUrl 4.5 KiB PAC (ok=%d err=%lu)", (int)ok2, (unsigned long)GetLastError());
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

        /* 3) Small DIRECT PAC script */
        swprintf(url, 128, L"http://127.0.0.1:%u/small.pac", (unsigned)port);
        opts.lpszAutoConfigUrl = url;
        memset(&pi, 0, sizeof pi);
        BOOL ok3 = pGetProxy(ses, L"http://example.com/test", &opts, &pi);
        CHECK(ok3 && pi.dwAccessType == 1 && pi.lpszProxy == NULL,
              "WinHttpGetProxyForUrl DIRECT PAC (ok=%d err=%lu)", (int)ok3, (unsigned long)GetLastError());
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

        pClose(ses);
    }
    closesocket(ls);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
}

/* ============================================================================
 * H20-S5-05: ws2_32 recvmsg_no_ww_slow() with MEM_WRITE_WATCH (<=2048 & >2048)
 * ============================================================================ */
static void test_ws2_ww_recv(void)
{
    uint8_t *ww = (uint8_t *)VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(ww != NULL, "VirtualAlloc MEM_WRITE_WATCH");
    if (!ww) return;

    SOCKET sr = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET ss = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(sr != INVALID_SOCKET && ss != INVALID_SOCKET, "UDP sockets for write-watch recv");
    if (sr != INVALID_SOCKET && ss != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(sr, (struct sockaddr *)&sa, sizeof sa);
        int sl = sizeof sa;
        getsockname(sr, (struct sockaddr *)&sa, &sl);

        static const int sizes[2] = { 512, 3500 }; /* <= stk[2048] and > stk[2048] */
        uint8_t tx[3500];
        for (int s = 0; s < 2; s++) {
            int n = sizes[s];
            for (int i = 0; i < n; i++) tx[i] = (uint8_t)((i * 37 + s * 13) & 0xFF);
            ResetWriteWatch(ww, 16384);
            int sent = sendto(ss, (const char *)tx, n, 0, (struct sockaddr *)&sa, sizeof sa);
            int got = recv(sr, (char *)ww, n, 0);
            CHECK(sent == n && got == n && memcmp(ww, tx, (size_t)n) == 0,
                  "UDP recv into MEM_WRITE_WATCH len=%d (sent=%d got=%d)", n, sent, got);
        }
    }
    if (sr != INVALID_SOCKET) closesocket(sr);
    if (ss != INVALID_SOCKET) closesocket(ss);
    VirtualFree(ww, 0, MEM_RELEASE);
}

/* ============================================================================
 * H20-S5-09: LZMS compress/decompress round-trip (> rev[2048])
 * ============================================================================ */
typedef BOOL (WINAPI *fn_CreateCompressor)(DWORD, void *, void **);
typedef BOOL (WINAPI *fn_Compress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *fn_CloseCompressor)(void *);
typedef BOOL (WINAPI *fn_CreateDecompressor)(DWORD, void *, void **);
typedef BOOL (WINAPI *fn_Decompress)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *fn_CloseDecompressor)(void *);

static void test_lzms_compress(void)
{
    HMODULE m = LoadLibraryA("cabinet.dll");
    if (!m) return;
    fn_CreateCompressor pCC = (fn_CreateCompressor)GetProcAddress(m, "CreateCompressor");
    fn_Compress pC = (fn_Compress)GetProcAddress(m, "Compress");
    fn_CloseCompressor pClC = (fn_CloseCompressor)GetProcAddress(m, "CloseCompressor");
    fn_CreateDecompressor pCD = (fn_CreateDecompressor)GetProcAddress(m, "CreateDecompressor");
    fn_Decompress pD = (fn_Decompress)GetProcAddress(m, "Decompress");
    fn_CloseDecompressor pClD = (fn_CloseDecompressor)GetProcAddress(m, "CloseDecompressor");
    CHECK(pCC && pC && pClC && pCD && pD && pClD, "cabinet.dll Compression API exports");
    if (!pCC || !pC || !pClC || !pCD || !pD || !pClD) return;

    const size_t N = 24576;
    uint8_t *src = (uint8_t *)malloc(N);
    uint8_t *dst = (uint8_t *)malloc(N * 2);
    uint8_t *out = (uint8_t *)malloc(N);
    CHECK(src && dst && out, "LZMS buffers");
    if (src && dst && out) {
        uint32_t rng = 0x12345678u;
        for (size_t i = 0; i < N; i++) {
            rng = rng * 1664525u + 1013904223u;
            /* Mix incompressible + periodic regions so backwards bitstream exceeds 2048 bytes */
            src[i] = (i & 3) ? (uint8_t)(rng >> 24) : (uint8_t)(i & 0xFF);
        }
        void *hc = NULL, *hd = NULL;
        SIZE_T clen = 0, dlen = 0;
        CHECK(pCC(5 /* COMPRESS_ALGORITHM_LZMS */, NULL, &hc) && hc, "CreateCompressor(LZMS)");
        CHECK(pC(hc, src, N, dst, N * 2, &clen) && clen > 2048,
              "Compress(LZMS) succeeded (clen=%lu)", (unsigned long)clen);
        CHECK(pCD(5, NULL, &hd) && hd, "CreateDecompressor(LZMS)");
        CHECK(pD(hd, dst, clen, out, N, &dlen) && dlen == N && memcmp(src, out, N) == 0,
              "Decompress(LZMS) round-trip exact (dlen=%lu)", (unsigned long)dlen);
        if (hc) pClC(hc);
        if (hd) pClD(hd);
    }
    free(src); free(dst); free(out);
}

/* ============================================================================
 * H20-S5-10: lzexpand OpenFile / full_path / LZCopy (> buf[2048])
 * ============================================================================ */
typedef INT  (WINAPI *fn_LZOpenFileA)(LPSTR, LPOFSTRUCT, WORD);
typedef LONG (WINAPI *fn_LZCopy)(INT, INT);
typedef VOID (WINAPI *fn_LZClose)(INT);

static void test_lzexpand_open_copy(void)
{
    HMODULE m = LoadLibraryA("lz32.dll");
    CHECK(m != NULL, "LoadLibrary(lz32.dll)");
    if (!m) return;
    fn_LZOpenFileA pLZOpen = (fn_LZOpenFileA)GetProcAddress(m, "LZOpenFileA");
    fn_LZCopy pLZCopy = (fn_LZCopy)GetProcAddress(m, "LZCopy");
    fn_LZClose pLZClose = (fn_LZClose)GetProcAddress(m, "LZClose");
    CHECK(pLZOpen && pLZCopy && pLZClose, "lz32 exports");
    if (!pLZOpen || !pLZCopy || !pLZClose) return;

    char tmp[MAX_PATH], psrc[MAX_PATH], pdst[MAX_PATH], pmiss[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(psrc, sizeof psrc, "%sh20_lz_s_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(pdst, sizeof pdst, "%sh20_lz_d_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(pmiss, sizeof pmiss, "%sh20_lz_missing_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());

    const size_t N = 10000; /* crosses buf[2048] 5 times */
    uint8_t *data = (uint8_t *)malloc(N);
    uint8_t *got = (uint8_t *)malloc(N);
    for (size_t i = 0; i < N; i++) data[i] = (uint8_t)((i * 73 + 19) & 0xFF);
    write_bytes_file(psrc, data, N);

    /* Missing file path exercises SearchPathW fail -> full_path() */
    OFSTRUCT ofs;
    memset(&ofs, 0, sizeof ofs);
    HFILE hm = OpenFile(pmiss, &ofs, OF_READ);
    CHECK(hm == HFILE_ERROR && ofs.szPathName[0] != '\0',
          "OpenFile(missing) fails and populates szPathName via full_path()");

    /* OF_PARSE exercises full_path() */
    memset(&ofs, 0, sizeof ofs);
    CHECK(OpenFile(psrc, &ofs, OF_PARSE) == 0 && ofs.szPathName[0] != '\0', "OpenFile(OF_PARSE)");

    /* OF_EXIST exercises SearchPathW dynamic buffer */
    memset(&ofs, 0, sizeof ofs);
    CHECK(OpenFile(psrc, &ofs, OF_EXIST) != HFILE_ERROR, "OpenFile(OF_EXIST)");

    /* LZOpenFileA + LZCopy */
    OFSTRUCT os, od;
    memset(&os, 0, sizeof os);
    memset(&od, 0, sizeof od);
    INT hs = pLZOpen(psrc, &os, OF_READ);
    INT hd = pLZOpen(pdst, &od, OF_CREATE | OF_WRITE);
    CHECK(hs >= 0 && hd >= 0, "LZOpenFileA src=%d dst=%d", hs, hd);
    if (hs >= 0 && hd >= 0) {
        LONG copied = pLZCopy(hs, hd);
        CHECK(copied == (LONG)N, "LZCopy copied %ld == %u", (long)copied, (unsigned)N);
    }
    if (hs >= 0) pLZClose(hs);
    if (hd >= 0) pLZClose(hd);

    HANDLE hf = CreateFileA(pdst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open LZCopy output");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD rd = 0;
        ReadFile(hf, got, (DWORD)N, &rd, NULL);
        CloseHandle(hf);
        CHECK(rd == N && memcmp(got, data, N) == 0, "LZCopy byte-for-byte match");
    }

    memset(&ofs, 0, sizeof ofs);
    CHECK(OpenFile(pdst, &ofs, OF_DELETE) != HFILE_ERROR, "OpenFile(OF_DELETE)");
    DeleteFileA(psrc);
    free(data); free(got);
}

/* ============================================================================
 * H20-S5-21: credman session_dir() + file_lock + session_alive_init_locked()
 * ============================================================================ */
typedef struct {
    DWORD Flags;
    DWORD Type;
    LPWSTR TargetName;
    LPWSTR Comment;
    FILETIME LastWritten;
    DWORD CredentialBlobSize;
    LPBYTE CredentialBlob;
    DWORD Persist;
    DWORD AttributeCount;
    void *Attributes;
    LPWSTR TargetAlias;
    LPWSTR UserName;
} CRED_W_;

typedef BOOL (WINAPI *fn_CredWriteW)(CRED_W_ *, DWORD);
typedef BOOL (WINAPI *fn_CredReadW)(LPCWSTR, DWORD, DWORD, CRED_W_ **);
typedef BOOL (WINAPI *fn_CredDeleteW)(LPCWSTR, DWORD, DWORD);
typedef VOID (WINAPI *fn_CredFree)(PVOID);

static void test_credman_session_persist(void)
{
    HMODULE m = LoadLibraryA("advapi32.dll");
    if (!m) return;
    fn_CredWriteW pWrite = (fn_CredWriteW)GetProcAddress(m, "CredWriteW");
    fn_CredReadW pRead = (fn_CredReadW)GetProcAddress(m, "CredReadW");
    fn_CredDeleteW pDel = (fn_CredDeleteW)GetProcAddress(m, "CredDeleteW");
    fn_CredFree pFree = (fn_CredFree)GetProcAddress(m, "CredFree");
    CHECK(pWrite && pRead && pDel && pFree, "advapi32 Cred* exports");
    if (!pWrite || !pRead || !pDel || !pFree) return;

    static const DWORD persists[2] = { 1 /* CRED_PERSIST_SESSION */, 2 /* CRED_PERSIST_LOCAL_MACHINE */ };
    static const WCHAR *names[2] = { L"TitaniaH20S5SessionCred", L"TitaniaH20S5MachineCred" };
    for (int i = 0; i < 2; i++) {
        BYTE secret[16] = "h20-s5-cred-ok!";
        CRED_W_ c;
        memset(&c, 0, sizeof c);
        c.Type = 1 /* CRED_TYPE_GENERIC */;
        c.TargetName = (LPWSTR)names[i];
        c.CredentialBlobSize = 15;
        c.CredentialBlob = secret;
        c.Persist = persists[i];
        c.UserName = (LPWSTR)L"user1440";
        CHECK(pWrite(&c, 0), "CredWriteW persist=%lu (err=%lu)", (unsigned long)persists[i], (unsigned long)GetLastError());
        CRED_W_ *out = NULL;
        CHECK(pRead(names[i], 1, 0, &out) && out && out->CredentialBlobSize == 15 &&
              memcmp(out->CredentialBlob, secret, 15) == 0,
              "CredReadW persist=%lu round-trip", (unsigned long)persists[i]);
        if (out) pFree(out);
        CHECK(pDel(names[i], 1, 0), "CredDeleteW persist=%lu", (unsigned long)persists[i]);
    }
}

/* ============================================================================
 * H20-S5-32: wevtapi EvtExportLog -> write_empty_evtx_file() heap 4 KiB header
 * ============================================================================ */
typedef BOOL   (WINAPI *fn_EvtExportLog)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *fn_EvtOpenLog)(HANDLE, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *fn_EvtClose)(HANDLE);

static void test_wevtapi_export(void)
{
    HMODULE m = LoadLibraryA("wevtapi.dll");
    CHECK(m != NULL, "LoadLibrary(wevtapi.dll)");
    if (!m) return;
    fn_EvtExportLog pExport = (fn_EvtExportLog)GetProcAddress(m, "EvtExportLog");
    fn_EvtOpenLog pOpenLog = (fn_EvtOpenLog)GetProcAddress(m, "EvtOpenLog");
    fn_EvtClose pClose = (fn_EvtClose)GetProcAddress(m, "EvtClose");
    CHECK(pExport && pOpenLog && pClose, "wevtapi exports");
    if (!pExport || !pOpenLog || !pClose) return;

    WCHAR tmp[MAX_PATH], evtx[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(evtx, MAX_PATH, L"%sh20_s5_wevt_%lu.evtx", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(evtx);

    BOOL ok = pExport(NULL, L"Application", NULL, evtx, 1 /* EvtExportLogChannelPath */);
    CHECK(ok, "EvtExportLog succeeded (err=%lu)", (unsigned long)GetLastError());

    HANDLE hf = CreateFileW(evtx, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "exported evtx exists");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(hf, NULL);
        char magic[8] = { 0 };
        DWORD rd = 0;
        ReadFile(hf, magic, 8, &rd, NULL);
        CloseHandle(hf);
        CHECK(sz >= 4096 && rd == 8 && memcmp(magic, "ElfFile\0", 8) == 0,
              "exported evtx header valid (sz=%lu)", (unsigned long)sz);
    }

    HANDLE hl = pOpenLog(NULL, evtx, 2 /* EvtOpenFilePath */);
    CHECK(hl != NULL, "EvtOpenLog(exported evtx) succeeds (err=%lu)", (unsigned long)GetLastError());
    if (hl) pClose(hl);
    DeleteFileW(evtx);
}

/* ============================================================================
 * H20-S5-19, H20-S5-20, H20-S5-31: dhcpcsvc, wpcap, dnsapi smoke checks
 * ============================================================================ */
typedef DWORD (WINAPI *fn_DhcpCApiInitialize)(LPDWORD);
typedef VOID  (WINAPI *fn_DhcpCApiCleanup)(VOID);
typedef struct { ULONG Flags; ULONG OptionId; BOOL IsVendor; LPBYTE Data; DWORD nBytesData; } DHCP_PARAM_;
typedef struct { ULONG nParams; DHCP_PARAM_ *Params; } DHCP_ARR_;
typedef DWORD (WINAPI *fn_DhcpRequestParams)(DWORD, LPVOID, LPWSTR, void *, DHCP_ARR_, DHCP_ARR_, LPBYTE, LPDWORD, LPWSTR);

static void test_dhcp_dns_wpcap_smoke(void)
{
    /* H20-S5-31: dhcpcsvc read_small_file("/etc/resolv.conf") with buf[2048] */
    HMODULE md = LoadLibraryA("dhcpcsvc.dll");
    CHECK(md != NULL, "LoadLibrary(dhcpcsvc.dll)");
    if (md) {
        fn_DhcpCApiInitialize pInit = (fn_DhcpCApiInitialize)GetProcAddress(md, "DhcpCApiInitialize");
        fn_DhcpCApiCleanup pClean = (fn_DhcpCApiCleanup)GetProcAddress(md, "DhcpCApiCleanup");
        fn_DhcpRequestParams pReq = (fn_DhcpRequestParams)GetProcAddress(md, "DhcpRequestParams");
        CHECK(pInit && pClean && pReq, "dhcpcsvc exports");
        if (pInit && pClean && pReq) {
            DWORD ver = 0;
            CHECK(pInit(&ver) == 0, "DhcpCApiInitialize");
            DHCP_PARAM_ rp = { 0, 6 /* OPTION_DOMAIN_NAME_SERVERS */, FALSE, NULL, 0 };
            DHCP_ARR_ send_a = { 0, NULL }, recd_a = { 1, &rp };
            BYTE buf[512];
            DWORD blen = sizeof buf;
            DWORD dr = pReq(2 /* DHCPCAPI_REQUEST_SYNCHRONOUS */, NULL, (LPWSTR)L"{00000000-0000-0000-0000-000000000000}",
                            NULL, send_a, recd_a, buf, &blen, NULL);
            CHECK(dr == 0 || dr == ERROR_MORE_DATA || dr == ERROR_FILE_NOT_FOUND || dr == ERROR_INVALID_PARAMETER,
                  "DhcpRequestParams completed cleanly (rc=%lu)", (unsigned long)dr);
            pClean();
        }
    }

    /* H20-S5-20: wpcap fopen("/etc/ethers", "re") */
    HMODULE mw = LoadLibraryA("wpcap.dll");
    CHECK(mw != NULL, "LoadLibrary(wpcap.dll)");
    if (mw) {
        typedef uint8_t *(__cdecl *fn_ether_hostton)(const char *);
        typedef void *(__cdecl *fn_pcap_open_dead)(int, int);
        typedef void  (__cdecl *fn_pcap_close)(void *);
        fn_ether_hostton pEth = (fn_ether_hostton)GetProcAddress(mw, "pcap_ether_hostton");
        fn_pcap_open_dead pDead = (fn_pcap_open_dead)GetProcAddress(mw, "pcap_open_dead");
        fn_pcap_close pClose = (fn_pcap_close)GetProcAddress(mw, "pcap_close");
        CHECK(pEth && pDead && pClose, "wpcap exports");
        if (pEth && pDead && pClose) {
            void *p = pDead(1, 65535);
            CHECK(p != NULL, "pcap_open_dead");
            if (p) pClose(p);
            uint8_t *mac = pEth("titania-nonexistent-host-1440");
            CHECK(mac == NULL, "pcap_ether_hostton(nonexistent) == NULL");
        }
    }

    /* H20-S5-19: dnsapi mDNS/DNS query smoke */
    HMODULE mn = LoadLibraryA("dnsapi.dll");
    CHECK(mn != NULL, "LoadLibrary(dnsapi.dll)");
    if (mn) {
        typedef DWORD (WINAPI *fn_DnsQuery_W)(LPCWSTR, WORD, DWORD, void *, void **, void **);
        typedef VOID  (WINAPI *fn_DnsRecordListFree)(void *, int);
        fn_DnsQuery_W pQ = (fn_DnsQuery_W)GetProcAddress(mn, "DnsQuery_W");
        fn_DnsRecordListFree pF = (fn_DnsRecordListFree)GetProcAddress(mn, "DnsRecordListFree");
        CHECK(pQ && pF, "dnsapi exports");
        if (pQ && pF) {
            void *recs = NULL;
            DWORD qr = pQ(L"localhost", 1 /* DNS_TYPE_A */, 0x00000008 /* DNS_QUERY_NO_WIRE_QUERY */, NULL, &recs, NULL);
            CHECK(qr == 0 || qr == 9003 || qr == 9501, "DnsQuery_W(localhost) rc=%lu", (unsigned long)qr);
            if (recs) pF(recs, 1);
        }
    }
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    test_cab_empty_folder_cont();
    test_cab_chain_gt64();
    test_winhttp_large_pac();
    test_ws2_ww_recv();
    test_lzms_compress();
    test_lzexpand_open_copy();
    test_credman_session_persist();
    test_wevtapi_export();
    test_dhcp_dns_wpcap_smoke();

    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "TEST_H20_S5_CRY_P2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H20_S5_CRY_P2_1440 OK (%d passed)\n", g_pass);
    return 0;
}
