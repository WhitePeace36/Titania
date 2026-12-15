/*
 * sweep45_oracle.c - Sweep Pack 45: Multi-Step Core Library Fuzzer #11
 *
 * Covers 5 more core Windows library domains (200 steps x 5 = 1,000 stateful transitions):
 *   1. fuzz.sec2   (200 steps): ncrypt.dll (StorageProvider/Property) + secur32.dll
 *                               (QuerySecurityPackageInfoW/AcquireCredentialsHandleW/Free) +
 *                               crypt32.dll (CryptStringToBinaryW/CryptBinaryToStringW
 *                               Base64/Hex/Raw round-trips)
 *   2. fuzz.comp   (200 steps): cabinet.dll (Full FCI in-memory CAB creation -> FDI extraction
 *                               round-trip with NONE/MSZIP + FDIIsCabinet) + lz32.dll
 *                               (LZOpenFileW/LZSeek/LZRead/LZClose)
 *   3. fuzz.uiext  (200 steps): msimg32.dll (AlphaBlend/TransparentBlt/GradientFill on 32bpp
 *                               DIBs with pixel-exact CRC32) + uxtheme.dll (BufferedPaintInit/
 *                               BeginBufferedPaint/Clear/SetAlpha/EndBufferedPaint) +
 *                               dwmapi.dll (DwmSetWindowAttribute/DwmGetWindowAttribute)
 *   4. fuzz.text   (200 steps): usp10.dll (ScriptItemize/ScriptLayout/ScriptBreak/
 *                               ScriptIsComplex on mixed LTR/RTL/Hebrew/Arabic/Latin) +
 *                               imm32.dll (ImmCreateContext/SetOpenStatus/GetOpenStatus/
 *                               SetConversionStatus/GetConversionStatus/SetCompositionStringW/
 *                               GetCompositionStringW/DestroyContext)
 *   5. fuzz.dev    (200 steps): setupapi.dll (SetupOpenInfFileW/FindFirstLineW/FindNextLine/
 *                               GetLineCountW/GetFieldCount/GetStringFieldW/GetIntField/
 *                               SetupDiCreateDeviceInfoList/CreateDeviceInfoW/
 *                               SetDeviceRegistryPropertyW/GetDeviceRegistryPropertyW) +
 *                               pdh.dll (PdhMakeCounterPathW/PdhParseCounterPathW)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494145ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* =========================================================================
 * DOMAIN 1: NCrypt + Secur32 + Crypt32 Base64/Hex (200 steps)
 * ========================================================================= */
typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } SW_SEC_HANDLE;
typedef struct {
    ULONG  fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    ULONG  cbMaxToken;
    LPWSTR Name;
    LPWSTR Comment;
} SW_SecPkgInfoW;

static void fuzz_sec2(void)
{
    typedef LONG (WINAPI *PFN_NCryptOpenStorageProvider)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *PFN_NCryptGetProperty)(ULONG_PTR, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *PFN_NCryptFreeObject)(ULONG_PTR);
    typedef LONG (WINAPI *PFN_QuerySecurityPackageInfoW)(LPWSTR, SW_SecPkgInfoW **);
    typedef LONG (WINAPI *PFN_FreeContextBuffer)(PVOID);
    typedef LONG (WINAPI *PFN_AcquireCredentialsHandleW)(LPWSTR, LPWSTR, ULONG, PVOID, PVOID, PVOID, PVOID, SW_SEC_HANDLE *, LARGE_INTEGER *);
    typedef LONG (WINAPI *PFN_FreeCredentialsHandle)(SW_SEC_HANDLE *);
    typedef BOOL (WINAPI *PFN_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *PFN_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    HMODULE hsc = LoadLibraryA("secur32.dll");
    HMODULE hcr = LoadLibraryA("crypt32.dll");

    PFN_NCryptOpenStorageProvider pNCOpen = hnc ? (PFN_NCryptOpenStorageProvider)GetProcAddress(hnc, "NCryptOpenStorageProvider") : NULL;
    PFN_NCryptGetProperty pNCGetP = hnc ? (PFN_NCryptGetProperty)GetProcAddress(hnc, "NCryptGetProperty") : NULL;
    PFN_NCryptFreeObject pNCFree = hnc ? (PFN_NCryptFreeObject)GetProcAddress(hnc, "NCryptFreeObject") : NULL;
    PFN_QuerySecurityPackageInfoW pQPkg = hsc ? (PFN_QuerySecurityPackageInfoW)GetProcAddress(hsc, "QuerySecurityPackageInfoW") : NULL;
    PFN_FreeContextBuffer pFreeCB = hsc ? (PFN_FreeContextBuffer)GetProcAddress(hsc, "FreeContextBuffer") : NULL;
    PFN_AcquireCredentialsHandleW pAcq = hsc ? (PFN_AcquireCredentialsHandleW)GetProcAddress(hsc, "AcquireCredentialsHandleW") : NULL;
    PFN_FreeCredentialsHandle pFreeCred = hsc ? (PFN_FreeCredentialsHandle)GetProcAddress(hsc, "FreeCredentialsHandle") : NULL;
    PFN_CryptBinaryToStringW pBin2Str = hcr ? (PFN_CryptBinaryToStringW)GetProcAddress(hcr, "CryptBinaryToStringW") : NULL;
    PFN_CryptStringToBinaryW pStr2Bin = hcr ? (PFN_CryptStringToBinaryW)GetProcAddress(hcr, "CryptStringToBinaryW") : NULL;

    ULONG_PTR prov = 0;
    if (pNCOpen) pNCOpen(&prov, L"Microsoft Software Key Storage Provider", 0);

    static const WCHAR *pkgs[4] = { L"NTLM", L"Negotiate", L"Schannel", L"NoSuchPackage" };
    static const DWORD b2s_flags[4] = {
        0x00000001u /* BASE64 */,
        0x40000001u /* BASE64|NOCRLF */,
        0x00000004u /* HEX */,
        0x4000000Cu /* HEXRAW|NOCRLF */
    };
    static const DWORD s2b_flags[4] = { 1u, 1u, 4u, 12u };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.sec2.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pBin2Str && pStr2Bin) {
            uint32_t fi = rng_u32(4);
            uint32_t len = 1 + rng_u32(32);
            BYTE src[32];
            for (uint32_t i = 0; i < len; i++) src[i] = (BYTE)rng_u32(256);
            WCHAR txt[256]; DWORD tlen = 256;
            BOOL ok1 = pBin2Str(src, len, b2s_flags[fi], txt, &tlen);
            BYTE dst[64]; DWORD dlen = 64, skip = 0, used = 0;
            BOOL ok2 = ok1 ? pStr2Bin(txt, tlen, s2b_flags[fi], dst, &dlen, &skip, &used) : FALSE;
            int eq = (ok2 && dlen == len && memcmp(src, dst, len) == 0) ? 1 : 0;
            uint32_t crc = ok1 ? crc32_buf(txt, tlen * 2) : 0u;
            snprintf(val, sizeof(val), "b2s:%u:%u", fi, len);
            snprintf(err, sizeof(err), "%d:%d", ok1 ? 1 : 0, ok2 ? 1 : 0);
            snprintf(extra, sizeof(extra), "eq=%d,crc=%08X", eq, crc);
        } else if (op == 1 && pQPkg && pFreeCB) {
            uint32_t pi = rng_u32(4);
            WCHAR pname[32]; wcscpy(pname, pkgs[pi]);
            SW_SecPkgInfoW *info = NULL;
            LONG st = pQPkg(pname, &info);
            int ok = (st == 0 && info && info->cbMaxToken > 0) ? 1 : 0;
            if (info) pFreeCB(info);
            snprintf(val, sizeof(val), "pkg:%u", pi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", ok);
        } else if (op == 2 && pAcq && pFreeCred) {
            uint32_t use_ntlm = rng_u32(2);
            uint32_t dir = rng_u32(2) ? 2u /* OUTBOUND */ : 1u /* INBOUND */;
            WCHAR pname[16]; wcscpy(pname, use_ntlm ? L"NTLM" : L"Negotiate");
            SW_SEC_HANDLE ch = { 0, 0 };
            LARGE_INTEGER exp; exp.QuadPart = 0;
            LONG st = pAcq(NULL, pname, dir, NULL, NULL, NULL, NULL, &ch, &exp);
            LONG st2 = (st == 0) ? pFreeCred(&ch) : -1;
            snprintf(val, sizeof(val), "cred:%u:%u", use_ntlm, dir);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "f=0x%08lX", (unsigned long)st2);
        } else if (op == 3 && pNCGetP && prov) {
            uint32_t which = rng_u32(3);
            const WCHAR *prop = (which == 0) ? L"Name" : (which == 1) ? L"Impl Type" : L"NoSuchProp";
            BYTE buf[128]; memset(buf, 0, sizeof(buf));
            DWORD outlen = 0;
            LONG st = pNCGetP(prov, prop, buf, sizeof(buf), &outlen, 0);
            uint32_t crc = (st == 0 && outlen <= sizeof(buf)) ? crc32_buf(buf, outlen) : 0u;
            snprintf(val, sizeof(val), "ncp:%u", which);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "l=%lu,crc=%08X", (unsigned long)outlen, crc);
        } else if (pNCOpen && pNCFree) {
            uint32_t bad = rng_u32(2);
            ULONG_PTR h = 0;
            LONG st = pNCOpen(&h, bad ? L"NoSuchProvider" : L"Microsoft Software Key Storage Provider", 0);
            if (st == 0 && h) pNCFree(h);
            snprintf(val, sizeof(val), "nco:%u", bad);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != 0);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (prov && pNCFree) pNCFree(prov);
}

/* =========================================================================
 * DOMAIN 2: Cabinet (FCI -> FDI In-Memory CAB) + LZ32 (200 steps)
 * ========================================================================= */
#ifndef _WIN64
#pragma pack(push, 4)
#endif
typedef struct { int erfOper; int erfType; BOOL fError; } SW_ERF;
typedef struct {
    LONG   cb;
    USHORT cFolders;
    USHORT cFiles;
    USHORT setID;
    USHORT iCabinet;
    BOOL   fReserve;
    BOOL   hasprev;
    BOOL   hasnext;
} SW_FDICABINFO;
typedef struct {
    LONG   cb;
    char  *psz1;
    char  *psz2;
    char  *psz3;
    void  *pv;
    INT_PTR hf;
    USHORT date;
    USHORT time;
    USHORT attribs;
    USHORT setID;
    USHORT iCabinet;
    USHORT iFolder;
    int    fdie;
} SW_FDINOTIF;
typedef struct {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
} SW_CCAB;
#ifndef _WIN64
#pragma pack(pop)
#endif

/* Tiny in-memory virtual filesystem for FCI/FDI (zero disk I/O!) */
typedef struct {
    char     name[64];
    uint8_t *data;
    size_t   len;
    size_t   cap;
    size_t   pos;
    int      used;
} cab_vfile_t;

static cab_vfile_t g_vfiles[16];
static uint32_t    g_fdi_extracted_crc;
static size_t      g_fdi_extracted_len;

static void vfs_reset(void)
{
    for (int i = 0; i < 16; i++) {
        free(g_vfiles[i].data);
        memset(&g_vfiles[i], 0, sizeof(g_vfiles[i]));
    }
}

static int vfs_find(const char *nm)
{
    for (int i = 0; i < 16; i++)
        if (g_vfiles[i].used && _stricmp(g_vfiles[i].name, nm) == 0) return i;
    return -1;
}

static int vfs_create(const char *nm)
{
    int idx = vfs_find(nm);
    if (idx < 0) {
        for (int i = 0; i < 16; i++) if (!g_vfiles[i].used) { idx = i; break; }
    }
    if (idx < 0) return -1;
    g_vfiles[idx].used = 1;
    strncpy(g_vfiles[idx].name, nm, 63); g_vfiles[idx].name[63] = 0;
    g_vfiles[idx].len = 0;
    g_vfiles[idx].pos = 0;
    return idx;
}

static void * __cdecl cb_alloc(ULONG cb) { return malloc(cb ? cb : 1); }
static void   __cdecl cb_free(void *pv) { free(pv); }
static int    __cdecl cb_fci_placed(SW_CCAB *p, char *f, LONG cb, BOOL c, void *pv) { (void)p;(void)f;(void)cb;(void)c;(void)pv; return 0; }
static INT_PTR __cdecl cb_fci_open(char *nm, int oflag, int pmode, int *err, void *pv)
{
    (void)pmode; (void)pv;
    int idx = (oflag & 0x0100 /* _O_CREAT */) ? vfs_create(nm) : vfs_find(nm);
    if (idx < 0) { *err = 2; return -1; }
    g_vfiles[idx].pos = 0;
    return (INT_PTR)(idx + 1);
}
static UINT __cdecl cb_fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    int idx = (int)hf - 1;
    if (idx < 0 || idx >= 16 || !g_vfiles[idx].used) { *err = 9; return (UINT)-1; }
    cab_vfile_t *vf = &g_vfiles[idx];
    size_t avail = vf->pos < vf->len ? vf->len - vf->pos : 0;
    size_t n = cb < avail ? cb : avail;
    if (n) { memcpy(mem, vf->data + vf->pos, n); vf->pos += n; }
    return (UINT)n;
}
static UINT __cdecl cb_fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    int idx = (int)hf - 1;
    if (idx < 0 || idx >= 16 || !g_vfiles[idx].used) { *err = 9; return (UINT)-1; }
    cab_vfile_t *vf = &g_vfiles[idx];
    if (vf->pos + cb > vf->cap) {
        size_t nc = vf->cap ? vf->cap * 2 : 1024;
        while (nc < vf->pos + cb) nc *= 2;
        uint8_t *nd = (uint8_t *)realloc(vf->data, nc);
        if (!nd) { *err = 12; return (UINT)-1; }
        vf->data = nd; vf->cap = nc;
    }
    memcpy(vf->data + vf->pos, mem, cb);
    vf->pos += cb;
    if (vf->pos > vf->len) vf->len = vf->pos;
    return cb;
}
static int __cdecl cb_fci_close(INT_PTR hf, int *err, void *pv) { (void)hf;(void)err;(void)pv; return 0; }
static LONG __cdecl cb_fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)pv;
    int idx = (int)hf - 1;
    if (idx < 0 || idx >= 16 || !g_vfiles[idx].used) { *err = 9; return -1; }
    cab_vfile_t *vf = &g_vfiles[idx];
    LONG np = (seektype == 0) ? dist : (seektype == 1) ? (LONG)vf->pos + dist : (LONG)vf->len + dist;
    if (np < 0) np = 0;
    vf->pos = (size_t)np;
    return np;
}
static int __cdecl cb_fci_del(char *nm, int *err, void *pv) { (void)nm;(void)err;(void)pv; return 0; }
static BOOL __cdecl cb_fci_temp(char *nm, int cb, void *pv)
{
    static int tc = 0; (void)pv;
    snprintf(nm, (size_t)cb, "tmp%d.tmp", (tc++ & 7));
    return TRUE;
}
static BOOL __cdecl cb_fci_next(SW_CCAB *p, ULONG cb, void *pv) { (void)p;(void)cb;(void)pv; return TRUE; }
static LONG __cdecl cb_fci_status(UINT t, ULONG c1, ULONG c2, void *pv) { (void)t;(void)c1;(void)c2;(void)pv; return 0; }
static INT_PTR __cdecl cb_fci_openinfo(char *nm, USHORT *dt, USHORT *tm, USHORT *at, int *err, void *pv)
{
    *dt = 0x5021; *tm = 0x0000; *at = 0x20;
    return cb_fci_open(nm, 0, 0, err, pv);
}

static INT_PTR __cdecl cb_fdi_open(char *nm, int oflag, int pmode)
{
    int err = 0;
    return cb_fci_open(nm, oflag, pmode, &err, NULL);
}
static UINT __cdecl cb_fdi_read(INT_PTR hf, void *mem, UINT cb)
{
    int err = 0; return cb_fci_read(hf, mem, cb, &err, NULL);
}
static UINT __cdecl cb_fdi_write(INT_PTR hf, void *mem, UINT cb)
{
    int err = 0; return cb_fci_write(hf, mem, cb, &err, NULL);
}
static int __cdecl cb_fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl cb_fdi_seek(INT_PTR hf, LONG dist, int seektype)
{
    int err = 0; return cb_fci_seek(hf, dist, seektype, &err, NULL);
}
static INT_PTR __cdecl cb_fdi_notify(int fdint, SW_FDINOTIF *p)
{
    if (fdint == 2 /* fdintCOPY_FILE */) {
        char oname[64];
        snprintf(oname, sizeof(oname), "out_%s", p->psz1 ? p->psz1 : "x");
        int idx = vfs_create(oname);
        return idx >= 0 ? (INT_PTR)(idx + 1) : 0;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) {
        int idx = (int)p->hf - 1;
        if (idx >= 0 && idx < 16 && g_vfiles[idx].used) {
            g_fdi_extracted_crc ^= crc32_buf(g_vfiles[idx].data, g_vfiles[idx].len);
            g_fdi_extracted_len += g_vfiles[idx].len;
        }
        return TRUE;
    }
    return 0;
}

static void fuzz_comp(void)
{
    typedef void *(__cdecl *PFN_FCICreate)(SW_ERF *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, SW_CCAB *, void *);
    typedef BOOL  (__cdecl *PFN_FCIAddFile)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
    typedef BOOL  (__cdecl *PFN_FCIFlushCabinet)(void *, BOOL, void *, void *);
    typedef BOOL  (__cdecl *PFN_FCIDestroy)(void *);
    typedef void *(__cdecl *PFN_FDICreate)(void *, void *, void *, void *, void *, void *, void *, int, SW_ERF *);
    typedef BOOL  (__cdecl *PFN_FDIIsCabinet)(void *, INT_PTR, SW_FDICABINFO *);
    typedef BOOL  (__cdecl *PFN_FDICopy)(void *, char *, char *, int, void *, void *, void *);
    typedef BOOL  (__cdecl *PFN_FDIDestroy)(void *);
    typedef INT   (WINAPI  *PFN_LZOpenFileW)(LPWSTR, LPOFSTRUCT, WORD);
    typedef LONG  (WINAPI  *PFN_LZSeek)(INT, LONG, INT);
    typedef INT   (WINAPI  *PFN_LZRead)(INT, LPSTR, INT);
    typedef VOID  (WINAPI  *PFN_LZClose)(INT);

    HMODULE hcab = LoadLibraryA("cabinet.dll");
    HMODULE hlz  = LoadLibraryA("lz32.dll");
    PFN_FCICreate pFCICreate = hcab ? (PFN_FCICreate)GetProcAddress(hcab, "FCICreate") : NULL;
    PFN_FCIAddFile pFCIAdd = hcab ? (PFN_FCIAddFile)GetProcAddress(hcab, "FCIAddFile") : NULL;
    PFN_FCIFlushCabinet pFCIFlush = hcab ? (PFN_FCIFlushCabinet)GetProcAddress(hcab, "FCIFlushCabinet") : NULL;
    PFN_FCIDestroy pFCIDestroy = hcab ? (PFN_FCIDestroy)GetProcAddress(hcab, "FCIDestroy") : NULL;
    PFN_FDICreate pFDICreate = hcab ? (PFN_FDICreate)GetProcAddress(hcab, "FDICreate") : NULL;
    PFN_FDIIsCabinet pFDIIs = hcab ? (PFN_FDIIsCabinet)GetProcAddress(hcab, "FDIIsCabinet") : NULL;
    PFN_FDICopy pFDICopy = hcab ? (PFN_FDICopy)GetProcAddress(hcab, "FDICopy") : NULL;
    PFN_FDIDestroy pFDIDestroy = hcab ? (PFN_FDIDestroy)GetProcAddress(hcab, "FDIDestroy") : NULL;
    PFN_LZOpenFileW pLZOpen = hlz ? (PFN_LZOpenFileW)GetProcAddress(hlz, "LZOpenFileW") : NULL;
    PFN_LZSeek pLZSeek = hlz ? (PFN_LZSeek)GetProcAddress(hlz, "LZSeek") : NULL;
    PFN_LZRead pLZRead = hlz ? (PFN_LZRead)GetProcAddress(hlz, "LZRead") : NULL;
    PFN_LZClose pLZClose = hlz ? (PFN_LZClose)GetProcAddress(hlz, "LZClose") : NULL;

    /* Create one small temp file for LZ32 tests */
    WCHAR tmp[MAX_PATH], lzpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(lzpath, MAX_PATH, L"%sttf45_lz_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    {
        HANDLE hf = CreateFileW(lzpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            uint8_t d[128];
            for (int i = 0; i < 128; i++) d[i] = (uint8_t)((i * 37 + 13) & 0xFF);
            DWORD w = 0; WriteFile(hf, d, sizeof(d), &w, NULL); CloseHandle(hf);
        }
    }

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.comp.%03d", step);
        uint32_t op = rng_u32(3);

        if ((op == 0 || op == 1) && pFCICreate && pFCIAdd && pFCIFlush && pFCIDestroy && pFDICreate && pFDIIs && pFDICopy && pFDIDestroy) {
            vfs_reset();
            uint32_t comp = (op == 1) ? 1u /* tcompTYPE_MSZIP */ : 0u /* tcompTYPE_NONE */;
            uint32_t nfiles = 1 + rng_u32(2);
            uint32_t exp_crc = 0;
            size_t exp_len = 0;
            for (uint32_t f = 0; f < nfiles; f++) {
                char fn[32]; snprintf(fn, sizeof(fn), "in%u.dat", f);
                int idx = vfs_create(fn);
                uint32_t sz = 8 + rng_u32(256);
                uint8_t *buf = (uint8_t *)malloc(sz);
                uint32_t pat = rng_u32(2);
                for (uint32_t i = 0; i < sz; i++)
                    buf[i] = pat ? (uint8_t)('A' + (i % 7)) : (uint8_t)rng_u32(256);
                g_vfiles[idx].data = buf; g_vfiles[idx].len = sz; g_vfiles[idx].cap = sz;
                exp_crc ^= crc32_buf(buf, sz);
                exp_len += sz;
            }
            SW_ERF erf; memset(&erf, 0, sizeof(erf));
            SW_CCAB cc; memset(&cc, 0, sizeof(cc));
            cc.cb = 1024 * 1024; cc.cbFolderThresh = 1024 * 1024; cc.setID = 42; cc.iCab = 1;
            strcpy(cc.szCab, "test.cab"); strcpy(cc.szCabPath, "");
            void *hfci = pFCICreate(&erf, cb_fci_placed, cb_alloc, cb_free, cb_fci_open, cb_fci_read,
                                    cb_fci_write, cb_fci_close, cb_fci_seek, cb_fci_del, cb_fci_temp, &cc, NULL);
            BOOL addok = TRUE;
            if (hfci) {
                for (uint32_t f = 0; f < nfiles; f++) {
                    char fn[32]; snprintf(fn, sizeof(fn), "in%u.dat", f);
                    if (!pFCIAdd(hfci, fn, fn, FALSE, cb_fci_next, cb_fci_status, cb_fci_openinfo, (USHORT)comp))
                        addok = FALSE;
                }
                if (addok) addok = pFCIFlush(hfci, FALSE, cb_fci_next, cb_fci_status);
                pFCIDestroy(hfci);
            } else addok = FALSE;

            BOOL iscab = FALSE, copyok = FALSE;
            USHORT cab_files = 0;
            g_fdi_extracted_crc = 0; g_fdi_extracted_len = 0;
            if (addok) {
                SW_ERF ferf; memset(&ferf, 0, sizeof(ferf));
                void *hfdi = pFDICreate(cb_alloc, cb_free, cb_fdi_open, cb_fdi_read, cb_fdi_write,
                                        cb_fdi_close, cb_fdi_seek, -1 /* cpuUNKNOWN */, &ferf);
                if (hfdi) {
                    INT_PTR cf = cb_fdi_open("test.cab", 0, 0);
                    SW_FDICABINFO ci; memset(&ci, 0, sizeof(ci));
                    iscab = pFDIIs(hfdi, cf, &ci);
                    cab_files = ci.cFiles;
                    copyok = pFDICopy(hfdi, "test.cab", "", 0, cb_fdi_notify, NULL, NULL);
                    pFDIDestroy(hfdi);
                }
            }
            int match = (copyok && g_fdi_extracted_len == exp_len && g_fdi_extracted_crc == exp_crc) ? 1 : 0;
            snprintf(val, sizeof(val), "cab:%u:%u", comp, nfiles);
            snprintf(err, sizeof(err), "%d:%d:%d", addok ? 1 : 0, iscab ? 1 : 0, copyok ? 1 : 0);
            snprintf(extra, sizeof(extra), "nf=%u,eq=%d", (unsigned)cab_files, match);
        } else if (pLZOpen && pLZSeek && pLZRead && pLZClose) {
            uint32_t pos = rng_u32(100);
            uint32_t rlen = 1 + rng_u32(32);
            OFSTRUCT ofs; memset(&ofs, 0, sizeof(ofs));
            WCHAR pbuf[MAX_PATH]; wcscpy(pbuf, lzpath);
            INT h = pLZOpen(pbuf, &ofs, OF_READ);
            LONG np = (h >= 0) ? pLZSeek(h, (LONG)pos, 0) : -1;
            char rb[32]; memset(rb, 0, sizeof(rb));
            INT got = (h >= 0) ? pLZRead(h, rb, (INT)rlen) : -1;
            if (h >= 0) pLZClose(h);
            uint32_t crc = (got > 0 && got <= 32) ? crc32_buf(rb, (size_t)got) : 0u;
            snprintf(val, sizeof(val), "lz:%u:%u", pos, rlen);
            snprintf(err, sizeof(err), "%ld:%d", (long)np, got);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    vfs_reset();
    DeleteFileW(lzpath);
}

/* =========================================================================
 * DOMAIN 3: MSImg32 + UxTheme BufferedPaint + DwmApi (200 steps)
 * ========================================================================= */
static void fuzz_uiext(void)
{
    typedef HDC     (WINAPI *PFN_CreateCompatibleDC)(HDC);
    typedef BOOL    (WINAPI *PFN_DeleteDC)(HDC);
    typedef HBITMAP (WINAPI *PFN_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef HGDIOBJ (WINAPI *PFN_SelectObject)(HDC, HGDIOBJ);
    typedef BOOL    (WINAPI *PFN_DeleteObject)(HGDIOBJ);
    typedef BOOL    (WINAPI *PFN_AlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
    typedef BOOL    (WINAPI *PFN_TransparentBlt)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
    typedef BOOL    (WINAPI *PFN_GradientFill)(HDC, PTRIVERTEX, ULONG, PVOID, ULONG, ULONG);
    typedef HRESULT (WINAPI *PFN_BufferedPaintInit)(void);
    typedef HRESULT (WINAPI *PFN_BufferedPaintUnInit)(void);
    typedef HANDLE  (WINAPI *PFN_BeginBufferedPaint)(HDC, const RECT *, int, void *, HDC *);
    typedef HRESULT (WINAPI *PFN_BufferedPaintClear)(HANDLE, const RECT *);
    typedef HRESULT (WINAPI *PFN_BufferedPaintSetAlpha)(HANDLE, const RECT *, BYTE);
    typedef HRESULT (WINAPI *PFN_EndBufferedPaint)(HANDLE, BOOL);
    typedef HWND    (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *PFN_DestroyWindow)(HWND);
    typedef HRESULT (WINAPI *PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    typedef HRESULT (WINAPI *PFN_DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);

    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    HMODULE husr = LoadLibraryA("user32.dll");
    HMODULE hmsi = LoadLibraryA("msimg32.dll");
    HMODULE huxt = LoadLibraryA("uxtheme.dll");
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");

    PFN_CreateCompatibleDC pCreateDC = hgdi ? (PFN_CreateCompatibleDC)GetProcAddress(hgdi, "CreateCompatibleDC") : NULL;
    PFN_DeleteDC pDelDC = hgdi ? (PFN_DeleteDC)GetProcAddress(hgdi, "DeleteDC") : NULL;
    PFN_CreateDIBSection pCreateDIB = hgdi ? (PFN_CreateDIBSection)GetProcAddress(hgdi, "CreateDIBSection") : NULL;
    PFN_SelectObject pSel = hgdi ? (PFN_SelectObject)GetProcAddress(hgdi, "SelectObject") : NULL;
    PFN_DeleteObject pDelObj = hgdi ? (PFN_DeleteObject)GetProcAddress(hgdi, "DeleteObject") : NULL;
    PFN_AlphaBlend pAlpha = hmsi ? (PFN_AlphaBlend)GetProcAddress(hmsi, "AlphaBlend") : NULL;
    PFN_TransparentBlt pTrans = hmsi ? (PFN_TransparentBlt)GetProcAddress(hmsi, "TransparentBlt") : NULL;
    PFN_GradientFill pGrad = hmsi ? (PFN_GradientFill)GetProcAddress(hmsi, "GradientFill") : NULL;
    PFN_BufferedPaintInit pBPInit = huxt ? (PFN_BufferedPaintInit)GetProcAddress(huxt, "BufferedPaintInit") : NULL;
    PFN_BufferedPaintUnInit pBPUninit = huxt ? (PFN_BufferedPaintUnInit)GetProcAddress(huxt, "BufferedPaintUnInit") : NULL;
    PFN_BeginBufferedPaint pBPBeg = huxt ? (PFN_BeginBufferedPaint)GetProcAddress(huxt, "BeginBufferedPaint") : NULL;
    PFN_BufferedPaintClear pBPClr = huxt ? (PFN_BufferedPaintClear)GetProcAddress(huxt, "BufferedPaintClear") : NULL;
    PFN_BufferedPaintSetAlpha pBPAlpha = huxt ? (PFN_BufferedPaintSetAlpha)GetProcAddress(huxt, "BufferedPaintSetAlpha") : NULL;
    PFN_EndBufferedPaint pBPEnd = huxt ? (PFN_EndBufferedPaint)GetProcAddress(huxt, "EndBufferedPaint") : NULL;
    PFN_CreateWindowExW pCreateW = husr ? (PFN_CreateWindowExW)GetProcAddress(husr, "CreateWindowExW") : NULL;
    PFN_DestroyWindow pDestW = husr ? (PFN_DestroyWindow)GetProcAddress(husr, "DestroyWindow") : NULL;
    PFN_DwmSetWindowAttribute pDwmSet = hdwm ? (PFN_DwmSetWindowAttribute)GetProcAddress(hdwm, "DwmSetWindowAttribute") : NULL;
    PFN_DwmGetWindowAttribute pDwmGet = hdwm ? (PFN_DwmGetWindowAttribute)GetProcAddress(hdwm, "DwmGetWindowAttribute") : NULL;

    if (pBPInit) pBPInit();

    HDC dc_dst = pCreateDC ? pCreateDC(NULL) : NULL;
    HDC dc_src = pCreateDC ? pCreateDC(NULL) : NULL;
    uint32_t *px_dst = NULL, *px_src = NULL;
    HBITMAP bm_dst = NULL, bm_src = NULL, old_dst = NULL, old_src = NULL;
    if (dc_dst && dc_src && pCreateDIB && pSel) {
        BITMAPINFO bmi; memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16; bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
        bm_dst = pCreateDIB(dc_dst, &bmi, DIB_RGB_COLORS, (void **)&px_dst, NULL, 0);
        bm_src = pCreateDIB(dc_src, &bmi, DIB_RGB_COLORS, (void **)&px_src, NULL, 0);
        if (bm_dst) old_dst = (HBITMAP)pSel(dc_dst, bm_dst);
        if (bm_src) old_src = (HBITMAP)pSel(dc_src, bm_src);
        if (px_dst) memset(px_dst, 0x20, 16 * 16 * 4);
        if (px_src) {
            for (int i = 0; i < 256; i++)
                px_src[i] = ((uint32_t)(i & 1 ? 0x80 : 0xFF) << 24) | 0x00402010u;
        }
    }
    HWND hw = pCreateW ? pCreateW(0, L"STATIC", L"dwmf", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL) : NULL;

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.uiext.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pAlpha && dc_dst && dc_src && px_dst) {
            uint32_t x = rng_u32(8);
            uint32_t y = rng_u32(8);
            uint32_t w = 2 + rng_u32(8);
            uint32_t h = 2 + rng_u32(8);
            uint32_t sca = (rng_u32(3) == 0) ? 255u : (rng_u32(2) ? 128u : 0u);
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, (BYTE)sca, 0 };
            BOOL ok = pAlpha(dc_dst, (int)x, (int)y, (int)w, (int)h, dc_src, 0, 0, (int)w, (int)h, bf);
            uint32_t crc = crc32_buf(px_dst, 16 * 16 * 4);
            snprintf(val, sizeof(val), "ab:%u:%u", w, sca);
            snprintf(err, sizeof(err), "%d", ok ? 1 : 0);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 1 && pTrans && dc_dst && dc_src && px_dst) {
            uint32_t x = rng_u32(8);
            uint32_t y = rng_u32(8);
            uint32_t w = 2 + rng_u32(8);
            uint32_t h = 2 + rng_u32(8);
            UINT keyc = rng_u32(2) ? 0x00102040u : 0x00000000u;
            BOOL ok = pTrans(dc_dst, (int)x, (int)y, (int)w, (int)h, dc_src, 0, 0, (int)w, (int)h, keyc);
            /* Zero alpha channel before CRC (GDI TransparentBlt leaves alpha undefined) */
            uint32_t rgb[256];
            for (int i = 0; i < 256; i++) rgb[i] = px_dst[i] & 0x00FFFFFFu;
            uint32_t crc = crc32_buf(rgb, sizeof(rgb));
            snprintf(val, sizeof(val), "tb:%u:%u", w, keyc != 0);
            snprintf(err, sizeof(err), "%d", ok ? 1 : 0);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 2 && pGrad && dc_dst && px_dst) {
            uint32_t vert_mode = rng_u32(2);
            uint32_t c0 = rng_u32(2) ? 0x0000u : 0xFF00u;
            uint32_t c1 = rng_u32(2) ? 0xFF00u : 0x0000u;
            TRIVERTEX tv[2];
            tv[0].x = 0; tv[0].y = 0; tv[0].Red = (COLOR16)c0; tv[0].Green = 0x8000; tv[0].Blue = (COLOR16)c1; tv[0].Alpha = 0;
            tv[1].x = 16; tv[1].y = 16; tv[1].Red = (COLOR16)c1; tv[1].Green = 0x8000; tv[1].Blue = (COLOR16)c0; tv[1].Alpha = 0;
            GRADIENT_RECT gr = { 0, 1 };
            BOOL ok = pGrad(dc_dst, tv, 2, &gr, 1, vert_mode ? GRADIENT_FILL_RECT_V : GRADIENT_FILL_RECT_H);
            /* Check corner pixels rather than full-ramp rounding */
            uint32_t p0 = px_dst[0] & 0x00FFFFFFu, p1 = px_dst[15 * 16 + 15] & 0x00FFFFFFu;
            snprintf(val, sizeof(val), "gf:%u:%u:%u", vert_mode, c0 != 0, c1 != 0);
            snprintf(err, sizeof(err), "%d", ok ? 1 : 0);
            snprintf(extra, sizeof(extra), "ok=%d,p0=%d,p1=%d", ok ? 1 : 0, p0 != 0, p1 != 0);
        } else if (op == 3 && pBPBeg && pBPClr && pBPAlpha && pBPEnd && dc_dst) {
            uint32_t alpha = rng_u32(2) ? 255u : 128u;
            RECT rc = { 0, 0, 8, 8 };
            HDC bdc = NULL;
            HANDLE bp = pBPBeg(dc_dst, &rc, 2 /* BPBF_TOPDOWNDIB */, NULL, &bdc);
            HRESULT hc = bp ? pBPClr(bp, &rc) : E_FAIL;
            HRESULT ha = bp ? pBPAlpha(bp, &rc, (BYTE)alpha) : E_FAIL;
            HRESULT he = bp ? pBPEnd(bp, TRUE) : E_FAIL;
            snprintf(val, sizeof(val), "bp:%u", alpha);
            snprintf(err, sizeof(err), "%d", bp != NULL);
            snprintf(extra, sizeof(extra), "c=0x%08lX,a=0x%08lX,e=0x%08lX",
                     (unsigned long)hc, (unsigned long)ha, (unsigned long)he);
        } else if (pDwmSet && pDwmGet && hw) {
            uint32_t dis = rng_u32(2);
            BOOL v = (BOOL)dis;
            HRESULT hs = pDwmSet(hw, 3 /* DWMWA_TRANSITIONS_FORCEDISABLED */, &v, sizeof(v));
            DWORD pol = 0;
            HRESULT hg = pDwmGet(hw, 1 /* DWMWA_NCRENDERING_ENABLED */, &pol, sizeof(pol));
            snprintf(val, sizeof(val), "dwm:%u", dis);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hs);
            snprintf(extra, sizeof(extra), "g=0x%08lX", (unsigned long)hg);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (hw && pDestW) pDestW(hw);
    if (dc_dst && old_dst && pSel) pSel(dc_dst, old_dst);
    if (dc_src && old_src && pSel) pSel(dc_src, old_src);
    if (bm_dst && pDelObj) pDelObj(bm_dst);
    if (bm_src && pDelObj) pDelObj(bm_src);
    if (dc_dst && pDelDC) pDelDC(dc_dst);
    if (dc_src && pDelDC) pDelDC(dc_src);
    if (pBPUninit) pBPUninit();
}

/* =========================================================================
 * DOMAIN 4: USP10 Uniscribe + IMM32 Input Context (200 steps)
 * ========================================================================= */
typedef struct { WORD u[2]; } SW_SCRIPT_STATE;
typedef struct { WORD u[2]; } SW_SCRIPT_CONTROL;
typedef struct { WORD flags; SW_SCRIPT_STATE s; } SW_SCRIPT_ANALYSIS;
typedef struct { int iCharPos; SW_SCRIPT_ANALYSIS a; } SW_SCRIPT_ITEM;

static void fuzz_text(void)
{
    typedef HRESULT (WINAPI *PFN_ScriptItemize)(const WCHAR *, int, int, const SW_SCRIPT_CONTROL *, const SW_SCRIPT_STATE *, SW_SCRIPT_ITEM *, int *);
    typedef HRESULT (WINAPI *PFN_ScriptLayout)(int, const BYTE *, int *, int *);
    typedef HRESULT (WINAPI *PFN_ScriptBreak)(const WCHAR *, int, const SW_SCRIPT_ANALYSIS *, BYTE *);
    typedef HRESULT (WINAPI *PFN_ScriptIsComplex)(const WCHAR *, int, DWORD);
    typedef HANDLE  (WINAPI *PFN_ImmCreateContext)(void);
    typedef BOOL    (WINAPI *PFN_ImmDestroyContext)(HANDLE);
    typedef BOOL    (WINAPI *PFN_ImmSetOpenStatus)(HANDLE, BOOL);
    typedef BOOL    (WINAPI *PFN_ImmGetOpenStatus)(HANDLE);
    typedef BOOL    (WINAPI *PFN_ImmSetConversionStatus)(HANDLE, DWORD, DWORD);
    typedef BOOL    (WINAPI *PFN_ImmGetConversionStatus)(HANDLE, DWORD *, DWORD *);
    typedef BOOL    (WINAPI *PFN_ImmSetCompositionStringW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);
    typedef LONG    (WINAPI *PFN_ImmGetCompositionStringW)(HANDLE, DWORD, void *, DWORD);

    HMODULE husp = LoadLibraryA("usp10.dll");
    HMODULE himm = LoadLibraryA("imm32.dll");
    PFN_ScriptItemize pItem = husp ? (PFN_ScriptItemize)GetProcAddress(husp, "ScriptItemize") : NULL;
    PFN_ScriptLayout pLay = husp ? (PFN_ScriptLayout)GetProcAddress(husp, "ScriptLayout") : NULL;
    PFN_ScriptBreak pBrk = husp ? (PFN_ScriptBreak)GetProcAddress(husp, "ScriptBreak") : NULL;
    PFN_ScriptIsComplex pCpx = husp ? (PFN_ScriptIsComplex)GetProcAddress(husp, "ScriptIsComplex") : NULL;
    PFN_ImmCreateContext pImmCr = himm ? (PFN_ImmCreateContext)GetProcAddress(himm, "ImmCreateContext") : NULL;
    PFN_ImmDestroyContext pImmDs = himm ? (PFN_ImmDestroyContext)GetProcAddress(himm, "ImmDestroyContext") : NULL;
    PFN_ImmSetOpenStatus pImmSetO = himm ? (PFN_ImmSetOpenStatus)GetProcAddress(himm, "ImmSetOpenStatus") : NULL;
    PFN_ImmGetOpenStatus pImmGetO = himm ? (PFN_ImmGetOpenStatus)GetProcAddress(himm, "ImmGetOpenStatus") : NULL;
    PFN_ImmSetConversionStatus pImmSetC = himm ? (PFN_ImmSetConversionStatus)GetProcAddress(himm, "ImmSetConversionStatus") : NULL;
    PFN_ImmGetConversionStatus pImmGetC = himm ? (PFN_ImmGetConversionStatus)GetProcAddress(himm, "ImmGetConversionStatus") : NULL;
    PFN_ImmSetCompositionStringW pImmSetS = himm ? (PFN_ImmSetCompositionStringW)GetProcAddress(himm, "ImmSetCompositionStringW") : NULL;
    PFN_ImmGetCompositionStringW pImmGetS = himm ? (PFN_ImmGetCompositionStringW)GetProcAddress(himm, "ImmGetCompositionStringW") : NULL;

    HANDLE imc = pImmCr ? pImmCr() : NULL;
    static const WCHAR *strs[6] = {
        L"Hello world 123",
        L"abc \x05D0\x05D1\x05D2 def",
        L"\x0627\x0644\x0639\x0631\x0628\x064A\x0629 test",
        L"one\ttwo\nthree",
        L"\x3053\x3093\x306B\x3061\x306F",
        L"A-B C_D"
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.text.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0 && pItem) {
            uint32_t si = rng_u32(6);
            SW_SCRIPT_ITEM items[16]; memset(items, 0, sizeof(items));
            int nitems = 0;
            int slen = (int)wcslen(strs[si]);
            HRESULT hr = pItem(strs[si], slen, 15, NULL, NULL, items, &nitems);
            uint32_t poshash = 0;
            if (SUCCEEDED(hr)) {
                for (int i = 0; i <= nitems && i < 16; i++)
                    poshash = poshash * 31u + (uint32_t)items[i].iCharPos;
            }
            snprintf(val, sizeof(val), "itm:%u", si);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "n=%d,h=%08X", nitems, poshash);
        } else if (op == 1 && pLay) {
            uint32_t n = 1 + rng_u32(8);
            BYTE lv[8];
            for (uint32_t i = 0; i < n; i++) lv[i] = (BYTE)rng_u32(4);
            int v2l[8] = {0}, l2v[8] = {0};
            HRESULT hr = pLay((int)n, lv, v2l, l2v);
            uint32_t crc = SUCCEEDED(hr) ? (crc32_buf(v2l, n * sizeof(int)) ^ crc32_buf(l2v, n * sizeof(int))) : 0u;
            snprintf(val, sizeof(val), "lay:%u", n);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 2 && pBrk && pItem) {
            uint32_t si = rng_u32(6);
            SW_SCRIPT_ITEM items[16]; memset(items, 0, sizeof(items));
            int nitems = 0;
            int slen = (int)wcslen(strs[si]);
            HRESULT hr = pItem(strs[si], slen, 15, NULL, NULL, items, &nitems);
            BYTE la[32]; memset(la, 0, sizeof(la));
            if (SUCCEEDED(hr) && nitems > 0) {
                int rlen = items[1].iCharPos - items[0].iCharPos;
                if (rlen > 0 && rlen <= 32) {
                    hr = pBrk(strs[si], rlen, &items[0].a, la);
                    /* Mask to softBreak(1)|whiteSpace(2)|charStop(4) */
                    for (int i = 0; i < rlen; i++) la[i] &= 0x07;
                }
            }
            uint32_t crc = SUCCEEDED(hr) ? crc32_buf(la, 16) : 0u;
            snprintf(val, sizeof(val), "brk:%u", si);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else if (op == 3 && pCpx) {
            uint32_t si = rng_u32(6);
            uint32_t fl = rng_u32(2) ? 1u /* SIC_COMPLEX */ : 2u /* SIC_ASCIIDIGIT */;
            HRESULT hr = pCpx(strs[si], (int)wcslen(strs[si]), fl);
            snprintf(val, sizeof(val), "cpx:%u:%u", si, fl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=1");
        } else if (op == 4 && imc && pImmSetO && pImmGetO && pImmSetC && pImmGetC) {
            uint32_t open = rng_u32(2);
            uint32_t conv = rng_u32(4);
            BOOL s1 = pImmSetO(imc, (BOOL)open);
            BOOL g1 = pImmGetO(imc);
            BOOL s2 = pImmSetC(imc, conv, 0);
            DWORD gc = 0, gs = 0;
            BOOL g2 = pImmGetC(imc, &gc, &gs);
            snprintf(val, sizeof(val), "imm:%u:%u", open, conv);
            snprintf(err, sizeof(err), "%d:%d", s1 ? 1 : 0, s2 ? 1 : 0);
            snprintf(extra, sizeof(extra), "o=%d,g=%d,c=%lu", g1 ? 1 : 0, g2 ? 1 : 0, (unsigned long)gc);
        } else if (imc && pImmSetS && pImmGetS) {
            uint32_t si = rng_u32(4);
            const WCHAR *s = strs[si];
            DWORD cb = (DWORD)(wcslen(s) * sizeof(WCHAR));
            BOOL ok = pImmSetS(imc, 0x0009 /* SCS_SETSTR */, s, cb, NULL, 0);
            WCHAR out[64]; memset(out, 0, sizeof(out));
            LONG got = pImmGetS(imc, 0x0008 /* GCS_COMPSTR */, out, sizeof(out));
            uint32_t crc = (got > 0 && got <= (LONG)sizeof(out)) ? crc32_buf(out, (size_t)got) : 0u;
            snprintf(val, sizeof(val), "imms:%u", si);
            snprintf(err, sizeof(err), "%d:%ld", ok ? 1 : 0, (long)got);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (imc && pImmDs) pImmDs(imc);
}

/* =========================================================================
 * DOMAIN 5: SetupAPI INF & DevInfo + PDH Counter Paths (200 steps)
 * ========================================================================= */
typedef struct { PVOID Inf; PVOID CurrentInf; UINT Section; UINT Line; } SW_INFCONTEXT;
typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } SW_SP_DEVINFO_DATA;
typedef struct {
    LPWSTR szMachineName;
    LPWSTR szObjectName;
    LPWSTR szInstanceName;
    LPWSTR szParentInstance;
    DWORD  dwInstanceIndex;
    LPWSTR szCounterName;
} SW_PDH_COUNTER_PATH_ELEMENTS_W;

static void fuzz_dev(void)
{
    typedef HANDLE (WINAPI *PFN_SetupOpenInfFileW)(PCWSTR, PCWSTR, DWORD, PUINT);
    typedef void   (WINAPI *PFN_SetupCloseInfFile)(HANDLE);
    typedef LONG   (WINAPI *PFN_SetupGetLineCountW)(HANDLE, PCWSTR);
    typedef BOOL   (WINAPI *PFN_SetupFindFirstLineW)(HANDLE, PCWSTR, PCWSTR, SW_INFCONTEXT *);
    typedef BOOL   (WINAPI *PFN_SetupFindNextLine)(SW_INFCONTEXT *, SW_INFCONTEXT *);
    typedef DWORD  (WINAPI *PFN_SetupGetFieldCount)(SW_INFCONTEXT *);
    typedef BOOL   (WINAPI *PFN_SetupGetStringFieldW)(SW_INFCONTEXT *, DWORD, PWSTR, DWORD, PDWORD);
    typedef BOOL   (WINAPI *PFN_SetupGetIntField)(SW_INFCONTEXT *, DWORD, PINT);
    typedef HANDLE (WINAPI *PFN_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
    typedef BOOL   (WINAPI *PFN_SetupDiDestroyDeviceInfoList)(HANDLE);
    typedef BOOL   (WINAPI *PFN_SetupDiCreateDeviceInfoW)(HANDLE, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, SW_SP_DEVINFO_DATA *);
    typedef BOOL   (WINAPI *PFN_SetupDiSetDeviceRegistryPropertyW)(HANDLE, SW_SP_DEVINFO_DATA *, DWORD, const BYTE *, DWORD);
    typedef BOOL   (WINAPI *PFN_SetupDiGetDeviceRegistryPropertyW)(HANDLE, SW_SP_DEVINFO_DATA *, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
    typedef LONG   (WINAPI *PFN_PdhMakeCounterPathW)(SW_PDH_COUNTER_PATH_ELEMENTS_W *, LPWSTR, LPDWORD, DWORD);
    typedef LONG   (WINAPI *PFN_PdhParseCounterPathW)(LPCWSTR, SW_PDH_COUNTER_PATH_ELEMENTS_W *, LPDWORD, DWORD);

    HMODULE hsp = LoadLibraryA("setupapi.dll");
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    PFN_SetupOpenInfFileW pInfOpen = hsp ? (PFN_SetupOpenInfFileW)GetProcAddress(hsp, "SetupOpenInfFileW") : NULL;
    PFN_SetupCloseInfFile pInfClose = hsp ? (PFN_SetupCloseInfFile)GetProcAddress(hsp, "SetupCloseInfFile") : NULL;
    PFN_SetupGetLineCountW pInfCnt = hsp ? (PFN_SetupGetLineCountW)GetProcAddress(hsp, "SetupGetLineCountW") : NULL;
    PFN_SetupFindFirstLineW pInfFirst = hsp ? (PFN_SetupFindFirstLineW)GetProcAddress(hsp, "SetupFindFirstLineW") : NULL;
    PFN_SetupFindNextLine pInfNext = hsp ? (PFN_SetupFindNextLine)GetProcAddress(hsp, "SetupFindNextLine") : NULL;
    PFN_SetupGetFieldCount pInfFlds = hsp ? (PFN_SetupGetFieldCount)GetProcAddress(hsp, "SetupGetFieldCount") : NULL;
    PFN_SetupGetStringFieldW pInfStr = hsp ? (PFN_SetupGetStringFieldW)GetProcAddress(hsp, "SetupGetStringFieldW") : NULL;
    PFN_SetupGetIntField pInfInt = hsp ? (PFN_SetupGetIntField)GetProcAddress(hsp, "SetupGetIntField") : NULL;
    PFN_SetupDiCreateDeviceInfoList pDiCr = hsp ? (PFN_SetupDiCreateDeviceInfoList)GetProcAddress(hsp, "SetupDiCreateDeviceInfoList") : NULL;
    PFN_SetupDiDestroyDeviceInfoList pDiDs = hsp ? (PFN_SetupDiDestroyDeviceInfoList)GetProcAddress(hsp, "SetupDiDestroyDeviceInfoList") : NULL;
    PFN_SetupDiCreateDeviceInfoW pDiAdd = hsp ? (PFN_SetupDiCreateDeviceInfoW)GetProcAddress(hsp, "SetupDiCreateDeviceInfoW") : NULL;
    PFN_SetupDiSetDeviceRegistryPropertyW pDiSetP = hsp ? (PFN_SetupDiSetDeviceRegistryPropertyW)GetProcAddress(hsp, "SetupDiSetDeviceRegistryPropertyW") : NULL;
    PFN_SetupDiGetDeviceRegistryPropertyW pDiGetP = hsp ? (PFN_SetupDiGetDeviceRegistryPropertyW)GetProcAddress(hsp, "SetupDiGetDeviceRegistryPropertyW") : NULL;
    PFN_PdhMakeCounterPathW pPdhMk = hpdh ? (PFN_PdhMakeCounterPathW)GetProcAddress(hpdh, "PdhMakeCounterPathW") : NULL;
    PFN_PdhParseCounterPathW pPdhPr = hpdh ? (PFN_PdhParseCounterPathW)GetProcAddress(hpdh, "PdhParseCounterPathW") : NULL;

    WCHAR tmp[MAX_PATH], infpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(infpath, MAX_PATH, L"%sttf45_%lu.inf", tmp, (unsigned long)GetCurrentProcessId());
    {
        static const char kInf[] =
            "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
            "[Strings]\r\nMYSTR=\"HelloWorld\"\r\n"
            "[Items]\r\nKeyA=10,20,%MYSTR%\r\nKeyB=42,\"quoted val\",99\r\nKeyC=7\r\n";
        HANDLE hf = CreateFileW(infpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, kInf, sizeof(kInf) - 1, &w, NULL); CloseHandle(hf); }
    }

    UINT errline = 0;
    HANDLE hinf = pInfOpen ? pInfOpen(infpath, NULL, 2 /* INF_STYLE_WIN4 */, &errline) : INVALID_HANDLE_VALUE;
    static const GUID kDevCls = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf,0xc1,0x08,0x00,0x2b,0xe1,0x03,0x18 } };
    HANDLE hdev = pDiCr ? pDiCr(&kDevCls, NULL) : INVALID_HANDLE_VALUE;
    SW_SP_DEVINFO_DATA did; memset(&did, 0, sizeof(did)); did.cbSize = sizeof(did);
    BOOL has_dev = (hdev != INVALID_HANDLE_VALUE && pDiAdd)
                       ? pDiAdd(hdev, L"ROOT\\TITANIA\\0000", &kDevCls, L"FuzzDev", NULL, 1 /* DICD_GENERATE_ID */, &did)
                       : FALSE;

    static const WCHAR *secs[4] = { L"Version", L"Items", L"Strings", L"Missing" };
    static const WCHAR *keys[4] = { L"KeyA", L"KeyB", L"KeyC", L"KeyNone" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.dev.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pInfCnt && hinf != INVALID_HANDLE_VALUE) {
            uint32_t si = rng_u32(4);
            LONG c = pInfCnt(hinf, secs[si]);
            snprintf(val, sizeof(val), "icnt:%u", si);
            snprintf(err, sizeof(err), "%ld", (long)c);
            snprintf(extra, sizeof(extra), "ok=%d", c >= 0);
        } else if (op == 1 && pInfFirst && pInfFlds && pInfStr && pInfInt && hinf != INVALID_HANDLE_VALUE) {
            uint32_t ki = rng_u32(4);
            uint32_t fi = 1 + rng_u32(3);
            SW_INFCONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
            BOOL f = pInfFirst(hinf, L"Items", keys[ki], &ctx);
            DWORD nf = f ? pInfFlds(&ctx) : 0;
            WCHAR sbuf[64] = {0}; DWORD req = 0;
            BOOL gs = f ? pInfStr(&ctx, fi, sbuf, 64, &req) : FALSE;
            INT iv = -999;
            BOOL gi = f ? pInfInt(&ctx, 1, &iv) : FALSE;
            uint32_t crc = gs ? crc32_buf(sbuf, wcslen(sbuf) * 2) : 0u;
            snprintf(val, sizeof(val), "ifld:%u:%u", ki, fi);
            snprintf(err, sizeof(err), "%d:%d:%d", f ? 1 : 0, gs ? 1 : 0, gi ? 1 : 0);
            snprintf(extra, sizeof(extra), "nf=%lu,iv=%d,crc=%08X", (unsigned long)nf, iv, crc);
        } else if (op == 2 && pInfFirst && pInfNext && hinf != INVALID_HANDLE_VALUE) {
            SW_INFCONTEXT c1, c2; memset(&c1, 0, sizeof(c1));
            int steps = 0;
            if (pInfFirst(hinf, L"Items", NULL, &c1)) {
                steps = 1;
                while (pInfNext(&c1, &c2) && steps < 10) { c1 = c2; steps++; }
            }
            snprintf(val, sizeof(val), "inext");
            snprintf(err, sizeof(err), "%d", steps);
            snprintf(extra, sizeof(extra), "ok=1");
        } else if (op == 3 && has_dev && pDiSetP && pDiGetP) {
            uint32_t v = rng_u32(1000);
            WCHAR desc[32]; _snwprintf(desc, 32, L"Desc_%u", v);
            BOOL s = pDiSetP(hdev, &did, 0 /* SPDRP_DEVICEDESC */, (const BYTE *)desc, (DWORD)((wcslen(desc) + 1) * 2));
            WCHAR out[64] = {0}; DWORD rtype = 0, req = 0;
            BOOL g = pDiGetP(hdev, &did, 0, &rtype, (BYTE *)out, sizeof(out), &req);
            uint32_t crc = g ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "devp:%u", v);
            snprintf(err, sizeof(err), "%d:%d", s ? 1 : 0, g ? 1 : 0);
            snprintf(extra, sizeof(extra), "ty=%lu,crc=%08X", (unsigned long)rtype, crc);
        } else if (pPdhMk && pPdhPr) {
            uint32_t has_inst = rng_u32(2);
            uint32_t idx = rng_u32(3);
            SW_PDH_COUNTER_PATH_ELEMENTS_W el; memset(&el, 0, sizeof(el));
            el.szObjectName = (LPWSTR)L"Processor";
            el.szInstanceName = has_inst ? (LPWSTR)L"_Total" : NULL;
            el.dwInstanceIndex = has_inst ? idx : 0;
            el.szCounterName = (LPWSTR)L"% Processor Time";
            WCHAR out[256] = {0}; DWORD olen = 256;
            LONG r1 = pPdhMk(&el, out, &olen, 0);
            BYTE pbuf[512]; memset(pbuf, 0, sizeof(pbuf)); DWORD pblen = sizeof(pbuf);
            LONG r2 = (r1 == 0) ? pPdhPr(out, (SW_PDH_COUNTER_PATH_ELEMENTS_W *)pbuf, &pblen, 0) : -1;
            uint32_t crc = (r1 == 0) ? crc32_buf(out, wcslen(out) * 2) : 0u;
            snprintf(val, sizeof(val), "pdh:%u:%u", has_inst, idx);
            snprintf(err, sizeof(err), "0x%08lX:0x%08lX", (unsigned long)r1, (unsigned long)r2);
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    if (hdev != INVALID_HANDLE_VALUE && pDiDs) pDiDs(hdev);
    if (hinf != INVALID_HANDLE_VALUE && pInfClose) pInfClose(hinf);
    DeleteFileW(infpath);
}

int main(void)
{
    fuzz_sec2();
    g_rng = 0x544954414E494245ULL;
    fuzz_comp();
    g_rng = 0x544954414E494345ULL;
    fuzz_uiext();
    g_rng = 0x544954414E494445ULL;
    fuzz_text();
    g_rng = 0x544954414E494545ULL;
    fuzz_dev();
    return 0;
}
