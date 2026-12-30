/*
 * Regression tests for Bug Hunt 49 Wave 5:
 *   - H49-UNI-06:
 *       * win32u_ext.cpp: NtUserDisplayConfigGetDeviceInfo probes >64 KiB packets (PAGE_NOACCESS ->
 *         STATUS_ACCESS_VIOLATION, PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION) instead of capping at 64 KiB
 *       * licensing.cpp: AmsiUacScan probes >64 KiB requestContext (PAGE_NOACCESS tail -> E_POINTER;
 *         readable >64 KiB buffer -> S_OK + AMSI_RESULT_NOT_DETECTED)
 *       * loader_api.cpp / console_output.cpp / process_thread.cpp: lifted caps & long thread description
 *   - H49-UNI-07 + H48-AV-08 + H49-UNI-04:
 *       * windows_storage.cpp: >4096 PkgPathGrants no longer evicts earliest grants; RegisterChangeNotifications,
 *         ApplyProviderSettings/GatherProviderSettings, STORAGE_AddNewFolderToFrequentPlaces (>256 folders)
 *       * cab.cpp: CAB extraction accepts filenames >1024 bytes (lifted 1024B cap)
 *   - H49-UNI-08 + H49-UNI-03 + H49-COM-05:
 *       * wic.cpp: guest IStream partial-read / partial-write encode+decode round-trip + IWICStream region
 *       * wic_codecs.cpp: DDS SetParameters accepts Width > 65536, MipLevels = 18 (>17), ArraySize = 4096 (>2048),
 *         and still rejects MipLevels = 33 (>32); PropBag & BlockWriterEnum chained-SEH destructors drain all
 *         remaining guest COM objects when guest Release() raises SEH.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. H49-UNI-06: win32u_ext & licensing >64 KiB tail probes ---- */
typedef LONG (WINAPI *pNtUserDisplayConfigGetDeviceInfo)(void *);
typedef HRESULT (WINAPI *pAmsiInitialize)(LPCWSTR, void **);
typedef void (WINAPI *pAmsiUninitialize)(void *);
typedef HRESULT (WINAPI *pAmsiUacScan)(void *, const void *, ULONG *);

static void test_uni06_tail_probes(void)
{
    const size_t kTotal = 80u * 1024u; /* 20 pages > 64 KiB */
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, kTotal, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 80 KiB");
    if (!buf) return;

    /* win32u NtUserDisplayConfigGetDeviceInfo */
    HMODULE w32u = LoadLibraryA("win32u.dll");
    pNtUserDisplayConfigGetDeviceInfo fDisp = w32u
        ? (pNtUserDisplayConfigGetDeviceInfo)(void *)GetProcAddress(w32u, "NtUserDisplayConfigGetDeviceInfo")
        : NULL;
    CHECK(fDisp != NULL, "NtUserDisplayConfigGetDeviceInfo export");
    if (fDisp) {
        DWORD oldp = 0;
        memset(buf, 0, kTotal);
        *(UINT *)(buf + 0) = 1u;          /* DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME */
        *(UINT *)(buf + 4) = (UINT)kTotal;

        CHECK(VirtualProtect(buf + kTotal - 4096u, 4096u, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        LONG st_av = fDisp(buf);
        CHECK((ULONG)st_av == 0xC0000005u, "DisplayConfig >64KiB NOACCESS tail got 0x%08lx want 0xC0000005", (unsigned long)(ULONG)st_av);

        CHECK(VirtualProtect(buf + kTotal - 4096u, 4096u, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect GUARD");
        LONG st_gp = fDisp(buf);
        CHECK((ULONG)st_gp == 0x80000001u, "DisplayConfig >64KiB GUARD tail got 0x%08lx want 0x80000001", (unsigned long)(ULONG)st_gp);

        CHECK(VirtualProtect(buf + kTotal - 4096u, 4096u, PAGE_READWRITE, &oldp), "restore RW");
    }

    /* amsi AmsiUacScan */
    HMODULE amsi = LoadLibraryA("amsi.dll");
    pAmsiInitialize fInit = amsi ? (pAmsiInitialize)(void *)GetProcAddress(amsi, "AmsiInitialize") : NULL;
    pAmsiUninitialize fUninit = amsi ? (pAmsiUninitialize)(void *)GetProcAddress(amsi, "AmsiUninitialize") : NULL;
    pAmsiUacScan fScan = amsi ? (pAmsiUacScan)(void *)GetProcAddress(amsi, "AmsiUacScan") : NULL;
    CHECK(fInit && fUninit && fScan, "amsi exports");
    if (fInit && fUninit && fScan) {
        void *ctx = NULL;
        HRESULT hr = fInit(L"test_h49_uac", &ctx);
        CHECK(SUCCEEDED(hr) && ctx != NULL, "AmsiInitialize hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ctx) {
            DWORD oldp = 0;
            ULONG res = 0xDEADBEEFu;
            *(ULONG *)buf = (ULONG)kTotal;
            CHECK(VirtualProtect(buf + kTotal - 4096u, 4096u, PAGE_NOACCESS, &oldp), "protect NOACCESS for AMSI");
            hr = fScan(ctx, buf, &res);
            CHECK(hr == E_POINTER, "AmsiUacScan >64KiB NOACCESS tail got 0x%08lx want E_POINTER", (unsigned long)hr);

            CHECK(VirtualProtect(buf + kTotal - 4096u, 4096u, PAGE_READWRITE, &oldp), "restore RW for AMSI");
            res = 0xDEADBEEFu;
            hr = fScan(ctx, buf, &res);
            CHECK(hr == S_OK && res == 1u /* AMSI_RESULT_NOT_DETECTED */,
                  "AmsiUacScan >64KiB readable got hr=0x%08lx res=%lu", (unsigned long)hr, (unsigned long)res);
            fUninit(ctx);
        }
    }

    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ---- 2. H49-UNI-06: loader_api, console_output, process_thread ---- */
typedef HRESULT (WINAPI *pSetThreadDescription)(HANDLE, PCWSTR);
typedef HRESULT (WINAPI *pGetThreadDescription)(HANDLE, PWSTR *);

static void test_uni06_k32_caps(void)
{
    char mpath[MAX_PATH * 4];
    DWORD mlen = GetModuleFileNameA(NULL, mpath, (DWORD)sizeof(mpath));
    CHECK(mlen > 0 && mlen < sizeof(mpath), "GetModuleFileNameA len=%lu", (unsigned long)mlen);

    /* Console title round-trip (ensure_title_inited path) */
    WCHAR title_buf[512];
    SetConsoleTitleW(L"H49_Title_Check");
    DWORD tlen = GetConsoleTitleW(title_buf, 512);
    CHECK(tlen > 0 || GetLastError() == ERROR_INVALID_HANDLE, "GetConsoleTitleW ok or no console");

    /* Long thread description (30000 WCHARs = 60000 bytes) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pSetThreadDescription fSet = k32 ? (pSetThreadDescription)(void *)GetProcAddress(k32, "SetThreadDescription") : NULL;
    pGetThreadDescription fGet = k32 ? (pGetThreadDescription)(void *)GetProcAddress(k32, "GetThreadDescription") : NULL;
    CHECK(fSet && fGet, "ThreadDescription exports");
    if (fSet && fGet) {
        const size_t kChars = 30000u;
        WCHAR *big = (WCHAR *)malloc((kChars + 1u) * sizeof(WCHAR));
        CHECK(big != NULL, "alloc 30000 WCHAR thread desc");
        if (big) {
            for (size_t i = 0; i < kChars; i++) big[i] = (WCHAR)(L'A' + (i % 26u));
            big[kChars] = 0;
            HRESULT hr = fSet(GetCurrentThread(), big);
            CHECK(SUCCEEDED(hr), "SetThreadDescription 30000 chars hr=0x%08lx", (unsigned long)hr);
            PWSTR got = NULL;
            hr = fGet(GetCurrentThread(), &got);
            CHECK(SUCCEEDED(hr) && got != NULL && wcslen(got) == kChars && got[0] == L'A' && got[kChars - 1] == big[kChars - 1],
                  "GetThreadDescription 30000 chars hr=0x%08lx len=%u", (unsigned long)hr, got ? (unsigned)wcslen(got) : 0u);
            if (got) LocalFree(got);
            fSet(GetCurrentThread(), L"");
            free(big);
        }
    }
}

/* ---- 3. H49-UNI-07 + H48-AV-08: windows.storage.dll uncapped PkgPathGrants & locked STL ops ---- */
typedef HRESULT (WINAPI *pGrantPath)(LPCWSTR, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *pQueryAccess)(LPCWSTR, LPCWSTR, DWORD, BOOL *);
typedef HRESULT (WINAPI *pRegChange)(HWND, DWORD, const void *, DWORD *);
typedef HRESULT (WINAPI *pUnregChange)(DWORD);
typedef HRESULT (WINAPI *pApplyProv)(const void *, DWORD);
typedef HRESULT (WINAPI *pGatherProv)(DWORD, void **, DWORD *);

static void test_windows_storage(void)
{
    HMODULE ws = LoadLibraryA("windows.storage.dll");
    CHECK(ws != NULL, "load windows.storage.dll");
    if (!ws) return;

    pGrantPath fGrant = (pGrantPath)(void *)GetProcAddress(ws, "GrantPathAccess_FullTrustCaller_ForPackage");
    pQueryAccess fQuery = (pQueryAccess)(void *)GetProcAddress(ws, "QueryStorageAccess_FullTrustCaller_ForPackage");
    CHECK(fGrant && fQuery, "PkgPathGrants exports");
    if (fGrant && fQuery) {
        const WCHAR *pkg = L"Titania.H49.TestPkg_1234";
        const int kCount = 4200; /* > old kMaxPkgPathGrants=4096 */
        WCHAR pbuf[128];
        int ok_grants = 0;
        for (int i = 0; i < kCount; i++) {
            swprintf(pbuf, 128, L"C:\\h49_grant_%05d", i);
            if (SUCCEEDED(fGrant(pbuf, pkg, 1))) ok_grants++;
        }
        CHECK(ok_grants == kCount, "granted %d/%d paths", ok_grants, kCount);

        BOOL acc0 = FALSE, acc1 = FALSE, accLast = FALSE;
        CHECK(SUCCEEDED(fQuery(L"C:\\h49_grant_00000\\sub.txt", pkg, 0, &acc0)) && acc0,
              "first grant must NOT be evicted after 4200 grants (acc0=%d)", acc0);
        CHECK(SUCCEEDED(fQuery(L"C:\\h49_grant_00001\\sub.txt", pkg, 0, &acc1)) && acc1,
              "second grant must NOT be evicted (acc1=%d)", acc1);
        CHECK(SUCCEEDED(fQuery(L"C:\\h49_grant_04199\\sub.txt", pkg, 0, &accLast)) && accLast,
              "last grant accessible (accLast=%d)", accLast);
    }

    pRegChange fReg = (pRegChange)(void *)GetProcAddress(ws, "RegisterChangeNotifications");
    pUnregChange fUnreg = (pUnregChange)(void *)GetProcAddress(ws, "UnregisterChangeNotifications");
    if (fReg && fUnreg) {
        DWORD c = 0;
        CHECK(SUCCEEDED(fReg(NULL, 0, NULL, &c)) && c != 0, "RegisterChangeNotifications cookie=%lu", (unsigned long)c);
        if (c) CHECK(SUCCEEDED(fUnreg(c)), "UnregisterChangeNotifications");
    }

    pApplyProv fApply = (pApplyProv)(void *)GetProcAddress(ws, "ApplyProviderSettings");
    pGatherProv fGather = (pGatherProv)(void *)GetProcAddress(ws, "GatherProviderSettings");
    if (fApply && fGather) {
        static const char kBlob[] = "H49_PROV_SETTINGS";
        CHECK(SUCCEEDED(fApply(kBlob, (DWORD)sizeof(kBlob))), "ApplyProviderSettings");
        void *out = NULL;
        DWORD out_sz = 0;
        CHECK(SUCCEEDED(fGather(0, &out, &out_sz)) && out && out_sz == sizeof(kBlob) && memcmp(out, kBlob, sizeof(kBlob)) == 0,
              "GatherProviderSettings round-trip");
        if (out) CoTaskMemFree(out);
    }
}

/* ---- 4. H49-UNI-07: cabinet.dll (cab.cpp) filename >1024 bytes ---- */
typedef struct { int erfOper; int erfType; BOOL fError; } ERF_;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} FDINOTIFICATION_;
typedef void *(__cdecl *fdi_alloc_t)(ULONG);
typedef void (__cdecl *fdi_free_t)(void *);
typedef INT_PTR (__cdecl *fdi_open_t)(char *, int, int);
typedef UINT (__cdecl *fdi_read_t)(INT_PTR, void *, UINT);
typedef UINT (__cdecl *fdi_write_t)(INT_PTR, void *, UINT);
typedef int (__cdecl *fdi_close_t)(INT_PTR);
typedef LONG (__cdecl *fdi_seek_t)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *fdi_notify_t)(int, FDINOTIFICATION_ *);
typedef void *(__cdecl *pFDICreate)(fdi_alloc_t, fdi_free_t, fdi_open_t, fdi_read_t, fdi_write_t, fdi_close_t, fdi_seek_t, int, ERF_ *);
typedef BOOL (__cdecl *pFDICopy)(void *, char *, char *, int, fdi_notify_t, void *, void *);
typedef BOOL (__cdecl *pFDIDestroy)(void *);

static BYTE *g_cab_data = NULL;
static size_t g_cab_len = 0;
static size_t g_cab_pos = 0;
static BYTE g_cab_extracted[64];
static size_t g_cab_ext_len = 0;
static size_t g_cab_seen_name_len = 0;

static void *__cdecl cb_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl cb_free(void *p) { free(p); }
static INT_PTR __cdecl cb_open(char *name, int oflag, int pmode)
{
    (void)name; (void)oflag; (void)pmode;
    g_cab_pos = 0;
    return 100;
}
static UINT __cdecl cb_read(INT_PTR hf, void *pv, UINT cb)
{
    if (hf != 100 || g_cab_pos >= g_cab_len) return 0;
    size_t take = g_cab_len - g_cab_pos;
    if (take > cb) take = cb;
    memcpy(pv, g_cab_data + g_cab_pos, take);
    g_cab_pos += take;
    return (UINT)take;
}
static UINT __cdecl cb_write(INT_PTR hf, void *pv, UINT cb)
{
    if (hf == 200) {
        size_t copy = cb;
        if (g_cab_ext_len + copy > sizeof(g_cab_extracted)) copy = sizeof(g_cab_extracted) - g_cab_ext_len;
        memcpy(g_cab_extracted + g_cab_ext_len, pv, copy);
        g_cab_ext_len += copy;
        return cb;
    }
    return 0;
}
static int __cdecl cb_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl cb_seek(INT_PTR hf, LONG dist, int seektype)
{
    if (hf != 100) return -1;
    LONG base = (seektype == 0) ? 0 : (seektype == 1) ? (LONG)g_cab_pos : (LONG)g_cab_len;
    LONG np = base + dist;
    if (np < 0) return -1;
    g_cab_pos = (size_t)np;
    return np;
}
static INT_PTR __cdecl cb_notify(int fdint, FDINOTIFICATION_ *pfdin)
{
    if (fdint == 2 /* fdintCOPY_FILE */) {
        if (pfdin->psz1) g_cab_seen_name_len = strlen(pfdin->psz1);
        g_cab_ext_len = 0;
        return 200;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) return TRUE;
    return 0;
}

static void wr16le(BYTE *p, uint16_t v) { p[0] = (BYTE)(v & 0xff); p[1] = (BYTE)(v >> 8); }
static void wr32le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_cab_long_filename(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "load cabinet.dll");
    if (!cab) return;
    pFDICreate fCreate = (pFDICreate)(void *)GetProcAddress(cab, "FDICreate");
    pFDICopy fCopy = (pFDICopy)(void *)GetProcAddress(cab, "FDICopy");
    pFDIDestroy fDestroy = (pFDIDestroy)(void *)GetProcAddress(cab, "FDIDestroy");
    CHECK(fCreate && fCopy && fDestroy, "cabinet FDI exports");
    if (!fCreate || !fCopy || !fDestroy) return;

    /* Build a minimal valid uncompressed MSCF CAB with a 1200-byte filename (>1024B) */
    const size_t kNameLen = 1200u;
    const char kPayload[] = "CAB_LONG_NAME_OK!";
    const size_t kPayLen = sizeof(kPayload) - 1u;
    const uint32_t off_folder = 36u;
    const uint32_t off_files = off_folder + 8u;
    const uint32_t off_data = off_files + 16u + (uint32_t)(kNameLen + 1u);
    const uint32_t total_sz = off_data + 8u + (uint32_t)kPayLen;

    g_cab_data = (BYTE *)calloc(1, total_sz);
    g_cab_len = total_sz;
    CHECK(g_cab_data != NULL, "alloc CAB buffer");
    if (!g_cab_data) return;

    /* CFHEADER (36 bytes) */
    memcpy(g_cab_data, "MSCF", 4);
    wr32le(g_cab_data + 8, total_sz);
    wr32le(g_cab_data + 16, off_files);
    g_cab_data[24] = 3; /* versionMinor */
    g_cab_data[25] = 1; /* versionMajor */
    wr16le(g_cab_data + 26, 1); /* cFolders */
    wr16le(g_cab_data + 28, 1); /* cFiles */
    /* CFFOLDER (8 bytes) */
    wr32le(g_cab_data + off_folder + 0, off_data);
    wr16le(g_cab_data + off_folder + 4, 1); /* cCFData */
    wr16le(g_cab_data + off_folder + 6, 0); /* tcompTYPE_NONE */
    /* CFFILE (16 bytes + 1200B name + NUL) */
    wr32le(g_cab_data + off_files + 0, (uint32_t)kPayLen);
    wr32le(g_cab_data + off_files + 4, 0);
    wr16le(g_cab_data + off_files + 8, 0);
    wr16le(g_cab_data + off_files + 14, 0x80 /* _A_NAME_IS_UTF */);
    memset(g_cab_data + off_files + 16, 'x', kNameLen);
    g_cab_data[off_files + 16 + kNameLen] = 0;
    /* CFDATA (8 bytes + payload) */
    wr32le(g_cab_data + off_data + 0, 0); /* csum=0 (no checksum) */
    wr16le(g_cab_data + off_data + 4, (uint16_t)kPayLen);
    wr16le(g_cab_data + off_data + 6, (uint16_t)kPayLen);
    memcpy(g_cab_data + off_data + 8, kPayload, kPayLen);

    ERF_ erf = { 0, 0, FALSE };
    void *hfdi = fCreate(cb_alloc, cb_free, cb_open, cb_read, cb_write, cb_close, cb_seek, -1, &erf);
    CHECK(hfdi != NULL, "FDICreate");
    if (hfdi) {
        g_cab_seen_name_len = 0;
        g_cab_ext_len = 0;
        BOOL ok = fCopy(hfdi, (char *)"long.cab", (char *)"", 0, cb_notify, NULL, NULL);
        CHECK(ok && g_cab_seen_name_len == kNameLen && g_cab_ext_len == kPayLen &&
              memcmp(g_cab_extracted, kPayload, kPayLen) == 0,
              "CAB 1200B filename extract ok=%d name_len=%u pay_len=%u",
              ok, (unsigned)g_cab_seen_name_len, (unsigned)g_cab_ext_len);
        fDestroy(hfdi);
    }
    free(g_cab_data);
    g_cab_data = NULL;
}

/* ---- 5. H49-UNI-03 + H49-UNI-08 + H49-COM-05: WIC guest IStream, DDS caps, chained-SEH dtors ---- */
static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IWICComponentFac  = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf,0x5b,0xdd,0x2a,0x06,0xc8,0xe8,0xfb } };
static const GUID kIID_IWICDdsEncoder    = { 0x5cacdb4c, 0x407e, 0x41b3, { 0xb9,0x36,0xd0,0xf0,0x10,0xcd,0x67,0x32 } };
static const GUID kIID_IWICMetaBlkWriter = { 0x08fb9676, 0xb444, 0x41e8, { 0x8d,0xbe,0x6a,0x53,0xa5,0x42,0xbf,0xf1 } };
static const GUID kContainerPng          = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } };
static const GUID kContainerJpeg         = { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57 } };
static const GUID kContainerDds          = { 0x9967cb95, 0x2e85, 0x4ac8, { 0x8c,0xa2,0x83,0xd7,0xcc,0xd4,0x25,0xc9 } };
static const GUID kFmt32BGRA             = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };

typedef HRESULT (WINAPI *pWICCreateImagingFactory_Proxy)(UINT, void **);

/* Partial-read / partial-write guest IStream (max 3 bytes per Read/Write!) */
typedef struct {
    void **vtbl;
    LONG ref;
    BYTE *buf;
    size_t len, cap, pos;
    ULONG read_calls, write_calls;
    size_t fake_stat_len;
    BOOL fail_at_eof;
} PartialStream;

static HRESULT WINAPI ps_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((PartialStream *)self)->ref);
    return S_OK;
}
static ULONG WINAPI ps_addref(void *self) { return (ULONG)InterlockedIncrement(&((PartialStream *)self)->ref); }
static ULONG WINAPI ps_release(void *self) { return (ULONG)InterlockedDecrement(&((PartialStream *)self)->ref); }
static HRESULT WINAPI ps_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    PartialStream *s = (PartialStream *)self;
    s->read_calls++;
    if (pcbRead) *pcbRead = 0;
    if (s->pos >= s->len) return s->fail_at_eof ? E_FAIL : S_FALSE;
    ULONG avail = (ULONG)(s->len - s->pos);
    ULONG take = cb < avail ? cb : avail;
    if (take > 3u) take = 3u; /* force partial reads! */
    memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI ps_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialStream *s = (PartialStream *)self;
    s->write_calls++;
    if (pcbWritten) *pcbWritten = 0;
    if (cb == 0) return S_OK;
    ULONG take = cb > 3u ? 3u : cb; /* force partial writes! */
    if (s->pos + take > s->cap) {
        size_t nc = s->cap ? s->cap * 2u : 1024u;
        while (nc < s->pos + take) nc *= 2u;
        BYTE *nb = (BYTE *)realloc(s->buf, nc);
        if (!nb) return E_OUTOFMEMORY;
        s->buf = nb;
        s->cap = nc;
    }
    memcpy(s->buf + s->pos, pv, take);
    s->pos += take;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT WINAPI ps_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    PartialStream *s = (PartialStream *)self;
    if (origin == 2 && s->fake_stat_len) return E_NOTIMPL;
    int64_t base = (origin == 0) ? 0 : (origin == 1) ? (int64_t)s->pos : (int64_t)s->len;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (size_t)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT WINAPI ps_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI ps_stat(void *self, STATSTG *pstat, DWORD flags)
{
    (void)flags;
    PartialStream *s = (PartialStream *)self;
    memset(pstat, 0, sizeof(*pstat));
    pstat->type = 2; /* STGTY_STREAM */
    pstat->cbSize.QuadPart = (ULONGLONG)(s->fake_stat_len ? s->fake_stat_len : s->len);
    return S_OK;
}
static void *g_ps_vtbl[14] = {
    (void *)ps_qi, (void *)ps_addref, (void *)ps_release,
    (void *)ps_read, (void *)ps_write, (void *)ps_seek,
    (void *)ps_stub, (void *)ps_stub, (void *)ps_stub, (void *)ps_stub,
    (void *)ps_stub, (void *)ps_stub, (void *)ps_stat, (void *)ps_stub
};

/* Chained-SEH throwing COM object for PropBag & BlockWriterEnum tests */
typedef struct {
    void **vtbl;
    LONG ref;
    LONG release_count;
    BOOL throw_on_zero;
} SehObj;

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;
static const DWORD kSehCode = 0xE0004905u;

static LONG CALLBACK veh_catch_4905(EXCEPTION_POINTERS *ep)
{
    if (!ep || !ep->ExceptionRecord || ep->ExceptionRecord->ExceptionCode != kSehCode)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

static HRESULT WINAPI so_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((SehObj *)self)->ref);
    return S_OK;
}
static ULONG WINAPI so_addref(void *self) { return (ULONG)InterlockedIncrement(&((SehObj *)self)->ref); }
static ULONG WINAPI so_release(void *self)
{
    SehObj *o = (SehObj *)self;
    LONG r = InterlockedDecrement(&o->ref);
    if (r == 0) {
        InterlockedIncrement(&o->release_count);
        if (o->throw_on_zero) RaiseException(kSehCode, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI so_stub(void) { return E_NOTIMPL; }
static void *g_so_vtbl[14] = {
    (void *)so_qi, (void *)so_addref, (void *)so_release,
    (void *)so_stub, (void *)so_stub, (void *)so_stub, (void *)so_stub,
    (void *)so_stub, (void *)so_stub, (void *)so_stub, (void *)so_stub,
    (void *)so_stub, (void *)so_stub, (void *)so_stub
};

typedef struct { DWORD dwType; USHORT vt; USHORT cfType; DWORD dwHint; WCHAR *pstrName; GUID clsid; } PB2_;
typedef struct { UINT Width, Height, Depth, MipLevels, ArraySize; DWORD DxgiFormat, Dimension, AlphaMode; } DDS_PARAMS_;

#define VT_CALL(obj, idx, fn_t, ...) (((fn_t)(*(void ***)(obj))[idx])((obj), ##__VA_ARGS__))
#define VT_CALL0(obj, idx, fn_t) (((fn_t)(*(void ***)(obj))[idx])((obj)))

static void test_wic_istream_dds_seh(void)
{
    HMODULE wic = LoadLibraryA("windowscodecs.dll");
    CHECK(wic != NULL, "load windowscodecs.dll");
    if (!wic) return;
    pWICCreateImagingFactory_Proxy fCreateFac =
        (pWICCreateImagingFactory_Proxy)(void *)GetProcAddress(wic, "WICCreateImagingFactory_Proxy");
    CHECK(fCreateFac != NULL, "WICCreateImagingFactory_Proxy");
    if (!fCreateFac) return;

    void *fac = NULL;
    HRESULT hr = fCreateFac(0x236u, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "WICCreateImagingFactory_Proxy hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *create_enc_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *create_dec_stm_t)(void *, void *, const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *create_stm_t)(void *, void **);
    typedef HRESULT (WINAPI *enc_init_t)(void *, void *, DWORD);
    typedef HRESULT (WINAPI *enc_new_frame_t)(void *, void **, void **);
    typedef HRESULT (WINAPI *enc_commit_t)(void *);
    typedef HRESULT (WINAPI *fe_init_t)(void *, void *);
    typedef HRESULT (WINAPI *fe_set_size_t)(void *, UINT, UINT);
    typedef HRESULT (WINAPI *fe_set_fmt_t)(void *, GUID *);
    typedef HRESULT (WINAPI *fe_write_px_t)(void *, UINT, UINT, UINT, BYTE *);
    typedef HRESULT (WINAPI *dec_get_frame_t)(void *, UINT, void **);
    typedef HRESULT (WINAPI *src_get_size_t)(void *, UINT *, UINT *);
    typedef HRESULT (WINAPI *src_copy_px_t)(void *, const void *, UINT, UINT, BYTE *);

    /* 5a. H49-UNI-03: Encode 4x4 PNG into partial-write guest IStream, then decode via partial-read IStream */
    PartialStream ps;
    memset(&ps, 0, sizeof(ps));
    ps.vtbl = g_ps_vtbl;
    ps.ref = 1;

    void *enc = NULL;
    hr = VT_CALL(fac, 8, create_enc_t, &kContainerPng, NULL, &enc);
    CHECK(SUCCEEDED(hr) && enc != NULL, "CreateEncoder(PNG) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && enc) {
        hr = VT_CALL(enc, 3, enc_init_t, &ps, 2u /* WICBitmapEncoderNoCache */);
        CHECK(SUCCEEDED(hr), "Encoder::Initialize(partial stream) hr=0x%08lx", (unsigned long)hr);
        void *fe = NULL;
        hr = VT_CALL(enc, 10, enc_new_frame_t, &fe, NULL);
        CHECK(SUCCEEDED(hr) && fe != NULL, "CreateNewFrame hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fe) {
            CHECK(SUCCEEDED(VT_CALL(fe, 3, fe_init_t, NULL)), "FrameEncode::Initialize");
            CHECK(SUCCEEDED(VT_CALL(fe, 4, fe_set_size_t, 4u, 4u)), "FrameEncode::SetSize");
            GUID fmt = kFmt32BGRA;
            CHECK(SUCCEEDED(VT_CALL(fe, 6, fe_set_fmt_t, &fmt)), "FrameEncode::SetPixelFormat");
            BYTE px[4 * 4 * 4];
            for (size_t i = 0; i < sizeof(px); i += 4) { px[i] = 0x11; px[i+1] = 0x22; px[i+2] = 0x33; px[i+3] = 0xFF; }
            CHECK(SUCCEEDED(VT_CALL(fe, 10, fe_write_px_t, 4u, 16u, (UINT)sizeof(px), px)), "FrameEncode::WritePixels");
            CHECK(SUCCEEDED(VT_CALL0(fe, 12, enc_commit_t)), "FrameEncode::Commit");
            VT_CALL0(fe, 2, rel_t);
        }
        hr = VT_CALL0(enc, 11, enc_commit_t);
        CHECK(SUCCEEDED(hr) && ps.len > 32 && ps.write_calls > 10,
              "Encoder::Commit(partial-write stream) hr=0x%08lx len=%u writes=%lu",
              (unsigned long)hr, (unsigned)ps.len, (unsigned long)ps.write_calls);
        VT_CALL0(enc, 2, rel_t);

        /* Decode back from the same partial-read stream */
        ps.pos = 0;
        ps.read_calls = 0;
        void *dec = NULL;
        hr = VT_CALL(fac, 4, create_dec_stm_t, &ps, NULL, 1u, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL && ps.read_calls > 10,
              "CreateDecoderFromStream(partial-read) hr=0x%08lx reads=%lu",
              (unsigned long)hr, (unsigned long)ps.read_calls);
        if (SUCCEEDED(hr) && dec) {
            void *fd = NULL;
            hr = VT_CALL(dec, 13, dec_get_frame_t, 0u, &fd);
            CHECK(SUCCEEDED(hr) && fd != NULL, "Decoder::GetFrame");
            if (SUCCEEDED(hr) && fd) {
                UINT w = 0, h = 0;
                CHECK(SUCCEEDED(VT_CALL(fd, 3, src_get_size_t, &w, &h)) && w == 4u && h == 4u,
                      "decoded size %ux%u", w, h);
                BYTE outpx[4 * 4 * 4];
                memset(outpx, 0, sizeof(outpx));
                CHECK(SUCCEEDED(VT_CALL(fd, 7, src_copy_px_t, NULL, 16u, (UINT)sizeof(outpx), outpx)), "CopyPixels");
                CHECK(outpx[0] == 0x11 && outpx[1] == 0x22 && outpx[2] == 0x33 && outpx[3] == 0xFF,
                      "decoded pixel %02x %02x %02x %02x", outpx[0], outpx[1], outpx[2], outpx[3]);
                VT_CALL0(fd, 2, rel_t);
            }
            VT_CALL0(dec, 2, rel_t);
        }

        /* Under-reported Stat PNG stream: partial <4096 S_OK reads past claimed size + E_FAIL at true EOF */
        ps.pos = 0;
        ps.read_calls = 0;
        ps.fake_stat_len = 24u;
        ps.fail_at_eof = TRUE;
        void *dec_lazy = NULL;
        hr = VT_CALL(fac, 4, create_dec_stm_t, &ps, NULL, 1u, &dec_lazy);
        CHECK(SUCCEEDED(hr) && dec_lazy != NULL && ps.read_calls > 10,
              "CreateDecoderFromStream(under-reported Stat + partial tail + E_FAIL EOF) hr=0x%08lx reads=%lu",
              (unsigned long)hr, (unsigned long)ps.read_calls);
        if (SUCCEEDED(hr) && dec_lazy) {
            void *fd = NULL;
            hr = VT_CALL(dec_lazy, 13, dec_get_frame_t, 0u, &fd);
            CHECK(SUCCEEDED(hr) && fd != NULL, "lazy Decoder::GetFrame");
            if (SUCCEEDED(hr) && fd) {
                UINT w = 0, h = 0;
                CHECK(SUCCEEDED(VT_CALL(fd, 3, src_get_size_t, &w, &h)) && w == 4u && h == 4u,
                      "lazy decoded size %ux%u", w, h);
                BYTE outpx[4 * 4 * 4];
                memset(outpx, 0, sizeof(outpx));
                CHECK(SUCCEEDED(VT_CALL(fd, 7, src_copy_px_t, NULL, 16u, (UINT)sizeof(outpx), outpx)), "lazy CopyPixels");
                CHECK(outpx[0] == 0x11 && outpx[1] == 0x22 && outpx[2] == 0x33 && outpx[3] == 0xFF,
                      "lazy decoded pixel %02x %02x %02x %02x", outpx[0], outpx[1], outpx[2], outpx[3]);
                VT_CALL0(fd, 2, rel_t);
            }
            VT_CALL0(dec_lazy, 2, rel_t);
        }
        ps.fake_stat_len = 0;
        ps.fail_at_eof = FALSE;

        /* IWICStream::InitializeFromIStreamRegion over partial-read/write stream */
        void *wstm = NULL;
        if (SUCCEEDED(VT_CALL(fac, 14, create_stm_t, &wstm)) && wstm) {
            typedef HRESULT (WINAPI *init_reg_t)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER);
            typedef HRESULT (WINAPI *stm_read_t)(void *, void *, ULONG, ULONG *);
            ULARGE_INTEGER off, mx;
            off.QuadPart = 0;
            mx.QuadPart = 8;
            hr = VT_CALL(wstm, 17, init_reg_t, &ps, off, mx);
            CHECK(SUCCEEDED(hr), "InitializeFromIStreamRegion hr=0x%08lx", (unsigned long)hr);
            BYTE sig[8] = { 0 };
            ULONG got = 0;
            hr = VT_CALL(wstm, 3, stm_read_t, sig, 8u, &got);
            CHECK(SUCCEEDED(hr) && got == 8u && sig[0] == 0x89 && sig[1] == 'P' && sig[2] == 'N' && sig[3] == 'G',
                  "WicStream region partial read hr=0x%08lx got=%lu sig=%02x%02x%02x%02x",
                  (unsigned long)hr, (unsigned long)got, sig[0], sig[1], sig[2], sig[3]);
            VT_CALL0(wstm, 2, rel_t);
        }
    }
    free(ps.buf);

    /* 5b. H49-UNI-08: DDS lifted dims/mips/array caps */
    void *dds_enc = NULL;
    hr = VT_CALL(fac, 8, create_enc_t, &kContainerDds, NULL, &dds_enc);
    CHECK(SUCCEEDED(hr) && dds_enc != NULL, "CreateEncoder(DDS) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dds_enc) {
        void *mem_stm = NULL;
        BYTE dummy[16] = { 0 };
        typedef HRESULT (WINAPI *init_mem_t)(void *, BYTE *, DWORD);
        if (SUCCEEDED(VT_CALL(fac, 14, create_stm_t, &mem_stm)) && mem_stm) {
            VT_CALL(mem_stm, 16, init_mem_t, dummy, (DWORD)sizeof(dummy));
            CHECK(SUCCEEDED(VT_CALL(dds_enc, 3, enc_init_t, mem_stm, 2u)), "DDS Encoder::Initialize");
            void *dds = NULL;
            hr = VT_CALL(dds_enc, 0, qi_t, &kIID_IWICDdsEncoder, &dds);
            CHECK(SUCCEEDED(hr) && dds != NULL, "QI IWICDdsEncoder hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && dds) {
                typedef HRESULT (WINAPI *dds_set_t)(void *, DDS_PARAMS_ *);
                typedef HRESULT (WINAPI *dds_get_t)(void *, DDS_PARAMS_ *);
                /* Width=131072 (>65536), MipLevels=18 (>17) */
                DDS_PARAMS_ p1 = { 131072u, 4u, 1u, 18u, 1u, 71u /* BC1 */, 1u /* 2D */, 0u };
                hr = VT_CALL(dds, 3, dds_set_t, &p1);
                CHECK(SUCCEEDED(hr), "DDS SetParameters(Width=131072, MipLevels=18) hr=0x%08lx", (unsigned long)hr);
                DDS_PARAMS_ got_p = { 0 };
                CHECK(SUCCEEDED(VT_CALL(dds, 4, dds_get_t, &got_p)) && got_p.Width == 131072u && got_p.MipLevels == 18u,
                      "DDS GetParameters matched");
                /* ArraySize=4096 (>2048) */
                DDS_PARAMS_ p2 = { 4u, 4u, 1u, 1u, 4096u, 71u, 1u, 0u };
                hr = VT_CALL(dds, 3, dds_set_t, &p2);
                CHECK(SUCCEEDED(hr), "DDS SetParameters(ArraySize=4096) hr=0x%08lx", (unsigned long)hr);
                /* MipLevels=33 (>32) must still be rejected */
                DDS_PARAMS_ p_bad = { 0x80000000u, 4u, 1u, 33u, 1u, 71u, 1u, 0u };
                hr = VT_CALL(dds, 3, dds_set_t, &p_bad);
                CHECK(FAILED(hr), "DDS SetParameters(MipLevels=33) must fail, got 0x%08lx", (unsigned long)hr);
                VT_CALL0(dds, 2, rel_t);
            }
            VT_CALL0(mem_stm, 2, rel_t);
        }
        VT_CALL0(dds_enc, 2, rel_t);
    }

    /* 5c. H49-COM-05: PropBag & BlockWriterEnum chained-SEH destructor draining */
    g_seh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_catch_4905);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    void *cfac = NULL;
    hr = VT_CALL(fac, 0, qi_t, &kIID_IWICComponentFac, &cfac);
    CHECK(SUCCEEDED(hr) && cfac != NULL, "QI IWICComponentFactory hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cfac) {
        typedef HRESULT (WINAPI *create_bag_t)(void *, PB2_ *, UINT, void **);
        typedef HRESULT (WINAPI *bag_write_t)(void *, ULONG, PB2_ *, VARIANT *);
        PB2_ defs[3];
        memset(defs, 0, sizeof(defs));
        WCHAR n0[] = L"p0", n1[] = L"p1", n2[] = L"p2";
        defs[0].vt = VT_UNKNOWN; defs[0].pstrName = n0;
        defs[1].vt = VT_UNKNOWN; defs[1].pstrName = n1;
        defs[2].vt = VT_UNKNOWN; defs[2].pstrName = n2;
        void *bag = NULL;
        hr = VT_CALL(cfac, 34, create_bag_t, defs, 3u, &bag);
        CHECK(SUCCEEDED(hr) && bag != NULL, "CreateEncoderPropertyBag hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && bag) {
            SehObj objs[3];
            VARIANT vals[3];
            for (int i = 0; i < 3; i++) {
                objs[i].vtbl = g_so_vtbl;
                objs[i].ref = 1;
                objs[i].release_count = 0;
                objs[i].throw_on_zero = (i >= 1); /* p2 and p1 raise SEH on final Release! */
                VariantInit(&vals[i]);
                vals[i].vt = VT_UNKNOWN;
                vals[i].punkVal = (IUnknown *)&objs[i];
            }
            hr = VT_CALL(bag, 4, bag_write_t, 3u, defs, vals);
            CHECK(SUCCEEDED(hr), "PropBag::Write 3 VT_UNKNOWN hr=0x%08lx", (unsigned long)hr);
            /* Drop our local refs so bag holds the sole ref (ref==1) on all 3 */
            for (int i = 0; i < 3; i++) so_release(&objs[i]);

            g_seh_hits = 0;
            InterlockedExchange(&g_seh_armed, 1);
            if (setjmp(g_seh_jb) == 0) {
                VT_CALL0(bag, 2, rel_t);
            }
            InterlockedExchange(&g_seh_armed, 0);
            CHECK(g_seh_hits >= 1 && objs[0].release_count == 1 && objs[1].release_count == 1 && objs[2].release_count == 1,
                  "PropBag chained-SEH drained all 3 objects (hits=%ld rc=%ld,%ld,%ld)",
                  (long)g_seh_hits, (long)objs[0].release_count, (long)objs[1].release_count, (long)objs[2].release_count);
        }
        VT_CALL0(cfac, 2, rel_t);
    }

    /* BlockWriterEnum chained-SEH test via JPEG FrameEncode -> IWICMetadataBlockWriter */
    void *jenc = NULL;
    hr = VT_CALL(fac, 8, create_enc_t, &kContainerJpeg, NULL, &jenc);
    if (SUCCEEDED(hr) && jenc) {
        void *mem_stm = NULL;
        BYTE dummy[16] = { 0 };
        typedef HRESULT (WINAPI *init_mem_t)(void *, BYTE *, DWORD);
        if (SUCCEEDED(VT_CALL(fac, 14, create_stm_t, &mem_stm)) && mem_stm) {
            VT_CALL(mem_stm, 16, init_mem_t, dummy, (DWORD)sizeof(dummy));
            if (SUCCEEDED(VT_CALL(jenc, 3, enc_init_t, mem_stm, 2u))) {
                void *jfe = NULL;
                if (SUCCEEDED(VT_CALL(jenc, 10, enc_new_frame_t, &jfe, NULL)) && jfe) {
                    VT_CALL(jfe, 3, fe_init_t, NULL);
                    void *mbw = NULL;
                    hr = VT_CALL(jfe, 0, qi_t, &kIID_IWICMetaBlkWriter, &mbw);
                    CHECK(SUCCEEDED(hr) && mbw != NULL, "QI IWICMetadataBlockWriter hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && mbw) {
                        typedef HRESULT (WINAPI *add_wr_t)(void *, void *);
                        typedef HRESULT (WINAPI *get_enum_t)(void *, void **);
                        SehObj wrs[2];
                        for (int i = 0; i < 2; i++) {
                            wrs[i].vtbl = g_so_vtbl;
                            wrs[i].ref = 1;
                            wrs[i].release_count = 0;
                            wrs[i].throw_on_zero = TRUE;
                            CHECK(SUCCEEDED(VT_CALL(mbw, 9, add_wr_t, &wrs[i])), "AddWriter[%d]", i);
                        }
                        void *en = NULL;
                        hr = VT_CALL(mbw, 6, get_enum_t, &en);
                        CHECK(SUCCEEDED(hr) && en != NULL, "GetEnumerator hr=0x%08lx", (unsigned long)hr);
                        /* Release frame & encoder first (with throw disabled) so en holds the final refs on wrs[0..1] */
                        wrs[0].throw_on_zero = FALSE;
                        wrs[1].throw_on_zero = FALSE;
                        VT_CALL0(mbw, 2, rel_t);
                        VT_CALL0(jfe, 2, rel_t);
                        VT_CALL0(jenc, 2, rel_t);
                        jenc = NULL;
                        so_release(&wrs[0]);
                        so_release(&wrs[1]);
                        if (SUCCEEDED(hr) && en) {
                            wrs[0].throw_on_zero = TRUE;
                            wrs[1].throw_on_zero = TRUE;
                            g_seh_hits = 0;
                            InterlockedExchange(&g_seh_armed, 1);
                            if (setjmp(g_seh_jb) == 0) {
                                VT_CALL0(en, 2, rel_t);
                            }
                            InterlockedExchange(&g_seh_armed, 0);
                            CHECK(g_seh_hits >= 1 && wrs[0].release_count == 1 && wrs[1].release_count == 1,
                                  "BlockWriterEnum chained-SEH drained both writers (hits=%ld rc=%ld,%ld)",
                                  (long)g_seh_hits, (long)wrs[0].release_count, (long)wrs[1].release_count);
                        }
                    } else {
                        VT_CALL0(jfe, 2, rel_t);
                    }
                }
            }
            VT_CALL0(mem_stm, 2, rel_t);
        }
        if (jenc) VT_CALL0(jenc, 2, rel_t);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    VT_CALL0(fac, 2, rel_t);
}

int main(void)
{
    test_uni06_tail_probes();
    test_uni06_k32_caps();
    test_windows_storage();
    test_cab_long_filename();
    test_wic_istream_dds_seh();

    if (g_fails) {
        fprintf(stderr, "TEST_H49_P1_PRF6_UNI6_8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H49_P1_PRF6_UNI6_8_1440 OK\n");
    return 0;
}
