/*
 * Regression tests for Sweep 132/133 closure + Hunt 21 Slice 2 P2:
 *   1. S132-OPEN-9  (src/shlwapi.cpp): wsprintfW/A / wvsprintfW/A %#x/%#X(0) -> "0x0"/"0X0", NULL %s/%S -> ""
 *   2. S132-OPEN-12 (src/crypt_asn1.cpp): CertStrToNameW/A invalid ASN.1 OID arcs -> FALSE + CRYPT_E_ASN1_BADARGS + ppszError=NULL
 *   3. S133-OPEN-1  (src/kernel32_p3_ext.cpp): BackupSeek(h, 0, 0, ...) -> FALSE + LastError preserved (mid-stream & EOF)
 *   4. S133-OPEN-3  (src/ole32_ole.cpp): IOleAdviseHolder::EnumAdvise -> E_NOTIMPL + *pp=NULL (NULL -> E_INVALIDARG)
 *   5. mapistub.dll export check (H21-S6-42 verification): GetProcAddress resolves mapi32-backed @N exports
 *   6. H21-S2-20    (src/d3dkmt.cpp): D3DKMTQueryAdapterInfo registry query + async monitored fence wait
 *   7. H21-S2-22    (src/directml.cpp): IDMLObject::SetPrivateData/GetPrivateData >16 MiB (17 MiB) round-trip
 *   8. H21-S2-28    (src/xps.cpp): StartXpsPrintJob / StartXpsPrintJob1 >2048-char outputFileName
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <shlwapi.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. S132-OPEN-9 */
static int call_wvsprintfW(WCHAR *buf, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = wvsprintfW(buf, fmt, ap);
    va_end(ap);
    return r;
}

static int call_wvsprintfA(char *buf, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = wvsprintfA(buf, fmt, ap);
    va_end(ap);
    return r;
}

static void test_s132_open9_wsprintf(void)
{
    WCHAR wb[256];
    char ab[256];
    int r;

    r = wsprintfW(wb, L"%#x|%#X|%#I64x|%#llX|%#x|%#X", 0, 0, 0ULL, 0ULL, 0x1a, 0x2B);
    CHECK(r == 25 && !wcscmp(wb, L"0x0|0X0|0x0|0X0|0x1a|0X2B"),
          "wsprintfW %%#x(0) got r=%d \"%ls\"", r, wb);

    r = wsprintfW(wb, L"[%#6x][%#-6x][%#06x][%#hx]", 0, 0, 0, (unsigned)0x10000);
    CHECK(!wcscmp(wb, L"[   0x0][0x0   ][0x0000][0x0]"),
          "wsprintfW %%#x width/zero/h got \"%ls\"", wb);

    r = wsprintfW(wb, L"[%#8.4x][%#-8.4x][%#08.4x][%#*.4x][%#*.*x][%#06.*x][%#8.*x][%#*x][%#*x][%#0*x][%#0*x][%#0*x]",
                  0, 0, 0, 8, 0, 8, 4, 0, -1, 0, -1, 0, 6, 0, -6, 0, 6, 0, 2, 0, -6, 0);
    CHECK(!wcscmp(wb, L"[  0x0000][0x0000  ][  0x0000][  0x0000][  0x0000][0x0000][     0x0][   0x0][0x0   ][0x0000][0x0][0x0   ]"),
          "wsprintfW %%#x prec/star got \"%ls\"", wb);

    r = wsprintfW(wb, L"[%s][%S][%ls][%hs][%4s]",
                  (const WCHAR *)NULL, (const char *)NULL, (const WCHAR *)NULL,
                  (const char *)NULL, (const WCHAR *)NULL);
    CHECK(r == 14 && !wcscmp(wb, L"[][][][][    ]"),
          "wsprintfW NULL %%s got r=%d \"%ls\"", r, wb);

    r = wsprintfA(ab, "%#x|%#X|%#I64x|%#llX|%#x|%#X", 0, 0, 0ULL, 0ULL, 0x1a, 0x2B);
    CHECK(r == 25 && !strcmp(ab, "0x0|0X0|0x0|0X0|0x1a|0X2B"),
          "wsprintfA %%#x(0) got r=%d \"%s\"", r, ab);

    r = wsprintfA(ab, "[%#6x][%#-6x][%#06x][%#hx]", 0, 0, 0, (unsigned)0x10000);
    CHECK(!strcmp(ab, "[   0x0][0x0   ][0x0000][0x0]"),
          "wsprintfA %%#x width/zero/h got \"%s\"", ab);

    r = wsprintfA(ab, "[%#8.4x][%#-8.4x][%#08.4x][%#*.4x][%#*.*x][%#06.*x][%#8.*x][%#*x][%#*x][%#0*x][%#0*x][%#0*x]",
                  0, 0, 0, 8, 0, 8, 4, 0, -1, 0, -1, 0, 6, 0, -6, 0, 6, 0, 2, 0, -6, 0);
    CHECK(!strcmp(ab, "[  0x0000][0x0000  ][  0x0000][  0x0000][  0x0000][0x0000][     0x0][   0x0][0x0   ][0x0000][0x0][0x0   ]"),
          "wsprintfA %%#x prec/star got \"%s\"", ab);

    r = wsprintfA(ab, "[%s][%S][%ls][%hs][%4s]",
                  (const char *)NULL, (const WCHAR *)NULL, (const WCHAR *)NULL,
                  (const char *)NULL, (const char *)NULL);
    CHECK(r == 14 && !strcmp(ab, "[][][][][    ]"),
          "wsprintfA NULL %%s got r=%d \"%s\"", r, ab);

    r = call_wvsprintfW(wb, L"%#x|%s|%#X", 0, (const WCHAR *)NULL, 0);
    CHECK(r == 8 && !wcscmp(wb, L"0x0||0X0"), "wvsprintfW got r=%d \"%ls\"", r, wb);

    r = call_wvsprintfA(ab, "%#x|%s|%#X", 0, (const char *)NULL, 0);
    CHECK(r == 8 && !strcmp(ab, "0x0||0X0"), "wvsprintfA got r=%d \"%s\"", r, ab);

#ifdef __x86_64__
    /* Verify 32-bit %#x ignores dirty upper 32 bits of 64-bit va_list slot */
    {
        uint64_t args[1] = { 0xDEADBEEF00000000ULL };
        r = wvsprintfW(wb, L"%#x", (va_list)args);
        CHECK(r == 3 && !wcscmp(wb, L"0x0"), "wvsprintfW dirty-hi32 got r=%d \"%ls\"", r, wb);
        r = wvsprintfA(ab, "%#X", (va_list)args);
        CHECK(r == 3 && !strcmp(ab, "0X0"), "wvsprintfA dirty-hi32 got r=%d \"%s\"", r, ab);
    }
#endif

    /* shlwapi wnsprintf sanity */
    r = wnsprintfW(wb, 32, L"%#x|%s", 0, (const WCHAR *)NULL);
    CHECK(r == 4 && !wcscmp(wb, L"0x0|"), "wnsprintfW got r=%d \"%ls\"", r, wb);
    r = wnsprintfA(ab, 32, "%#X|%s", 0, (const char *)NULL);
    CHECK(r == 4 && !strcmp(ab, "0X0|"), "wnsprintfA got r=%d \"%s\"", r, ab);
}

/* ------------------------------------------------------------------ 2. S132-OPEN-12 */
static void test_s132_open12_certstrtoname(void)
{
    static const WCHAR *const bad_w[] = {
        L"99.99.99=Bad",
        L"OID.99.1=Bad",
        L"1.40=Bad",
        L"0.40.1=Bad",
        L"2=Bad"
    };
    static const char *const bad_a[] = {
        "99.99.99=Bad",
        "OID.99.1=Bad",
        "1.40=Bad",
        "0.40.1=Bad",
        "2=Bad"
    };

    for (size_t i = 0; i < sizeof(bad_w) / sizeof(bad_w[0]); i++) {
        DWORD cb = 0;
        const WCHAR *ew = (const WCHAR *)(uintptr_t)1;
        SetLastError(0);
        BOOL ok = CertStrToNameW(X509_ASN_ENCODING, bad_w[i], CERT_X500_NAME_STR, NULL, NULL, &cb, &ew);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == (DWORD)CRYPT_E_ASN1_BADARGS && ew == NULL,
              "CertStrToNameW(%ls) ok=%d gle=0x%08lx err=%p", bad_w[i], ok, (unsigned long)gle, (void *)ew);
    }
    for (size_t i = 0; i < sizeof(bad_a) / sizeof(bad_a[0]); i++) {
        DWORD cb = 0;
        const char *ea = (const char *)(uintptr_t)1;
        SetLastError(0);
        BOOL ok = CertStrToNameA(X509_ASN_ENCODING, bad_a[i], CERT_X500_NAME_STR, NULL, NULL, &cb, &ea);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == (DWORD)CRYPT_E_ASN1_BADARGS && ea == NULL,
              "CertStrToNameA(%s) ok=%d gle=0x%08lx err=%p", bad_a[i], ok, (unsigned long)gle, (void *)ea);
    }

    /* Valid numeric OIDs (including arc0==2 with arc1>=40) must succeed */
    {
        DWORD cb = 0;
        BYTE der[128];
        CHECK(CertStrToNameW(X509_ASN_ENCODING, L"2.5.4.3=Good, 2.999.1=Arc2Big", CERT_X500_NAME_STR, NULL, NULL, &cb, NULL) && cb > 0 && cb <= sizeof(der),
              "CertStrToNameW valid OIDs size");
        CHECK(CertStrToNameW(X509_ASN_ENCODING, L"2.5.4.3=Good, 2.999.1=Arc2Big", CERT_X500_NAME_STR, NULL, der, &cb, NULL),
              "CertStrToNameW valid OIDs encode");
    }
}

/* ------------------------------------------------------------------ 3. S133-OPEN-1 */
static void test_s133_open1_backupseek(void)
{
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tdir, L"bsk", 0, tfile) != 0, "GetTempFileNameW");

    HANDLE hw = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE, "CreateFileW write");
    if (hw == INVALID_HANDLE_VALUE) return;
    BYTE payload[64];
    for (int i = 0; i < 64; i++) payload[i] = (BYTE)(0x20 + i);
    DWORD wr = 0;
    CHECK(WriteFile(hw, payload, sizeof(payload), &wr, NULL) && wr == sizeof(payload), "WriteFile");
    CloseHandle(hw);

    HANDLE hr = CreateFileW(tfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hr != INVALID_HANDLE_VALUE, "CreateFileW read");
    if (hr != INVALID_HANDLE_VALUE) {
        BYTE buf[128];
        DWORD got = 0, lo = 99, hi = 99;
        void *ctx = NULL;

        /* Mid-stream (16 bytes into header) */
        CHECK(BackupRead(hr, buf, 16, &got, FALSE, FALSE, &ctx) && got == 16 && ctx != NULL,
              "BackupRead mid got=%lu", (unsigned long)got);
        SetLastError(0x12345678u);
        BOOL sk = BackupSeek(hr, 0, 0, &lo, &hi, &ctx);
        DWORD gle = GetLastError();
        CHECK(!sk && gle == 0x12345678u && lo == 0 && hi == 0,
              "BackupSeek(0,0) mid sk=%d gle=0x%08lx lo=%lu hi=%lu", sk, (unsigned long)gle, (unsigned long)lo, (unsigned long)hi);

        /* Non-zero seek still works mid-stream */
        lo = 0; hi = 0;
        CHECK(BackupSeek(hr, 8, 0, &lo, &hi, &ctx) && lo == 8 && hi == 0,
              "BackupSeek(8,0) mid lo=%lu hi=%lu", (unsigned long)lo, (unsigned long)hi);

        /* Drain to EOF */
        while (BackupRead(hr, buf, sizeof(buf), &got, FALSE, FALSE, &ctx) && got > 0) {}

        /* At EOF: BackupSeek(0, 0) -> FALSE with LastError preserved */
        lo = 77; hi = 77;
        SetLastError(0x23456789u);
        sk = BackupSeek(hr, 0, 0, &lo, &hi, &ctx);
        gle = GetLastError();
        CHECK(!sk && gle == 0x23456789u && lo == 0 && hi == 0,
              "BackupSeek(0,0) eof sk=%d gle=0x%08lx lo=%lu hi=%lu", sk, (unsigned long)gle, (unsigned long)lo, (unsigned long)hi);

        /* Non-zero seek past EOF still fails with ERROR_SEEK */
        SetLastError(0);
        sk = BackupSeek(hr, 4, 0, &lo, &hi, &ctx);
        gle = GetLastError();
        CHECK(!sk && gle == ERROR_SEEK && lo == 0 && hi == 0,
              "BackupSeek(4,0) eof sk=%d gle=%lu", sk, (unsigned long)gle);

        CHECK(BackupRead(hr, NULL, 0, &got, TRUE, FALSE, &ctx), "BackupRead abort");
        CloseHandle(hr);
    }
    DeleteFileW(tfile);
}

/* ------------------------------------------------------------------ 4. S133-OPEN-3 */
typedef struct {
    IAdviseSink iface;
    LONG ref;
} min_sink;

static HRESULT WINAPI ms_qi(IAdviseSink *p, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IAdviseSink)) { *o = p; IAdviseSink_AddRef(p); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(IAdviseSink *p) { return (ULONG)InterlockedIncrement(&((min_sink *)p)->ref); }
static ULONG WINAPI ms_rl(IAdviseSink *p) { return (ULONG)InterlockedDecrement(&((min_sink *)p)->ref); }
static void WINAPI ms_data(IAdviseSink *p, FORMATETC *f, STGMEDIUM *m) { (void)p; (void)f; (void)m; }
static void WINAPI ms_view(IAdviseSink *p, DWORD a, LONG l) { (void)p; (void)a; (void)l; }
static void WINAPI ms_ren(IAdviseSink *p, IMoniker *m) { (void)p; (void)m; }
static void WINAPI ms_save(IAdviseSink *p) { (void)p; }
static void WINAPI ms_close(IAdviseSink *p) { (void)p; }
static IAdviseSinkVtbl g_ms_vtbl = { ms_qi, ms_ar, ms_rl, ms_data, ms_view, ms_ren, ms_save, ms_close };

static void test_s133_open3_ole_enumadvise(void)
{
    IOleAdviseHolder *oah = NULL;
    CHECK(CreateOleAdviseHolder(&oah) == S_OK && oah != NULL, "CreateOleAdviseHolder");
    if (oah) {
        IEnumSTATDATA *es = (IEnumSTATDATA *)(uintptr_t)1;
        HRESULT hr = IOleAdviseHolder_EnumAdvise(oah, &es);
        CHECK(hr == E_NOTIMPL && es == NULL, "empty IOleAdviseHolder::EnumAdvise hr=0x%08lx es=%p", (unsigned long)hr, (void *)es);
        CHECK(IOleAdviseHolder_EnumAdvise(oah, NULL) == E_INVALIDARG, "IOleAdviseHolder::EnumAdvise(NULL)");

        min_sink sink = { { &g_ms_vtbl }, 1 };
        DWORD conn = 0;
        CHECK(IOleAdviseHolder_Advise(oah, &sink.iface, &conn) == S_OK && conn != 0, "Advise");
        es = (IEnumSTATDATA *)(uintptr_t)1;
        hr = IOleAdviseHolder_EnumAdvise(oah, &es);
        CHECK(hr == E_NOTIMPL && es == NULL, "advised IOleAdviseHolder::EnumAdvise hr=0x%08lx es=%p", (unsigned long)hr, (void *)es);
        CHECK(IOleAdviseHolder_EnumAdvise(oah, NULL) == E_INVALIDARG, "advised IOleAdviseHolder::EnumAdvise(NULL)");

        IOleAdviseHolder_Release(oah);
        CHECK(sink.ref == 1, "sink ref after release=%ld", sink.ref);
    }

    /* IDataAdviseHolder::EnumAdvise must remain S_OK */
    IDataAdviseHolder *dah = NULL;
    CHECK(CreateDataAdviseHolder(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder");
    if (dah) {
        IEnumSTATDATA *es = NULL;
        CHECK(IDataAdviseHolder_EnumAdvise(dah, &es) == S_OK && es != NULL, "IDataAdviseHolder::EnumAdvise");
        if (es) IEnumSTATDATA_Release(es);
        CHECK(IDataAdviseHolder_EnumAdvise(dah, NULL) == E_INVALIDARG, "IDataAdviseHolder::EnumAdvise(NULL)");
        IDataAdviseHolder_Release(dah);
    }
}

/* ------------------------------------------------------------------ 5. mapistub exports check */
static void test_mapistub_exports(void)
{
    HMODULE hs = LoadLibraryA("mapistub.dll");
    CHECK(hs != NULL, "LoadLibrary(mapistub.dll)");
    if (!hs) return;
    static const char *const syms[] = {
        "CbOfEncoded@4", "CreateIProp@24", "DeinitMapiUtil@0",
        "FBadProp@4", "FBinFromHex@8", "FreeProws@4", "FtAddFt@16",
        "HexFromBin@12", "HrGetOneProp@12", "HrQueryAllRows@24",
        "HrSetOneProp@8", "MAPIGetDefaultMalloc@0", "ScCopyProps@16",
        "ScCountProps@12", "UlAddRef@4", "UlRelease@4", "WrapProgress@20"
    };
    for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        CHECK(GetProcAddress(hs, syms[i]) != NULL, "mapistub missing %s", syms[i]);
    }
    FreeLibrary(hs);
}

/* ------------------------------------------------------------------ 6. H21-S2-20 D3DKMT */
static void test_h21_s2_20_d3dkmt(void)
{
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!hgdi) return;
    typedef LONG (WINAPI *pEnum2)(void *);
    typedef LONG (WINAPI *pCloseAd)(const void *);
    typedef LONG (WINAPI *pCreateDev)(void *);
    typedef LONG (WINAPI *pDestroyDev)(const void *);
    typedef LONG (WINAPI *pCreateSync2)(void *);
    typedef LONG (WINAPI *pDestroySync)(const void *);
    typedef LONG (WINAPI *pWaitCpu)(const void *);
    typedef LONG (WINAPI *pSignalCpu)(const void *);
    typedef LONG (WINAPI *pQueryAd)(void *);

    pEnum2 fnEnum = (pEnum2)GetProcAddress(hgdi, "D3DKMTEnumAdapters2");
    pCloseAd fnCloseAd = (pCloseAd)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    pCreateDev fnCreateDev = (pCreateDev)GetProcAddress(hgdi, "D3DKMTCreateDevice");
    pDestroyDev fnDestroyDev = (pDestroyDev)GetProcAddress(hgdi, "D3DKMTDestroyDevice");
    pCreateSync2 fnCreateSync = (pCreateSync2)GetProcAddress(hgdi, "D3DKMTCreateSynchronizationObject2");
    pDestroySync fnDestroySync = (pDestroySync)GetProcAddress(hgdi, "D3DKMTDestroySynchronizationObject");
    pWaitCpu fnWaitCpu = (pWaitCpu)GetProcAddress(hgdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    pSignalCpu fnSignalCpu = (pSignalCpu)GetProcAddress(hgdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    pQueryAd fnQueryAd = (pQueryAd)GetProcAddress(hgdi, "D3DKMTQueryAdapterInfo");
    if (!fnEnum || !fnCloseAd || !fnCreateDev || !fnDestroyDev || !fnCreateSync || !fnDestroySync || !fnWaitCpu || !fnSignalCpu || !fnQueryAd)
        return;

    struct { UINT32 hAdapter; LUID luid; UINT32 numSrc; UINT32 presentMove; } info[8];
    struct { ULONG NumAdapters; void *pAdapters; } ea = { 8, info };
    if (fnEnum(&ea) != 0 || ea.NumAdapters == 0) return;
    UINT32 hAd = info[0].hAdapter;

    /* QueryAdapterInfo(KMTQAITYPE_QUERYREGISTRY = 48) */
    {
        struct {
            UINT32 QueryType;
            UINT32 QueryFlags;
            WCHAR ValueName[MAX_PATH];
            UINT32 ValueType;
            UINT32 PhysicalAdapterIndex;
            UINT32 OutputValueSize;
            UINT32 Status;
            BYTE Data[256];
        } qr;
        memset(&qr, 0, sizeof(qr));
        qr.QueryType = 1; /* ADAPTERKEY */
        wcscpy(qr.ValueName, L"NonExistentTestVal");
        struct { UINT32 hAdapter; UINT32 Type; void *pPrivateDriverData; UINT32 PrivateDriverDataSize; } qai = {
            hAd, 48, &qr, (UINT32)sizeof(qr)
        };
        LONG st = fnQueryAd(&qai);
        CHECK(st == 0, "D3DKMTQueryAdapterInfo(QUERYREGISTRY) st=0x%08lx", (unsigned long)st);
    }

    /* Async monitored fence wait + signal */
    struct { UINT32 hAdapter; UINT32 Flags; UINT32 hDevice; void *pCmdBuf; UINT32 CmdSz; void *pAlloc; UINT32 AllocSz; void *pPatch; UINT32 PatchSz; } cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = hAd;
    if (fnCreateDev(&cd) == 0 && cd.hDevice) {
        struct {
            UINT32 hDevice;
            UINT32 Type;
            UINT32 Flags;
            UINT32 _pad;
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT32 EngineAffinity;
            UINT32 _pad2[10];
            UINT32 hSyncObject;
            UINT32 _pad3;
        } cs;
        memset(&cs, 0, sizeof(cs));
        cs.hDevice = cd.hDevice;
        cs.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.InitialFenceValue = 1;
        if (fnCreateSync(&cs) == 0 && cs.hSyncObject) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL, "CreateEventW for kmt async wait");
            UINT32 hSync = cs.hSyncObject;
            UINT64 target = 5;
            struct { UINT32 hDevice; UINT32 ObjectCount; const UINT32 *Objs; const UINT64 *Vals; HANDLE hAsyncEvent; UINT32 Flags; } w = {
                cd.hDevice, 1, &hSync, &target, ev, 0
            };
            LONG wst = fnWaitCpu(&w);
            CHECK(wst == 0, "D3DKMTWaitForSynchronizationObjectFromCpu async st=0x%08lx", (unsigned long)wst);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "async fence event not yet signaled");

            struct { UINT32 hDevice; UINT32 ObjectCount; const UINT32 *Objs; const UINT64 *Vals; UINT32 Flags; } sig = {
                cd.hDevice, 1, &hSync, &target, 0
            };
            CHECK(fnSignalCpu(&sig) == 0, "D3DKMTSignalSynchronizationObjectFromCpu");
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "async fence event signaled");
            CloseHandle(ev);

            struct { UINT32 hSyncObject; } ds = { cs.hSyncObject };
            fnDestroySync(&ds);
        }
        struct { UINT32 hDevice; } dd = { cd.hDevice };
        fnDestroyDev(&dd);
    }

    for (ULONG i = 0; i < ea.NumAdapters && i < 8; i++) {
        struct { UINT32 hAdapter; } ca = { info[i].hAdapter };
        fnCloseAd(&ca);
    }
}

/* ------------------------------------------------------------------ 7. H21-S2-22 DirectML >16 MiB SetPrivateData */
static const GUID kIID_D3D12Dev = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_DMLDev   = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID kPrivGuid     = { 0x14401320, 0x1330, 0x4444, { 0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 } };

typedef struct { void **vtbl; } MockD12Dev;
static HRESULT WINAPI md12_qi(void *p, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_D3D12Dev)) { *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_ar(void *p) { (void)p; return 1; }
static ULONG WINAPI md12_rl(void *p) { (void)p; return 1; }
static void *g_md12_vtbl[3] = { (void *)md12_qi, (void *)md12_ar, (void *)md12_rl };

static void test_h21_s2_22_directml_privdata(void)
{
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL, "LoadLibrary(DirectML.dll)");
    if (!hdml) return;
    typedef HRESULT (WINAPI *pDMLCreate)(void *, UINT32, REFIID, void **);
    pDMLCreate fnCreate = (pDMLCreate)GetProcAddress(hdml, "DMLCreateDevice");
    CHECK(fnCreate != NULL, "DMLCreateDevice export");
    if (!fnCreate) return;

    MockD12Dev d12 = { g_md12_vtbl };
    void *dev = NULL;
    CHECK(fnCreate(&d12, 0, &kIID_DMLDev, &dev) == S_OK && dev != NULL, "DMLCreateDevice");
    if (!dev) return;

    /* IDMLObject: slot 3 = GetPrivateData, slot 4 = SetPrivateData */
    typedef HRESULT (WINAPI *pGetPriv)(void *, REFGUID, UINT32 *, void *);
    typedef HRESULT (WINAPI *pSetPriv)(void *, REFGUID, UINT32, const void *);
    pGetPriv fnGet = (pGetPriv)(*(void ***)dev)[3];
    pSetPriv fnSet = (pSetPriv)(*(void ***)dev)[4];

    const UINT32 big_sz = 17u * 1024u * 1024u; /* 17 MiB > old 16 MiB cap */
    BYTE *src = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *dst = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src != NULL && dst != NULL, "VirtualAlloc 17 MiB buffers");
    if (src && dst) {
        src[0] = 0x5A;
        src[big_sz / 2] = 0xA5;
        src[big_sz - 1] = 0x3C;

        HRESULT hr = fnSet(dev, &kPrivGuid, big_sz, src);
        CHECK(hr == S_OK, "IDMLDevice::SetPrivateData(17 MiB) hr=0x%08lx", (unsigned long)hr);

        UINT32 qsz = 0;
        hr = fnGet(dev, &kPrivGuid, &qsz, NULL);
        CHECK(hr == S_OK && qsz == big_sz, "GetPrivateData size query hr=0x%08lx sz=%u", (unsigned long)hr, qsz);

        UINT32 small_sz = 16;
        hr = fnGet(dev, &kPrivGuid, &small_sz, dst);
        CHECK(hr == (HRESULT)0x887A0003u && small_sz == big_sz,
              "GetPrivateData short buf hr=0x%08lx sz=%u", (unsigned long)hr, small_sz);

        UINT32 gsz = big_sz;
        hr = fnGet(dev, &kPrivGuid, &gsz, dst);
        CHECK(hr == S_OK && gsz == big_sz && dst[0] == 0x5A && dst[big_sz / 2] == 0xA5 && dst[big_sz - 1] == 0x3C,
              "GetPrivateData 17 MiB round-trip hr=0x%08lx sz=%u bytes=%02x,%02x,%02x",
              (unsigned long)hr, gsz, dst[0], dst[big_sz / 2], dst[big_sz - 1]);

        hr = fnSet(dev, &kPrivGuid, 0, NULL);
        CHECK(hr == S_OK, "SetPrivateData clear hr=0x%08lx", (unsigned long)hr);
    }
    if (src) VirtualFree(src, 0, MEM_RELEASE);
    if (dst) VirtualFree(dst, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)dev);
}

/* ------------------------------------------------------------------ 8. H21-S2-28 XPS >2048-char outputFileName */
static void test_h21_s2_28_xps_long_path(void)
{
    HMODULE hxps = LoadLibraryA("xpsprint.dll");
    CHECK(hxps != NULL, "LoadLibrary(xpsprint.dll)");
    if (!hxps) return;
    typedef HRESULT (WINAPI *pStartXps)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, void *, UINT32, void **, void **, void **);
    typedef HRESULT (WINAPI *pStartXps1)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, void **, void **);
    pStartXps fnStart = (pStartXps)GetProcAddress(hxps, "StartXpsPrintJob");
    pStartXps1 fnStart1 = (pStartXps1)GetProcAddress(hxps, "StartXpsPrintJob1");
    CHECK(fnStart != NULL && fnStart1 != NULL, "StartXpsPrintJob/1 exports");
    if (!fnStart || !fnStart1) return;

    WCHAR tdir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW for xps");
    WCHAR long_path[2600];
    size_t pos = wcslen(tdir);
    memcpy(long_path, tdir, pos * sizeof(WCHAR));
    if (pos > 0 && long_path[pos - 1] != L'\\') long_path[pos++] = L'\\';
    /* Pad with ".\\" segments so total length > 2048 chars (e.g. ~2200) while resolving to a real temp file */
    while (pos < 2150) {
        long_path[pos++] = L'.';
        long_path[pos++] = L'\\';
    }
    const WCHAR *leaf = L"xps_long_1440.xps";
    wcscpy(long_path + pos, leaf);
    CHECK(wcslen(long_path) > 2048, "xps long_path len=%u", (unsigned)wcslen(long_path));

    IUnknown *job = NULL, *doc = NULL;
    HRESULT hr = fnStart(L"Microsoft XPS Document Writer", L"longpath", long_path, NULL, NULL, NULL, 0,
                         (void **)&job, (void **)&doc, NULL);
    CHECK(hr == S_OK && job != NULL && doc != NULL,
          "StartXpsPrintJob(>2048-char path) hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        typedef HRESULT (WINAPI *pWrite)(void *, const void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *pClose)(void *);
        ULONG wr = 0;
        CHECK(((pWrite)(*(void ***)doc)[4])(doc, "XPS!", 4, &wr) == S_OK && wr == 4, "XPS write");
        ((pClose)(*(void ***)doc)[5])(doc);
        IUnknown_Release(doc);
    }
    if (job) IUnknown_Release(job);

    /* StartXpsPrintJob1 with >2048-char path */
    IUnknown *job1 = NULL, *recv1 = NULL;
    hr = fnStart1(L"Microsoft XPS Document Writer", L"longpath1", long_path, NULL, NULL,
                  (void **)&job1, (void **)&recv1);
    CHECK(hr == S_OK && job1 != NULL && recv1 != NULL,
          "StartXpsPrintJob1(>2048-char path) hr=0x%08lx", (unsigned long)hr);
    if (recv1) IUnknown_Release(recv1);
    if (job1) IUnknown_Release(job1);

    /* Bad unreadable outputFileName pointer -> E_INVALIDARG without AV */
    {
        IUnknown *bdoc = NULL;
        hr = fnStart(L"Microsoft XPS Document Writer", L"bad", (const WCHAR *)(uintptr_t)0x1000,
                     NULL, NULL, NULL, 0, NULL, (void **)&bdoc, NULL);
        CHECK(hr == E_INVALIDARG && bdoc == NULL, "StartXpsPrintJob bad outputFileName hr=0x%08lx", (unsigned long)hr);
    }

    WCHAR short_del[MAX_PATH + 32];
    wsprintfW(short_del, L"%s%s", tdir, leaf);
    DeleteFileW(short_del);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_s132_open9_wsprintf();
    test_s132_open12_certstrtoname();
    test_s133_open1_backupseek();
    test_s133_open3_ole_enumadvise();
    test_mapistub_exports();
    test_h21_s2_20_d3dkmt();
    test_h21_s2_22_directml_privdata();
    test_h21_s2_28_xps_long_path();
    CoUninitialize();
    printf(g_fail ? "TEST_S132_S133_CLOSE_1440 FAILED (%d)\n" : "TEST_S132_S133_CLOSE_1440 OK\n", g_fail);
    return g_fail ? 1 : 0;
}
