/*
 * wave_1247_path_url_unify: Regression test for unified canonical file: URL parsing
 * across oleaut32, urlmon, shlwapi, cryptnet, dshow, mf/mfplat, wmvcore, inseng,
 * shdocvw, wpcap, and winsqlite3, plus urlmon CreateUri/MapUrlToZone and
 * shlwapi PathCreateFromUrlW/A edge cases.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal local COM definitions (dual-arch safe) ---- */

static const GUID kIID_IPicture =
    { 0x7BF80980, 0xBF32, 0x101A, { 0x8B,0xBB,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID kCLSID_AsyncReader =
    { 0xE436EBB5, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIID_IFileSourceFilter =
    { 0x56A868A6, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };

typedef struct IUri_t IUri_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUri_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUri_t *);
    ULONG   (WINAPI *Release)(IUri_t *);
    HRESULT (WINAPI *GetPropertyBSTR)(IUri_t *, DWORD, BSTR *, DWORD);
    HRESULT (WINAPI *GetPropertyLength)(IUri_t *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertyDWORD)(IUri_t *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *HasProperty)(IUri_t *, DWORD, BOOL *);
    HRESULT (WINAPI *GetAbsoluteUri)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetAuthority)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetDisplayUri)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetDomain)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetExtension)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetFragment)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetHost)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetPassword)(IUri_t *, BSTR *);
    HRESULT (WINAPI *GetPath)(IUri_t *, BSTR *);
} IUriVtbl_t;
struct IUri_t { const IUriVtbl_t *lpVtbl; };

typedef struct IInternetSecurityManager_t IInternetSecurityManager_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInternetSecurityManager_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInternetSecurityManager_t *);
    ULONG   (WINAPI *Release)(IInternetSecurityManager_t *);
    HRESULT (WINAPI *SetSecuritySite)(IInternetSecurityManager_t *, void *);
    HRESULT (WINAPI *GetSecuritySite)(IInternetSecurityManager_t *, void **);
    HRESULT (WINAPI *MapUrlToZone)(IInternetSecurityManager_t *, LPCWSTR, DWORD *, DWORD);
} IInternetSecurityManagerVtbl_t;
struct IInternetSecurityManager_t { const IInternetSecurityManagerVtbl_t *lpVtbl; };

typedef struct IFileSourceFilter_t IFileSourceFilter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFileSourceFilter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileSourceFilter_t *);
    ULONG   (WINAPI *Release)(IFileSourceFilter_t *);
    HRESULT (WINAPI *Load)(IFileSourceFilter_t *, LPCWSTR, const void *);
    HRESULT (WINAPI *GetCurFile)(IFileSourceFilter_t *, LPWSTR *, void *);
} IFileSourceFilterVtbl_t;
struct IFileSourceFilter_t { const IFileSourceFilterVtbl_t *lpVtbl; };

typedef struct IMFSourceResolver_t IMFSourceResolver_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFSourceResolver_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSourceResolver_t *);
    ULONG   (WINAPI *Release)(IMFSourceResolver_t *);
    HRESULT (WINAPI *CreateObjectFromURL)(IMFSourceResolver_t *, LPCWSTR, DWORD, void *, DWORD *, IUnknown **);
} IMFSourceResolverVtbl_t;
struct IMFSourceResolver_t { const IMFSourceResolverVtbl_t *lpVtbl; };

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} CRYPT_BLOB_T;
typedef struct {
    DWORD cBlob;
    CRYPT_BLOB_T *rgBlob;
} CRYPT_BLOB_ARRAY_T;

/* Valid minimal 1x1 24-bit BMP (58 bytes) */
static const unsigned char kBmp1x1[58] = {
    'B','M', 58,0,0,0, 0,0,0,0, 54,0,0,0,
    40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0,
    0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0x11,0x22,0x33,0x00
};

/* Valid minimal 24-byte libpcap global header (little-endian microsecond) */
static const unsigned char kPcapHdr[24] = {
    0xD4,0xC3,0xB2,0xA1, 0x02,0x00, 0x04,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0xFF,0xFF,0x00,0x00, 0x01,0x00,0x00,0x00
};

static BOOL write_file_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* Convert a DOS path "C:\a b\café.ext" into percent-encoded forward-slash form "C:/a%20b/caf%C3%A9.ext" */
static void encode_path_url_w(const WCHAR *dos, WCHAR *out, size_t cap, BOOL pipe_drive)
{
    char u8[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, dos, -1, u8, (int)sizeof u8, NULL, NULL);
    size_t j = 0;
    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < n - 1 && j + 4 < cap; i++) {
        unsigned char c = (unsigned char)u8[i];
        if (i == 1 && c == ':' && pipe_drive) {
            out[j++] = L'|';
        } else if (c == '\\') {
            out[j++] = L'/';
        } else if (c == ' ' || c >= 0x80 || c == '%' || c == '#' || c == '?') {
            out[j++] = L'%';
            out[j++] = (WCHAR)hex[c >> 4];
            out[j++] = (WCHAR)hex[c & 0xF];
        } else {
            out[j++] = (WCHAR)c;
        }
    }
    out[j] = 0;
}

static void test_oleaut32(const WCHAR *bmp_dos, const WCHAR *bmp_enc, const WCHAR *bmp_pipe)
{
    HMODULE h = LoadLibraryA("oleaut32.dll");
    CHECK(h != NULL, "LoadLibrary(oleaut32)");
    if (!h) return;
    typedef HRESULT (WINAPI *olpp_t)(LPOLESTR, IUnknown *, DWORD, DWORD, REFIID, void **);
    olpp_t pOleLoadPicturePath = (olpp_t)(void *)GetProcAddress(h, "OleLoadPicturePath");
    CHECK(pOleLoadPicturePath != NULL, "GetProcAddress(OleLoadPicturePath)");
    if (!pOleLoadPicturePath) return;

    WCHAR urls[6][1024];
    swprintf(urls[0], 1024, L"file:\\\\%ls", bmp_dos);
    swprintf(urls[1], 1024, L"file:///%ls", bmp_enc);
    swprintf(urls[2], 1024, L"file:/%ls", bmp_enc);
    swprintf(urls[3], 1024, L"file://localhost/%ls", bmp_enc);
    swprintf(urls[4], 1024, L"file:///%ls#frag", bmp_pipe);
    swprintf(urls[5], 1024, L"FILE:%ls?q=1", bmp_enc);

    for (int i = 0; i < 6; i++) {
        IUnknown *pic = NULL;
        HRESULT hr = pOleLoadPicturePath(urls[i], NULL, 0, 0, &kIID_IPicture, (void **)&pic);
        CHECK(hr == S_OK && pic != NULL, "OleLoadPicturePath[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (pic) IUnknown_Release(pic);
    }
    IUnknown *pic = (IUnknown *)(ULONG_PTR)0x1;
    HRESULT hr = pOleLoadPicturePath((LPOLESTR)L"http://127.0.0.1:1/no.bmp", NULL, 0, 0, &kIID_IPicture, (void **)&pic);
    CHECK(hr == (HRESULT)0x800C0005 && pic == NULL, "OleLoadPicturePath(http) hr=0x%08lx", (unsigned long)hr);
}

static void test_urlmon(void)
{
    HMODULE h = LoadLibraryA("urlmon.dll");
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(h != NULL && hoa != NULL, "LoadLibrary(urlmon/oleaut32)");
    if (!h || !hoa) return;

    typedef HRESULT (WINAPI *curi_t)(LPCWSTR, DWORD, DWORD_PTR, IUri_t **);
    typedef HRESULT (WINAPI *csm_t)(void *, IInternetSecurityManager_t **, DWORD);
    typedef void (WINAPI *sfs_t)(BSTR);
    curi_t pCreateUri = (curi_t)(void *)GetProcAddress(h, "CreateUri");
    csm_t pCreateSecMgr = (csm_t)(void *)GetProcAddress(h, "CoInternetCreateSecurityManager");
    sfs_t pSysFreeString = (sfs_t)(void *)GetProcAddress(hoa, "SysFreeString");
    CHECK(pCreateUri && pCreateSecMgr && pSysFreeString, "urlmon/oleaut32 procs");
    if (!pCreateUri || !pCreateSecMgr || !pSysFreeString) return;

    /* 1. 3-slash file:///C|/test.mp3 -> pipe-to-colon */
    {
        IUri_t *u = NULL;
        HRESULT hr = pCreateUri(L"file:///C|/test.mp3", 0, 0, &u);
        CHECK(hr == S_OK && u != NULL, "CreateUri(file:///C|/test.mp3) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR abs = NULL, path = NULL;
            CHECK(u->lpVtbl->GetAbsoluteUri(u, &abs) == S_OK && abs && wcscmp(abs, L"file:///C:/test.mp3") == 0,
                  "3-slash pipe AbsoluteUri='%ls'", abs ? abs : L"<null>");
            CHECK(u->lpVtbl->GetPath(u, &path) == S_OK && path && wcscmp(path, L"/C:/test.mp3") == 0,
                  "3-slash pipe Path='%ls'", path ? path : L"<null>");
            if (abs) pSysFreeString(abs);
            if (path) pSysFreeString(path);
            u->lpVtbl->Release(u);
        }
    }

    /* 2. 4-slash forward-slash UNC file:////server/share/a.txt */
    {
        IUri_t *u = NULL;
        HRESULT hr = pCreateUri(L"file:////server/share/a.txt", 0, 0, &u);
        CHECK(hr == S_OK && u != NULL, "CreateUri(file:////server/share/a.txt) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR host = NULL, path = NULL, abs = NULL;
            CHECK(u->lpVtbl->GetHost(u, &host) == S_OK && host && wcscmp(host, L"server") == 0,
                  "4-slash UNC Host='%ls'", host ? host : L"<null>");
            CHECK(u->lpVtbl->GetPath(u, &path) == S_OK && path && wcscmp(path, L"/share/a.txt") == 0,
                  "4-slash UNC Path='%ls'", path ? path : L"<null>");
            CHECK(u->lpVtbl->GetAbsoluteUri(u, &abs) == S_OK && abs && wcscmp(abs, L"file://server/share/a.txt") == 0,
                  "4-slash UNC AbsoluteUri='%ls'", abs ? abs : L"<null>");
            if (host) pSysFreeString(host);
            if (path) pSysFreeString(path);
            if (abs) pSysFreeString(abs);
            u->lpVtbl->Release(u);
        }
    }

    /* 3. 4-slash drive file:////C:/dir/a.txt -> local drive, empty host */
    {
        IUri_t *u = NULL;
        HRESULT hr = pCreateUri(L"file:////C:/dir/a.txt", 0, 0, &u);
        CHECK(hr == S_OK && u != NULL, "CreateUri(file:////C:/dir/a.txt) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR host = NULL, path = NULL;
            HRESULT hhr = u->lpVtbl->GetHost(u, &host);
            CHECK(hhr == S_FALSE && (!host || !*host), "4-slash drive Host hr=0x%08lx '%ls'", (unsigned long)hhr, host ? host : L"");
            CHECK(u->lpVtbl->GetPath(u, &path) == S_OK && path && wcscmp(path, L"/C:/dir/a.txt") == 0,
                  "4-slash drive Path='%ls'", path ? path : L"<null>");
            if (host) pSysFreeString(host);
            if (path) pSysFreeString(path);
            u->lpVtbl->Release(u);
        }
    }

    /* 4. file:\\C:\dir\index.html with Uri_CREATE_FILE_USE_DOS_PATH (0x20) */
    {
        IUri_t *u = NULL;
        HRESULT hr = pCreateUri(L"file:\\\\C:\\dir\\index.html", 0x20, 0, &u);
        CHECK(hr == S_OK && u != NULL, "CreateUri(file:\\\\C:\\dir\\index.html) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR path = NULL;
            CHECK(u->lpVtbl->GetPath(u, &path) == S_OK && path && wcscmp(path, L"C:\\dir\\index.html") == 0,
                  "file:\\\\ DOS Path='%ls'", path ? path : L"<null>");
            if (path) pSysFreeString(path);
            u->lpVtbl->Release(u);
        }
    }

    /* 5. MapUrlToZone: file:\\server\share, file:////server/share, file:\\C:\, file:///C|/ */
    {
        IInternetSecurityManager_t *sm = NULL;
        HRESULT hr = pCreateSecMgr(NULL, &sm, 0);
        CHECK(hr == S_OK && sm != NULL, "CoInternetCreateSecurityManager hr=0x%08lx", (unsigned long)hr);
        if (sm) {
            DWORD z = 99;
            CHECK(sm->lpVtbl->MapUrlToZone(sm, L"file:\\\\server\\share\\a.txt", &z, 0) == S_OK && z == 1 /* INTRANET */,
                  "MapUrlToZone(file:\\\\server\\share) z=%lu", (unsigned long)z);
            z = 99;
            CHECK(sm->lpVtbl->MapUrlToZone(sm, L"file:////server/share/a.txt", &z, 0) == S_OK && z == 1 /* INTRANET */,
                  "MapUrlToZone(file:////server/share) z=%lu", (unsigned long)z);
            z = 99;
            CHECK(sm->lpVtbl->MapUrlToZone(sm, L"file:\\\\C:\\dir\\a.txt", &z, 0) == S_OK && z == 0 /* LOCAL_MACHINE */,
                  "MapUrlToZone(file:\\\\C:\\dir\\a.txt) z=%lu", (unsigned long)z);
            z = 99;
            CHECK(sm->lpVtbl->MapUrlToZone(sm, L"file:///C|/dir/a.txt", &z, 0) == S_OK && z == 0 /* LOCAL_MACHINE */,
                  "MapUrlToZone(file:///C|/dir/a.txt) z=%lu", (unsigned long)z);
            sm->lpVtbl->Release(sm);
        }
    }
}

static void test_shlwapi(void)
{
    HMODULE h = LoadLibraryA("shlwapi.dll");
    CHECK(h != NULL, "LoadLibrary(shlwapi)");
    if (!h) return;
    typedef HRESULT (WINAPI *pcfuw_t)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *pcfua_t)(LPCSTR, LPSTR, DWORD *, DWORD);
    pcfuw_t pW = (pcfuw_t)(void *)GetProcAddress(h, "PathCreateFromUrlW");
    pcfua_t pA = (pcfua_t)(void *)GetProcAddress(h, "PathCreateFromUrlA");
    CHECK(pW && pA, "PathCreateFromUrlW/A procs");
    if (!pW || !pA) return;

    /* Win11 26100: buf != NULL && *pcchPath == 0 -> E_INVALIDARG */
    WCHAR wbuf[260];
    char abuf[260];
    DWORD n = 0;
    HRESULT hr = pW(L"file:///C:/foo", wbuf, &n, 0);
    CHECK(hr == E_INVALIDARG && n == 0, "PathCreateFromUrlW(*n==0) hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);
    n = 0;
    hr = pA("file:///C:/foo", abuf, &n, 0);
    CHECK(hr == E_INVALIDARG && n == 0, "PathCreateFromUrlA(*n==0) hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);

    /* buf != NULL && *pcchPath == 2 -> E_POINTER with required length */
    n = 2;
    hr = pW(L"file:///C:/foo", wbuf, &n, 0);
    CHECK(hr == E_POINTER && n == 7, "PathCreateFromUrlW(*n==2) hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)n);

    /* Win11 26100: 127.0.0.1 is NOT stripped like localhost */
    n = 260;
    hr = pW(L"file://127.0.0.1/share/x", wbuf, &n, 0);
    CHECK(hr == S_OK && wcscmp(wbuf, L"\\\\127.0.0.1\\share\\x") == 0,
          "PathCreateFromUrlW(127.0.0.1) hr=0x%08lx '%ls'", (unsigned long)hr, wbuf);
    n = 260;
    hr = pW(L"file://localhost/C:/dir/a%20b", wbuf, &n, 0);
    CHECK(hr == S_OK && wcscmp(wbuf, L"C:\\dir\\a b") == 0,
          "PathCreateFromUrlW(localhost) hr=0x%08lx '%ls'", (unsigned long)hr, wbuf);
}

static void test_cryptnet(const WCHAR *bin_dos, const WCHAR *bin_enc, const WCHAR *bin_pipe,
                          const unsigned char *payload, DWORD payload_len)
{
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    HMODULE hc32 = LoadLibraryA("crypt32.dll");
    CHECK(hcn && hc32, "LoadLibrary(cryptnet/crypt32)");
    if (!hcn || !hc32) return;

    typedef BOOL (WINAPI *retrw_t)(LPCWSTR, LPCSTR, DWORD, DWORD, void **, void *, void *, void *, void *);
    typedef void (WINAPI *cmf_t)(void *);
    retrw_t pRetrW = (retrw_t)(void *)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
    cmf_t pCryptMemFree = (cmf_t)(void *)GetProcAddress(hc32, "CryptMemFree");
    CHECK(pRetrW && pCryptMemFree, "cryptnet/crypt32 procs");
    if (!pRetrW || !pCryptMemFree) return;

    WCHAR urls[5][1024];
    swprintf(urls[0], 1024, L"file:\\\\%ls", bin_dos);
    swprintf(urls[1], 1024, L"file:/%ls", bin_enc);
    swprintf(urls[2], 1024, L"file:///%ls?v=1#frag", bin_pipe);
    swprintf(urls[3], 1024, L"file://localhost/%ls", bin_enc);
    swprintf(urls[4], 1024, L"FILE:%ls", bin_enc);

    for (int i = 0; i < 5; i++) {
        CRYPT_BLOB_ARRAY_T *ba = NULL;
        BOOL ok = pRetrW(urls[i], NULL, 0, 5000, (void **)&ba, NULL, NULL, NULL, NULL);
        CHECK(ok && ba && ba->cBlob == 1 && ba->rgBlob[0].cbData == payload_len &&
              memcmp(ba->rgBlob[0].pbData, payload, payload_len) == 0,
              "CryptRetrieveObjectByUrlW[%d] ok=%d err=%lu", i, ok, (unsigned long)GetLastError());
        if (ba) pCryptMemFree(ba);
    }

    /* Security rejections preserved */
    void *bad = (void *)(ULONG_PTR)0x1;
    CHECK(!pRetrW(L"file:///etc/passwd", NULL, 0, 5000, &bad, NULL, NULL, NULL, NULL) && bad == NULL,
          "cryptnet reject /etc/passwd");
    bad = (void *)(ULONG_PTR)0x1;
    CHECK(!pRetrW(L"file:///C:/foo%00bar", NULL, 0, 5000, &bad, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER && bad == NULL,
          "cryptnet reject %%00");
}

static void test_dshow_mf_wmv(const WCHAR *bin_dos, const WCHAR *bin_enc, const WCHAR *bin_pipe)
{
    /* 1. DirectShow CLSID_AsyncReader / IFileSourceFilter::Load */
    {
        WCHAR urls[3][1024];
        swprintf(urls[0], 1024, L"file:\\\\%ls", bin_dos);
        swprintf(urls[1], 1024, L"file:///%ls#frag", bin_pipe);
        swprintf(urls[2], 1024, L"file://localhost/%ls", bin_enc);
        for (int i = 0; i < 3; i++) {
            IFileSourceFilter_t *fs = NULL;
            HRESULT hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER,
                                          &kIID_IFileSourceFilter, (void **)&fs);
            CHECK(hr == S_OK && fs != NULL, "CoCreateInstance(CLSID_AsyncReader)[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (fs) {
                hr = fs->lpVtbl->Load(fs, urls[i], NULL);
                CHECK(hr == S_OK, "IFileSourceFilter::Load[%d] hr=0x%08lx", i, (unsigned long)hr);
                fs->lpVtbl->Release(fs);
            }
        }
    }

    /* 2. Media Foundation MFCreateSourceResolver::CreateObjectFromURL (MF_RESOLUTION_BYTESTREAM = 2) */
    {
        HMODULE hmf = LoadLibraryA("mfplat.dll");
        HMODULE hmf2 = LoadLibraryA("mf.dll");
        if (hmf && hmf2) {
            typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
            typedef HRESULT (WINAPI *mfshut_t)(void);
            typedef HRESULT (WINAPI *mfsr_t)(IMFSourceResolver_t **);
            mfstart_t pStart = (mfstart_t)(void *)GetProcAddress(hmf, "MFStartup");
            mfshut_t pShut = (mfshut_t)(void *)GetProcAddress(hmf, "MFShutdown");
            mfsr_t pCreateSR = (mfsr_t)(void *)GetProcAddress(hmf, "MFCreateSourceResolver");
            if (!pCreateSR) pCreateSR = (mfsr_t)(void *)GetProcAddress(hmf2, "MFCreateSourceResolver");
            CHECK(pStart && pShut && pCreateSR, "MF procs");
            if (pStart && pShut && pCreateSR && pStart(0x00020070, 0) == S_OK) {
                IMFSourceResolver_t *sr = NULL;
                HRESULT hr = pCreateSR(&sr);
                CHECK(hr == S_OK && sr != NULL, "MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
                if (sr) {
                    WCHAR urls[4][1024];
                    swprintf(urls[0], 1024, L"file:\\\\%ls", bin_dos);
                    swprintf(urls[1], 1024, L"file:/%ls", bin_enc);
                    swprintf(urls[2], 1024, L"file://localhost/%ls", bin_enc);
                    swprintf(urls[3], 1024, L"FILE:///%ls#frag", bin_pipe);
                    for (int i = 0; i < 4; i++) {
                        DWORD otype = 0;
                        IUnknown *obj = NULL;
                        hr = sr->lpVtbl->CreateObjectFromURL(sr, urls[i], 2 /* MF_RESOLUTION_BYTESTREAM */, NULL, &otype, &obj);
                        CHECK(hr == S_OK && otype == 1 /* MF_OBJECT_BYTESTREAM */ && obj != NULL,
                              "MFCreateSourceResolver[%d] hr=0x%08lx otype=%lu", i, (unsigned long)hr, (unsigned long)otype);
                        if (obj) IUnknown_Release(obj);
                    }
                    sr->lpVtbl->Release(sr);
                }
                pShut();
            }
        }
    }

    /* 3. wmvcore WMIsAvailableOffline */
    {
        HMODULE hw = LoadLibraryA("wmvcore.dll");
        CHECK(hw != NULL, "LoadLibrary(wmvcore)");
        if (hw) {
            typedef HRESULT (WINAPI *off_t)(LPCWSTR, LPCWSTR, BOOL *);
            off_t pOff = (off_t)(void *)GetProcAddress(hw, "WMIsAvailableOffline");
            CHECK(pOff != NULL, "WMIsAvailableOffline proc");
            if (pOff) {
                BOOL off = FALSE;
                CHECK(pOff(L"file:\\\\C:\\a.wmv", NULL, &off) == S_OK && off == TRUE, "WMIsAvailableOffline(file:\\\\)");
                off = FALSE;
                CHECK(pOff(L"file:/C:/a.wmv", NULL, &off) == S_OK && off == TRUE, "WMIsAvailableOffline(file:/)");
                off = FALSE;
                CHECK(pOff(L"file:C:\\a.wmv", NULL, &off) == S_OK && off == TRUE, "WMIsAvailableOffline(file:C:)");
                off = TRUE;
                CHECK(pOff(L"http://example.com/a.wmv", NULL, &off) == S_OK && off == FALSE, "WMIsAvailableOffline(http)");
                off = TRUE;
                CHECK(pOff(L"mms://example.com/a.wmv", NULL, &off) == S_OK && off == FALSE, "WMIsAvailableOffline(mms)");
            }
        }
    }
}

static void test_inseng_shdocvw_wpcap_sqlite(const WCHAR *tmp_dir, const WCHAR *bin_dos,
                                             const WCHAR *bin_enc, const WCHAR *bin_pipe,
                                             const unsigned char *payload, DWORD payload_len)
{
    /* 1. inseng DownloadFile */
    {
        HMODULE hi = LoadLibraryA("inseng.dll");
        CHECK(hi != NULL, "LoadLibrary(inseng)");
        if (hi) {
            typedef HRESULT (WINAPI *dl_t)(LPCSTR, LPCSTR, HWND, BOOL);
            dl_t pDL = (dl_t)(void *)GetProcAddress(hi, "DownloadFile");
            CHECK(pDL != NULL, "inseng DownloadFile proc");
            if (pDL) {
                WCHAR dst_w[MAX_PATH], url_w[1024];
                char dst_a[1024], url_a[1024];
                swprintf(dst_w, MAX_PATH, L"%ls\\inseng_out.bin", tmp_dir);
                WideCharToMultiByte(CP_UTF8, 0, dst_w, -1, dst_a, sizeof dst_a, NULL, NULL);
                swprintf(url_w, 1024, L"file:///%ls#frag", bin_pipe);
                WideCharToMultiByte(CP_UTF8, 0, url_w, -1, url_a, sizeof url_a, NULL, NULL);

                HRESULT hr = pDL(url_a, dst_a, NULL, FALSE);
                CHECK(hr == S_OK, "inseng DownloadFile(file:///C|/) hr=0x%08lx", (unsigned long)hr);
                HANDLE h = CreateFileW(dst_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(h != INVALID_HANDLE_VALUE, "inseng out exists");
                if (h != INVALID_HANDLE_VALUE) {
                    unsigned char buf[64];
                    DWORD rd = 0;
                    CHECK(ReadFile(h, buf, sizeof buf, &rd, NULL) && rd == payload_len &&
                          memcmp(buf, payload, payload_len) == 0, "inseng content matches");
                    CloseHandle(h);
                }
                DeleteFileW(dst_w);

                hr = pDL("http://127.0.0.1:1/nope", dst_a, NULL, FALSE);
                CHECK(hr == (HRESULT)0x800C0008, "inseng DownloadFile(http) hr=0x%08lx", (unsigned long)hr);
            }
        }
    }

    /* 2. shdocvw DoFileDownload */
    {
        HMODULE hs = LoadLibraryA("shdocvw.dll");
        CHECK(hs != NULL, "LoadLibrary(shdocvw)");
        if (hs) {
            typedef BOOL (WINAPI *dfd_t)(LPCWSTR);
            dfd_t pDFD = (dfd_t)(void *)GetProcAddress(hs, "DoFileDownload");
            CHECK(pDFD != NULL, "DoFileDownload proc");
            if (pDFD) {
                WCHAR url_w[1024];
                swprintf(url_w, 1024, L"file:\\\\%ls", bin_dos);
                SetLastError(0);
                CHECK(!pDFD(url_w) && GetLastError() == ERROR_CANCELLED,
                      "DoFileDownload(file:\\\\ existing) err=%lu", (unsigned long)GetLastError());
                swprintf(url_w, 1024, L"file:///%ls#frag", bin_pipe);
                SetLastError(0);
                CHECK(!pDFD(url_w) && GetLastError() == ERROR_CANCELLED,
                      "DoFileDownload(file:///C|/ existing) err=%lu", (unsigned long)GetLastError());
                SetLastError(0);
                CHECK(!pDFD(L"file:\\\\C:\\no_such_1247_file.bin") && GetLastError() == ERROR_FILE_NOT_FOUND,
                      "DoFileDownload(missing) err=%lu", (unsigned long)GetLastError());
            }
        }
    }

    /* 3. wpcap pcap_parsesrcstr & pcap_open */
    {
        HMODULE hw = LoadLibraryA("wpcap.dll");
        CHECK(hw != NULL, "LoadLibrary(wpcap)");
        if (hw) {
            typedef int (__cdecl *pss_t)(const char *, int *, char *, char *, char *, char *);
            typedef void *(__cdecl *po_t)(const char *, int, int, int, void *, char *);
            typedef void (__cdecl *pc_t)(void *);
            pss_t pParse = (pss_t)(void *)GetProcAddress(hw, "pcap_parsesrcstr");
            po_t pOpen = (po_t)(void *)GetProcAddress(hw, "pcap_open");
            pc_t pClose = (pc_t)(void *)GetProcAddress(hw, "pcap_close");
            CHECK(pParse && pOpen && pClose, "wpcap procs");
            if (pParse && pOpen && pClose) {
                int type = 0;
                char host[256], port[256], name[256], errbuf[256];
                CHECK(pParse("FILE:///C:/dir/a%20b.pcap", &type, host, port, name, errbuf) == 0 &&
                      type == 1 && strcmp(name, "C:\\dir\\a b.pcap") == 0,
                      "pcap_parsesrcstr(FILE:///) type=%d name='%s'", type, name);
                CHECK(pParse("file:\\\\C:\\dir\\a.pcap", &type, host, port, name, errbuf) == 0 &&
                      type == 1 && strcmp(name, "C:\\dir\\a.pcap") == 0,
                      "pcap_parsesrcstr(file:\\\\) type=%d name='%s'", type, name);
                CHECK(pParse("rpcap://10.0.0.1:2002/eth0", &type, host, port, name, errbuf) == 0 &&
                      type == 3 && strcmp(host, "10.0.0.1") == 0 && strcmp(port, "2002") == 0 &&
                      strcmp(name, "eth0") == 0,
                      "pcap_parsesrcstr(rpcap://) type=%d host='%s' port='%s' name='%s'", type, host, port, name);

                WCHAR pcap_w[MAX_PATH], pcap_enc[1024], pcap_url_w[1024];
                char pcap_url_a[1024];
                swprintf(pcap_w, MAX_PATH, L"%ls\\url test\\cap.pcap", tmp_dir);
                CHECK(write_file_w(pcap_w, kPcapHdr, sizeof kPcapHdr), "write cap.pcap");
                encode_path_url_w(pcap_w, pcap_enc, 1024, FALSE);
                swprintf(pcap_url_w, 1024, L"FILE:///%ls", pcap_enc);
                WideCharToMultiByte(CP_UTF8, 0, pcap_url_w, -1, pcap_url_a, sizeof pcap_url_a, NULL, NULL);
                void *ph = pOpen(pcap_url_a, 65535, 0, 100, NULL, errbuf);
                CHECK(ph != NULL, "pcap_open(FILE:///) err='%s'", errbuf);
                if (ph) pClose(ph);
                DeleteFileW(pcap_w);
            }
        }
    }

    /* 4. winsqlite3 sqlite3_open_v2 with SQLITE_OPEN_URI (0x40) */
    {
        HMODULE hsq = LoadLibraryA("winsqlite3.dll");
        if (hsq) {
            typedef int (WINAPI *open2_t)(const char *, void **, int, const char *);
            typedef int (WINAPI *close_t)(void *);
            open2_t pOpen2 = (open2_t)(void *)GetProcAddress(hsq, "sqlite3_open_v2");
            close_t pClose = (close_t)(void *)GetProcAddress(hsq, "sqlite3_close");
            if (pOpen2 && pClose) {
                WCHAR db_w[MAX_PATH], db_enc[1024], db_url_w[1024];
                char db_url_a[1024];
                swprintf(db_w, MAX_PATH, L"%ls\\url test\\w1247.db", tmp_dir);
                encode_path_url_w(db_w, db_enc, 1024, FALSE);
                swprintf(db_url_w, 1024, L"FILE:///%ls?mode=rwc", db_enc);
                WideCharToMultiByte(CP_UTF8, 0, db_url_w, -1, db_url_a, sizeof db_url_a, NULL, NULL);
                void *db = NULL;
                int rc = pOpen2(db_url_a, &db, 0x00000002 | 0x00000004 | 0x00000040, NULL);
                CHECK(rc == 0 && db != NULL, "winsqlite3(FILE:///...?mode=rwc) rc=%d", rc);
                if (db) pClose(db);

                /* Re-open via file:\\... with ?mode=ro */
                swprintf(db_url_w, 1024, L"file:\\\\%ls?mode=ro", db_w);
                WideCharToMultiByte(CP_UTF8, 0, db_url_w, -1, db_url_a, sizeof db_url_a, NULL, NULL);
                db = NULL;
                rc = pOpen2(db_url_a, &db, 0x00000001 | 0x00000040, NULL);
                CHECK(rc == 0 && db != NULL, "winsqlite3(file:\\\\...?mode=ro) rc=%d", rc);
                if (db) pClose(db);

                /* In-memory URI preserved */
                db = NULL;
                rc = pOpen2("file::memory:?cache=shared", &db, 0x00000002 | 0x00000004 | 0x00000040, NULL);
                CHECK(rc == 0 && db != NULL, "winsqlite3(file::memory:) rc=%d", rc);
                if (db) pClose(db);

                DeleteFileW(db_w);
            }
        }
    }
    (void)bin_enc;
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    WCHAR tmp_base[MAX_PATH], tmp_dir[MAX_PATH], sub_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(tmp_dir, MAX_PATH, L"%ls\\w1247_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);
    swprintf(sub_dir, MAX_PATH, L"%ls\\url test", tmp_dir);
    CreateDirectoryW(sub_dir, NULL);

    /* Non-ASCII filename with space in directory + U+00E9 (é) in basename */
    WCHAR bmp_dos[MAX_PATH], bin_dos[MAX_PATH];
    swprintf(bmp_dos, MAX_PATH, L"%ls\\caf\u00e9.bmp", sub_dir);
    swprintf(bin_dos, MAX_PATH, L"%ls\\caf\u00e9.bin", sub_dir);

    static const unsigned char kPayload[] = "WAVE_1247_FILE_URL_PAYLOAD";
    CHECK(write_file_w(bmp_dos, kBmp1x1, sizeof kBmp1x1), "write bmp fixture");
    CHECK(write_file_w(bin_dos, kPayload, (DWORD)(sizeof kPayload - 1)), "write bin fixture");

    WCHAR bmp_enc[1024], bmp_pipe[1024], bin_enc[1024], bin_pipe[1024];
    encode_path_url_w(bmp_dos, bmp_enc, 1024, FALSE);
    encode_path_url_w(bmp_dos, bmp_pipe, 1024, TRUE);
    encode_path_url_w(bin_dos, bin_enc, 1024, FALSE);
    encode_path_url_w(bin_dos, bin_pipe, 1024, TRUE);

    test_oleaut32(bmp_dos, bmp_enc, bmp_pipe);
    test_urlmon();
    test_shlwapi();
    test_cryptnet(bin_dos, bin_enc, bin_pipe, kPayload, (DWORD)(sizeof kPayload - 1));
    test_dshow_mf_wmv(bin_dos, bin_enc, bin_pipe);
    test_inseng_shdocvw_wpcap_sqlite(tmp_dir, bin_dos, bin_enc, bin_pipe, kPayload, (DWORD)(sizeof kPayload - 1));

    DeleteFileW(bmp_dos);
    DeleteFileW(bin_dos);
    RemoveDirectoryW(sub_dir);
    RemoveDirectoryW(tmp_dir);
    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1247 OK\n");
        return 0;
    }
    printf("WAVE_1247 FAILED (%d)\n", g_fails);
    return 1;
}
