/* Regression test for Hunt 51 P1s: H51-UNI-03/04/05, H51-AV-08, H51-ABI-03. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- 1. shlwapi MemStream::CopyTo partial-write guest IStream ---- */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE *buf;
    size_t cap;
    size_t len;
    int write_calls;
    int saw_high_ptr;
} PartialWriteStream;

static HRESULT WINAPI pws_QueryInterface(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = iface;
        IStream_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pws_AddRef(IStream *iface)
{
    PartialWriteStream *s = (PartialWriteStream *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI pws_Release(IStream *iface)
{
    PartialWriteStream *s = (PartialWriteStream *)iface;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI pws_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)iface; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI pws_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    PartialWriteStream *s = (PartialWriteStream *)iface;
    s->write_calls++;
#ifndef _WIN64
    if ((uintptr_t)pv >= 0x80000000u || (pcbWritten && (uintptr_t)pcbWritten >= 0x80000000u))
        s->saw_high_ptr = 1;
#endif
    ULONG take = cb > 7 ? 7 : cb;
    if (s->len + take > s->cap) return STG_E_MEDIUMFULL;
    memcpy(s->buf + s->len, pv, take);
    s->len += take;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT WINAPI pws_Seek(IStream *iface, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    (void)iface; (void)dlibMove; (void)dwOrigin; (void)plibNewPosition;
    return E_NOTIMPL;
}
static HRESULT WINAPI pws_SetSize(IStream *iface, ULARGE_INTEGER libNewSize) { (void)iface; (void)libNewSize; return E_NOTIMPL; }
static HRESULT WINAPI pws_CopyTo(IStream *iface, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{ (void)iface; (void)pstm; (void)cb; (void)pcbRead; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI pws_Commit(IStream *iface, DWORD grfCommitFlags) { (void)iface; (void)grfCommitFlags; return S_OK; }
static HRESULT WINAPI pws_Revert(IStream *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI pws_LockRegion(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)iface; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI pws_UnlockRegion(IStream *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)iface; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI pws_Stat(IStream *iface, STATSTG *pstatstg, DWORD grfStatFlag) { (void)iface; (void)pstatstg; (void)grfStatFlag; return E_NOTIMPL; }
static HRESULT WINAPI pws_Clone(IStream *iface, IStream **ppstm) { (void)iface; (void)ppstm; return E_NOTIMPL; }

static IStreamVtbl g_pws_vtbl = {
    pws_QueryInterface, pws_AddRef, pws_Release, pws_Read, pws_Write,
    pws_Seek, pws_SetSize, pws_CopyTo, pws_Commit, pws_Revert,
    pws_LockRegion, pws_UnlockRegion, pws_Stat, pws_Clone
};

static void test_shlwapi_partial_copyto(void)
{
    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    CHECK(hsh != NULL, "LoadLibrary shlwapi");
    if (!hsh) return;
    typedef IStream *(WINAPI *shcms_t)(const BYTE *, UINT);
    shcms_t pSHCreateMemStream = (shcms_t)GetProcAddress(hsh, "SHCreateMemStream");
    CHECK(pSHCreateMemStream != NULL, "GetProcAddress SHCreateMemStream");
    if (!pSHCreateMemStream) return;

    BYTE src[100];
    for (int i = 0; i < 100; i++) src[i] = (BYTE)(i * 3 + 17);
    IStream *stm = pSHCreateMemStream(src, sizeof(src));
    CHECK(stm != NULL, "SHCreateMemStream returned NULL");
    if (!stm) return;

    BYTE out[128];
    memset(out, 0, sizeof(out));
    PartialWriteStream dst = { &g_pws_vtbl, 1, out, sizeof(out), 0, 0, 0 };
    ULARGE_INTEGER cb, rd, wr;
    cb.QuadPart = sizeof(src);
    rd.QuadPart = 0;
    wr.QuadPart = 0;
    HRESULT hr = IStream_CopyTo(stm, (IStream *)&dst, cb, &rd, &wr);
    CHECK(hr == S_OK, "CopyTo hr=0x%08lx", (unsigned long)hr);
    CHECK(rd.QuadPart == sizeof(src), "CopyTo rd=%llu", (unsigned long long)rd.QuadPart);
    CHECK(wr.QuadPart == sizeof(src), "CopyTo wr=%llu", (unsigned long long)wr.QuadPart);
    CHECK(dst.len == sizeof(src), "CopyTo dst.len=%zu", dst.len);
    CHECK(dst.write_calls >= 15, "CopyTo write_calls=%d", dst.write_calls);
    CHECK(dst.saw_high_ptr == 0, "CopyTo passed >=2GiB ptr to guest Write on i386");
    CHECK(memcmp(src, out, sizeof(src)) == 0, "CopyTo payload mismatch");
    IStream_Release(stm);
}

/* ---- 2. msasn1 >128B decimal REAL ---- */
static void test_msasn1_long_real(void)
{
    HMODULE hm = LoadLibraryA("msasn1.dll");
    CHECK(hm != NULL, "LoadLibrary msasn1");
    if (!hm) return;
    typedef void *(WINAPI *cmod_t)(DWORD, DWORD, DWORD, DWORD, const void *, const void *, const void *, const DWORD *, DWORD);
    typedef int (WINAPI *cdec_t)(void *, void **, void *, DWORD, void *);
    typedef int (WINAPI *dec_dbl_t)(void *, DWORD, double *);
    typedef void (WINAPI *cl_dec_t)(void *);
    typedef void (WINAPI *cl_mod_t)(void *);
    cmod_t pCreateMod = (cmod_t)GetProcAddress(hm, "ASN1_CreateModule");
    cdec_t pCreateDec = (cdec_t)GetProcAddress(hm, "ASN1_CreateDecoder");
    dec_dbl_t pDecDouble = (dec_dbl_t)GetProcAddress(hm, "ASN1BERDecDouble");
    cl_dec_t pCloseDec = (cl_dec_t)GetProcAddress(hm, "ASN1_CloseDecoder");
    cl_mod_t pCloseMod = (cl_mod_t)GetProcAddress(hm, "ASN1_CloseModule");
    CHECK(pCreateMod && pCreateDec && pDecDouble && pCloseDec && pCloseMod, "msasn1 exports missing");
    if (!pCreateMod || !pCreateDec || !pDecDouble || !pCloseDec || !pCloseMod) return;

    void *dummy_fn[1] = { NULL };
    DWORD dummy_sz[1] = { 0 };
    void *mod = pCreateMod(0x00010000u, 0 /* BER */, 0, 0, dummy_fn, dummy_fn, dummy_fn, dummy_sz, 0x54455354u);
    CHECK(mod != NULL, "ASN1_CreateModule failed");
    if (!mod) return;

    /* Encode decimal REAL: "0." + 140 '0's + "125e+141" -> 1.25 (content len = 1 + 150 = 151 > 128) */
    BYTE ber[200];
    size_t pos = 0;
    ber[pos++] = 0x09; /* UNIVERSAL REAL */
    ber[pos++] = 0x81; /* 1-byte long length */
    ber[pos++] = 151;  /* 1 (hdr) + 150 (ascii) */
    ber[pos++] = 0x03; /* ISO 6093 NR3 */
    ber[pos++] = '0';
    ber[pos++] = '.';
    for (int i = 0; i < 140; i++) ber[pos++] = '0';
    memcpy(ber + pos, "125e+141", 8);
    pos += 8;

    void *dec = NULL;
    int e = pCreateDec(mod, &dec, ber, (DWORD)pos, NULL);
    CHECK(e == 0 && dec != NULL, "ASN1_CreateDecoder e=%d", e);
    if (dec) {
        double val = 0.0;
        int ok = pDecDouble(dec, 0, &val);
        CHECK(ok == 1, "ASN1BERDecDouble >128B decimal REAL failed");
        CHECK(fabs(val - 1.25) < 1e-9, "ASN1BERDecDouble got %f expected 1.25", val);
        pCloseDec(dec);
    }
    pCloseMod(mod);
}

/* ---- 3. mapi32 GetTnefStreamCodepage >128 attributes ---- */
static void test_mapi32_tnef_many_attrs(void)
{
    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    HMODULE hmapi = LoadLibraryA("mapi32.dll");
    CHECK(hsh && hmapi, "LoadLibrary shlwapi/mapi32");
    if (!hsh || !hmapi) return;
    typedef IStream *(WINAPI *shcms_t)(const BYTE *, UINT);
    typedef HRESULT (WINAPI *gtsc_t)(void *, ULONG *, ULONG *);
    shcms_t pSHCreateMemStream = (shcms_t)GetProcAddress(hsh, "SHCreateMemStream");
    gtsc_t pGetTnefCp = (gtsc_t)GetProcAddress(hmapi, "GetTnefStreamCodepage");
    CHECK(pSHCreateMemStream && pGetTnefCp, "GetTnefStreamCodepage export missing");
    if (!pSHCreateMemStream || !pGetTnefCp) return;

    /* 6B TNEF header + 140 dummy 15B attrs + 19B attOemCodepage (cp=65001, sub=42) */
    BYTE buf[6 + 140 * 15 + 19];
    size_t p = 0;
    DWORD sig = 0x223E9F78u;
    WORD key = 1;
    memcpy(buf + p, &sig, 4); p += 4;
    memcpy(buf + p, &key, 2); p += 2;
    for (int i = 0; i < 140; i++) {
        buf[p++] = 1; /* LVL_MESSAGE */
        DWORD id = 0x00010001u, len = 4, val = (DWORD)i;
        WORD csum = 0;
        memcpy(buf + p, &id, 4); p += 4;
        memcpy(buf + p, &len, 4); p += 4;
        memcpy(buf + p, &val, 4); p += 4;
        memcpy(buf + p, &csum, 2); p += 2;
    }
    buf[p++] = 1;
    DWORD att_id = 0x00069007u, att_len = 8, cp1 = 65001, cp2 = 42;
    WORD csum = 0;
    memcpy(buf + p, &att_id, 4); p += 4;
    memcpy(buf + p, &att_len, 4); p += 4;
    memcpy(buf + p, &cp1, 4); p += 4;
    memcpy(buf + p, &cp2, 4); p += 4;
    memcpy(buf + p, &csum, 2); p += 2;

    IStream *stm = pSHCreateMemStream(buf, (UINT)p);
    CHECK(stm != NULL, "SHCreateMemStream for TNEF");
    if (!stm) return;
    ULONG cp = 0, sub = 0;
    HRESULT hr = pGetTnefCp(stm, &cp, &sub);
    CHECK(hr == S_OK && cp == 65001 && sub == 42, "GetTnefStreamCodepage hr=0x%08lx cp=%lu sub=%lu", (unsigned long)hr, (unsigned long)cp, (unsigned long)sub);
    IStream_Release(stm);
}

/* ---- 4. p3_nobuiltin_a: >4096 DRM licenses & EDP grants + >1 MiB blobs ---- */
static void test_p3_nobuiltin_caps(void)
{
    HMODULE hdrm = LoadLibraryA("drmclien.dll");
    CHECK(hdrm != NULL, "LoadLibrary drmclien");
    if (hdrm) {
        typedef HRESULT (WINAPI *cpl_t)(const char *, const BYTE *, DWORD);
        typedef HRESULT (WINAPI *gpls_t)(const char *, DWORD *);
        typedef HRESULT (WINAPI *cd_t)(const char *, BOOL *);
        cpl_t pCreate = (cpl_t)GetProcAddress(hdrm, "CreatePMLicense");
        gpls_t pSize = (gpls_t)GetProcAddress(hdrm, "GetPMLicenseSize");
        cd_t pCanDec = (cd_t)GetProcAddress(hdrm, "CanDecrypt");
        CHECK(pCreate && pSize && pCanDec, "drmclien exports missing");
        if (pCreate && pSize && pCanDec) {
            BYTE lic[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            char kid[32];
            int ok_cnt = 0;
            for (int i = 0; i < 4105; i++) {
                snprintf(kid, sizeof(kid), "kid_%05d", i);
                if (pCreate(kid, lic, sizeof(lic)) == S_OK) ok_cnt++;
            }
            CHECK(ok_cnt == 4105, "CreatePMLicense 4105 count=%d", ok_cnt);
            DWORD sz = 0;
            BOOL can = FALSE;
            HRESULT hr0 = pSize("kid_00000", &sz);
            HRESULT hr1 = pCanDec("kid_00000", &can);
            CHECK(hr0 == S_OK && sz == 8, "DRM license #0 evicted! hr=0x%08lx sz=%lu", (unsigned long)hr0, (unsigned long)sz);
            CHECK(hr1 == S_OK && can == TRUE, "DRM CanDecrypt #0 hr=0x%08lx can=%d", (unsigned long)hr1, (int)can);

            /* >1 MiB license blob */
            DWORD big_sz = (1u << 20) + 64u;
            BYTE *big = (BYTE *)malloc(big_sz);
            if (big) {
                memset(big, 0x5A, big_sz);
                HRESULT hrb = pCreate("kid_big_1m", big, big_sz);
                DWORD got_sz = 0;
                HRESULT hrs = pSize("kid_big_1m", &got_sz);
                CHECK(hrb == S_OK && hrs == S_OK && got_sz == big_sz,
                      "DRM >1MiB hr=0x%08lx sz_hr=0x%08lx got=%lu", (unsigned long)hrb, (unsigned long)hrs, (unsigned long)got_sz);
                free(big);
            }
        }
    }

    HMODULE hfe = LoadLibraryA("feclient.dll");
    CHECK(hfe != NULL, "LoadLibrary feclient");
    if (hfe) {
        typedef HRESULT (WINAPI *edp_t)(const WCHAR *, DWORD, const WCHAR *);
        edp_t pAllow = (edp_t)GetProcAddress(hfe, "EdpAllowFileAccessForProcess");
        CHECK(pAllow != NULL, "EdpAllowFileAccessForProcess missing");
        if (pAllow) {
            WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            GetTempFileNameW(tmpdir, L"edp", 0, tmpfile);
            int ok_cnt = 0;
            for (DWORD pid = 1; pid <= 4105; pid++) {
                if (pAllow(tmpfile, pid, L"corp.example") == S_OK) ok_cnt++;
            }
            CHECK(ok_cnt == 4105, "EdpAllowFileAccessForProcess 4105 count=%d", ok_cnt);
            DeleteFileW(tmpfile);
        }
    }

    HMODULE hreg = LoadLibraryA("regapi.dll");
    CHECK(hreg != NULL, "LoadLibrary regapi");
    if (hreg) {
        typedef DWORD (WINAPI *set_t)(const WCHAR *, const WCHAR *, const void *, DWORD);
        typedef DWORD (WINAPI *qry_t)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *);
        set_t pSet = (set_t)GetProcAddress(hreg, "RegUserConfigSet");
        qry_t pQry = (qry_t)GetProcAddress(hreg, "RegUserConfigQuery");
        CHECK(pSet && pQry, "regapi exports missing");
        if (pSet && pQry) {
            DWORD big_sz = (1u << 20) + 128u;
            BYTE *big = (BYTE *)malloc(big_sz);
            if (big) {
                memset(big, 0x33, big_sz);
                DWORD rc = pSet(NULL, L"h51user", big, big_sz);
                DWORD ret_sz = 0;
                DWORD qr = pQry(NULL, L"h51user", NULL, 0, &ret_sz);
                CHECK(rc == 0 && qr == 122 && ret_sz == big_sz,
                      "RegUserConfig >1MiB rc=%lu qr=%lu ret=%lu", (unsigned long)rc, (unsigned long)qr, (unsigned long)ret_sz);
                free(big);
            }
        }
    }
}

/* ---- 5. mmdevapi / shreg / pdh / ole32_moniker / ieframe_webbrowser / dshow smoke ---- */
static void test_subsystem_smoke(void)
{
    /* shreg */
    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    if (hsh) {
        typedef LSTATUS (WINAPI *open_t)(LPCWSTR, REGSAM, HANDLE, HANDLE *, BOOL);
        typedef LSTATUS (WINAPI *close_t)(HANDLE);
        open_t pOpen = (open_t)GetProcAddress(hsh, "SHRegOpenUSKeyW");
        close_t pClose = (close_t)GetProcAddress(hsh, "SHRegCloseUSKey");
        CHECK(pOpen && pClose, "shreg exports missing");
        if (pOpen && pClose) {
            HANDLE hk = NULL;
            LSTATUS st = pOpen(L"Software", KEY_READ, NULL, &hk, FALSE);
            CHECK(st == ERROR_SUCCESS && hk != NULL, "SHRegOpenUSKeyW st=%ld", (long)st);
            if (hk) CHECK(pClose(hk) == ERROR_SUCCESS, "SHRegCloseUSKey failed");
        }
    }

    /* pdh */
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    CHECK(hpdh != NULL, "LoadLibrary pdh");
    if (hpdh) {
        typedef LONG (WINAPI *openq_t)(LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *addc_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *col_t)(HANDLE);
        typedef LONG (WINAPI *clq_t)(HANDLE);
        openq_t pOpenQ = (openq_t)GetProcAddress(hpdh, "PdhOpenQueryW");
        addc_t pAddC = (addc_t)GetProcAddress(hpdh, "PdhAddEnglishCounterW");
        col_t pCol = (col_t)GetProcAddress(hpdh, "PdhCollectQueryData");
        clq_t pCloseQ = (clq_t)GetProcAddress(hpdh, "PdhCloseQuery");
        CHECK(pOpenQ && pAddC && pCol && pCloseQ, "pdh exports missing");
        if (pOpenQ && pAddC && pCol && pCloseQ) {
            HANDLE q = NULL, c = NULL;
            CHECK(pOpenQ(NULL, 0, &q) == 0 && q != NULL, "PdhOpenQueryW failed");
            if (q) {
                CHECK(pAddC(q, L"\\Processor(*)\\% Processor Time", 0, &c) == 0 && c != NULL, "PdhAddEnglishCounterW wildcard failed");
                CHECK(pCol(q) == 0, "PdhCollectQueryData #1 failed");
                CHECK(pCol(q) == 0, "PdhCollectQueryData #2 failed");
                CHECK(pCloseQ(q) == 0, "PdhCloseQuery failed");
            }
        }
    }

    /* ole32_moniker */
    IMoniker *fm = NULL, *im = NULL, *pm = NULL;
    CHECK(CreateFileMoniker(L"C:\\test\\a.txt", &fm) == S_OK && fm != NULL, "CreateFileMoniker");
    CHECK(CreateItemMoniker(L"!", L"item1", &im) == S_OK && im != NULL, "CreateItemMoniker");
    CHECK(CreatePointerMoniker((IUnknown *)fm, &pm) == S_OK && pm != NULL, "CreatePointerMoniker");
    if (pm) IMoniker_Release(pm);
    if (im) IMoniker_Release(im);
    if (fm) IMoniker_Release(fm);

    /* mmdevapi >4096-char device path smoke (should NOT reject with E_INVALIDARG due to 4096 cap) */
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    CHECK(hmm != NULL, "LoadLibrary mmdevapi");
    if (hmm) {
        typedef HRESULT (WINAPI *aaia_t)(LPCWSTR, REFIID, void *, void *, void **);
        aaia_t pAct = (aaia_t)GetProcAddress(hmm, "ActivateAudioInterfaceAsync");
        CHECK(pAct != NULL, "ActivateAudioInterfaceAsync missing");
        if (pAct) {
            WCHAR *longpath = (WCHAR *)malloc(5000 * sizeof(WCHAR));
            if (longpath) {
                for (int i = 0; i < 4500; i++) longpath[i] = L'a';
                longpath[4500] = 0;
                /* NULL op_out -> E_POINTER; invalid handler vtable -> E_POINTER (not E_INVALIDARG from 4096 cap) */
                void *op = NULL;
                int dummy_handler = 0;
                HRESULT hr = pAct(longpath, &IID_IUnknown, NULL, &dummy_handler, &op);
                CHECK(hr == E_POINTER, "ActivateAudioInterfaceAsync >4096 path returned 0x%08lx expected E_POINTER", (unsigned long)hr);
                free(longpath);
            }
        }
    }

    /* ieframe_webbrowser CLSID_WebBrowser smoke */
    static const GUID CLSID_WebBrowser_ = { 0x8856F961, 0x340A, 0x11D0, { 0xA9, 0x6B, 0x00, 0xC0, 0x4F, 0xD7, 0x05, 0xA2 } };
    IDispatch *wb = NULL;
    HRESULT hr_wb = CoCreateInstance(&CLSID_WebBrowser_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&wb);
    CHECK(SUCCEEDED(hr_wb) && wb != NULL, "CoCreateInstance CLSID_WebBrowser hr=0x%08lx", (unsigned long)hr_wb);
    if (wb) {
        IDispatch_Release(wb);
    }

    /* dshow CLSID_DMOWrapperFilter smoke */
    static const GUID CLSID_DMOWrapperFilter_ = { 0x94297043, 0xBD82, 0x4DFD, { 0xB0, 0xDE, 0x81, 0x77, 0x73, 0x9C, 0x6D, 0x20 } };
    IUnknown *dmo = NULL;
    HRESULT hr_dmo = CoCreateInstance(&CLSID_DMOWrapperFilter_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dmo);
    CHECK(SUCCEEDED(hr_dmo) && dmo != NULL, "CoCreateInstance CLSID_DMOWrapperFilter hr=0x%08lx", (unsigned long)hr_dmo);
    if (dmo) IUnknown_Release(dmo);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_shlwapi_partial_copyto();
    test_msasn1_long_real();
    test_mapi32_tnef_many_attrs();
    test_p3_nobuiltin_caps();
    test_subsystem_smoke();

    CoUninitialize();
    if (failures) {
        fprintf(stderr, "TEST_H51_P1_UNI4_CAPS_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H51_P1_UNI4_CAPS_1440 OK\n");
    return 0;
}
