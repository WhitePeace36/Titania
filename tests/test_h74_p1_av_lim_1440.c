/*
 * Focused dual-arch regression test for Bug Hunt 74 Domain-2 Part B:
 *   - H74-AV-05: single-pass unbounded tt_peek_guest_{w,a}str / tt_peek_copy / tt_poke_copy
 *     (cursoricon, dnsapi, file_path, mapi32, msdmo, ole32_ext, pdh, propsys, resutils,
 *      rtl_ext, shell32_fs, shlwapi_str, stdctrls, treeview)
 *   - H74-AV-06 / H74-AV-07 / H74-AV-09: guarded STL growth & OOM/rollback safety
 *     (crypt_asn1, crypt_cert, crypt32_ext, cfb, file_path, kernel32_ext, ole32_ext)
 *   - H74-LIM-01: removal of artificial fixed caps (>260/512/1024/4096/32768/65536 chars)
 *     (cursoricon, dnsapi, file_path, mf_ext, imm, avicap32, wintrust_cat, comdlg, winspool,
 *      treeview, crypt_asn1, crypt32_ext, ole32_ext)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

static WCHAR *alloc_long_wstr(size_t n, WCHAR fill)
{
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) p[i] = fill;
    p[n] = 0;
    return p;
}

static char *alloc_long_astr(size_t n, char fill)
{
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memset(p, fill, n);
    p[n] = 0;
    return p;
}

static void test_cursoricon_and_file_path(void)
{
    /* cursoricon: >32768 path must not fail with ERROR_NOACCESS */
    WCHAR *w40k = alloc_long_wstr(40000, L'a');
    CHECK(w40k != NULL, "alloc w40k");
    if (w40k) {
        w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\';
        SetLastError(0);
        HANDLE h = LoadImageW(NULL, w40k, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
        DWORD err = GetLastError();
        CHECK(h == NULL && err == ERROR_FILE_NOT_FOUND, "LoadImageW 40k h=%p err=%lu", h, (unsigned long)err);
        free(w40k);
    }
    SetLastError(0);
    HANDLE hbad = LoadImageW(NULL, (LPCWSTR)g_noaccess_page, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS, "LoadImageW NOACCESS err=%lu", (unsigned long)GetLastError());

    /* file_path: GetFullPathNameA & GetLongPathNameA >32768 chars + NOACCESS */
    char *a40k = alloc_long_astr(40000, 'x');
    CHECK(a40k != NULL, "alloc a40k");
    if (a40k) {
        a40k[0] = 'C'; a40k[1] = ':'; a40k[2] = '\\';
        char out[MAX_PATH];
        SetLastError(0);
        DWORD r1 = GetFullPathNameA(a40k, MAX_PATH, out, NULL);
        DWORD e1 = GetLastError();
        CHECK(r1 == 0 && e1 != ERROR_NOACCESS, "GetFullPathNameA 40k r=%lu err=%lu", (unsigned long)r1, (unsigned long)e1);

        SetLastError(0);
        DWORD r2 = GetLongPathNameA(a40k, out, MAX_PATH);
        DWORD e2 = GetLastError();
        CHECK(r2 == 0 && e2 != ERROR_NOACCESS, "GetLongPathNameA 40k r=%lu err=%lu", (unsigned long)r2, (unsigned long)e2);
        free(a40k);
    }
    char out2[MAX_PATH];
    SetLastError(0);
    CHECK(GetFullPathNameA((LPCSTR)g_noaccess_page, MAX_PATH, out2, NULL) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetFullPathNameA NOACCESS err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetLongPathNameA((LPCSTR)g_noaccess_page, out2, MAX_PATH) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetLongPathNameA NOACCESS err=%lu", (unsigned long)GetLastError());
}

static void test_msdmo_and_mapi32(void)
{
    HMODULE hmo = LoadLibraryA("msdmo.dll");
    if (hmo) {
        typedef HRESULT (WINAPI *pfn_w)(const WCHAR *, GUID *);
        typedef HRESULT (WINAPI *pfn_a)(const char *, GUID *);
        pfn_w fnW = (pfn_w)GetProcAddress(hmo, "DMOStrToGuidW");
        pfn_a fnA = (pfn_a)GetProcAddress(hmo, "DMOStrToGuidA");
        CHECK(fnW && fnA, "msdmo exports");
        if (fnW && fnA) {
            GUID g = {0};
            HRESULT hr = fnW(L"12345678-1234-5678-9abc-def012345678", &g);
            CHECK(hr == S_OK && g.Data1 == 0x12345678u, "DMOStrToGuidW ok hr=0x%lx", (unsigned long)hr);
            hr = fnW(L"{12345678-1234-5678-9abc-def012345678}EXTRA_LONG_TRAILING_CHARS", &g);
            CHECK(hr == E_INVALIDARG, "DMOStrToGuidW long hr=0x%lx", (unsigned long)hr);
            hr = fnW((const WCHAR *)g_noaccess_page, &g);
            CHECK(hr == E_POINTER, "DMOStrToGuidW NOACCESS hr=0x%lx", (unsigned long)hr);
            hr = fnW(L"12345678-1234-5678-9abc-def012345678", (GUID *)g_ro_page);
            CHECK(hr == E_POINTER, "DMOStrToGuidW RO out hr=0x%lx", (unsigned long)hr);

            memset(&g, 0, sizeof(g));
            hr = fnA("87654321-4321-8765-cba9-876543210fed", &g);
            CHECK(hr == S_OK && g.Data1 == 0x87654321u, "DMOStrToGuidA ok hr=0x%lx", (unsigned long)hr);
            hr = fnA("87654321-4321-8765-cba9-876543210fed_TOO_LONG", &g);
            CHECK(hr == E_INVALIDARG, "DMOStrToGuidA long hr=0x%lx", (unsigned long)hr);
            hr = fnA((const char *)g_noaccess_page, &g);
            CHECK(hr == E_POINTER, "DMOStrToGuidA NOACCESS hr=0x%lx", (unsigned long)hr);
            hr = fnA("87654321-4321-8765-cba9-876543210fed", (GUID *)g_ro_page);
            CHECK(hr == E_POINTER, "DMOStrToGuidA RO out hr=0x%lx", (unsigned long)hr);
        }
        FreeLibrary(hmo);
    }

    HMODULE hmapi = LoadLibraryA("mapi32.dll");
    if (hmapi) {
        typedef BOOL (WINAPI *pfn_fdec)(LPSTR, ULONG *, BYTE *);
        pfn_fdec fnDec = (pfn_fdec)GetProcAddress(hmapi, "FDecodeID");
        if (fnDec) {
            ULONG cb = 0;
            BYTE out[16] = {0};
            CHECK(fnDec("SGVsbG8=", &cb, out) == TRUE && cb == 5 && memcmp(out, "Hello", 5) == 0,
                  "FDecodeID ok cb=%lu", (unsigned long)cb);
            CHECK(fnDec((LPSTR)g_noaccess_page, &cb, out) == FALSE, "FDecodeID NOACCESS in");
            CHECK(fnDec("SGVsbG8=", (ULONG *)g_ro_page, out) == FALSE, "FDecodeID RO cb");
            CHECK(fnDec("SGVsbG8=", &cb, g_ro_page) == FALSE, "FDecodeID RO buf");
        }
        FreeLibrary(hmapi);
    }
}

static void test_rtl_pdh_shell_shlwapi(void)
{
    /* rtl_ext: RtlAppendAsciizToString */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } ANSI_STR_T;
    typedef LONG (WINAPI *pfn_append)(ANSI_STR_T *, const char *);
    pfn_append fnAppend = hnt ? (pfn_append)GetProcAddress(hnt, "RtlAppendAsciizToString") : NULL;
    CHECK(fnAppend != NULL, "RtlAppendAsciizToString resolved");
    if (fnAppend) {
        char buf[16];
        memcpy(buf, "ab", 3);
        ANSI_STR_T s = { 2, 10, buf };
        LONG st = fnAppend(&s, "cdef");
        CHECK(st == 0 && s.Length == 6 && memcmp(buf, "abcdef", 6) == 0, "RtlAppendAsciizToString ok st=0x%lx len=%u", (unsigned long)st, s.Length);

        /* overlap: src inside dst->Buffer */
        st = fnAppend(&s, buf);
        CHECK(st == (LONG)0xC0000023L, "RtlAppendAsciizToString too small st=0x%lx", (unsigned long)st);

        s.Length = 2;
        s.MaximumLength = 12;
        buf[2] = 0;
        st = fnAppend(&s, buf); /* append "ab" to "ab" */
        CHECK(st == 0 && s.Length == 4 && memcmp(buf, "abab", 4) == 0, "RtlAppendAsciizToString overlap st=0x%lx", (unsigned long)st);

        st = fnAppend(&s, (const char *)g_noaccess_page);
        CHECK(st == (LONG)0xC0000005L, "RtlAppendAsciizToString NOACCESS src st=0x%lx", (unsigned long)st);

        ANSI_STR_T sro = { 0, 16, (char *)g_ro_page };
        st = fnAppend(&sro, "hi");
        CHECK(st == (LONG)0xC0000005L, "RtlAppendAsciizToString RO dst st=0x%lx", (unsigned long)st);
    }

    /* pdh: PdhiPlaFormatBlanksA / W */
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    if (hpdh) {
        typedef DWORD (WINAPI *pfn_pba)(const char *, char *);
        typedef DWORD (WINAPI *pfn_pbw)(const WCHAR *, WCHAR *);
        pfn_pba fnA = (pfn_pba)GetProcAddress(hpdh, "PdhiPlaFormatBlanksA");
        pfn_pbw fnW = (pfn_pbw)GetProcAddress(hpdh, "PdhiPlaFormatBlanksW");
        if (fnA && fnW) {
            char ba[64] = " \t hello world \t ";
            CHECK(fnA(NULL, ba) == 0 && strcmp(ba, "hello world") == 0, "PdhiPlaFormatBlanksA trim '%s'", ba);
            CHECK(fnA(NULL, (char *)g_ro_page) != 0, "PdhiPlaFormatBlanksA RO");
            CHECK(fnA(NULL, (char *)g_noaccess_page) != 0, "PdhiPlaFormatBlanksA NOACCESS");

            WCHAR bw[64] = L" \t wide trim \t ";
            CHECK(fnW(NULL, bw) == 0 && wcscmp(bw, L"wide trim") == 0, "PdhiPlaFormatBlanksW trim");
            CHECK(fnW(NULL, (WCHAR *)g_ro_page) != 0, "PdhiPlaFormatBlanksW RO");
            CHECK(fnW(NULL, (WCHAR *)g_noaccess_page) != 0, "PdhiPlaFormatBlanksW NOACCESS");
        }
        FreeLibrary(hpdh);
    }

    /* shell32: CheckEscapesW / A */
    HMODULE hsh32 = LoadLibraryA("shell32.dll");
    if (hsh32) {
        typedef DWORD (WINAPI *pfn_cew)(WCHAR *, DWORD);
        typedef DWORD (WINAPI *pfn_cea)(char *, DWORD);
        pfn_cew fnW = (pfn_cew)GetProcAddress(hsh32, "CheckEscapesW");
        pfn_cea fnA = (pfn_cea)GetProcAddress(hsh32, "CheckEscapesA");
        if (fnW && fnA) {
            WCHAR wbuf[32] = L"a b";
            CHECK(fnW(wbuf, 32) == 5 && wcscmp(wbuf, L"\"a b\"") == 0, "CheckEscapesW quote");
            WCHAR wfull[4] = { L'a', L'b', L'c', L'd' }; /* unterminated */
            CHECK(fnW(wfull, 4) == 4, "CheckEscapesW unterminated");
            CHECK(fnW((WCHAR *)g_ro_page, 8) == 0, "CheckEscapesW RO");

            char abuf[32] = "a b";
            CHECK(fnA(abuf, 32) == 5 && strcmp(abuf, "\"a b\"") == 0, "CheckEscapesA quote");
            char afull[4] = { 'a', 'b', 'c', 'd' };
            CHECK(fnA(afull, 4) == 4, "CheckEscapesA unterminated");
            CHECK(fnA((char *)g_ro_page, 8) == 0, "CheckEscapesA RO");
        }
        FreeLibrary(hsh32);
    }

    /* shlwapi_str: StrRetToBufW with STRRET_WSTR (>64K) and NOACCESS */
    HMODULE hshlw = LoadLibraryA("shlwapi.dll");
    if (hshlw) {
        typedef HRESULT (WINAPI *pfn_srtb)(STRRET *, LPCITEMIDLIST, LPWSTR, UINT);
        pfn_srtb fnSrtb = (pfn_srtb)GetProcAddress(hshlw, "StrRetToBufW");
        if (fnSrtb) {
            size_t big = 70000;
            WCHAR *ole = (WCHAR *)CoTaskMemAlloc((big + 1) * sizeof(WCHAR));
            CHECK(ole != NULL, "CoTaskMemAlloc 70k");
            if (ole) {
                for (size_t i = 0; i < big; i++) ole[i] = L'Q';
                ole[big] = 0;
                STRRET sr;
                memset(&sr, 0, sizeof(sr));
                sr.uType = STRRET_WSTR;
                sr.pOleStr = ole;
                WCHAR dst[16] = {0};
                HRESULT hr = fnSrtb(&sr, NULL, dst, 16);
                CHECK(hr == (HRESULT)0x8007007Au && sr.pOleStr == NULL && dst[0] == 0,
                      "StrRetToBufW 70k trunc hr=0x%lx", (unsigned long)hr);
            }
            WCHAR *ole2 = (WCHAR *)CoTaskMemAlloc((big + 1) * sizeof(WCHAR));
            WCHAR *dst_big = (WCHAR *)calloc(big + 2, sizeof(WCHAR));
            if (ole2 && dst_big) {
                for (size_t i = 0; i < big; i++) ole2[i] = L'R';
                ole2[big] = 0;
                STRRET sr2;
                memset(&sr2, 0, sizeof(sr2));
                sr2.uType = STRRET_WSTR;
                sr2.pOleStr = ole2;
                HRESULT hr = fnSrtb(&sr2, NULL, dst_big, (UINT)(big + 1));
                CHECK(hr == S_OK && sr2.pOleStr == NULL && wcslen(dst_big) == big && dst_big[big - 1] == L'R',
                      "StrRetToBufW 70k full hr=0x%lx len=%zu", (unsigned long)hr, wcslen(dst_big));
            }
            free(dst_big);
            STRRET sr_bad;
            memset(&sr_bad, 0, sizeof(sr_bad));
            sr_bad.uType = STRRET_WSTR;
            sr_bad.pOleStr = (LPWSTR)g_noaccess_page;
            WCHAR dst2[16] = {0};
            CHECK(FAILED(fnSrtb(&sr_bad, NULL, dst2, 16)), "StrRetToBufW NOACCESS");
        }
        FreeLibrary(hshlw);
    }
}

static void test_dnsapi_propsys_resutils(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    if (hdns) {
        typedef BYTE *(WINAPI *pfn_wdn)(BYTE *, const BYTE *, const char *, const char *);
        typedef DWORD (WINAPI *pfn_vsa_w)(DWORD, const DWORD *, const WCHAR *);
        typedef DWORD (WINAPI *pfn_vsa_a)(DWORD, const DWORD *, const char *);
        pfn_wdn fnWdn = (pfn_wdn)GetProcAddress(hdns, "Dns_WriteDottedNameToPacket");
        pfn_vsa_w fnVsaW = (pfn_vsa_w)GetProcAddress(hdns, "DnsValidateServerArray_W");
        pfn_vsa_a fnVsaA = (pfn_vsa_a)GetProcAddress(hdns, "DnsValidateServerArray_A");
        if (fnWdn) {
            BYTE pkt[64] = {0};
            BYTE *end = fnWdn(pkt, pkt + sizeof(pkt), "a.example.com", NULL);
            CHECK(end == pkt + 15 && pkt[0] == 1 && pkt[1] == 'a' && pkt[2] == 7 && pkt[14] == 0,
                  "Dns_WriteDottedNameToPacket ok");
            CHECK(fnWdn(g_ro_page, g_ro_page + 64, "a.example.com", NULL) == NULL,
                  "Dns_WriteDottedNameToPacket RO out");
            CHECK(fnWdn(pkt, pkt + sizeof(pkt), (const char *)g_noaccess_page, NULL) == NULL,
                  "Dns_WriteDottedNameToPacket NOACCESS in");
            char *long_dom = alloc_long_astr(600, 'a');
            if (long_dom) {
                CHECK(fnWdn(pkt, pkt + sizeof(pkt), long_dom, NULL) == NULL, "Dns_WriteDottedNameToPacket >255");
                free(long_dom);
            }
        }
        if (fnVsaW && fnVsaA) {
            DWORD ip = 0x0100007Fu; /* 127.0.0.1 */
            WCHAR *w2k = alloc_long_wstr(1500, L'a');
            if (w2k) {
                DWORD st = fnVsaW(1, &ip, w2k);
                /* Wire validation returns DNS_VALSVR_ERROR_INVALID_NAME (2) instead of ERROR_INVALID_PARAMETER (87) from old 1024 cap */
                CHECK(st == 2u, "DnsValidateServerArray_W 1500-char wire validation st=%lu", (unsigned long)st);
                free(w2k);
            }
            char *a2k = alloc_long_astr(1500, 'a');
            if (a2k) {
                DWORD st = fnVsaA(1, &ip, a2k);
                CHECK(st == 2u, "DnsValidateServerArray_A 1500-char wire validation st=%lu", (unsigned long)st);
                free(a2k);
            }
        }
        FreeLibrary(hdns);
    }

    HMODULE hps = LoadLibraryA("propsys.dll");
    if (hps) {
        typedef HRESULT (WINAPI *pfn_ivfsa)(const WCHAR *const *, ULONG, VARIANT *);
        pfn_ivfsa fnIv = (pfn_ivfsa)GetProcAddress(hps, "InitVariantFromStringArray");
        if (fnIv) {
            WCHAR *w40k = alloc_long_wstr(40000, L'Z');
            if (w40k) {
                const WCHAR *arr[2] = { w40k, L"short" };
                VARIANT v;
                VariantInit(&v);
                HRESULT hr = fnIv(arr, 2, &v);
                CHECK(hr == S_OK && v.vt == (VT_ARRAY | VT_BSTR), "InitVariantFromStringArray 40k hr=0x%lx", (unsigned long)hr);
                VariantClear(&v);
                free(w40k);
            }
            const WCHAR *bad_arr[1] = { (const WCHAR *)g_noaccess_page };
            VARIANT v2;
            VariantInit(&v2);
            CHECK(fnIv(bad_arr, 1, &v2) == E_INVALIDARG, "InitVariantFromStringArray NOACCESS elem");
            CHECK(fnIv(bad_arr, 0, (VARIANT *)g_ro_page) == E_POINTER, "InitVariantFromStringArray RO pvar");
        }
        FreeLibrary(hps);
    }

    HMODULE hru = LoadLibraryA("resutils.dll");
    if (hru) {
        typedef struct {
            const WCHAR *Name;
            const WCHAR *KeyName;
            DWORD Format;
            ULONG_PTR Default;
            DWORD Minimum;
            DWORD Maximum;
            DWORD Flags;
            DWORD Offset;
        } RU_ITEM;
        typedef DWORD (WINAPI *pfn_dup)(BYTE *, const BYTE *, const RU_ITEM *);
        typedef void (WINAPI *pfn_free)(BYTE *, const BYTE *, const RU_ITEM *);
        pfn_dup fnDup = (pfn_dup)GetProcAddress(hru, "ResUtilDupParameterBlock");
        pfn_free fnFree = (pfn_free)GetProcAddress(hru, "ResUtilFreeParameterBlock");
        if (fnDup && fnFree) {
            RU_ITEM tbl[2];
            memset(tbl, 0, sizeof(tbl));
            tbl[0].Name = L"S";
            tbl[0].Format = 3; /* CLUSPROP_FORMAT_SZ */
            tbl[0].Offset = 0;
            WCHAR *w40k = alloc_long_wstr(40000, L'M');
            if (w40k) {
                WCHAR *in_blk = w40k;
                WCHAR *out_blk = NULL;
                DWORD rc = fnDup((BYTE *)&out_blk, (const BYTE *)&in_blk, tbl);
                CHECK(rc == ERROR_SUCCESS && out_blk != NULL && wcslen(out_blk) == 40000,
                      "ResUtilDupParameterBlock 40k rc=%lu", (unsigned long)rc);
                if (rc == ERROR_SUCCESS) fnFree((BYTE *)&out_blk, (const BYTE *)&in_blk, tbl);
                free(w40k);
            }
            WCHAR *bad_in = (WCHAR *)g_noaccess_page;
            WCHAR *out_blk2 = NULL;
            CHECK(fnDup((BYTE *)&out_blk2, (const BYTE *)&bad_in, tbl) == ERROR_INVALID_PARAMETER,
                  "ResUtilDupParameterBlock NOACCESS");
            WCHAR *ok_in = (WCHAR *)L"hi";
            CHECK(fnDup(g_ro_page, (const BYTE *)&ok_in, tbl) == ERROR_INVALID_PARAMETER,
                  "ResUtilDupParameterBlock RO out");
        }
        FreeLibrary(hru);
    }
}

static void test_crypt_and_wintrust(void)
{
    /* crypt_asn1: >1024-char OID lookup, >512-char type, >40K unicode name value encode, CertAdd/RemoveEKU */
    char *oid2k = alloc_long_astr(1500, '1');
    if (oid2k) {
        for (size_t i = 1; i < 1499; i += 2) oid2k[i] = '.';
        CHECK(CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, oid2k, 0) == NULL, "CryptFindOIDInfo 1500-char");
        CHECK(CertOIDToAlgId(oid2k) == 0, "CertOIDToAlgId 1500-char");
        DWORD cb = 0;
        CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, oid2k, &cb, 0, NULL, NULL, &cb),
              "CryptEncodeObjectEx 1500-char type");
        CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, oid2k, (const BYTE *)"\x05\x00", 2, 0, NULL, NULL, &cb),
              "CryptDecodeObjectEx 1500-char type");
        free(oid2k);
    }

    WCHAR *w40k = alloc_long_wstr(40000, L'A');
    if (w40k) {
        CERT_NAME_VALUE cnv;
        cnv.dwValueType = CERT_RDN_UTF8_STRING;
        cnv.Value.cbData = (DWORD)(40000 * sizeof(WCHAR));
        cnv.Value.pbData = (BYTE *)w40k;
        BYTE *der = NULL;
        DWORD der_len = 0;
        BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME_VALUE, &cnv,
                                      CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &der_len);
        CHECK(ok && der && der_len > 40000, "CryptEncodeObjectEx 40k UTF8 ok=%d len=%lu", ok, (unsigned long)der_len);
        if (der) LocalFree(der);

        /* I_CryptGetFileVersion >32768-char path */
        HMODULE hcr = LoadLibraryA("crypt32.dll");
        if (hcr) {
            typedef BOOL (WINAPI *pfn_gfv)(const WCHAR *, DWORD *, DWORD *);
            pfn_gfv fnGfv = (pfn_gfv)GetProcAddress(hcr, "I_CryptGetFileVersion");
            if (fnGfv) {
                DWORD hi = 0, lo = 0;
                CHECK(fnGfv(w40k, &hi, &lo) == TRUE && hi != 0, "I_CryptGetFileVersion 40k");
            }
            FreeLibrary(hcr);
        }

        /* wintrust_cat: >32768-char paths */
        HMODULE hwt = LoadLibraryA("wintrust.dll");
        if (hwt) {
            typedef BOOL (WINAPI *pfn_cchd)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
            typedef HRESULT (WINAPI *pfn_sig)(const WCHAR *, HANDLE, DWORD, void *, void **, HANDLE *);
            typedef HRESULT (WINAPI *pfn_scr)(const void *, DWORD, const WCHAR *, DWORD, void *);
            typedef HRESULT (WINAPI *pfn_sgn)(const void *, DWORD, const WCHAR *, DWORD);
            pfn_cchd fnC = (pfn_cchd)GetProcAddress(hwt, "CatalogCompactHashDatabase");
            pfn_sig fnS = (pfn_sig)GetProcAddress(hwt, "WTGetSignatureInfo");
            pfn_scr fnSc = (pfn_scr)GetProcAddress(hwt, "WTLogConfigCiScriptEvent");
            pfn_sgn fnSg = (pfn_sgn)GetProcAddress(hwt, "WTLogConfigCiSignerEvent");
            if (fnC) CHECK(fnC(w40k, w40k, w40k, 0) == TRUE, "CatalogCompactHashDatabase 40k");
            if (fnS) {
                DWORD info[16] = { sizeof(info) };
                HRESULT hr = fnS(w40k, NULL, 0, info, NULL, NULL);
                CHECK(hr == (HRESULT)0x800B0100u, "WTGetSignatureInfo 40k hr=0x%lx", (unsigned long)hr);
            }
            if (fnSc) CHECK(fnSc(NULL, 0, w40k, 0, NULL) == S_OK, "WTLogConfigCiScriptEvent 40k");
            if (fnSg) CHECK(fnSg(NULL, 0, w40k, 0) == S_OK, "WTLogConfigCiSignerEvent 40k");
            FreeLibrary(hwt);
        }
        free(w40k);
    }

    /* CryptUnregisterOIDInfo with NOACCESS & >1024 OID */
    CRYPT_OID_INFO oi;
    memset(&oi, 0, sizeof(oi));
    oi.cbSize = sizeof(oi);
    oi.dwGroupId = 1;
    oi.pszOID = (LPCSTR)g_noaccess_page;
    CHECK(CryptUnregisterOIDInfo(&oi) == FALSE, "CryptUnregisterOIDInfo NOACCESS oid");
    CHECK(CryptUnregisterOIDInfo((const CRYPT_OID_INFO *)g_noaccess_page) == FALSE, "CryptUnregisterOIDInfo NOACCESS struct");
}

static void test_caps_mf_comdlg_winspool_treeview_cfb(void)
{
    /* mf_ext: MFCreateURLFromPath >32767 chars */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pfn_ufp)(const WCHAR *, WCHAR **);
        pfn_ufp fnUfp = (pfn_ufp)GetProcAddress(hmf, "MFCreateURLFromPath");
        if (fnUfp) {
            WCHAR *w35k = alloc_long_wstr(35000, L'a');
            if (w35k) {
                w35k[0] = L'C'; w35k[1] = L':'; w35k[2] = L'\\';
                WCHAR *url = NULL;
                HRESULT hr = fnUfp(w35k, &url);
                CHECK(hr == S_OK && url != NULL && wcslen(url) > 35000,
                      "MFCreateURLFromPath 35k hr=0x%lx", (unsigned long)hr);
                if (url) CoTaskMemFree(url);
                free(w35k);
            }
        }
        FreeLibrary(hmf);
    }

    /* comdlg: GetFileTitleW / A >32768-char directory + short filename */
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    if (hcd) {
        typedef short (WINAPI *pfn_gftw)(LPCWSTR, LPWSTR, WORD);
        typedef short (WINAPI *pfn_gfta)(LPCSTR, LPSTR, WORD);
        pfn_gftw fnW = (pfn_gftw)GetProcAddress(hcd, "GetFileTitleW");
        pfn_gfta fnA = (pfn_gfta)GetProcAddress(hcd, "GetFileTitleA");
        if (fnW && fnA) {
            WCHAR *w35k = alloc_long_wstr(35000, L'd');
            if (w35k) {
                w35k[0] = L'C'; w35k[1] = L':'; w35k[2] = L'\\';
                w35k[34990] = L'\\';
                memcpy(w35k + 34991, L"hello.txt", 10 * sizeof(WCHAR));
                WCHAR title[32] = {0};
                short r = fnW(w35k, title, 32);
                CHECK(r == 0 && (wcscmp(title, L"hello.txt") == 0 || wcscmp(title, L"hello") == 0),
                      "GetFileTitleW 35k r=%d title='%ls'", r, title);
                free(w35k);
            }
            char *a35k = alloc_long_astr(35000, 'd');
            if (a35k) {
                a35k[0] = 'C'; a35k[1] = ':'; a35k[2] = '\\';
                a35k[34990] = '\\';
                memcpy(a35k + 34991, "hello.txt", 10);
                char title[32] = {0};
                short r = fnA(a35k, title, 32);
                CHECK(r == 0 && (strcmp(title, "hello.txt") == 0 || strcmp(title, "hello") == 0),
                      "GetFileTitleA 35k r=%d title='%s'", r, title);
                CHECK(fnA(a35k, (LPSTR)g_ro_page, 32) == -10, "GetFileTitleA RO buf");
                free(a35k);
            }
        }
        FreeLibrary(hcd);
    }

    /* winspool: SetDefaultPrinterA >32768 chars */
    HMODULE hws = LoadLibraryA("winspool.drv");
    if (hws) {
        typedef BOOL (WINAPI *pfn_sdp)(LPCSTR);
        pfn_sdp fnSdp = (pfn_sdp)GetProcAddress(hws, "SetDefaultPrinterA");
        if (fnSdp) {
            char *a35k = alloc_long_astr(35000, 'p');
            if (a35k) {
                SetLastError(0);
                BOOL ok = fnSdp(a35k);
                DWORD err = GetLastError();
                CHECK(!ok && err != ERROR_INVALID_PARAMETER, "SetDefaultPrinterA 35k err=%lu", (unsigned long)err);
                free(a35k);
            }
        }
        FreeLibrary(hws);
    }

    /* imm32: ImmGetImeInfoEx >260 chars */
    HMODULE himm = LoadLibraryA("imm32.dll");
    if (himm) {
        typedef BOOL (WINAPI *pfn_igie)(void *, DWORD, void *);
        pfn_igie fnIg = (pfn_igie)GetProcAddress(himm, "ImmGetImeInfoEx");
        if (fnIg) {
            BYTE info[512] = {0};
            WCHAR *w400 = alloc_long_wstr(400, L'K');
            if (w400) {
                SetLastError(0);
                BOOL ok = fnIg(info, 2, w400);
                CHECK(!ok && GetLastError() != ERROR_INVALID_PARAMETER,
                      "ImmGetImeInfoEx 400-char err=%lu", (unsigned long)GetLastError());
                free(w400);
            }
        }
        FreeLibrary(himm);
    }

    /* treeview: >65536-char item text */
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (hcc) {
        HWND tv = CreateWindowExW(0, L"SysTreeView32", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        if (tv) {
            size_t big = 70000;
            WCHAR *w70k = alloc_long_wstr(big, L'T');
            if (w70k) {
                TVINSERTSTRUCTW tvi;
                memset(&tvi, 0, sizeof(tvi));
                tvi.hParent = TVI_ROOT;
                tvi.hInsertAfter = TVI_LAST;
                tvi.item.mask = TVIF_TEXT;
                tvi.item.pszText = w70k;
                HTREEITEM hItem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
                CHECK(hItem != NULL, "TVM_INSERTITEMW 70k");
                if (hItem) {
                    WCHAR *got = (WCHAR *)calloc(big + 2, sizeof(WCHAR));
                    if (got) {
                        TVITEMW gi;
                        memset(&gi, 0, sizeof(gi));
                        gi.mask = TVIF_TEXT;
                        gi.hItem = hItem;
                        gi.pszText = got;
                        gi.cchTextMax = (int)(big + 1);
                        BOOL ok = (BOOL)SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&gi);
                        CHECK(ok && wcslen(got) == big, "TVM_GETITEMW 70k ok=%d len=%zu", ok, wcslen(got));
                        free(got);
                    }
                }
                /* NOACCESS pszText must not crash */
                tvi.item.pszText = (LPWSTR)g_noaccess_page;
                (void)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
                free(w70k);
            }
            DestroyWindow(tv);
        }
        FreeLibrary(hcc);
    }

    /* ole32_ext: CoGetInstanceFromFile >32768-char name + RO results */
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(co_hr)) {
        WCHAR *w35k = alloc_long_wstr(35000, L'f');
        if (w35k) {
            GUID fake_clsid = { 0x11223344u, 0x5566u, 0x7788u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            MULTI_QI mqi = { &IID_IUnknown, NULL, S_OK };
            HRESULT hr = CoGetInstanceFromFile(NULL, &fake_clsid, NULL, CLSCTX_INPROC_SERVER, 0, w35k, 1, &mqi);
            CHECK(hr == REGDB_E_CLASSNOTREG && mqi.hr == REGDB_E_CLASSNOTREG,
                  "CoGetInstanceFromFile 35k hr=0x%lx mqi.hr=0x%lx", (unsigned long)hr, (unsigned long)mqi.hr);
            hr = CoGetInstanceFromFile(NULL, &fake_clsid, NULL, CLSCTX_INPROC_SERVER, 0, L"nonexistent.xyz", 1, (MULTI_QI *)g_ro_page);
            CHECK(hr == E_INVALIDARG, "CoGetInstanceFromFile RO results hr=0x%lx", (unsigned long)hr);
            MULTI_QI mqi_nonnull = { &IID_IUnknown, (IUnknown *)(uintptr_t)0xdeadbeefu, S_OK };
            hr = CoGetInstanceFromFile(NULL, &fake_clsid, NULL, CLSCTX_INPROC_SERVER, 0, L"nonexistent.xyz", 1, &mqi_nonnull);
            CHECK(hr == E_INVALIDARG, "CoGetInstanceFromFile non-NULL pItf hr=0x%lx", (unsigned long)hr);
            free(w35k);
        }

        /* cfb: compound file FAT/miniFAT/dir growth + flush + reopen */
        WCHAR tmpdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
        if (GetTempPathW(MAX_PATH, tmpdir) && GetTempFileNameW(tmpdir, L"h74", 0, path)) {
            IStorage *stg = NULL;
            HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
            if (stg) {
                /* Create enough streams to grow directory sectors & FAT/miniFAT */
                BYTE *bigbuf = (BYTE *)malloc(160 * 1024);
                if (bigbuf) {
                    for (size_t i = 0; i < 160 * 1024; i++) bigbuf[i] = (BYTE)(i * 31u + 7u);
                    IStream *stm = NULL;
                    hr = stg->lpVtbl->CreateStream(stg, L"BigStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
                    CHECK(hr == S_OK && stm != NULL, "CreateStream BigStream hr=0x%lx", (unsigned long)hr);
                    if (stm) {
                        ULONG wr = 0;
                        hr = stm->lpVtbl->Write(stm, bigbuf, 160 * 1024, &wr);
                        CHECK(hr == S_OK && wr == 160 * 1024, "BigStream Write hr=0x%lx wr=%lu", (unsigned long)hr, (unsigned long)wr);
                        stm->lpVtbl->Release(stm);
                    }
                    for (int i = 0; i < 20; i++) {
                        WCHAR nm[32];
                        wsprintfW(nm, L"Mini%d", i);
                        IStream *ms = NULL;
                        if (SUCCEEDED(stg->lpVtbl->CreateStream(stg, nm, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &ms)) && ms) {
                            ULONG wr = 0;
                            ms->lpVtbl->Write(ms, "mini-payload-data", 17, &wr);
                            ms->lpVtbl->Release(ms);
                        }
                    }
                    hr = stg->lpVtbl->Commit(stg, STGC_DEFAULT);
                    CHECK(hr == S_OK, "IStorage Commit hr=0x%lx", (unsigned long)hr);
                    stg->lpVtbl->Release(stg);

                    /* Reopen and verify */
                    IStorage *stg2 = NULL;
                    hr = StgOpenStorage(path, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg2);
                    CHECK(hr == S_OK && stg2 != NULL, "StgOpenStorage hr=0x%lx", (unsigned long)hr);
                    if (stg2) {
                        IStream *stm2 = NULL;
                        hr = stg2->lpVtbl->OpenStream(stg2, L"BigStream", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm2);
                        CHECK(hr == S_OK && stm2 != NULL, "OpenStream BigStream hr=0x%lx", (unsigned long)hr);
                        if (stm2) {
                            BYTE *rd = (BYTE *)calloc(160 * 1024, 1);
                            ULONG got = 0;
                            if (rd) {
                                hr = stm2->lpVtbl->Read(stm2, rd, 160 * 1024, &got);
                                CHECK(hr == S_OK && got == 160 * 1024 && memcmp(rd, bigbuf, 160 * 1024) == 0,
                                      "BigStream Read match hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                                free(rd);
                            }
                            stm2->lpVtbl->Release(stm2);
                        }
                        stg2->lpVtbl->Release(stg2);
                    }
                    free(bigbuf);
                } else {
                    stg->lpVtbl->Release(stg);
                }
            }
            DeleteFileW(path);
        }
        CoUninitialize();
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc probe pages");
    if (!g_ro_page || !g_noaccess_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_cursoricon_and_file_path();
    test_msdmo_and_mapi32();
    test_rtl_pdh_shell_shlwapi();
    test_dnsapi_propsys_resutils();
    test_crypt_and_wintrust();
    test_caps_mf_comdlg_winspool_treeview_cfb();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H74_P1_AV_LIM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H74_P1_AV_LIM_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
