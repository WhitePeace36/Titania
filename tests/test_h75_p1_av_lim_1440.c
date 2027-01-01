/*
 * Focused dual-arch regression test for Bug Hunt 75 Domain-2 Part B:
 *   - H75-PRF-01 + H75-AV-07/LIM-01/AV-08 (dirwatch): ReadDirectoryChangesW OVERLAPPED wake,
 *     FindFirstChangeNotificationW/A >32768-char paths & NOACCESS
 *   - H75-AV-05: single-pass unbounded peeks, tt_poke_copy, no progid[256] cap
 *     (ole32_moniker GetClassFile, oleaut32_ext VarTokenizeFormatString,
 *      mf_video_classes SchemeHandler/MFCreateByteCacheFile/ASF*File,
 *      shlwapi_stream SHCreateStreamOnFileA, spawn CreateProcessA STARTUPINFOA)
 *   - H75-AV-07: crypt_asn1 oid_decode / der_uint_be / value_text large inputs
 *   - H75-LIM-01: removal of artificial fixed caps across mscoree, dnsapi, formatmsg,
 *     shdocvw, shlwapi_ext, shell_ext, shell32_fs, shcore_ext, uxtheme_ext,
 *     user32_ui_ext, user32_more, security_access, p2_launcher_ui_classes, unixlib, nls
 *   - H75-AV-08 / H75-AV-09: null-checked U8/U16/A16/AU and tt_win_to_unix_ex paths
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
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

static void test_dirwatch(void)
{
    WCHAR *w40k = alloc_long_wstr(40000, L'd');
    char *a40k = alloc_long_astr(40000, 'd');
    CHECK(w40k && a40k, "alloc dirwatch 40k");
    if (w40k && a40k) {
        w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\';
        a40k[0] = 'C'; a40k[1] = ':'; a40k[2] = '\\';
        SetLastError(0);
        HANDLE hw = FindFirstChangeNotificationW(w40k, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
        DWORD ew = GetLastError();
        CHECK(hw == INVALID_HANDLE_VALUE && ew != ERROR_INVALID_PARAMETER,
              "FindFirstChangeNotificationW 40k err=%lu", (unsigned long)ew);

        SetLastError(0);
        HANDLE ha = FindFirstChangeNotificationA(a40k, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
        DWORD ea = GetLastError();
        CHECK(ha == INVALID_HANDLE_VALUE && ea != ERROR_INVALID_PARAMETER,
              "FindFirstChangeNotificationA 40k err=%lu", (unsigned long)ea);
    }
    free(w40k);
    free(a40k);

    SetLastError(0);
    HANDLE hbadw = FindFirstChangeNotificationW((LPCWSTR)g_noaccess_page, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(hbadw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "FindFirstChangeNotificationW NOACCESS err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    HANDLE hbada = FindFirstChangeNotificationA((LPCSTR)g_noaccess_page, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(hbada == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "FindFirstChangeNotificationA NOACCESS err=%lu", (unsigned long)GetLastError());

    /* Smoke-test ReadDirectoryChangesW + CancelIo + GetOverlappedResult wake */
    WCHAR tmpdir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    if (tlen > 0) {
        HANDLE hdir = CreateFileW(tmpdir, FILE_LIST_DIRECTORY,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING,
                                  FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hdir != INVALID_HANDLE_VALUE, "open tmpdir for ReadDirectoryChangesW");
        if (hdir != INVALID_HANDLE_VALUE) {
            BYTE buf[256];
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD br = 0;
            BOOL ok = ReadDirectoryChangesW(hdir, buf, sizeof(buf), FALSE,
                                            FILE_NOTIFY_CHANGE_FILE_NAME, &br, &ov, NULL);
            DWORD err = GetLastError();
            CHECK(ok || err == ERROR_IO_PENDING, "ReadDirectoryChangesW ok=%d err=%lu", ok, (unsigned long)err);
            CancelIo(hdir);
            DWORD got = 0;
            BOOL gr = GetOverlappedResult(hdir, &ov, &got, TRUE);
            CHECK(!gr || got == 0, "GetOverlappedResult after CancelIo gr=%d got=%lu", gr, (unsigned long)got);
            CloseHandle(ov.hEvent);
            CloseHandle(hdir);
        }
    }
}

static void test_get_class_file_and_oleaut(void)
{
    /* ole32!GetClassFile: RO clsid, NOACCESS path, >32768 path, and >256-char ProgID */
    GUID g;
    memset(&g, 0xAA, sizeof(g));
    HRESULT hr = GetClassFile(L"C:\\nonexistent.xyz", (CLSID *)g_ro_page);
    CHECK(hr == E_POINTER, "GetClassFile RO clsid hr=0x%lx", (unsigned long)hr);

    hr = GetClassFile((LPCOLESTR)g_noaccess_page, &g);
    CHECK(hr == E_POINTER, "GetClassFile NOACCESS path hr=0x%lx", (unsigned long)hr);

    WCHAR *w40k = alloc_long_wstr(40000, L'a');
    if (w40k) {
        w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\';
        hr = GetClassFile(w40k, &g);
        CHECK(hr == MK_E_CANTOPENFILE, "GetClassFile 40k path hr=0x%lx", (unsigned long)hr);
        free(w40k);
    }

    /* Register an extension whose ProgID is 320 WCHARs (> old progid[256] cap!) */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
        wsprintfW(fpath, L"%sh75_longprogid_%lu.h75ext", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "plain", 5, &w, NULL);
            CloseHandle(hf);

            WCHAR progid[321];
            for (int i = 0; i < 320; i++) progid[i] = L'P';
            progid[0] = L'H'; progid[1] = L'7'; progid[2] = L'5';
            progid[320] = 0;
            WCHAR prog_clsid_key[340];
            wsprintfW(prog_clsid_key, L"%s\\CLSID", progid);
            const WCHAR *want_str = L"{11223344-5566-7788-99AA-BBCCDDEEFF00}";

            HKEY hk_ext = NULL, hk_prog = NULL;
            if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L".h75ext", 0, NULL, 0, KEY_WRITE, NULL, &hk_ext, NULL) == ERROR_SUCCESS &&
                RegCreateKeyExW(HKEY_CLASSES_ROOT, prog_clsid_key, 0, NULL, 0, KEY_WRITE, NULL, &hk_prog, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(hk_ext, NULL, 0, REG_SZ, (const BYTE *)progid, (DWORD)((wcslen(progid) + 1) * sizeof(WCHAR)));
                RegSetValueExW(hk_prog, NULL, 0, REG_SZ, (const BYTE *)want_str, (DWORD)((wcslen(want_str) + 1) * sizeof(WCHAR)));
                GUID out_g;
                memset(&out_g, 0, sizeof(out_g));
                hr = GetClassFile(fpath, &out_g);
                CHECK(hr == S_OK && out_g.Data1 == 0x11223344u && out_g.Data2 == 0x5566u,
                      "GetClassFile 320-char ProgID hr=0x%lx d1=0x%lx", (unsigned long)hr, (unsigned long)out_g.Data1);
            }
            if (hk_ext) RegCloseKey(hk_ext);
            if (hk_prog) RegCloseKey(hk_prog);
            RegDeleteKeyW(HKEY_CLASSES_ROOT, L".h75ext");
            RegDeleteKeyW(HKEY_CLASSES_ROOT, prog_clsid_key);
            RegDeleteKeyW(HKEY_CLASSES_ROOT, progid);
            DeleteFileW(fpath);
        }
    }

    /* oleaut32!VarTokenizeFormatString: >32768 format string + RO/NOACCESS probes */
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "load oleaut32");
    if (hoa) {
        typedef HRESULT (WINAPI *vtf_t)(LPOLESTR, LPBYTE, int, int, int, LCID, int *);
        vtf_t fn = (vtf_t)GetProcAddress(hoa, "VarTokenizeFormatString");
        CHECK(fn != NULL, "VarTokenizeFormatString export");
        if (fn) {
            BYTE small_buf[16];
            int actual = 0;
            hr = fn((LPOLESTR)g_noaccess_page, small_buf, sizeof(small_buf), 0, 0, 0, &actual);
            CHECK(hr == E_INVALIDARG, "VarTokenizeFormatString NOACCESS fmt hr=0x%lx", (unsigned long)hr);

            hr = fn(L"0.00", small_buf, sizeof(small_buf), 0, 0, 0, (int *)g_ro_page);
            CHECK(hr == E_INVALIDARG, "VarTokenizeFormatString RO pcbActual hr=0x%lx", (unsigned long)hr);

            hr = fn(L"0.00", g_ro_page, 4096, 0, 0, 0, &actual);
            CHECK(hr == E_INVALIDARG, "VarTokenizeFormatString RO rgbTok hr=0x%lx", (unsigned long)hr);

            WCHAR *fmt40k = alloc_long_wstr(40000, L'#');
            CHECK(fmt40k != NULL, "alloc fmt40k");
            if (fmt40k) {
                actual = 0;
                hr = fn(fmt40k, small_buf, sizeof(small_buf), 0, 0, 0, &actual);
                CHECK(hr == (HRESULT)0x80020013u && actual > 80000,
                      "VarTokenizeFormatString 40k small hr=0x%lx actual=%d", (unsigned long)hr, actual);
                if (actual > 0) {
                    BYTE *tok = (BYTE *)malloc((size_t)actual);
                    if (tok) {
                        int actual2 = 0;
                        hr = fn(fmt40k, tok, actual, 0, 0, 0, &actual2);
                        CHECK(hr == S_OK && actual2 == actual,
                              "VarTokenizeFormatString 40k ok hr=0x%lx actual2=%d", (unsigned long)hr, actual2);
                        free(tok);
                    }
                }
                free(fmt40k);
            }
        }
    }
}

static void test_mf_shlwapi_spawn(void)
{
    WCHAR *w40k = alloc_long_wstr(40000, L'm');
    char *a40k = alloc_long_astr(40000, 's');
    CHECK(w40k && a40k, "alloc mf/shlwapi 40k");
    if (w40k) { w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\'; }
    if (a40k) { a40k[0] = 'C'; a40k[1] = ':'; a40k[2] = '\\'; }

    /* mf.dll: MFCreateByteCacheFile, ASFReadHeaderFromFile, ASFWriteHeaderToFile */
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *bcf_t)(const WCHAR *, void **);
        bcf_t bcf = (bcf_t)GetProcAddress(hmf, "MFCreateByteCacheFile");
        if (bcf) {
            void *stm = (void *)(uintptr_t)0x1;
            CHECK(bcf(L"C:\\x", (void **)g_ro_page) == E_POINTER, "MFCreateByteCacheFile RO out");
            CHECK(bcf((const WCHAR *)g_noaccess_page, &stm) == E_INVALIDARG, "MFCreateByteCacheFile NOACCESS");
            if (w40k) {
                HRESULT hr = bcf(w40k, &stm);
                CHECK(hr != E_INVALIDARG, "MFCreateByteCacheFile 40k hr=0x%lx", (unsigned long)hr);
            }
        }
        typedef HRESULT (WINAPI *arhf_t)(const WCHAR *, BYTE **, DWORD *);
        arhf_t arhf = (arhf_t)GetProcAddress(hmf, "ASFReadHeaderFromFile");
        if (arhf) {
            BYTE *hdr = NULL; DWORD cb = 0;
            CHECK(arhf((const WCHAR *)g_noaccess_page, &hdr, &cb) == E_INVALIDARG, "ASFReadHeaderFromFile NOACCESS");
            if (w40k) {
                HRESULT hr = arhf(w40k, &hdr, &cb);
                CHECK(hr != E_INVALIDARG, "ASFReadHeaderFromFile 40k hr=0x%lx", (unsigned long)hr);
            }
        }
        typedef HRESULT (WINAPI *awhf_t)(const WCHAR *, const BYTE *, DWORD);
        awhf_t awhf = (awhf_t)GetProcAddress(hmf, "ASFWriteHeaderToFile");
        if (awhf) {
            BYTE fake_hdr[64] = {0};
            CHECK(awhf((const WCHAR *)g_noaccess_page, fake_hdr, sizeof(fake_hdr)) == E_INVALIDARG, "ASFWriteHeaderToFile NOACCESS");
            if (w40k) {
                HRESULT hr = awhf(w40k, fake_hdr, sizeof(fake_hdr));
                CHECK(hr != E_INVALIDARG, "ASFWriteHeaderToFile 40k hr=0x%lx", (unsigned long)hr);
            }
        }
    }

    /* shlwapi!SHCreateStreamOnFileA */
    HMODULE hsl = LoadLibraryA("shlwapi.dll");
    CHECK(hsl != NULL, "load shlwapi");
    if (hsl) {
        typedef HRESULT (WINAPI *scsof_a_t)(LPCSTR, DWORD, void **);
        scsof_a_t fn = (scsof_a_t)GetProcAddress(hsl, "SHCreateStreamOnFileA");
        CHECK(fn != NULL, "SHCreateStreamOnFileA export");
        if (fn) {
            void *stm = (void *)(uintptr_t)0x1;
            CHECK(fn("C:\\nope", STGM_READ, (void **)g_ro_page) == E_POINTER, "SHCreateStreamOnFileA RO out");
            CHECK(fn((LPCSTR)g_noaccess_page, STGM_READ, &stm) == E_INVALIDARG, "SHCreateStreamOnFileA NOACCESS");
            if (a40k) {
                HRESULT hr = fn(a40k, STGM_READ, &stm);
                CHECK(hr != E_INVALIDARG, "SHCreateStreamOnFileA 40k hr=0x%lx", (unsigned long)hr);
            }
        }
    }

    /* spawn: CreateProcessA with >32767 STARTUPINFOA::lpTitle (fails on nonexistent exe, must not crash/cap) */
    if (a40k) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.lpTitle = a40k;
        SetLastError(0);
        BOOL ok = CreateProcessA("C:\\definitely_missing_h75_exe.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        DWORD err = GetLastError();
        CHECK(!ok && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND),
              "CreateProcessA 40k lpTitle ok=%d err=%lu", ok, (unsigned long)err);
    }

    free(w40k);
    free(a40k);
}

static void test_crypt_asn1(void)
{
    /* crypt_asn1: value_text on large CERT_RDN_IA5_STRING, CERT_RDN_UNICODE_STRING, and CERT_RDN_OCTET_STRING */
    char big_ia5[4096];
    memset(big_ia5, 'A', sizeof(big_ia5));
    CERT_RDN_VALUE_BLOB val_ia5 = { sizeof(big_ia5), (BYTE *)big_ia5 };
    DWORD need = CertRDNValueToStrW(CERT_RDN_IA5_STRING, &val_ia5, NULL, 0);
    CHECK(need == sizeof(big_ia5) + 1, "CertRDNValueToStrW IA5 need=%lu", (unsigned long)need);
    if (need > 0 && need < 32768) {
        WCHAR *buf = (WCHAR *)malloc(need * sizeof(WCHAR));
        if (buf) {
            DWORD got = CertRDNValueToStrW(CERT_RDN_IA5_STRING, &val_ia5, buf, need);
            CHECK(got == need && buf[0] == L'A' && buf[sizeof(big_ia5) - 1] == L'A',
                  "CertRDNValueToStrW IA5 got=%lu", (unsigned long)got);
            free(buf);
        }
    }

    WCHAR big_u16[4096];
    for (size_t i = 0; i < 4096; i++) big_u16[i] = L'Z';
    CERT_RDN_VALUE_BLOB val_u16 = { sizeof(big_u16), (BYTE *)big_u16 };
    DWORD need_u = CertRDNValueToStrW(CERT_RDN_UNICODE_STRING, &val_u16, NULL, 0);
    CHECK(need_u == 4097, "CertRDNValueToStrW U16 need=%lu", (unsigned long)need_u);

    /* Encode a CERT_NAME_INFO with a 2048-byte OCTET_STRING and format via CertNameToStrW (value_text hex path) */
    BYTE big_octets[2048];
    for (size_t i = 0; i < sizeof(big_octets); i++) big_octets[i] = (BYTE)(i & 0xFF);
    CERT_RDN_ATTR attr;
    memset(&attr, 0, sizeof(attr));
    attr.pszObjId = (LPSTR)"2.5.4.3";
    attr.dwValueType = CERT_RDN_OCTET_STRING;
    attr.Value.cbData = sizeof(big_octets);
    attr.Value.pbData = big_octets;
    CERT_RDN rdn = { 1, &attr };
    CERT_NAME_INFO ni = { 1, &rdn };
    BYTE *name_der = NULL;
    DWORD cb_name_der = 0;
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME, &ni, CRYPT_ENCODE_ALLOC_FLAG, NULL, &name_der, &cb_name_der) && name_der) {
        CERT_NAME_BLOB nb = { cb_name_der, name_der };
        DWORD nneed = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, NULL, 0);
        CHECK(nneed > sizeof(big_octets) * 2, "CertNameToStrW octet nneed=%lu", (unsigned long)nneed);
        if (nneed > 0 && nneed < 32768) {
            WCHAR *nbuf = (WCHAR *)malloc(nneed * sizeof(WCHAR));
            if (nbuf) {
                DWORD ngot = CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, nbuf, nneed);
                CHECK(ngot == nneed && wcsstr(nbuf, L"#000102") != NULL, "CertNameToStrW octet ngot=%lu", (unsigned long)ngot);
                free(nbuf);
            }
        }
        LocalFree(name_der);
    }

    /* Long OID (128 arcs) roundtrip via CryptEncodeObjectEx / CryptDecodeObjectEx (X509_ENHANCED_KEY_USAGE) */
    char long_oid[512];
    int pos = sprintf(long_oid, "1.2");
    for (int i = 0; i < 100 && pos < (int)sizeof(long_oid) - 8; i++)
        pos += sprintf(long_oid + pos, ".%d", i + 1);
    LPSTR oids[1] = { long_oid };
    CTL_USAGE usage = { 1, oids };
    BYTE *der = NULL;
    DWORD cb_der = 0;
    BOOL enc = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &usage,
                                   CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &cb_der);
    CHECK(enc && der && cb_der > 50, "CryptEncodeObjectEx long OID enc=%d cb=%lu", enc, (unsigned long)cb_der);
    if (enc && der) {
        CTL_USAGE *dec = NULL;
        DWORD cb_dec = 0;
        BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, der, cb_der,
                                      CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &cb_dec);
        CHECK(ok && dec && dec->cUsageIdentifier == 1 && strcmp(dec->rgpszUsageIdentifier[0], long_oid) == 0,
              "CryptDecodeObjectEx long OID ok=%d", ok);
        if (dec) LocalFree(dec);
        LocalFree(der);
    }
}

typedef struct MockPropBag {
    const void *lpVtbl;
    LONG refs;
    size_t last_name_len;
} MockPropBag;

static HRESULT WINAPI mpb_qi(MockPropBag *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mpb_addref(MockPropBag *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mpb_release(MockPropBag *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mpb_read(MockPropBag *self, LPCOLESTR name, VARIANT *v, void *el) { (void)self; (void)name; (void)v; (void)el; return E_NOTIMPL; }
static HRESULT WINAPI mpb_write(MockPropBag *self, LPCOLESTR name, VARIANT *v) {
    (void)v;
    self->last_name_len = name ? wcslen(name) : 0;
    return S_OK;
}
static const void *g_mpb_vtbl[5] = {
    (const void *)mpb_qi, (const void *)mpb_addref, (const void *)mpb_release,
    (const void *)mpb_read, (const void *)mpb_write
};

static void test_lim01_caps(void)
{
    WCHAR *w40k = alloc_long_wstr(40000, L'k');
    char *a40k = alloc_long_astr(40000, 'k');
    WCHAR *w70k = alloc_long_wstr(70000, L' ');
    CHECK(w40k && a40k && w70k, "alloc lim01 buffers");
    if (w40k) { w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\'; }
    if (a40k) { a40k[0] = 'C'; a40k[1] = ':'; a40k[2] = '\\'; }

    /* mscoree!_CorValidateImage: >32768 file path succeeds */
    HMODULE hmsc = LoadLibraryA("mscoree.dll");
    if (hmsc) {
        typedef LONG (WINAPI *cvi_t)(void **, const WCHAR *);
        typedef void (WINAPI *ciu_t)(void *);
        cvi_t cvi = (cvi_t)GetProcAddress(hmsc, "_CorValidateImage");
        ciu_t ciu = (ciu_t)GetProcAddress(hmsc, "_CorImageUnloading");
        if (cvi) {
            BYTE dummy[16] = { 'M', 'Z', 0 };
            void *base = dummy;
            CHECK(cvi(&base, (const WCHAR *)g_noaccess_page) == (LONG)E_INVALIDARG, "_CorValidateImage NOACCESS");
            if (w40k) {
                LONG r = cvi(&base, w40k);
                CHECK(r == 0, "_CorValidateImage 40k r=0x%lx", (unsigned long)r);
                if (ciu) ciu(base);
            }
        }
    }

    /* dnsapi: DnsQueryConfig (9/10/11), DnsAsyncRegisterInit, DnsDhcpSrvRegisterInit >1024 chars */
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    if (hdns) {
        typedef DWORD (WINAPI *dqc_t)(DWORD, DWORD, const WCHAR *, void *, void *, DWORD *);
        typedef DWORD (WINAPI *dari_t)(const WCHAR *);
        typedef DWORD (WINAPI *dart_t)(void);
        typedef DWORD (WINAPI *ddri_t)(const WCHAR *, DWORD);
        typedef DWORD (WINAPI *ddrt_t)(void);
        dqc_t dqc = (dqc_t)GetProcAddress(hdns, "DnsQueryConfig");
        dari_t dari = (dari_t)GetProcAddress(hdns, "DnsAsyncRegisterInit");
        dart_t dart = (dart_t)GetProcAddress(hdns, "DnsAsyncRegisterTerm");
        ddri_t ddri = (ddri_t)GetProcAddress(hdns, "DnsDhcpSrvRegisterInit");
        ddrt_t ddrt = (ddrt_t)GetProcAddress(hdns, "DnsDhcpSrvRegisterTerm");
        WCHAR *w2k = alloc_long_wstr(2048, L'a');
        if (w2k) {
            if (dqc) {
                DWORD val = 0, sz = sizeof(val);
                CHECK(dqc(9, 0, w2k, NULL, &val, &sz) == ERROR_SUCCESS, "DnsQueryConfig(9) 2048");
                sz = sizeof(val);
                CHECK(dqc(10, 0, w2k, NULL, &val, &sz) == ERROR_SUCCESS, "DnsQueryConfig(10) 2048");
                sz = sizeof(val);
                CHECK(dqc(11, 0, w2k, NULL, &val, &sz) == ERROR_SUCCESS, "DnsQueryConfig(11) 2048");
                sz = sizeof(val);
                CHECK(dqc(9, 0, (const WCHAR *)g_noaccess_page, NULL, &val, &sz) == ERROR_INVALID_PARAMETER, "DnsQueryConfig(9) NOACCESS");
            }
            if (dari && dart) {
                CHECK(dari(w2k) == ERROR_SUCCESS, "DnsAsyncRegisterInit 2048");
                dart();
                CHECK(dari((const WCHAR *)g_noaccess_page) == ERROR_INVALID_PARAMETER, "DnsAsyncRegisterInit NOACCESS");
            }
            if (ddri && ddrt) {
                CHECK(ddri(w2k, 16) == ERROR_SUCCESS, "DnsDhcpSrvRegisterInit 2048");
                ddrt();
                CHECK(ddri((const WCHAR *)g_noaccess_page, 16) == ERROR_INVALID_PARAMETER, "DnsDhcpSrvRegisterInit NOACCESS");
            }
            free(w2k);
        }
    }

    /* formatmsg: FormatMessageA still enforces 32767 UNICODE_STRING limit, succeeds below */
    {
        char *m32k = alloc_long_astr(32767, 'A');
        if (m32k) {
            char *out = NULL;
            SetLastError(0);
            DWORD r = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER,
                                     m32k, 0, 0, (LPSTR)&out, 0, NULL);
            CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "FormatMessageA 32767 r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());
            m32k[1000] = 0;
            r = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER,
                               m32k, 0, 0, (LPSTR)&out, 0, NULL);
            CHECK(r == 1000 && out != NULL, "FormatMessageA 1000 r=%lu", (unsigned long)r);
            if (out) LocalFree(out);
            free(m32k);
        }
    }

    /* shdocvw!DllInstall >4096 cmdline */
    HMODULE hsd = LoadLibraryA("shdocvw.dll");
    if (hsd) {
        typedef HRESULT (WINAPI *di_t)(BOOL, LPCWSTR);
        di_t di = (di_t)GetProcAddress(hsd, "DllInstall");
        if (di) {
            WCHAR *w6k = alloc_long_wstr(6000, L'x');
            if (w6k) {
                CHECK(di(TRUE, w6k) == S_OK, "shdocvw DllInstall 6000");
                free(w6k);
            }
            CHECK(di(TRUE, (LPCWSTR)g_noaccess_page) == E_INVALIDARG, "shdocvw DllInstall NOACCESS");
        }
    }

    /* shlwapi!SHPropertyBag_WriteBSTR >4096 prop name */
    HMODULE hsl = LoadLibraryA("shlwapi.dll");
    if (hsl) {
        typedef HRESULT (WINAPI *pbw_t)(void *, const WCHAR *, const WCHAR *);
        pbw_t pbw = (pbw_t)GetProcAddress(hsl, "SHPropertyBag_WriteBSTR");
        if (pbw) {
            MockPropBag bag = { g_mpb_vtbl, 1, 0 };
            WCHAR *w6k = alloc_long_wstr(6000, L'p');
            if (w6k) {
                HRESULT hr = pbw(&bag, w6k, L"val");
                CHECK(hr == S_OK && bag.last_name_len == 6000, "SHPropertyBag_WriteBSTR 6000 hr=0x%lx len=%lu",
                      (unsigned long)hr, (unsigned long)bag.last_name_len);
                free(w6k);
            }
            CHECK(pbw(&bag, (const WCHAR *)g_noaccess_page, L"val") == E_INVALIDARG, "SHPropertyBag_WriteBSTR NOACCESS");
        }
    }

    /* shell32!SHELL32_GetSqmableFileName (#866 or named) & shcore!CreateRandomAccessStreamOnFile */
    HMODULE hsh32 = LoadLibraryA("shell32.dll");
    if (hsh32) {
        typedef HRESULT (WINAPI *gsfn_t)(const WCHAR *, WCHAR *, UINT);
        gsfn_t gsfn = (gsfn_t)GetProcAddress(hsh32, "SHELL32_GetSqmableFileName");
        if (gsfn && w40k) {
            w40k[39990] = L'\\';
            wcscpy(w40k + 39991, L"leaf.exe");
            WCHAR out[64] = {0};
            HRESULT hr = gsfn(w40k, out, 64);
            CHECK(hr == S_OK && wcscmp(out, L"leaf.exe") == 0, "GetSqmableFileName 40k hr=0x%lx", (unsigned long)hr);
            CHECK(gsfn((const WCHAR *)g_noaccess_page, out, 64) == E_INVALIDARG, "GetSqmableFileName NOACCESS");
            CHECK(gsfn(L"C:\\a.exe", (WCHAR *)g_ro_page, 64) == E_INVALIDARG, "GetSqmableFileName RO out");
        }
    }

    HMODULE hshc = LoadLibraryA("shcore.dll");
    if (hshc) {
        typedef HRESULT (WINAPI *cras_t)(const WCHAR *, DWORD, const GUID *, void **);
        cras_t cras = (cras_t)GetProcAddress(hshc, "CreateRandomAccessStreamOnFile");
        if (cras && w40k) {
            void *pv = NULL;
            GUID iid_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            HRESULT hr = cras(w40k, 0, &iid_unk, &pv);
            CHECK(hr != E_INVALIDARG, "CreateRandomAccessStreamOnFile 40k hr=0x%lx", (unsigned long)hr);
            CHECK(cras((const WCHAR *)g_noaccess_page, 0, &iid_unk, &pv) == E_INVALIDARG, "CreateRandomAccessStreamOnFile NOACCESS");
            CHECK(cras(L"C:\\a", 0, &iid_unk, (void **)g_ro_page) == E_POINTER, "CreateRandomAccessStreamOnFile RO out");
        }
    }

#ifndef _WIN64
    /* uxtheme ordinal #29 (i386 only): CheckThemeSignature >32768 path */
    HMODULE hux = LoadLibraryA("uxtheme.dll");
    if (hux) {
        typedef HRESULT (WINAPI *cts_t)(const WCHAR *);
        cts_t cts = (cts_t)GetProcAddress(hux, MAKEINTRESOURCEA(29));
        if (cts && w40k) {
            HRESULT hr = cts(w40k);
            CHECK(hr != E_INVALIDARG, "CheckThemeSignature 40k hr=0x%lx", (unsigned long)hr);
            CHECK(cts((const WCHAR *)g_noaccess_page) == E_INVALIDARG, "CheckThemeSignature NOACCESS");
        }
    }
#endif

    /* user32!PrivateExtractIconsW/A >32768 paths + NOACCESS */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    if (hu32) {
        typedef UINT (WINAPI *peiw_t)(LPCWSTR, int, int, int, HICON *, UINT *, UINT, UINT);
        typedef UINT (WINAPI *peia_t)(LPCSTR, int, int, int, HICON *, UINT *, UINT, UINT);
        peiw_t peiw = (peiw_t)GetProcAddress(hu32, "PrivateExtractIconsW");
        peia_t peia = (peia_t)GetProcAddress(hu32, "PrivateExtractIconsA");
        if (peiw && w40k) {
            SetLastError(0);
            (void)peiw(w40k, 0, 16, 16, NULL, NULL, 0, 0);
            CHECK(GetLastError() != ERROR_NOACCESS, "PrivateExtractIconsW 40k err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(peiw((LPCWSTR)g_noaccess_page, 0, 16, 16, NULL, NULL, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS,
                  "PrivateExtractIconsW NOACCESS");
        }
        if (peia && a40k) {
            SetLastError(0);
            (void)peia(a40k, 0, 16, 16, NULL, NULL, 0, 0);
            CHECK(GetLastError() != ERROR_NOACCESS, "PrivateExtractIconsA 40k err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(peia((LPCSTR)g_noaccess_page, 0, 16, 16, NULL, NULL, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS,
                  "PrivateExtractIconsA NOACCESS");
        }
    }

    /* user32!ShutdownBlockReasonCreate + ShutdownBlockReasonQuery >32768 reason */
    {
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"h75", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (hwnd) {
            typedef BOOL (WINAPI *sbrc_t)(HWND, LPCWSTR);
            typedef BOOL (WINAPI *sbrq_t)(HWND, LPWSTR, DWORD *);
            typedef BOOL (WINAPI *sbrd_t)(HWND);
            sbrc_t sbrc = (sbrc_t)GetProcAddress(hu32, "ShutdownBlockReasonCreate");
            sbrq_t sbrq = (sbrq_t)GetProcAddress(hu32, "ShutdownBlockReasonQuery");
            sbrd_t sbrd = (sbrd_t)GetProcAddress(hu32, "ShutdownBlockReasonDestroy");
            if (sbrc && w40k) {
                CHECK(sbrc(hwnd, w40k) == TRUE, "ShutdownBlockReasonCreate 40k err=%lu", (unsigned long)GetLastError());
                if (sbrq) {
                    DWORD want_len = (DWORD)wcslen(w40k) + 1;
                    DWORD qlen = 0;
                    CHECK(sbrq(hwnd, NULL, &qlen) == TRUE && qlen == want_len && qlen > 32768,
                          "ShutdownBlockReasonQuery 40k size qlen=%lu want=%lu", (unsigned long)qlen, (unsigned long)want_len);
                    WCHAR *qbuf = (WCHAR *)malloc(qlen * sizeof(WCHAR));
                    if (qbuf) {
                        DWORD qlen2 = qlen;
                        CHECK(sbrq(hwnd, qbuf, &qlen2) == TRUE && qlen2 == want_len && wcscmp(qbuf, w40k) == 0,
                              "ShutdownBlockReasonQuery 40k read qlen2=%lu", (unsigned long)qlen2);
                        free(qbuf);
                    }
                    SetLastError(0);
                    CHECK(sbrq(hwnd, NULL, (DWORD *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
                          "ShutdownBlockReasonQuery RO len err=%lu", (unsigned long)GetLastError());
                }
                SetLastError(0);
                CHECK(sbrc(hwnd, (LPCWSTR)g_noaccess_page) == FALSE && GetLastError() == ERROR_NOACCESS,
                      "ShutdownBlockReasonCreate NOACCESS err=%lu", (unsigned long)GetLastError());
                if (sbrd) sbrd(hwnd);
            }
            DestroyWindow(hwnd);
        }
    }

    /* advapi32!AddConditionalAce >65536 condition string */
    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    if (hadv && w70k) {
        typedef BOOL (WINAPI *aca_t)(PACL, DWORD, DWORD, UCHAR, DWORD, PSID, LPWSTR, DWORD *);
        aca_t aca = (aca_t)GetProcAddress(hadv, "AddConditionalAce");
        if (aca) {
            /* 70000 spaces + "(1 == 1)" -> valid SDDL condition > 65536 chars */
            wcscpy(w70k + 69990, L"(1 == 1)");
            BYTE acl_buf[256];
            memset(acl_buf, 0, sizeof(acl_buf));
            InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION_DS);
            SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_WORLD_SID_AUTHORITY;
            PSID sid = NULL;
            if (AllocateAndInitializeSid(&nt_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid)) {
                DWORD rlen = 0;
                BOOL ok = aca((PACL)acl_buf, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                              GENERIC_READ, sid, w70k, &rlen);
                CHECK(ok == TRUE, "AddConditionalAce 70k ok=%d err=%lu", ok, (unsigned long)GetLastError());
                SetLastError(0);
                BOOL bad = aca((PACL)acl_buf, ACL_REVISION_DS, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
                               GENERIC_READ, sid, (LPWSTR)g_noaccess_page, &rlen);
                CHECK(!bad && GetLastError() == ERROR_NOACCESS, "AddConditionalAce NOACCESS err=%lu", (unsigned long)GetLastError());
                FreeSid(sid);
            }
        }
    }

    /* nls: CompareStringEx on ja-JP / zh-CN / ko-KR (large ICU rule tables > 8192) */
    {
        int c1 = CompareStringEx(L"ja-JP", 0, L"a", -1, L"b", -1, NULL, NULL, 0);
        int c2 = CompareStringEx(L"zh-CN", 0, L"a", -1, L"b", -1, NULL, NULL, 0);
        int c3 = CompareStringEx(L"ko-KR", 0, L"a", -1, L"b", -1, NULL, NULL, 0);
        CHECK(c1 == CSTR_LESS_THAN && c2 == CSTR_LESS_THAN && c3 == CSTR_LESS_THAN,
              "CompareStringEx CJK c1=%d c2=%d c3=%d", c1, c2, c3);
    }

    free(w40k);
    free(a40k);
    free(w70k);
}

static void test_av08_av09_smoke(void)
{
    /* Smoke-test A/W file, version, dbghelp, eventlog, actctx, process_env (\SystemRoot) paths */
    DWORD attr = GetFileAttributesA("C:\\Windows");
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY), "GetFileAttributesA C:\\Windows");

    attr = GetFileAttributesW(L"\\SystemRoot\\system32");
    CHECK(attr != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_NOT_ENOUGH_MEMORY, "SystemRoot path resolve");

    HMODULE hver = LoadLibraryA("version.dll");
    if (hver) {
        typedef DWORD (WINAPI *gfvis_a_t)(LPCSTR, LPDWORD);
        gfvis_a_t fn = (gfvis_a_t)GetProcAddress(hver, "GetFileVersionInfoSizeA");
        if (fn) {
            DWORD h = 1;
            DWORD sz = fn("C:\\Windows\\System32\\kernel32.dll", &h);
            CHECK(sz > 0 && h == 0, "GetFileVersionInfoSizeA kernel32 sz=%lu", (unsigned long)sz);
        }
    }

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    if (hdbg) {
        typedef DWORD (WINAPI *udw_t)(PCWSTR, PWSTR, DWORD, DWORD);
        udw_t udw = (udw_t)GetProcAddress(hdbg, "UnDecorateSymbolNameW");
        if (udw) {
            WCHAR out[128] = {0};
            DWORD r = udw(L"plain_sym", out, 128, 0);
            CHECK(r > 0 && wcscmp(out, L"plain_sym") == 0, "UnDecorateSymbolNameW r=%lu", (unsigned long)r);
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_noaccess_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    DWORD old_prot = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dirwatch();
    test_get_class_file_and_oleaut();
    test_mf_shlwapi_spawn();
    test_crypt_asn1();
    test_lim01_caps();
    test_av08_av09_smoke();
    CoUninitialize();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H75_P1_AV_LIM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H75_P1_AV_LIM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
