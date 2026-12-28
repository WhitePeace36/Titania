/*
 * Dual-arch regression test for Pass-1 Wave F17 Win11 26100 parity fixes:
 *   - Bug #72 (src/wintrust_cat.cpp): WTHelperGetAgencyInfo NULL/short buffer -> FALSE +
 *     ERROR_INSUFFICIENT_BUFFER (122) with *pcb > 0; missing 1.3.6.1.4.1.311.2.1.10 extension ->
 *     FALSE + *pcb = 0 without clobbering LastError; full decode round-trip.
 *   - Bug #73b (src/cryptnet.cpp): I_CryptConvertIriToAsciiOrUnicode{,WithFlags} scheme validation
 *     (unknown scheme -> E_FAIL 0x80004005), host-only non-ASCII check under 0x02000000 (non-ASCII
 *     path allowed), control-char rejection under both flags, and RFC 3492 Punycode label validation.
 *   - Bug #73c part 1 (src/msisip.cpp): MsiSIPIsMyTypeOfFile clears LastError to 0, rejects
 *     truncated root directory sectors and non-FREESECT unused header DIFAT slots, and accepts
 *     valid MSI/MSP/MST compound files (including trailing bytes past the directory sector).
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    DWORD dwLinkChoice;
    union {
        LPWSTR pwszUrl;
        void  *pFile;
    };
} F17_SPC_LINK;

typedef struct {
    F17_SPC_LINK *pPolicyInformation;
    LPWSTR        pwszPolicyDisplayText;
    void         *pLogoImage;
    F17_SPC_LINK *pLogoLink;
} F17_SPC_SP_AGENCY_INFO;

/* ============================================================================
 * 1. Bug #72: wintrust!WTHelperGetAgencyInfo
 * ============================================================================ */
static void test_bug72_agency_info(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "72: LoadLibrary(wintrust.dll)");
    if (!wt) return;

    typedef BOOL (WINAPI *ag_t)(const CERT_CONTEXT *, DWORD *, void *);
    ag_t pAgency = (ag_t)(void *)GetProcAddress(wt, "WTHelperGetAgencyInfo");
    CHECK(pAgency != NULL, "72: GetProcAddress(WTHelperGetAgencyInfo)");
    if (!pAgency) { FreeLibrary(wt); return; }

    /* NULL cert / NULL pcb -> FALSE, ERROR_INVALID_PARAMETER (87) */
    DWORD cb = 0;
    SetLastError(0x55AA1234u);
    CHECK(!pAgency(NULL, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "72: NULL cert -> 87 (gle=%lu)", (unsigned long)GetLastError());

    /* Minimal synthetic CERT_CONTEXT + CERT_INFO with no extensions */
    CERT_INFO ci;
    memset(&ci, 0, sizeof(ci));
    CERT_CONTEXT cc;
    memset(&cc, 0, sizeof(cc));
    cc.dwCertEncodingType = X509_ASN_ENCODING;
    cc.pCertInfo = &ci;

    /* Missing extension: FALSE, *pcb=0, LastError UNTOUCHED (both NULL and non-NULL buf) */
    cb = 999;
    SetLastError(0x55AA1234u);
    CHECK(!pAgency(&cc, &cb, NULL) && cb == 0 && GetLastError() == 0x55AA1234u,
          "72: no ext (NULL buf) -> FALSE, cb=%lu, gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    BYTE scratch[128];
    cb = sizeof(scratch);
    SetLastError(0x13572468u);
    CHECK(!pAgency(&cc, &cb, scratch) && cb == 0 && GetLastError() == 0x13572468u,
          "72: no ext (buf) -> FALSE, cb=%lu, gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    /* Missing pCertInfo: FALSE, *pcb=0, LastError UNTOUCHED */
    CERT_CONTEXT cc_noci = cc;
    cc_noci.pCertInfo = NULL;
    cb = 55;
    SetLastError(0x55AA1234u);
    CHECK(!pAgency(&cc_noci, &cb, NULL) && cb == 0 && GetLastError() == 0x55AA1234u,
          "72: NULL pCertInfo -> FALSE, cb=%lu, gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    /* Attach SPC_SP_AGENCY_INFO (1.3.6.1.4.1.311.2.1.10):
     * SEQUENCE {
     *   [0] EXPLICIT { [0] IA5String "https://p8s2.test/" }
     *   [1] EXPLICIT { [1] IA5String "Agency Display" }
     * } */
    static const BYTE ag_der[] = {
        0x30, 0x28,
          0xA0, 0x14, 0x80, 0x12,
            'h','t','t','p','s',':','/','/','p','8','s','2','.','t','e','s','t','/',
          0xA1, 0x10, 0x81, 0x0E,
            'A','g','e','n','c','y',' ','D','i','s','p','l','a','y'
    };
    CERT_EXTENSION ext;
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId = (LPSTR)"1.3.6.1.4.1.311.2.1.10";
    ext.Value.cbData = sizeof(ag_der);
    ext.Value.pbData = (BYTE *)ag_der;
    ci.cExtension = 1;
    ci.rgExtension = &ext;

    /* NULL buffer size query -> FALSE, ERROR_INSUFFICIENT_BUFFER (122), cb > sizeof(F17_SPC_SP_AGENCY_INFO) */
    cb = 0;
    SetLastError(0x55AA1234u);
    BOOL ok_sz = pAgency(&cc, &cb, NULL);
    DWORD gle_sz = GetLastError();
    CHECK(!ok_sz && gle_sz == ERROR_INSUFFICIENT_BUFFER && cb > sizeof(F17_SPC_SP_AGENCY_INFO),
          "72: ext NULL buf -> FALSE/122 (ok=%d gle=%lu cb=%lu)", ok_sz, (unsigned long)gle_sz, (unsigned long)cb);

    DWORD need = cb;
    /* Short non-NULL buffer (both cb=0 and cb<need) -> FALSE, ERROR_INSUFFICIENT_BUFFER (122), *pcb = need */
    BYTE small_buf[16];
    cb = 0;
    SetLastError(0x55AA1234u);
    BOOL ok_z = pAgency(&cc, &cb, small_buf);
    DWORD gle_z = GetLastError();
    CHECK(!ok_z && gle_z == ERROR_INSUFFICIENT_BUFFER && cb == need,
          "72: ext cb=0 non-NULL buf -> FALSE/122 (ok=%d gle=%lu cb=%lu need=%lu)",
          ok_z, (unsigned long)gle_z, (unsigned long)cb, (unsigned long)need);

    cb = (need > 1 && need - 1 < sizeof(small_buf)) ? (need - 1) : 4;
    SetLastError(0x55AA1234u);
    BOOL ok_sm = pAgency(&cc, &cb, small_buf);
    DWORD gle_sm = GetLastError();
    CHECK(!ok_sm && gle_sm == ERROR_INSUFFICIENT_BUFFER && cb == need,
          "72: ext short buf -> FALSE/122 (ok=%d gle=%lu cb=%lu need=%lu)",
          ok_sm, (unsigned long)gle_sm, (unsigned long)cb, (unsigned long)need);

    /* Full decode round-trip with sufficient buffer -> TRUE, LastError preserved, decoded fields match */
    BYTE *out = (BYTE *)calloc(1, need + 64);
    CHECK(out != NULL, "72: alloc agency buf");
    if (out) {
        cb = need + 64;
        SetLastError(0x55AA1234u);
        BOOL ok_fill = pAgency(&cc, &cb, out);
        DWORD gle_fill = GetLastError();
        F17_SPC_SP_AGENCY_INFO *info = (F17_SPC_SP_AGENCY_INFO *)out;
        CHECK(ok_fill && gle_fill == 0x55AA1234u && cb == need,
              "72: ext fill ok=%d gle=0x%lx cb=%lu need=%lu",
              ok_fill, (unsigned long)gle_fill, (unsigned long)cb, (unsigned long)need);
        CHECK(info->pPolicyInformation != NULL &&
              info->pPolicyInformation->dwLinkChoice == 1u &&
              info->pPolicyInformation->pwszUrl != NULL &&
              wcscmp(info->pPolicyInformation->pwszUrl, L"https://p8s2.test/") == 0,
              "72: decoded policy URL matches");
        CHECK(info->pwszPolicyDisplayText != NULL &&
              wcscmp(info->pwszPolicyDisplayText, L"Agency Display") == 0,
              "72: decoded display text matches");
        free(out);
    }

    FreeLibrary(wt);
}

/* ============================================================================
 * 2. Bug #73b: cryptnet!I_CryptConvertIriToAsciiOrUnicode{,WithFlags}
 * ============================================================================ */
static void test_bug73b_cryptnet_iri(void)
{
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "73b: LoadLibrary(cryptnet.dll)");
    if (!cn) return;

    typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
    typedef BOOL (WINAPI *iri_t)(BOOL, LPCWSTR, DWORD *, LPWSTR);
    iri_fl_t pFl = (iri_fl_t)(void *)GetProcAddress(cn, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    iri_t pIri = (iri_t)(void *)GetProcAddress(cn, "I_CryptConvertIriToAsciiOrUnicode");
    CHECK(pFl && pIri, "73b: IRI exports present");
    if (!pFl || !pIri) { FreeLibrary(cn); return; }

    WCHAR out[128];
    DWORD cch;

    /* seed=7 class: TO_ASCII (0x02000000) with ASCII/valid-Punycode host + non-ASCII in PATH -> TRUE */
    static const WCHAR url_nonascii_path[] = L"https://xn--mnchen-3ya.de/p\u0093u.MB'\u0089\u00a7";
    memset(out, 0, sizeof(out));
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x02000000u, url_nonascii_path, &cch, out) &&
          GetLastError() == 0x55AA1234u && cch == 128 && wcscmp(out, url_nonascii_path) == 0,
          "73b: non-ASCII path accepted under 0x02000000 (gle=0x%lx cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);

    /* seed=8 class: invalid double-prefix Punycode label -> FALSE, ERROR_INVALID_NAME (123) */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x02000000u, L"https://xn--xn--mnchen-de/p", &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: invalid punycode xn--xn--mnchen-de -> 123 (gle=%lu cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);

    /* seed=16 class: truncated Punycode label xn--me with non-ASCII path -> FALSE, ERROR_INVALID_NAME (123) */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x02000000u, L"https://xn--me/pen-3ya.\u0080e/p", &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: truncated punycode xn--me -> 123 (gle=%lu)", (unsigned long)GetLastError());

    /* seed=12 class: TO_UNICODE (0x00020000) with control chars in host -> FALSE, ERROR_INVALID_NAME (123) */
    static const WCHAR url_ctrl_host[] = {
        'h','t','t','p','s',':','/','/', 0x01, 'a','a','a', 0xFF, 0xFF, 0x7F, 'h', '.','d','e','/','p', 0
    };
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x00020000u, url_ctrl_host, &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: ctrl chars in host under 0x00020000 -> 123 (gle=%lu)", (unsigned long)GetLastError());

    /* seed=15 class: TO_UNICODE with ctrl + bad punycode -> FALSE, ERROR_INVALID_NAME (123) */
    static const WCHAR url_bad_xn_uni[] = {
        'h','t','t','p','s',':','/','/', 'x','n','-','-','}','n', 0xFF, 0x7F, 'e','n','-','3','y','a','.','d','e','/','p', 0
    };
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x00020000u, url_bad_xn_uni, &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: invalid xn-- + 0x7F under 0x00020000 -> 123 (gle=%lu)", (unsigned long)GetLastError());

    /* seed=14 class: unrecognized scheme hdtps:// -> FALSE, E_FAIL (0x80004005) */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x02000000u, L"hdtps://xn--mnchen-3ya.de/p", &cch, out) &&
          GetLastError() == (DWORD)E_FAIL && cch == 128,
          "73b: unknown scheme hdtps:// -> E_FAIL (gle=0x%lx cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);

    /* Valid printable non-ASCII hosts under TO_UNICODE (seeds 2 & 13 classes) -> TRUE */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x00020000u, L"https://\u00fe\u00ff\u00fe\u00ffmnc", &cch, out) &&
          GetLastError() == 0x55AA1234u && cch == 128,
          "73b: schemed non-ASCII host under 0x00020000 -> TRUE");

    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x00020000u, L"\u00ff\u00ff", &cch, out) &&
          GetLastError() == 0x55AA1234u && cch == 121 && wcscmp(out, L"\u00ff\u00ff") == 0,
          "73b: schemeless non-ASCII host under 0x00020000 -> TRUE, cch=%lu", (unsigned long)cch);

    /* Valid Punycode & non-punycode ASCII hosts under TO_ASCII (seeds 3, 9, 10 + user@host:port) */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x02000000u, L"https://xn--mnahen-3ya.de/p", &cch, out) && GetLastError() == 0x55AA1234u,
          "73b: valid punycode xn--mnahen-3ya.de -> TRUE");
    cch = 128;
    CHECK(pFl(0x02000000u, L"https://x~--mnchen-3ya.de/p", &cch, out),
          "73b: non-xn ASCII host -> TRUE");
    cch = 128;
    CHECK(pFl(0x02000000u, L"https://user@xn--mnchen-3ya.de:8443/p\u00fc", &cch, out),
          "73b: user@host:port with non-ASCII path -> TRUE");
    cch = 128;
    CHECK(pFl(0x02000000u, L"file:///C:/dir/test", &cch, out),
          "73b: file:// scheme -> TRUE");

    /* Non-ASCII host under TO_ASCII -> FALSE, ERROR_INVALID_NAME (both via WithFlags & wrapper) */
    cch = 128;
    SetLastError(0);
    CHECK(!pIri(FALSE, L"https://b\u00fccher.example/a", &cch, out) && GetLastError() == ERROR_INVALID_NAME,
          "73b: wrapper FALSE non-ASCII host -> 123");
    cch = 128;
    SetLastError(0);
    CHECK(!pIri(FALSE, L"m\u00fcnchen.de", &cch, out) && GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: wrapper FALSE bare non-ASCII host -> 123");

    /* Schemeless URL with "://" in query -> treated as schemeless host, TRUE, cch = cap - 7 */
    static const WCHAR url_embed_scheme[] = L"example.com/r?u=https://other.test/";
    memset(out, 0, sizeof(out));
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x02000000u, url_embed_scheme, &cch, out) &&
          GetLastError() == 0x55AA1234u && cch == 121 && wcscmp(out, url_embed_scheme) == 0,
          "73b: schemeless URL with :// in query -> TRUE, cch=%lu gle=0x%lx",
          (unsigned long)cch, (unsigned long)GetLastError());

    /* Leading delimiter Punycode label xn---a -> FALSE, ERROR_INVALID_NAME (123), cch untouched */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x02000000u, L"https://xn---a.example/", &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: leading-dash punycode xn---a (0x02000000) -> 123 (gle=%lu cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(!pFl(0x00020000u, L"https://xn---a.example/", &cch, out) &&
          GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "73b: leading-dash punycode xn---a (0x00020000) -> 123 (gle=%lu cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);

    /* dwFlags=0 skips scheme/host validation and performs verbatim copy + NTE_BUFFER_TOO_SMALL */
    cch = 0;
    SetLastError(0);
    CHECK(!pFl(0, L"hdtps://xn--me/p", &cch, NULL) && GetLastError() == 0x80090028u && cch == 17,
          "73b: fl=0 size query ignores scheme/punycode (gle=0x%lx cch=%lu)",
          (unsigned long)GetLastError(), (unsigned long)cch);
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0, L"hdtps://xn--me/p", &cch, out) && GetLastError() == 0x55AA1234u &&
          cch == 128 && wcscmp(out, L"hdtps://xn--me/p") == 0,
          "73b: fl=0 verbatim copy");

    FreeLibrary(cn);
}

/* ============================================================================
 * 3. Bug #73c part 1: msisip!MsiSIPIsMyTypeOfFile
 * ============================================================================ */
static void wr16_le(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, DWORD v) {
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}

static const GUID kClsidMsiDb  = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kClsidMsiMsp = { 0x000C1086, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kClsidMsiMst = { 0x000C1082, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGuidMsiSip  = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void build_min_cfb(BYTE *buf, const GUID *clsid)
{
    static const BYTE kCfbSig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memset(buf, 0, 1536);
    memcpy(buf, kCfbSig, 8);
    wr16_le(buf + 0x18, 0x003Eu);
    wr16_le(buf + 0x1A, 0x0003u);
    wr16_le(buf + 0x1C, 0xFFFEu);
    wr16_le(buf + 0x1E, 9u);
    wr16_le(buf + 0x20, 6u);
    wr32_le(buf + 0x2C, 1u);
    wr32_le(buf + 0x30, 1u);
    wr32_le(buf + 0x38, 0x1000u);
    wr32_le(buf + 0x3C, 0xFFFFFFFEu);
    wr32_le(buf + 0x44, 0xFFFFFFFEu);
    wr32_le(buf + 0x4C, 0u);
    for (int i = 1; i < 109; i++) wr32_le(buf + 0x4C + i * 4, 0xFFFFFFFFu);

    BYTE *fat = buf + 512;
    wr32_le(fat + 0, 0xFFFFFFFDu);
    wr32_le(fat + 4, 0xFFFFFFFEu);
    for (int i = 2; i < 128; i++) wr32_le(fat + i * 4, 0xFFFFFFFFu);

    BYTE *dir = buf + 1024;
    static const WCHAR kRoot[] = L"Root Entry";
    memcpy(dir, kRoot, sizeof(kRoot));
    wr16_le(dir + 0x40, (WORD)sizeof(kRoot));
    dir[0x42] = 5;
    dir[0x43] = 1;
    wr32_le(dir + 0x44, 0xFFFFFFFFu);
    wr32_le(dir + 0x48, 0xFFFFFFFFu);
    wr32_le(dir + 0x4C, 0xFFFFFFFFu);
    if (clsid) memcpy(dir + 0x50, clsid, 16);
    wr32_le(dir + 0x74, 0xFFFFFFFEu);
}

static int write_all(const WCHAR *path, const BYTE *data, DWORD len)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, data, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static void test_bug73c_msisip_ismy(void)
{
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "73c: LoadLibrary(msisip.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *ismy_t)(LPWSTR, GUID *);
    ismy_t pIsMy = (ismy_t)(void *)GetProcAddress(m, "MsiSIPIsMyTypeOfFile");
    CHECK(pIsMy != NULL, "73c: GetProcAddress(MsiSIPIsMyTypeOfFile)");
    if (!pIsMy) { FreeLibrary(m); return; }

    /* NULL args -> FALSE, ERROR_INVALID_PARAMETER (87) */
    GUID g;
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(NULL, &g) && GetLastError() == ERROR_INVALID_PARAMETER,
          "73c: NULL name -> 87 (gle=%lu)", (unsigned long)GetLastError());

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\f17_msisip_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());

    /* Valid 1536-byte MSI CFB -> TRUE, GUID_MSI_SIP, GLE=0 */
    BYTE cfb[1568];
    build_min_cfb(cfb, &kClsidMsiDb);
    CHECK(write_all(path, cfb, 1536), "73c: write valid 1536B CFB");
    memset(&g, 0, sizeof(g));
    SetLastError(0x55AA1234u);
    CHECK(pIsMy(path, &g) && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && GetLastError() == 0,
          "73c: valid 1536B MSI -> TRUE, GLE=%lu", (unsigned long)GetLastError());

    /* Valid 1568-byte MSI CFB with trailing bytes (seed=1 class) -> TRUE, GLE=0 */
    memset(cfb + 1536, 0xAA, 32);
    CHECK(write_all(path, cfb, 1568), "73c: write 1568B CFB");
    memset(&g, 0, sizeof(g));
    SetLastError(0x55AA1234u);
    CHECK(pIsMy(path, &g) && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && GetLastError() == 0,
          "73c: 1568B MSI with trailing bytes -> TRUE, GLE=%lu", (unsigned long)GetLastError());

    /* Valid MSP & MST CLSIDs -> TRUE, GLE=0 */
    build_min_cfb(cfb, &kClsidMsiMsp);
    CHECK(write_all(path, cfb, 1536), "73c: write MSP CFB");
    memset(&g, 0, sizeof(g));
    SetLastError(0x55AA1234u);
    CHECK(pIsMy(path, &g) && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && GetLastError() == 0,
          "73c: MSP CLSID -> TRUE, GLE=%lu", (unsigned long)GetLastError());

    build_min_cfb(cfb, &kClsidMsiMst);
    CHECK(write_all(path, cfb, 1536), "73c: write MST CFB");
    memset(&g, 0, sizeof(g));
    SetLastError(0x55AA1234u);
    CHECK(pIsMy(path, &g) && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && GetLastError() == 0,
          "73c: MST CLSID -> TRUE, GLE=%lu", (unsigned long)GetLastError());

    /* Truncated root directory sector (1386B < 1536B, seed=6 class) -> FALSE, GLE=0 */
    build_min_cfb(cfb, &kClsidMsiDb);
    CHECK(write_all(path, cfb, 1386), "73c: write truncated 1386B CFB");
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(path, &g) && GetLastError() == 0,
          "73c: truncated dir sector (1386B) -> FALSE, GLE=%lu", (unsigned long)GetLastError());

    /* Non-FREESECT unused header DIFAT slot (0xB1: 0xFF -> 0xFE, seed=7 class) -> FALSE, GLE=0 */
    build_min_cfb(cfb, &kClsidMsiDb);
    cfb[0xB1] = 0xFE;
    CHECK(write_all(path, cfb, 1536), "73c: write bad DIFAT[25] CFB");
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(path, &g) && GetLastError() == 0,
          "73c: corrupted unused DIFAT[25] -> FALSE, GLE=%lu", (unsigned long)GetLastError());

    /* Zeroed unused header DIFAT slots (0x116..0x11D, seed=12 class) -> FALSE, GLE=0 */
    build_min_cfb(cfb, &kClsidMsiDb);
    memset(cfb + 0x116, 0, 8);
    CHECK(write_all(path, cfb, 1536), "73c: write zeroed DIFAT CFB");
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(path, &g) && GetLastError() == 0,
          "73c: zeroed unused DIFAT slots -> FALSE, GLE=%lu", (unsigned long)GetLastError());

    /* Non-MSI CLSID CFB -> FALSE, GLE=0 */
    build_min_cfb(cfb, NULL);
    CHECK(write_all(path, cfb, 1536), "73c: write zero-CLSID CFB");
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(path, &g) && GetLastError() == 0,
          "73c: non-MSI CLSID -> FALSE, GLE=%lu", (unsigned long)GetLastError());

    /* Real OLE StgCreateDocfile end-to-end MSI -> TRUE, GLE=0 */
    DeleteFileW(path);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "73c: StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (stg) {
        IStorage_SetClass(stg, &kClsidMsiDb);
        IStream *s = NULL;
        if (IStorage_CreateStream(stg, L"Payload", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s) == S_OK && s) {
            ULONG wr = 0;
            IStream_Write(s, "F17-MSI-Stream", 14, &wr);
            IStream_Release(s);
        }
        IStorage_Commit(stg, STGC_DEFAULT);
        IStorage_Release(stg);
        memset(&g, 0, sizeof(g));
        SetLastError(0x55AA1234u);
        CHECK(pIsMy(path, &g) && memcmp(&g, &kGuidMsiSip, sizeof(g)) == 0 && GetLastError() == 0,
              "73c: StgCreateDocfile MSI -> TRUE, GLE=%lu", (unsigned long)GetLastError());
    }
    CoUninitialize();

    /* Missing file -> FALSE, GLE=0 */
    DeleteFileW(path);
    SetLastError(0x55AA1234u);
    CHECK(!pIsMy(path, &g) && GetLastError() == 0,
          "73c: missing file -> FALSE, GLE=%lu", (unsigned long)GetLastError());

    FreeLibrary(m);
}

int main(void)
{
    test_bug72_agency_info();
    test_bug73b_cryptnet_iri();
    test_bug73c_msisip_ismy();
    printf("test_fuzz_f17_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_FUZZ_F17_1440 OK\n");
    return g_fail ? 1 : 0;
}
