/* Wave 1015: Win11 26100 parity for Sweep Packs 69 and 70 (tools/win_probe/sweep{69,70}_oracle.c):
 *   DirectWrite (Unknown/Common script ids, NBSP whitespace, range-edge break conditions, number substitution:
 *   any locale, only substituted digit runs), oleaut32 DECIMAL signed zeros and scales (x64 vs x86), VarR8Round
 *   of -0, CryptMsg (unknown content type, empty [0], type kept after a failed update, CONTENT before decoding,
 *   explicit inner content must be DER, definite streaming, detached indefinite encap, VERIFY_HASH of a digest of
 *   another size), user32 menus (GetMenuString failures, CheckMenuRadioItem's ERROR_MENU_ITEM_NOT_FOUND,
 *   separators), CreateAcceleratorTableW(NULL), SetPolyFillMode(7), PathCch (StripPrefix/RemoveBackslashEx/
 *   AddBackslashEx sizes, a root's backslash, buffer before range), Winsock options (SO_OOBINLINE on UDP,
 *   SO_MAX_MSG_SIZE of IPv6, IP_TTL of an IPv6-only socket, default TTL 128, zero-length BOOL, FIONREAD and
 *   SO_RCVBUF), a write-only mailslot client's read, NumberOfLinks of a directory, FileModeInformation,
 *   UCRT _mkgmtime64/_mktime64 errno.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <oleauto.h>
#include <dwrite.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)
#define SENTINEL 0xE0E0E0E0u

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ dwrite */
static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const WCHAR *s_text; static UINT32 s_len; static IDWriteNumberSubstitution *s_subst;
static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (pos >= s_len) { *t = NULL; *n = 0; } else { *t = s_text + pos; *n = s_len - pos; } return S_OK; }
static HRESULT STDMETHODCALLTYPE src_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (!pos || pos > s_len) { *t = NULL; *n = 0; } else { *t = s_text; *n = pos; } return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dir(IDWriteTextAnalysisSource *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l) { (void)s; *n = s_len - pos; *l = L"en-us"; return S_OK; }
static HRESULT STDMETHODCALLTYPE src_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **ns)
{ (void)s; *n = s_len > pos ? s_len - pos : 0; *ns = s_subst; if (s_subst) IDWriteNumberSubstitution_AddRef(s_subst); return S_OK; }
static IDWriteTextAnalysisSourceVtbl src_vtbl = { src_qi, src_ref, src_ref, src_at, src_before, src_dir, src_loc, src_num };
static IDWriteTextAnalysisSource g_src = { &src_vtbl };

static int k_runs; static DWRITE_SCRIPT_ANALYSIS k_sa[8]; static UINT32 k_rpos[8], k_rlen[8];
static DWRITE_LINE_BREAKPOINT k_bp[32]; static UINT32 k_bp_len;
static int k_subst; static UINT32 k_spos, k_slen;
static HRESULT STDMETHODCALLTYPE snk_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE snk_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE snk_script(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{ (void)s; if (k_runs < 8) { k_sa[k_runs] = *sa; k_rpos[k_runs] = pos; k_rlen[k_runs] = len; } k_runs++; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_breaks(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *b)
{ (void)s; (void)pos; k_bp_len = len; memcpy(k_bp, b, (len < 32 ? len : 32) * sizeof *b); return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_bidi(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, UINT8 e, UINT8 r)
{ (void)s; (void)pos; (void)len; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_subst(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *ns)
{ (void)s; (void)ns; k_subst++; k_spos = pos; k_slen = len; return S_OK; }
static IDWriteTextAnalysisSinkVtbl snk_vtbl = { snk_qi, snk_ref, snk_ref, snk_script, snk_breaks, snk_bidi, snk_subst };
static IDWriteTextAnalysisSink g_snk = { &snk_vtbl };
static void set_text(const WCHAR *t) { s_text = t; s_len = (UINT32)wcslen(t); }

static void test_dwrite(void)
{
    IDWriteFactory *f = NULL;
    IDWriteTextAnalyzer *a = NULL;
    if (DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&f) != S_OK || !f) { CHECK(0, "DWriteCreateFactory"); return; }
    if (IDWriteFactory_CreateTextAnalyzer(f, &a) != S_OK || !a) { CHECK(0, "CreateTextAnalyzer"); IDWriteFactory_Release(f); return; }

    /* script ids 0 (Unknown) and 1 (Common): only weak characters, and a run without visuals */
    set_text(L"123"); k_runs = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &g_src, 0, s_len, &g_snk) == S_OK && k_runs == 1 && k_sa[0].script == 0 &&
          k_sa[0].shapes == DWRITE_SCRIPT_SHAPES_DEFAULT, "digits: runs %d script %u", k_runs, k_sa[0].script);
    set_text(L"\r\n"); k_runs = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &g_src, 0, s_len, &g_snk) == S_OK && k_runs == 1 && k_sa[0].script == 1 &&
          k_sa[0].shapes == DWRITE_SCRIPT_SHAPES_NO_VISUAL, "controls: runs %d script %u shapes %u", k_runs, k_sa[0].script, k_sa[0].shapes);
    set_text(L"abc"); k_runs = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &g_src, 0, s_len, &g_snk) == S_OK && k_runs == 1 && k_sa[0].script > 1, "Latin is a real script");

    /* NBSP is whitespace; the edges of a range with text around it have no condition of their own */
    set_text(L"a\x00a0" L"b cd");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &g_src, 0, s_len, &g_snk) == S_OK && k_bp_len == s_len && k_bp[1].isWhitespace,
          "NBSP isWhitespace");
    CHECK(k_bp[0].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK, "text start keeps its condition");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &g_src, 2, 3, &g_snk) == S_OK && k_bp_len == 3, "sub-range");
    CHECK(k_bp[0].breakConditionBefore == DWRITE_BREAK_CONDITION_NEUTRAL && k_bp[2].breakConditionAfter == DWRITE_BREAK_CONDITION_NEUTRAL,
          "range edges NEUTRAL: %d %d", k_bp[0].breakConditionBefore, k_bp[2].breakConditionAfter);
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &g_src, 2, s_len - 2, &g_snk) == S_OK &&
          k_bp[s_len - 3].breakConditionAfter != DWRITE_BREAK_CONDITION_NEUTRAL, "the text's end keeps its condition");

    /* CreateNumberSubstitution takes any locale; a missing one only with METHOD_NONE */
    IDWriteNumberSubstitution *ns = NULL;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"", FALSE, &ns) == S_OK && ns, "CONTEXTUAL \"\"");
    if (ns) { IDWriteNumberSubstitution_Release(ns); ns = NULL; }
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL, L"xx-invalid-locale", TRUE, &ns) == S_OK && ns,
          "TRADITIONAL unknown locale");
    if (ns) { IDWriteNumberSubstitution_Release(ns); ns = NULL; }
    ns = (IDWriteNumberSubstitution *)(INT_PTR)1;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, NULL, FALSE, &ns) == E_INVALIDARG && !ns, "NULL locale");
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL + 1, L"en-us", FALSE, &ns) == E_INVALIDARG, "bad method");

    /* AnalyzeNumberSubstitution reports the digit runs a substitution changes, nothing else */
    IDWriteNumberSubstitution *none = NULL, *nat = NULL;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"en-us", FALSE, &none) == S_OK, "NONE");
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-eg", FALSE, &nat) == S_OK, "NATIONAL ar-eg");
    set_text(L"abc 123 x");
    s_subst = none; k_subst = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &g_src, 0, s_len, &g_snk) == S_OK && k_subst == 0, "NONE: %d calls", k_subst);
    s_subst = nat; k_subst = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &g_src, 0, s_len, &g_snk) == S_OK && k_subst == 1 && k_spos == 4 && k_slen == 3,
          "NATIONAL: %d calls (%u,%u)", k_subst, k_spos, k_slen);
    set_text(L"abc"); k_subst = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &g_src, 0, s_len, &g_snk) == S_OK && k_subst == 0, "no digits");
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &g_src, 0, 0, &g_snk) == S_OK, "empty range");
    s_subst = NULL;
    if (none) IDWriteNumberSubstitution_Release(none);
    if (nat) IDWriteNumberSubstitution_Release(nat);
    IDWriteTextAnalyzer_Release(a);
    IDWriteFactory_Release(f);
}

/* ------------------------------------------------------------------ oleaut32 */
static DECIMAL dec(LONGLONG v, BYTE scale)
{
    DECIMAL d;
    memset(&d, 0, sizeof d);
    d.scale = scale;
    d.sign = v < 0 ? DECIMAL_NEG : 0;
    d.Lo64 = (ULONGLONG)(v < 0 ? -v : v);
    return d;
}
static void test_oleaut(void)
{
    DECIMAL a, b, r;
    /* zero operands take the general path: scales align, signs stay */
    a = dec(0, 4); b = dec(-1, 0);
    CHECK(VarDecSub(&a, &b, &r) == S_OK && r.scale == 4 && r.Lo64 == 10000 && !r.sign && !r.Hi32, "0.0000 - -1: %u %llu %u",
          r.scale, (unsigned long long)r.Lo64, r.sign);
    a = dec(0, 0); b = dec(0, 2);
    CHECK(VarDecAdd(&a, &b, &r) == S_OK && r.scale == 2 && !r.Lo64 && !r.sign, "0 + 0.00");
    /* a zero sum of equal scales: the left operand's sign on x64, the right one's on x86 */
    a = dec(-5, 0); b = dec(5, 0);
    CHECK(VarDecAdd(&a, &b, &r) == S_OK && !r.Lo64 && r.sign == (sizeof(void *) == 8 ? DECIMAL_NEG : 0), "-5 + 5 sign %u", r.sign);
    /* signed zero products and quotients */
    a = dec(-1, 0); b = dec(0, 0);
    CHECK(VarDecMul(&a, &b, &r) == S_OK && !r.Lo64 && r.sign == DECIMAL_NEG, "-1 * 0 sign %u", r.sign);
    a = dec(3, 1); b = dec(0, 2);
    CHECK(VarDecMul(&a, &b, &r) == S_OK && !r.Lo64 && !r.sign && r.scale == 3, "0.3 * 0.00 scale %u", r.scale);
    a = dec(0, 0); b = dec(-1, 0);
    CHECK(VarDecDiv(&a, &b, &r) == S_OK && !r.Lo64 && r.sign == DECIMAL_NEG, "0 / -1 sign %u", r.sign);
    a = dec(0, 0); b = dec(2, 0);
    CHECK(VarDecDiv(&a, &b, &r) == S_OK && !r.Lo64 && !r.sign, "0 / 2");
    CHECK(VarDecDiv(&b, &a, &r) == DISP_E_DIVBYZERO, "2 / 0");
    /* VarR8Round of a value that rounds to zero: +0 on x64, -0 on x86 */
    double d = 1.0;
    CHECK(VarR8Round(-0.4, 0, &d) == S_OK && d == 0.0 && (signbit(d) != 0) == (sizeof(void *) == 4), "VarR8Round(-0.4) sign %d", signbit(d) != 0);
    CHECK(VarR8Round(-2.5, 0, &d) == S_OK && d == -2.0, "VarR8Round(-2.5)");
    CHECK(VarR8Round(1.0, -1, &d) == E_INVALIDARG, "negative decimals");
}

/* ------------------------------------------------------------------ crypt32 CryptMsg */
#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static BYTE s_out[4096]; static DWORD s_out_n;
static BOOL WINAPI acc_out(const void *arg, BYTE *p, DWORD n, BOOL final)
{
    (void)arg; (void)final;
    if (s_out_n + n > sizeof s_out) return FALSE;
    memcpy(s_out + s_out_n, p, n); s_out_n += n;
    return TRUE;
}
static int contains(const BYTE *h, DWORD hn, const BYTE *n, DWORD nn)
{
    for (DWORD i = 0; i + nn <= hn; i++) if (!memcmp(h + i, n, nn)) return 1;
    return 0;
}
static DWORD param_dword(HCRYPTMSG h, DWORD p)
{
    DWORD v = 0xFFFF, l = sizeof v;
    return CryptMsgGetParam(h, p, 0, &v, &l) ? v : 0xFFFF;
}
static void test_cms(void)
{
    BYTE buf[512];
    DWORD l;
    /* an empty [0] EXPLICIT */
    static const BYTE empty_x[] = { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x00 };
    HCRYPTMSG h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    SetLastError(SENTINEL);
    CHECK(h && !CryptMsgUpdate(h, empty_x, sizeof empty_x, TRUE) && GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT, "empty [0]");
    CryptMsgClose(h);
    /* a failed signed update leaves its type; the content is not there (ERROR_INVALID_DATA) */
    static const BYTE bad_signed[] = { 0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x02, 0x04, 0x00 };
    static const BYTE data_msg[] = { 0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x03, 0x04, 0x01, 'A' };
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    CHECK(h && !CryptMsgUpdate(h, bad_signed, sizeof bad_signed, TRUE), "bad signed");
    CHECK(param_dword(h, CMSG_TYPE_PARAM) == CMSG_SIGNED, "type kept: %lu", param_dword(h, CMSG_TYPE_PARAM));
    l = sizeof buf; SetLastError(SENTINEL);
    CHECK(!CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && GetLastError() == ERROR_INVALID_DATA, "signed CONTENT before decoding");
    CHECK(CryptMsgUpdate(h, data_msg, sizeof data_msg, TRUE) && param_dword(h, CMSG_TYPE_PARAM) == CMSG_DATA, "next update reads a ContentInfo");
    l = sizeof buf;
    CHECK(CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 1 && buf[0] == 'A', "data content");
    CryptMsgClose(h);
    /* CONTENT of a data message before anything was decoded: the access violation Windows takes */
    h = CryptMsgOpenToDecode(ENC, 0, CMSG_DATA, 0, NULL, NULL);
    l = sizeof buf; SetLastError(SENTINEL);
    CHECK(h && !CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "data CONTENT early: %lx", GetLastError());
    CryptMsgClose(h);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    l = sizeof buf; SetLastError(SENTINEL);
    CHECK(h && !CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && GetLastError() == (DWORD)CRYPT_E_INVALID_MSG_TYPE, "untyped CONTENT early");
    CryptMsgClose(h);

    /* an explicitly named inner content type takes one encoded element */
    CMSG_SIGNED_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei); sei.cbSize = sizeof sei;
    static const BYTE der_a[] = { 0x04, 0x01, 'A' };
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, (LPSTR)szOID_RSA_data, NULL);
    SetLastError(SENTINEL);
    CHECK(h && !CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE) && GetLastError() == (DWORD)CRYPT_E_UNEXPECTED_ENCODING, "inner not DER");
    CryptMsgClose(h);
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, (LPSTR)"1.2.3.4", NULL);
    CHECK(h && CryptMsgUpdate(h, der_a, sizeof der_a, TRUE), "inner DER");
    CryptMsgClose(h);
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE), "no inner type: raw data");
    CryptMsgClose(h);

    /* streamed with a known length: DER throughout */
    CMSG_STREAM_INFO si = { 5, acc_out, NULL };
    s_out_n = 0;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_SIGNED, &sei, NULL, &si);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE), "definite stream");
    CryptMsgClose(h);
    CHECK(s_out_n > 2 && s_out[0] == 0x30 && s_out[1] < 0x80 && s_out[1] + 2u == s_out_n, "definite: %lu bytes, %02x %02x", s_out_n, s_out[0], s_out[1]);
    h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
    l = sizeof buf;
    CHECK(h && CryptMsgUpdate(h, s_out, s_out_n, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, buf, &l) && l == 5 && !memcmp(buf, "hello", 5),
          "definite stream decodes");
    CryptMsgClose(h);
    /* detached, unknown length: the encapsulated ContentInfo is indefinite too */
    static const BYTE det_encap[] = { 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x00, 0x00 };
    CMSG_STREAM_INFO si2 = { CMSG_INDEFINITE_LENGTH, acc_out, NULL };
    s_out_n = 0;
    h = CryptMsgOpenToEncode(ENC, CMSG_DETACHED_FLAG, CMSG_SIGNED, &sei, NULL, &si2);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"hello", 5, TRUE), "detached stream");
    CryptMsgClose(h);
    CHECK(contains(s_out, s_out_n, det_encap, sizeof det_encap), "detached encap 30 80 ... 00 00");

    /* VERIFY_HASH with a digest of another size: FALSE, no error code */
    CMSG_HASHED_ENCODE_INFO hi;
    memset(&hi, 0, sizeof hi); hi.cbSize = sizeof hi; hi.HashAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    BYTE msg[256]; DWORD ml = sizeof msg;
    h = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    CHECK(h && CryptMsgUpdate(h, (const BYTE *)"A", 1, TRUE) && CryptMsgGetParam(h, CMSG_CONTENT_PARAM, 0, msg, &ml), "hashed encode");
    CryptMsgClose(h);
    if (ml > 40 && ml < 128 && msg[1] < 0x80 && msg[13] == 0xa0 && msg[14] < 0x80 && msg[15] == 0x30 && msg[16] < 0x80 &&
        msg[ml - 22] == 0x04 && msg[ml - 21] == 0x14) {
        msg[1]--; msg[14]--; msg[16]--; msg[ml - 21] = 0x13; ml--;   /* a 19-byte digest */
        h = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        CHECK(h && CryptMsgUpdate(h, msg, ml, TRUE), "short digest decodes");
        SetLastError(SENTINEL);
        CHECK(!CryptMsgControl(h, 0, CMSG_CTRL_VERIFY_HASH, NULL) && GetLastError() == SENTINEL, "VERIFY_HASH short digest: gle %lx", GetLastError());
        CryptMsgClose(h);
    } else CHECK(0, "hashed message layout (%lu bytes)", ml);
}

/* ------------------------------------------------------------------ user32 / gdi32 */
static void test_menu(void)
{
    HMENU m = CreatePopupMenu();
    WCHAR buf[8];
    CHECK(m && AppendMenuW(m, MF_STRING, 100, L"a") && AppendMenuW(m, MF_STRING, 101, L"b") && AppendMenuW(m, MF_STRING, 102, L"c"), "menu");
    /* GetMenuString failures empty the buffer */
    wmemset(buf, L'#', 8); SetLastError(SENTINEL);
    CHECK(GetMenuStringW((HMENU)(ULONG_PTR)0x1234560, 0, buf, 8, MF_BYPOSITION) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && !buf[0] && buf[1] == L'#',
          "bad menu");
    wmemset(buf, L'#', 8); SetLastError(SENTINEL);
    CHECK(GetMenuStringW(m, 3, buf, 8, MF_BYPOSITION) == 0 && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND && !buf[0], "bad position");
    wmemset(buf, L'#', 8); SetLastError(SENTINEL);
    CHECK(GetMenuStringW(m, 105, buf, 0, MF_BYCOMMAND) == 0 && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND && buf[0] == L'#', "no buffer: untouched");
    char abuf[8]; memset(abuf, '#', sizeof abuf); SetLastError(SENTINEL);
    CHECK(GetMenuStringA(m, 105, abuf, 8, MF_BYCOMMAND) == 0 && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND && !abuf[0], "A: bad item");
    CHECK(GetMenuStringW(m, 101, buf, 8, MF_BYCOMMAND) == 1 && !wcscmp(buf, L"b"), "GetMenuString");

    /* CheckMenuRadioItem: a missing item of the range is ERROR_MENU_ITEM_NOT_FOUND, a check outside it no error */
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 1, 1, 5, MF_BYPOSITION) && GetLastError() == SENTINEL, "check outside the range");
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 1, 3, 3, MF_BYPOSITION) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND, "position 3 missing");
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 4, 6, 4, MF_BYPOSITION) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND, "all missing");
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 100, 100, 104, MF_BYCOMMAND) && GetLastError() == SENTINEL, "by command, check outside");
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 103, 105, 103, MF_BYCOMMAND) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND, "by command, missing");
    SetLastError(SENTINEL);
    CHECK(!CheckMenuRadioItem(m, 100, 110, 104, MF_BYCOMMAND) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND, "by command, range past the items");
    CHECK(CheckMenuRadioItem(m, 0, 2, 1, MF_BYPOSITION) && (GetMenuState(m, 101, MF_BYCOMMAND) & MF_CHECKED), "CheckMenuRadioItem");

    /* a separator is grayed and disabled and never radio-checked or right-justified */
    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
    mii.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID; mii.fType = MFT_SEPARATOR; mii.fState = MFS_DEFAULT; mii.wID = 105;
    CHECK(InsertMenuItemW(m, 3, TRUE, &mii), "insert separator");
    memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii;
    mii.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID; mii.fType = MFT_STRING | MFT_RADIOCHECK | MFT_RIGHTJUSTIFY; mii.wID = 106;
    CHECK(InsertMenuItemW(m, 4, TRUE, &mii), "insert textless item");
    memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii; mii.fMask = MIIM_FTYPE | MIIM_STATE;
    CHECK(GetMenuItemInfoW(m, 105, FALSE, &mii) && mii.fType == MFT_SEPARATOR && mii.fState == (MFS_DEFAULT | MFS_GRAYED | MFS_DISABLED),
          "separator: type %x state %x", mii.fType, mii.fState);
    memset(&mii, 0, sizeof mii); mii.cbSize = sizeof mii; mii.fMask = MIIM_FTYPE | MIIM_STATE;
    CHECK(GetMenuItemInfoW(m, 106, FALSE, &mii) && mii.fType == MFT_SEPARATOR && (mii.fState & 3) == 3, "textless: type %x state %x", mii.fType, mii.fState);
    CHECK(EnableMenuItem(m, 105, MF_BYCOMMAND | MF_GRAYED) == (MF_GRAYED | MF_DISABLED), "separator was grayed and disabled");
    DestroyMenu(m);

    /* CreateAcceleratorTableW: no table with a valid count fails without an error code */
    ACCEL acc = { FVIRTKEY | FCONTROL, 'A', 1000 };
    SetLastError(SENTINEL);
    CHECK(!CreateAcceleratorTableW(NULL, 5) && GetLastError() == SENTINEL, "NULL table");
    SetLastError(SENTINEL);
    CHECK(!CreateAcceleratorTableW(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL, 0");
    SetLastError(SENTINEL);
    CHECK(!CreateAcceleratorTableW(&acc, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "count 0");
    HACCEL ha = CreateAcceleratorTableW(&acc, 1);
    CHECK(ha != NULL, "CreateAcceleratorTableW");
    if (ha) DestroyAcceleratorTable(ha);

    /* SetPolyFillMode takes an undefined mode and returns the previous one */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc && SetPolyFillMode(dc, WINDING) == ALTERNATE, "WINDING");
    CHECK(SetPolyFillMode(dc, 7) == WINDING && GetPolyFillMode(dc) == 7, "mode 7");
    /* Win11 26100 (sweep86 gdi_poly_el.099/113) stores mode 0 too */
    CHECK(SetPolyFillMode(dc, 0) == 7 && GetPolyFillMode(dc) == 0, "mode 0");
    CHECK(SetPolyFillMode(dc, ALTERNATE) == 0, "back to ALTERNATE");
    CHECK(SetPolyFillMode(NULL, ALTERNATE) == 0, "no DC");
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ PathCch */
typedef HRESULT (WINAPI *strip_t)(WCHAR *, size_t);
typedef HRESULT (WINAPI *bsx_t)(WCHAR *, size_t, WCHAR **, size_t *);
typedef HRESULT (WINAPI *canon_t)(WCHAR *, size_t, const WCHAR *, ULONG);
static WCHAR s_big[40000];
static void test_pathcch(void)
{
    const char *dll = "api-ms-win-core-path-l1-1-0.dll";
    strip_t strip = (strip_t)gp(dll, "PathCchStripPrefix");
    bsx_t rmbs = (bsx_t)gp(dll, "PathCchRemoveBackslashEx"), addbs = (bsx_t)gp(dll, "PathCchAddBackslashEx");
    canon_t canon = (canon_t)gp(dll, "PathCchCanonicalizeEx");
    if (!strip || !rmbs || !addbs || !canon) { CHECK(0, "PathCch exports"); return; }
    WCHAR *end; size_t rem;
    /* StripPrefix: nothing to strip is S_FALSE whatever the size */
    wcscpy(s_big, L"a\\b\\cdef");
    CHECK(strip(s_big, 1) == S_FALSE && strip(s_big, 4) == S_FALSE, "no prefix, small cch");
    CHECK(strip(s_big, 0) == E_INVALIDARG && strip(s_big, 32769) == E_INVALIDARG, "cch 0 / 32769");
    wcscpy(s_big, L"\\\\?\\C:\\x");
    CHECK(strip(s_big, 32768) == S_OK && !wcscmp(s_big, L"C:\\x"), "\\\\?\\C:");
    /* RemoveBackslashEx: a root keeps its backslash, the end points at it */
    wcscpy(s_big, L"C:\\");
    CHECK(rmbs(s_big, MAX_PATH, &end, &rem) == S_FALSE && end == s_big + 2 && rem == MAX_PATH - 2 && !wcscmp(s_big, L"C:\\"),
          "root: end %d rem %zu", (int)(end ? end - s_big : -1), rem);
    wcscpy(s_big, L"C:\\a\\");
    CHECK(rmbs(s_big, 32769, &end, &rem) == S_OK && end == s_big + 4 && rem == 32769 - 4, "cch 32769");
    CHECK(rmbs(s_big, 1, &end, &rem) == E_INVALIDARG && !end && !rem, "cch 1");
    CHECK(rmbs(s_big, 0, NULL, NULL) == E_INVALIDARG, "cch 0");
    /* AddBackslashEx: sizes past PATHCCH_MAX_CCH are fine, too small ones STRSAFE_E_INSUFFICIENT_BUFFER */
    wcscpy(s_big, L"C:\\a");
    CHECK(addbs(s_big, 32769, &end, &rem) == S_OK && end == s_big + 5 && rem == 32769 - 5 && !wcscmp(s_big, L"C:\\a\\"), "add, cch 32769");
    CHECK(addbs(s_big, 1, NULL, NULL) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "add, cch 1");
    CHECK(addbs(s_big, 0, NULL, NULL) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "add, cch 0");
    /* CanonicalizeEx: a long path into a small buffer is a buffer error first */
    static WCHAR lp[1200], out[16];
    wcscpy(lp, L"C:\\");
    for (int i = 0; i < 60; i++) wcscat(lp, L"segment_x\\");
    wcscat(lp, L"..\\end.dat");
    out[0] = L'#';
    CHECK(canon(out, 1, lp, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && !out[0], "long path, cch 1");
    CHECK(canon(out, 0, lp, 0) == E_INVALIDARG, "cch 0");
}

/* ------------------------------------------------------------------ Winsock options */
static void test_sockopts(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) { CHECK(0, "WSAStartup"); return; }
    int v = 0, len = sizeof v, one = 1;
    SOCKET u4 = socket(AF_INET, SOCK_DGRAM, 0), t4 = socket(AF_INET, SOCK_STREAM, 0), u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(u4 != INVALID_SOCKET && t4 != INVALID_SOCKET, "sockets");
    /* SO_OOBINLINE: TCP only */
    CHECK(setsockopt(u4, SOL_SOCKET, SO_OOBINLINE, (char *)&one, 4) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "UDP set OOBINLINE");
    CHECK(setsockopt(u4, SOL_SOCKET, SO_OOBINLINE, (char *)&one, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "UDP set OOBINLINE, optlen 0");
    len = sizeof v;
    CHECK(getsockopt(u4, SOL_SOCKET, SO_OOBINLINE, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "UDP get OOBINLINE");
    CHECK(setsockopt(t4, SOL_SOCKET, SO_OOBINLINE, (char *)&one, 4) == 0, "TCP OOBINLINE");
    /* SO_BROADCAST with optlen 0 still takes the value */
    CHECK(setsockopt(u4, SOL_SOCKET, SO_BROADCAST, (char *)&one, 0) == 0, "BROADCAST, optlen 0");
    v = 0; len = sizeof v;
    CHECK(getsockopt(u4, SOL_SOCKET, SO_BROADCAST, (char *)&v, &len) == 0 && v == 1, "BROADCAST read back %d", v);
    /* SO_MAX_MSG_SIZE and the default TTL */
    v = 0; len = sizeof v;
    CHECK(getsockopt(u4, SOL_SOCKET, SO_MAX_MSG_SIZE, (char *)&v, &len) == 0 && v == 65507, "v4 max msg %d", v);
    v = 0; len = sizeof v;
    CHECK(getsockopt(u4, IPPROTO_IP, IP_TTL, (char *)&v, &len) == 0 && v == 128, "default TTL %d", v);
    int ttl = 33;
    CHECK(setsockopt(u4, IPPROTO_IP, IP_TTL, (char *)&ttl, 4) == 0, "set TTL");
    v = 0; len = sizeof v;
    CHECK(getsockopt(u4, IPPROTO_IP, IP_TTL, (char *)&v, &len) == 0 && v == 33, "TTL %d", v);
    if (u6 != INVALID_SOCKET) {
        v = 0; len = sizeof v;
        CHECK(getsockopt(u6, SOL_SOCKET, SO_MAX_MSG_SIZE, (char *)&v, &len) == 0 && v == 65527, "v6 max msg %d", v);
        CHECK(setsockopt(u6, IPPROTO_IP, IP_TTL, (char *)&one, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "v6-only: IP_TTL");
        v = 0; len = sizeof v;
        CHECK(getsockopt(u6, IPPROTO_IP, IP_TTL, (char *)&v, &len) == 0 && v == 128, "v6 IP_TTL default %d", v);
        CHECK(setsockopt(u6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (char *)&one, 4) == 0, "hops 1");
        v = 0; len = sizeof v;
        CHECK(getsockopt(u6, IPPROTO_IP, IP_TTL, (char *)&v, &len) == 0 && v == 1, "v6 IP_TTL is the hop limit: %d", v);
        CHECK(setsockopt(u6, SOL_SOCKET, SO_OOBINLINE, (char *)&one, 4) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "v6 UDP OOBINLINE");
        closesocket(u6);
    } else printf("note: no IPv6 socket, its checks are skipped\n");

    /* FIONREAD of a datagram socket: no more than the SO_RCVBUF the program set */
    struct sockaddr_in sa; int sl = sizeof sa;
    memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    char data[155], rb[256];
    memset(data, 'x', sizeof data);
    CHECK(bind(u4, (struct sockaddr *)&sa, sizeof sa) == 0 && getsockname(u4, (struct sockaddr *)&sa, &sl) == 0, "bind");
    for (int pass = 0; pass < 2; pass++) {
        if (pass) { int rcv = 1; CHECK(setsockopt(u4, SOL_SOCKET, SO_RCVBUF, (char *)&rcv, 4) == 0, "SO_RCVBUF 1"); }
        CHECK(sendto(u4, data, sizeof data, 0, (struct sockaddr *)&sa, sizeof sa) == (int)sizeof data, "sendto");
        fd_set rs; FD_ZERO(&rs); FD_SET(u4, &rs);
        struct timeval tv = { 2, 0 };
        CHECK(select(0, &rs, NULL, NULL, &tv) == 1, "readable");
        u_long q = 0;
        CHECK(ioctlsocket(u4, FIONREAD, &q) == 0 && q == (pass ? 1u : sizeof data), "FIONREAD pass %d: %lu", pass, q);
        CHECK(recv(u4, rb, sizeof rb, 0) == (int)sizeof data, "the whole datagram");
    }
    closesocket(u4); closesocket(t4);
    WSACleanup();
}

/* ------------------------------------------------------------------ files: mailslot, NT information */
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef LONG (WINAPI *ntinfo_t)(HANDLE, IOSB_ *, void *, ULONG, int);
typedef struct { LARGE_INTEGER alloc, eof; ULONG links; BOOLEAN delete_pending, directory; } STD_INFO_;
static void test_files(void)
{
    /* reading through a write-only mailslot client */
    WCHAR name[64];
    swprintf(name, 64, L"\\\\.\\mailslot\\tt_wave1015_%lu", GetCurrentProcessId());
    HANDLE srv = CreateMailslotW(name, 0, 0, NULL);
    HANDLE cli = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "mailslot");
    char b[16]; DWORD got = 0;
    SetLastError(SENTINEL);
    CHECK(!ReadFile(cli, b, sizeof b, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "client read");
    CHECK(WriteFile(cli, "x", 1, &got, NULL) && got == 1 && ReadFile(srv, b, sizeof b, &got, NULL) && got == 1, "server read");
    CloseHandle(cli); CloseHandle(srv);

    ntinfo_t qif = (ntinfo_t)gp("ntdll.dll", "NtQueryInformationFile"), sif = (ntinfo_t)gp("ntdll.dll", "NtSetInformationFile");
    if (!qif || !sif) { CHECK(0, "ntdll exports"); return; }
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], sub[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lstt_wave1015_%lu", tmp, GetCurrentProcessId());
    swprintf(sub, MAX_PATH, L"%ls\\sub", dir);
    swprintf(file, MAX_PATH, L"%ls\\f.txt", dir);
    CHECK(CreateDirectoryW(dir, NULL) && CreateDirectoryW(sub, NULL), "directories");
    /* NumberOfLinks of a directory is 1 (a subdirectory does not add one) */
    HANDLE d = CreateFileW(dir, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    IOSB_ io; STD_INFO_ st; ULONG mode = 0;
    memset(&st, 0, sizeof st);
    CHECK(d != INVALID_HANDLE_VALUE && qif(d, &io, &st, sizeof st, 5) == 0 && st.links == 1 && st.directory, "dir links %lu", st.links);
    /* FileModeInformation: the synchronous bit must match the handle; only WRITE_THROUGH/SEQUENTIAL_ONLY/SYNC */
    mode = 0;
    CHECK(sif(d, &io, &mode, 4, 16) == (LONG)0xC000000D, "sync handle, mode 0");
    mode = 0x4;
    CHECK(sif(d, &io, &mode, 4, 16) == (LONG)0xC000000D, "sync handle, SEQUENTIAL_ONLY alone");
    mode = 0x20;
    CHECK(sif(d, &io, &mode, 4, 16) == 0, "sync handle, SYNCHRONOUS_IO_NONALERT");
    mode = 0x30;
    CHECK(sif(d, &io, &mode, 4, 16) == (LONG)0xC000000D, "both sync bits");
    mode = 0x1020;
    CHECK(sif(d, &io, &mode, 4, 16) == (LONG)0xC000000D, "DELETE_ON_CLOSE");
    CHECK(sif(d, &io, &mode, 2, 16) == (LONG)0xC0000004, "short buffer");
    mode = 0;
    CHECK(qif(d, &io, &mode, 4, 16) == 0 && mode == 0x20, "mode %lx", mode);
    if (d != INVALID_HANDLE_VALUE) CloseHandle(d);
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "overlapped file");
    mode = 0;
    CHECK(sif(f, &io, &mode, 4, 16) == 0, "overlapped handle, mode 0");
    mode = 0x2;
    CHECK(sif(f, &io, &mode, 4, 16) == 0, "overlapped handle, WRITE_THROUGH");
    mode = 0x20;
    CHECK(sif(f, &io, &mode, 4, 16) == (LONG)0xC000000D, "overlapped handle, a sync bit");
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    RemoveDirectoryW(sub); RemoveDirectoryW(dir);
}

/* ------------------------------------------------------------------ UCRT */
typedef struct { int sec, min, hour, mday, mon, year, wday, yday, isdst; } TM_;
static void test_ucrt(void)
{
    long long (__cdecl *mkgm)(TM_ *) = (long long (__cdecl *)(TM_ *))gp("ucrtbase.dll", "_mkgmtime64");
    long long (__cdecl *mk)(TM_ *) = (long long (__cdecl *)(TM_ *))gp("ucrtbase.dll", "_mktime64");
    int *(__cdecl *err)(void) = (int *(__cdecl *)(void))gp("ucrtbase.dll", "_errno");
    if (!mkgm || !mk || !err) { CHECK(0, "ucrtbase exports"); return; }
    /* year 3022: out of range, EINVAL, the fields as they were */
    TM_ t = { 1, 2, 14, 54, 8, 1122, 0, 0, 0 }, o = t;
    *err() = 0;
    CHECK(mkgm(&t) == -1 && *err() == EINVAL && !memcmp(&t, &o, sizeof t), "_mkgmtime64(3022): errno %d", *err());
    TM_ t2 = { 0, 0, 12, 1, 0, 1122, 0, 0, -1 };
    *err() = 0;
    CHECK(mk(&t2) == -1 && *err() == EINVAL, "_mktime64(3022): errno %d", *err());
    TM_ ok = { 0, 0, 0, 1, 0, 100, 0, 0, 0 };
    *err() = 0;
    CHECK(mkgm(&ok) == 946684800LL && *err() == 0, "_mkgmtime64(2000)");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_dwrite();
    test_oleaut();
    test_cms();
    test_menu();
    test_pathcch();
    test_sockopts();
    test_files();
    test_ucrt();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1015 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1015 OK\n");
    return 0;
}
