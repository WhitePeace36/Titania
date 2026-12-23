/* Wave 1013: Win11 26100 parity for Sweep Packs 67 and 68 (tools/win_probe/sweep6{7,8}_oracle.c):
 *   Uniscribe (complex controls, ScriptBreak tab/Arabic, itemize count resets, digit substitution, number
 *   terminators, neutral merging, SSA without glyphs), crypt32 memory stores (SHA-1 cache, CRYPT_E_NOT_FOUND
 *   left on success, save/reload order), ShellLink (GetPath sizes, show command, header of a failed load),
 *   PSGetPropertyKeyFromName case, WIC CopyPixels empty rect, D2D ellipse area, RichEdit (negative lines,
 *   reversed selections, EM_REPLACESEL and the limit, empty undo, default paragraph format, alignment),
 *   httpapi (uninitialised query, HttpTerminate(4), Binding query), NET_LUID names (loopback_0, short buffers),
 *   bcrypt (provider name before flags, ECDSA empty hash, AES-ECB odd length), CreateEnvironmentBlock's last
 *   error, PowerDeterminePlatformRoleEx revisions, CallNtPowerInformation levels 11/12.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <richedit.h>
#include <usp10.h>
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

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}
#define VCALL(o, idx, ty) ((ty)((*(void ***)(o))[(idx)]))

/* ------------------------------------------------------------------ usp10 */
typedef HRESULT (WINAPI *itemize_t)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
typedef HRESULT (WINAPI *itemize_ot_t)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *,
                                       OPENTYPE_TAG *, int *);
typedef HRESULT (WINAPI *break_t)(const WCHAR *, int, const SCRIPT_ANALYSIS *, SCRIPT_LOGATTR *);
typedef HRESULT (WINAPI *cplx_t)(const WCHAR *, int, DWORD);
typedef HRESULT (WINAPI *ssa_t)(HDC, const void *, int, int, int, DWORD, int, SCRIPT_CONTROL *, SCRIPT_STATE *, const int *,
                                SCRIPT_TABDEF *, const BYTE *, SCRIPT_STRING_ANALYSIS *);
typedef const int *(WINAPI *outch_t)(SCRIPT_STRING_ANALYSIS);
typedef HRESULT (WINAPI *ssfree_t)(SCRIPT_STRING_ANALYSIS *);

static void breaks(break_t brk, itemize_t item, const WCHAR *t, SCRIPT_LOGATTR *la)
{
    SCRIPT_ITEM it[16];
    SCRIPT_STATE st = { 0 };
    int n = (int)wcslen(t), cnt = 0;
    memset(la, 0, sizeof(SCRIPT_LOGATTR) * (size_t)n);
    if (item(t, n, 15, NULL, &st, it, &cnt) != S_OK) { CHECK(0, "itemize for ScriptBreak"); return; }
    for (int i = 0; i < cnt; i++)
        CHECK(brk(t + it[i].iCharPos, it[i + 1].iCharPos - it[i].iCharPos, &it[i].a, la + it[i].iCharPos) == S_OK, "ScriptBreak");
}

static void test_usp10(void)
{
    itemize_t item = (itemize_t)gp("usp10.dll", "ScriptItemize");
    itemize_ot_t item_ot = (itemize_ot_t)gp("usp10.dll", "ScriptItemizeOpenType");
    break_t brk = (break_t)gp("usp10.dll", "ScriptBreak");
    cplx_t cplx = (cplx_t)gp("usp10.dll", "ScriptIsComplex");
    ssa_t ssa = (ssa_t)gp("usp10.dll", "ScriptStringAnalyse");
    outch_t outch = (outch_t)gp("usp10.dll", "ScriptString_pcOutChars");
    ssfree_t ssfree = (ssfree_t)gp("usp10.dll", "ScriptStringFree");
    CHECK(item && item_ot && brk && cplx && ssa && outch && ssfree, "usp10 exports");
    if (!item || !item_ot || !brk || !cplx || !ssa || !outch || !ssfree) return;
    static const WCHAR hello[] = L"Hello world 123", ctl[] = L"a\tb\r\nc d-e", pct[] = L"12.5% \x0661\x0662\x0663 (x)";
    static const WCHAR ar[] = L"\x0627\x0644\x0633\x0644\x0627\x0645 \x05E9\x05DC\x05D5\x05DD abc";
    SCRIPT_ITEM it[67];
    OPENTYPE_TAG tags[67];
    SCRIPT_CONTROL sc;
    SCRIPT_STATE st;
    int cnt;

    /* control characters are complex (their script's fComplex), alone too */
    CHECK(cplx(ctl, 5, SIC_COMPLEX) == S_OK, "ScriptIsComplex(a\\tb\\r\\n) complex");
    CHECK(cplx(L"\x01", 1, SIC_COMPLEX) == S_OK, "ScriptIsComplex(U+0001) complex");
    CHECK(cplx(L"abc", 3, SIC_COMPLEX) == S_FALSE, "ScriptIsComplex(abc) not complex");

    /* ScriptItemize resets the count on every failure; ScriptItemizeOpenType only on a full buffer */
    memset(&sc, 0, sizeof sc); memset(&st, 0, sizeof st);
    cnt = -1; CHECK(item(hello, 0, 64, &sc, &st, it, &cnt) == E_INVALIDARG && cnt == 0, "itemize len 0: count %d", cnt);
    cnt = -1; CHECK(item(hello, 9, 1, &sc, &st, it, &cnt) == E_INVALIDARG && cnt == 0, "itemize max 1: count %d", cnt);
    cnt = -1; CHECK(item(NULL, 9, 16, &sc, &st, it, &cnt) == E_INVALIDARG && cnt == 0, "itemize NULL text: count %d", cnt);
    cnt = -1; CHECK(item_ot(hello, 7, 2, &sc, &st, it, NULL, &cnt) == E_INVALIDARG && cnt == -1, "itemize_ot NULL tags: count %d", cnt);
    st.uBidiLevel = 1;
    cnt = -1; CHECK(item_ot(pct, 13, 2, &sc, &st, it, tags, &cnt) == E_OUTOFMEMORY && cnt == 0, "itemize_ot full: count %d", cnt);
    st.uBidiLevel = 0;

    /* fDigitSubstitute: the digits of an LTR paragraph get their own level-2 item */
    st.fDigitSubstitute = 1;
    cnt = 0;
    CHECK(item_ot(hello, 15, 64, &sc, &st, it, tags, &cnt) == S_OK && cnt == 2 && it[1].iCharPos == 12 && it[1].a.s.uBidiLevel == 2,
          "digit substitution: %d items, [1] at %d level %u", cnt, it[1].iCharPos, (unsigned)it[1].a.s.uBidiLevel);
    st.fDigitSubstitute = 0;

    /* UAX#9 W5: '%' after a number joins it ("12.5%" is one item) */
    sc.fMergeNeutralItems = 1;
    cnt = 0;
    CHECK(item_ot(pct, 13, 16, &sc, &st, it, tags, &cnt) == S_OK && cnt == 4 && it[1].iCharPos == 5,
          "12.5%%: %d items, [1] at %d", cnt, it[1].iCharPos);
    /* fMergeNeutralItems without bidi: controls split the run, neutrals take their strong neighbour's script */
    cnt = 0;
    CHECK(item_ot(ctl, 10, 64, &sc, &st, it, tags, &cnt) == S_OK && cnt == 6 && it[5].iCharPos == 5 && it[6].iCharPos == 10,
          "merge neutrals: %d items", cnt);
    sc.fMergeNeutralItems = 0;

    /* ScriptBreak: a tab is no white space; an Arabic run starts with a soft break */
    SCRIPT_LOGATTR la[32];
    breaks(brk, item, ctl, la);
    CHECK(!la[1].fWhiteSpace && la[1].fCharStop, "tab: ws=%u stop=%u", (unsigned)la[1].fWhiteSpace, (unsigned)la[1].fCharStop);
    CHECK(la[6].fWhiteSpace, "space is white space");
    breaks(brk, item, ar, la);
    CHECK(la[0].fSoftBreak && la[0].fCharStop, "Arabic run start soft break");

    /* ScriptStringAnalyse without SSA_GLYPHS has no output glyphs */
    SCRIPT_STRING_ANALYSIS a = NULL;
    HRESULT hr = ssa(NULL, ar, 7, 7 * 3 / 2 + 16, -1, SSA_BREAK, 0, NULL, NULL, NULL, NULL, NULL, &a);
    CHECK(hr == S_OK && a, "SSA(SSA_BREAK) hr=%08lx", (unsigned long)hr);
    if (a) { const int *oc = outch(a); CHECK(oc && *oc == 0, "SSA out chars %d", oc ? *oc : -1); ssfree(&a); }
}

/* ------------------------------------------------------------------ crypt32 */
static size_t der(BYTE *o, BYTE tag, const BYTE *c, size_t n)
{
    size_t i = 0;
    o[i++] = tag;
    if (n < 0x80) o[i++] = (BYTE)n;
    else if (n < 0x100) { o[i++] = 0x81; o[i++] = (BYTE)n; }
    else { o[i++] = 0x82; o[i++] = (BYTE)(n >> 8); o[i++] = (BYTE)n; }
    memmove(o + i, c, n);
    return i + n;
}
static size_t cert_name(BYTE *o, char letter)
{
    static const BYTE kCn[5] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    BYTE s[6] = { 'T', 'T', '6', '7', '-', (BYTE)letter }, a[32], b[40], c[48];
    memcpy(a, kCn, 5);
    size_t n = 5 + der(a + 5, 0x0C, s, 6);
    n = der(b, 0x30, a, n);
    n = der(c, 0x31, b, n);
    return der(o, 0x30, c, n);
}
/* a minimal v1 certificate; the store never checks the signature */
static size_t cert_build(BYTE *out, char subj, BYTE serial)
{
    static const BYTE kSigAlg[15] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
    static const BYTE kRsaAlg[15] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
    static const BYTE kValid[32] = { 0x30, 0x1E, 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                     0x17, 0x0D, '3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const BYTE kE[5] = { 0x02, 0x03, 0x01, 0x00, 0x01 };
    BYTE tbs[400], tmp[400], key[200], mod[65], rsa[100], bits[110], sig[33];
    size_t n = der(tbs, 0x02, &serial, 1), kn;
    memcpy(tbs + n, kSigAlg, 15); n += 15;
    n += cert_name(tbs + n, 'A');
    memcpy(tbs + n, kValid, 32); n += 32;
    n += cert_name(tbs + n, subj);
    mod[0] = 0;
    for (int i = 1; i < 65; i++) mod[i] = (BYTE)(i * 7 + serial);
    mod[1] |= 0x80;
    kn = der(rsa, 0x02, mod, 65);
    memcpy(rsa + kn, kE, 5); kn += 5;
    bits[0] = 0;
    kn = der(bits + 1, 0x30, rsa, kn);
    kn = der(tmp, 0x03, bits, kn + 1);
    memcpy(key, kRsaAlg, 15);
    memcpy(key + 15, tmp, kn);
    n += der(tbs + n, 0x30, key, kn + 15);
    n = der(tmp, 0x30, tbs, n);
    memcpy(tmp + n, kSigAlg, 15); n += 15;
    memset(sig, 0x5A, sizeof sig); sig[0] = 0;
    n += der(tmp + n, 0x03, sig, 33);
    return der(out, 0x30, tmp, n);
}
static DWORD saved_size(HCERTSTORE s)
{
    CRYPT_DATA_BLOB b = { 0, NULL };
    return CertSaveStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &b, 0)
           ? b.cbData : 0;
}

static void test_crypt32(void)
{
    BYTE a[600], b[600];
    DWORD la = (DWORD)cert_build(a, 'B', 1), lb = (DWORD)cert_build(b, 'C', 2);
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s != NULL, "memory store");
    if (!s) return;
    /* an add that searched and found nothing succeeds with CRYPT_E_NOT_FOUND left */
    SetLastError(0);
    CHECK(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, a, la, CERT_STORE_ADD_USE_EXISTING, NULL), "add A");
    CHECK(GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "add A: last error %08lx", GetLastError());
    CHECK(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, b, lb, CERT_STORE_ADD_ALWAYS, NULL), "add B");
    /* comparing caches the SHA-1 property: the saved store grows by its element (12 + 20 bytes) */
    DWORD before = saved_size(s);
    CHECK(before > 0, "save size");
    CHECK(CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, b, lb, CERT_STORE_ADD_USE_EXISTING, NULL), "add B again");
    DWORD after = saved_size(s);
    CHECK(after >= before + 32, "SHA-1 cached on the compared context: %lu -> %lu", before, after);
    /* CertSaveStore leaves its enumeration's CRYPT_E_NOT_FOUND */
    static BYTE buf[8192];
    CRYPT_DATA_BLOB blob = { sizeof buf, buf };
    SetLastError(0);
    CHECK(CertSaveStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &blob, 0),
          "save");
    CHECK(GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "save: last error %08lx", GetLastError());
    /* the newest certificate enumerates first; a saved and reloaded store comes back reversed */
    PCCERT_CONTEXT c = CertEnumCertificatesInStore(s, NULL);
    CHECK(c && c->cbCertEncoded == lb, "B (newest) enumerates first");
    if (c) CertFreeCertificateContext(c);
    HCERTSTORE r = CertOpenStore(CERT_STORE_PROV_SERIALIZED, 0, 0, 0, &blob);
    CHECK(r != NULL, "reload");
    if (r) {
        c = CertEnumCertificatesInStore(r, NULL);
        CHECK(c && c->cbCertEncoded == la && !memcmp(c->pbCertEncoded, a, la), "reloaded store: A first");
        if (c) CertFreeCertificateContext(c);
        CertCloseStore(r, 0);
    }
    CertCloseStore(s, 0);
}

/* ------------------------------------------------------------------ ShellLink, propsys, WIC, D2D */
static const GUID kCLSID_ShellLink = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IShellLinkW = { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IShellLinkA = { 0x000214EE, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IPersistStream = { 0x00000109, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static IShellLinkW *new_link(void)
{
    IShellLinkW *l = NULL;
    CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellLinkW, (void **)&l);
    return l;
}
/* save l, load the bytes into a new link and return its show command */
static int show_round_trip(IShellLinkW *l)
{
    IPersistStream *ps = NULL, *ps2 = NULL;
    IStream *st = NULL;
    int show = -1;
    IShellLinkW *l2 = new_link();
    if (l2 && SUCCEEDED(IShellLinkW_QueryInterface(l, &kIID_IPersistStream, (void **)&ps)) &&
        SUCCEEDED(IShellLinkW_QueryInterface(l2, &kIID_IPersistStream, (void **)&ps2)) &&
        SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)) && SUCCEEDED(IPersistStream_Save(ps, st, TRUE))) {
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        if (SUCCEEDED(IPersistStream_Load(ps2, st))) IShellLinkW_GetShowCmd(l2, &show);
    }
    if (st) IStream_Release(st);
    if (ps) IPersistStream_Release(ps);
    if (ps2) IPersistStream_Release(ps2);
    if (l2) IShellLinkW_Release(l2);
    return show;
}

static void test_shelllink(void)
{
    IShellLinkW *l = new_link();
    CHECK(l != NULL, "CLSID_ShellLink");
    if (!l) return;
    WCHAR w[64];
    char s[64];
    CHECK(SUCCEEDED(IShellLinkW_SetPath(l, L"C:\\tt67\\app.exe")), "SetPath");
    CHECK(IShellLinkW_GetPath(l, w, 0, NULL, 0) == E_INVALIDARG, "GetPathW(cch 0)");
    CHECK(IShellLinkW_GetPath(l, w, 5, NULL, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && wcslen(w) == 4,
          "GetPathW(cch 5) truncates");
    CHECK(IShellLinkW_GetPath(l, w, 64, NULL, 0) == S_OK && !_wcsicmp(w, L"C:\\tt67\\app.exe"), "GetPathW");
    IShellLinkA *la = NULL;
    if (SUCCEEDED(IShellLinkW_QueryInterface(l, &kIID_IShellLinkA, (void **)&la))) {
        s[0] = 'z';   /* the A form does not report a short buffer (Windows 11, wave_1013:274/275) */
        CHECK(IShellLinkA_GetPath(la, s, 0, NULL, 0) == S_OK && s[0] == 'z', "GetPathA(cch 0)");
        CHECK(IShellLinkA_GetPath(la, s, 5, NULL, 0) == S_OK && strlen(s) < 5, "GetPathA(cch 5)");
        CHECK(IShellLinkA_GetPath(la, s, 64, NULL, 0) == S_OK && !_stricmp(s, "C:\\tt67\\app.exe"), "GetPathA");
        IShellLinkA_Release(la);
    } else CHECK(0, "IShellLinkA");
    /* [MS-SHLLINK]: only SW_SHOWMAXIMIZED and SW_SHOWMINNOACTIVE survive a load; anything else is SW_SHOWNORMAL */
    IShellLinkW_SetShowCmd(l, SW_SHOWMINNOACTIVE);
    CHECK(show_round_trip(l) == SW_SHOWMINNOACTIVE, "show 7 round-trips");
    IShellLinkW_SetShowCmd(l, SW_SHOWMAXIMIZED);
    CHECK(show_round_trip(l) == SW_SHOWMAXIMIZED, "show 3 round-trips");
    IShellLinkW_SetShowCmd(l, SW_SHOWMINIMIZED);
    CHECK(show_round_trip(l) == SW_SHOWNORMAL, "show 2 loads as 1");
    IShellLinkW_SetShowCmd(l, SW_RESTORE);
    CHECK(show_round_trip(l) == SW_SHOWNORMAL, "show 9 loads as 1");
    /* a load that fails on the header size keeps the header fields it read */
    IPersistStream *ps = NULL;
    IStream *st = NULL;
    if (SUCCEEDED(IShellLinkW_QueryInterface(l, &kIID_IPersistStream, (void **)&ps)) && SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st))) {
        BYTE junk[0x4C];
        memset(junk, 0x11, sizeof junk);
        DWORD v = 0x12345678; memcpy(junk, &v, 4);
        v = 0x0BADF00D; memcpy(junk + 0x3C, &v, 4);
        v = 0x00000007; memcpy(junk + 0x38, &v, 4);
        IStream_Write(st, junk, sizeof junk, NULL);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
        CHECK(FAILED(IPersistStream_Load(ps, st)), "junk header fails");
        int show = 0, icon = 0;
        IShellLinkW_GetShowCmd(l, &show);
        IShellLinkW_GetIconLocation(l, w, 64, &icon);
        CHECK(show == 0x0BADF00D && icon == 7, "junk header kept: show %x icon %d", show, icon);
    } else CHECK(0, "IPersistStream");
    if (st) IStream_Release(st);
    if (ps) IPersistStream_Release(ps);
    IShellLinkW_Release(l);
}

typedef struct { GUID fmtid; DWORD pid; } PKEY_;
typedef HRESULT (WINAPI *pskey_t)(const WCHAR *, PKEY_ *);
static void test_propsys(void)
{
    pskey_t f = (pskey_t)gp("propsys.dll", "PSGetPropertyKeyFromName");
    CHECK(f != NULL, "PSGetPropertyKeyFromName");
    if (!f) return;
    PKEY_ k;
    CHECK(f(L"System.Title", &k) == S_OK && k.pid == 2, "canonical name");
    CHECK(f(L"system.title", &k) == TYPE_E_ELEMENTNOTFOUND, "names are case-sensitive");
}

static const GUID kCLSID_WICImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kFmt32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
typedef HRESULT (STDMETHODCALLTYPE *wic_create_bitmap_t)(void *, UINT, UINT, const GUID *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *wic_copy_t)(void *, const INT *, UINT, UINT, BYTE *);
typedef ULONG (STDMETHODCALLTYPE *release_t)(void *);
static void test_wic(void)
{
    void *f = NULL, *bmp = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory, &f)), "WIC factory");
    if (!f) return;
    /* IWICImagingFactory::CreateBitmap is slot 17; IWICBitmapSource::CopyPixels slot 7 */
    CHECK(VCALL(f, 17, wic_create_bitmap_t)(f, 4, 4, &kFmt32bppBGRA, 1 /* WICBitmapCacheOnLoad */, &bmp) == S_OK && bmp, "CreateBitmap");
    if (bmp) {
        BYTE px[64];
        INT r0[4] = { 0, 0, 0, 1 }, r1[4] = { 0, 0, 1, 0 }, r2[4] = { 0, 0, 1, 1 };
        CHECK(VCALL(bmp, 7, wic_copy_t)(bmp, r0, 16, sizeof px, px) == E_INVALIDARG, "CopyPixels zero width");
        CHECK(VCALL(bmp, 7, wic_copy_t)(bmp, r1, 16, sizeof px, px) == E_INVALIDARG, "CopyPixels zero height");
        CHECK(VCALL(bmp, 7, wic_copy_t)(bmp, r2, 16, sizeof px, px) == S_OK, "CopyPixels 1x1");
        VCALL(bmp, 2, release_t)(bmp);
    }
    VCALL(f, 2, release_t)(f);
}

typedef struct { float x, y, rx, ry; } D2D_ELL_;
typedef HRESULT (WINAPI *d2d_create_t)(UINT, const GUID *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *d2d_geo_t)(void *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *d2d_area_t)(void *, const void *, float, float *);
static const GUID kIID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static float ellipse_area(void *f, float rx, float ry)
{
    D2D_ELL_ e = { 25.0f, 56.0f, rx, ry };
    void *g = NULL;
    float a = -1.0f;
    if (VCALL(f, 7, d2d_geo_t)(f, &e, &g) == S_OK && g) {   /* CreateEllipseGeometry; ComputeArea is slot 13 */
        if (VCALL(g, 13, d2d_area_t)(g, NULL, 0.25f, &a) != S_OK) a = -2.0f;
        VCALL(g, 2, release_t)(g);
    }
    return a;
}
static void test_d2d(void)
{
    d2d_create_t create = (d2d_create_t)gp("d2d1.dll", "D2D1CreateFactory");
    void *f = NULL;
    CHECK(create && create(0, &kIID_ID2D1Factory, NULL, &f) == S_OK && f, "D2D1CreateFactory");
    if (!f) return;
    /* Win11 flattens for ComputeArea in power-of-two subdivisions: 37 and 422 at tolerance 0.25 */
    float a = ellipse_area(f, 2.0f, 6.0f);
    CHECK(a >= 36.5f && a < 37.5f, "ellipse 2x6 area %f", a);
    a = ellipse_area(f, 15.0f, 9.0f);
    CHECK(a >= 421.0f && a < 422.5f, "ellipse 15x9 area %f", a);
    VCALL(f, 2, release_t)(f);
}

/* ------------------------------------------------------------------ RichEdit (msftedit) */
static void test_richedit(void)
{
    CHECK(LoadLibraryA("msftedit.dll") != NULL, "msftedit");
    HWND h = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "RICHEDIT50W");
    if (!h) return;
    CHARRANGE cr;
    /* nothing to undo is a failure */
    CHECK(SendMessageW(h, EM_UNDO, 0, 0) == 0, "EM_UNDO on a fresh control");
    /* the paragraph format set on an empty control is what WM_SETTEXT text gets; PFA_FULL_INTERLETTER is kept */
    PARAFORMAT2 pf;
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf; pf.dwMask = PFM_ALIGNMENT; pf.wAlignment = PFA_CENTER;
    CHECK(SendMessageW(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf) != 0, "EM_SETPARAFORMAT center");
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"hello world\rsecond");
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_CENTER, "default format kept: align %u", pf.wAlignment);
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf; pf.dwMask = PFM_ALIGNMENT; pf.wAlignment = 5;
    SendMessageW(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == 5, "alignment 5 kept: %u", pf.wAlignment);
    /* any negative line is the caret's line; any negative position works as -1 */
    SendMessageW(h, EM_SETSEL, 3, 3);
    CHECK(SendMessageW(h, EM_LINEINDEX, (WPARAM)-2, 0) == 0, "EM_LINEINDEX(-2)");
    CHECK(SendMessageW(h, EM_LINELENGTH, (WPARAM)-4, 0) == SendMessageW(h, EM_LINELENGTH, (WPARAM)-1, 0) &&
          SendMessageW(h, EM_LINELENGTH, (WPARAM)-4, 0) == 11, "EM_LINELENGTH(-4)");
    /* cpMin > cpMax selects the range with the caret at cpMax; EM_SETSEL(-1) collapses to the caret */
    cr.cpMin = 5; cr.cpMax = 2;
    SendMessageW(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    SendMessageW(h, EM_EXGETSEL, 0, (LPARAM)&cr);
    CHECK(cr.cpMin == 2 && cr.cpMax == 5, "reversed range normalised: %ld..%ld", cr.cpMin, cr.cpMax);
    SendMessageW(h, EM_SETSEL, (WPARAM)-1, 0);
    SendMessageW(h, EM_EXGETSEL, 0, (LPARAM)&cr);
    CHECK(cr.cpMin == 2 && cr.cpMax == 2, "collapsed to the caret (cpMax): %ld..%ld", cr.cpMin, cr.cpMax);
    cr.cpMin = 2; cr.cpMax = 5;
    SendMessageW(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    SendMessageW(h, EM_SETSEL, (WPARAM)-1, 0);
    SendMessageW(h, EM_EXGETSEL, 0, (LPARAM)&cr);
    CHECK(cr.cpMin == 5 && cr.cpMax == 5, "forward range collapses to its end: %ld..%ld", cr.cpMin, cr.cpMax);
    /* EM_REPLACESEL inserts past the text limit and raises it */
    SendMessageW(h, EM_EXLIMITTEXT, 0, 3);
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"abc");
    SendMessageW(h, EM_SETSEL, 3, 3);
    SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)L"xyz");
    CHECK(GetWindowTextLengthW(h) == 6, "EM_REPLACESEL ignores the limit: %d", GetWindowTextLengthW(h));
    CHECK(SendMessageW(h, EM_GETLIMITTEXT, 0, 0) == 6, "limit raised: %ld", (long)SendMessageW(h, EM_GETLIMITTEXT, 0, 0));
    SendMessageW(h, EM_EMPTYUNDOBUFFER, 0, 0);
    CHECK(SendMessageW(h, EM_UNDO, 0, 0) == 0, "EM_UNDO after EM_EMPTYUNDOBUFFER");
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ httpapi, NET_LUID names */
typedef struct { USHORT major, minor; } HTTPV_;
typedef ULONG (WINAPI *hinit_t)(HTTPV_, ULONG, void *);
typedef ULONG (WINAPI *hterm_t)(ULONG, void *);
typedef ULONG (WINAPI *hcss_t)(HTTPV_, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *hcug_t)(ULONGLONG, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *hclose_t)(ULONGLONG);
typedef ULONG (WINAPI *hqp_t)(ULONGLONG, int, void *, ULONG, ULONG *);
static void test_httpapi(void)
{
    hinit_t init = (hinit_t)gp("httpapi.dll", "HttpInitialize");
    hterm_t term = (hterm_t)gp("httpapi.dll", "HttpTerminate");
    hcss_t css = (hcss_t)gp("httpapi.dll", "HttpCreateServerSession");
    hcug_t cug = (hcug_t)gp("httpapi.dll", "HttpCreateUrlGroup");
    hclose_t closeug = (hclose_t)gp("httpapi.dll", "HttpCloseUrlGroup");
    hclose_t closess = (hclose_t)gp("httpapi.dll", "HttpCloseServerSession");
    hqp_t qp = (hqp_t)gp("httpapi.dll", "HttpQueryUrlGroupProperty");
    CHECK(init && term && css && cug && closeug && closess && qp, "httpapi exports");
    if (!init || !term || !css || !cug || !closeug || !closess || !qp) return;
    BYTE buf[64];
    ULONG rl = 0;
    HTTPV_ v2 = { 2, 0 };
    /* no server init: no group handle is valid */
    CHECK(qp(0, 7, buf, 16, &rl) == ERROR_INVALID_HANDLE, "query before HttpInitialize");
    CHECK(qp(0, 7, buf, 15, &rl) == ERROR_INVALID_HANDLE, "query before HttpInitialize, short");
    CHECK(init(v2, 1 /* SERVER */, NULL) == NO_ERROR, "HttpInitialize");
    /* HTTP_DEMAND_CBT is an HttpInitialize-only flag */
    CHECK(term(4, NULL) == ERROR_INVALID_PARAMETER, "HttpTerminate(4)");
    ULONGLONG ss = 0, ug = 0;
    CHECK(css(v2, &ss, 0) == NO_ERROR && ss, "server session");
    CHECK(cug(ss, &ug, 0) == NO_ERROR && ug, "URL group");
    /* Binding is not a query property */
    CHECK(qp(ug, 7, buf, sizeof(void *) * 2, &rl) == ERROR_INVALID_PARAMETER, "query Binding");
    CHECK(qp(ug, 5 /* State */, buf, 8, &rl) == NO_ERROR && rl == 8, "query State");
    if (ug) closeug(ug);
    if (ss) closess(ss);
    CHECK(term(1, NULL) == NO_ERROR, "HttpTerminate(SERVER) still balances");
}

typedef DWORD (WINAPI *luid2nw_t)(const ULONG64 *, WCHAR *, SIZE_T);
typedef DWORD (WINAPI *luid2na_t)(const ULONG64 *, char *, SIZE_T);
typedef DWORD (WINAPI *nw2luid_t)(const WCHAR *, ULONG64 *);
static void test_luid_names(void)
{
    luid2nw_t nw = (luid2nw_t)gp("iphlpapi.dll", "ConvertInterfaceLuidToNameW");
    luid2na_t na = (luid2na_t)gp("iphlpapi.dll", "ConvertInterfaceLuidToNameA");
    nw2luid_t n2l = (nw2luid_t)gp("iphlpapi.dll", "ConvertInterfaceNameToLuidW");
    CHECK(nw && na && n2l, "iphlpapi exports");
    if (!nw || !na || !n2l) return;
    ULONG64 lo = 24ull << 48;   /* IfType SOFTWARE_LOOPBACK, NetLuidIndex 0 */
    WCHAR w[300];
    char a[300];
    CHECK(nw(&lo, w, 257) == NO_ERROR && !wcscmp(w, L"loopback_0"), "loopback name");
    /* a short buffer gets what fits */
    memset(w, 0x55, sizeof w);
    CHECK(nw(&lo, w, 5) == ERROR_NOT_ENOUGH_MEMORY && !wcscmp(w, L"loop"), "W short buffer");
    memset(a, 0x55, sizeof a);
    CHECK(na(&lo, a, 5) == ERROR_NOT_ENOUGH_MEMORY && !strcmp(a, "loop"), "A short buffer");
    CHECK(nw(&lo, NULL, 5) == ERROR_INVALID_PARAMETER, "W NULL buffer");
    ULONG64 l2 = 0;
    CHECK(n2l(L"loopback_0", &l2) == NO_ERROR && l2 == lo, "loopback_0 -> LUID %llx", (unsigned long long)l2);
}

/* ------------------------------------------------------------------ bcrypt */
#define ST_INVALID_PARAMETER ((LONG)0xC000000D)
#define ST_NOT_FOUND ((LONG)0xC0000225)
#define ST_INVALID_BUFFER_SIZE ((LONG)0xC0000206)
static void test_bcrypt(void)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ECDSA_P999", NULL, 0x40000000) == ST_NOT_FOUND, "unknown name before bad flags");
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ECDH_P384", NULL, 0x40000000) == ST_INVALID_PARAMETER, "bad flags");
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ECDSA_P256", NULL, 0) == 0 && alg, "ECDSA_P256");
    if (alg) {
        BCRYPT_KEY_HANDLE key = NULL;
        BYTE hash[32], sig[128];
        ULONG cb = 0;
        memset(hash, 0x42, sizeof hash);
        CHECK(BCryptGenerateKeyPair(alg, &key, 256, 0) == 0 && BCryptFinalizeKeyPair(key, 0) == 0, "key pair");
        CHECK(BCryptSignHash(key, NULL, hash, 0, NULL, 0, &cb, 0) == ST_INVALID_PARAMETER, "empty hash size query");
        CHECK(BCryptSignHash(key, NULL, hash, 0, sig, 8, &cb, 0) == ST_INVALID_PARAMETER, "empty hash, small buffer");
        CHECK(BCryptSignHash(key, NULL, hash, 32, sig, sizeof sig, &cb, 0) == 0 && cb == 64, "sign: %lu", cb);
        if (key) BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    /* AES-ECB: a partial block fails with the input length written */
    alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"AES", NULL, 0) == 0 && alg, "AES");
    if (alg) {
        BYTE kb[16], pt[16], ct[32];
        for (int i = 0; i < 16; i++) { kb[i] = (BYTE)i; pt[i] = (BYTE)(i * 0x11); }
        BCRYPT_KEY_HANDLE key = NULL;
        CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, kb, 15, 0) == ST_INVALID_PARAMETER, "15-byte AES key");
        CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, kb, 16, 0) == 0 && key, "AES key");
        if (key) {
            ULONG cl = 0;
            CHECK(BCryptSetProperty(key, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0) == 0, "ECB");
            CHECK(BCryptEncrypt(key, pt, 15, NULL, NULL, 0, ct, sizeof ct, &cl, 0) == ST_INVALID_BUFFER_SIZE && cl == 15,
                  "15-byte ECB: written %lu", cl);
            static const BYTE want[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
            CHECK(BCryptEncrypt(key, pt, 16, NULL, NULL, 0, ct, sizeof ct, &cl, 0) == 0 && cl == 16 && !memcmp(ct, want, 16), "FIPS-197 C.1");
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
}

/* ------------------------------------------------------------------ userenv, powrprof */
typedef BOOL (WINAPI *ceb_t)(void **, HANDLE, BOOL);
typedef BOOL (WINAPI *deb_t)(void *);
typedef int (WINAPI *role_ex_t)(ULONG);
typedef LONG (WINAPI *cnpi_t)(int, void *, ULONG, void *, ULONG);
static void test_adv_misc(void)
{
    ceb_t ceb = (ceb_t)gp("userenv.dll", "CreateEnvironmentBlock");
    deb_t deb = (deb_t)gp("userenv.dll", "DestroyEnvironmentBlock");
    role_ex_t role = (role_ex_t)gp("powrprof.dll", "PowerDeterminePlatformRoleEx");
    cnpi_t cnpi = (cnpi_t)gp("powrprof.dll", "CallNtPowerInformation");
    CHECK(ceb && deb && role && cnpi, "userenv/powrprof exports");
    if (!ceb || !deb || !role || !cnpi) return;
    void *env = NULL;
    SetLastError(0);
    CHECK(ceb(&env, NULL, FALSE) && env, "CreateEnvironmentBlock");
    CHECK(GetLastError() == ERROR_ENVVAR_NOT_FOUND, "success leaves ERROR_ENVVAR_NOT_FOUND: %lu", GetLastError());
    if (env) deb(env);
    SetLastError(0);
    CHECK(!ceb(&env, (HANDLE)(ULONG_PTR)0xBAD0, FALSE) && GetLastError() == ERROR_INVALID_HANDLE, "bogus token");
    /* revisions other than 2 answer like 1 */
    int r1 = role(1);
    CHECK(r1 > 0, "role v1 %d", r1);
    CHECK(role(0) == r1 && role(3) == r1 && role(99) == r1 && role(0xFFFFFFFF) == r1, "other revisions");
    static BYTE out[4096];
    CHECK(cnpi(11, NULL, 0, NULL, 0) == ST_INVALID_PARAMETER, "ProcessorInformation, no output");
    CHECK(cnpi(12, NULL, 0, NULL, 0) == ST_INVALID_PARAMETER, "SystemPowerInformation, no output");
    CHECK(cnpi(12, NULL, 0, out, 4) == (LONG)0xC0000023, "SystemPowerInformation, 4 bytes");
    CHECK(cnpi(12, NULL, 0, out, sizeof out) == 0, "SystemPowerInformation");
    CHECK(cnpi(9999, NULL, 0, out, sizeof out) == ST_INVALID_PARAMETER, "undefined level");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_usp10();
    test_crypt32();
    test_shelllink();
    test_propsys();
    test_wic();
    test_d2d();
    test_richedit();
    test_httpapi();
    test_luid_names();
    test_bcrypt();
    test_adv_misc();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1013 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1013 OK\n");
    return 0;
}
