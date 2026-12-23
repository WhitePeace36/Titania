/*
 * sweep265_oracle.c - suite "q1440media": question 324 (b) to (e); (a) DirectML is in sweep261_oracle.c.
 *   overlay  the video renderers' pin "In" as IOverlay: GetColorKey before a SetColorKey, Advise twice, Unadvise twice and the others
 *   mf       MFLoadSignedLibrary and QueryInterface of its result for the two ids
 *   color    TranslateBitmapBits with the gray formats 209h and 505h and the unknown 506h, transforms of CreateMultiProfileTransform and CreateColorTransformW
 *   ctl      CertVerifyCTLUsage: a certificate that is in the only list and one that is not, both subject types
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#endif
static char o_[3000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
#define VT(o, i, t) ((t)(*(void ***)(o))[i])
typedef HRESULT(WINAPI *m1_t)(void *, void *); typedef HRESULT(WINAPI *m0_t)(void *); typedef HRESULT(WINAPI *qi_t)(void *, const GUID *, void **);

/* ---- (b) ---- */
static HRESULT WINAPI n_qi(void *o, const GUID *g, void **p) { (void)g; *p = o; return 0; }
static ULONG WINAPI n_ref(void *o) { (void)o; return 2; }
static HRESULT WINAPI n_two(void *o, DWORD a, void *b) { (void)o; (void)a; (void)b; return 0; }
static HRESULT WINAPI n_clip(void *o, void *a, void *b, void *c) { (void)o; (void)a; (void)b; (void)c; return 0; }
static HRESULT WINAPI n_ptr(void *o, void *a) { (void)o; (void)a; return 0; }
static HRESULT WINAPI n_pos(void *o, void *a, void *b) { (void)o; (void)a; (void)b; return 0; }
static void *const n_vt[] = { (void *)n_qi, (void *)n_ref, (void *)n_ref, (void *)n_two, (void *)n_clip, (void *)n_ptr, (void *)n_pos }; static struct { void *const *v; } n_o = { n_vt };
static void grp_overlay(int arg)
{
    static const GUID cl[2] = { { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } }, { 0x6bc1cffa, 0x8fc1, 0x4261, { 0xac, 0x22, 0xcf, 0xb4, 0xcc, 0x38, 0xdb, 0x50 } } }, flt = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } }, ovl = { 0x56a868a1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    int i, k; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 2; i++) for (k = 0; k < 3; k++) if (CASE("%s.%s", i ? "CLSID_VideoRendererDefault" : "CLSID_VideoRenderer", k == 0 ? "color_key" : k == 1 ? "Advise" : "others")) {
        void *f = NULL, *pin = NULL, *en = NULL, *ov = NULL; HRESULT h; DWORD key[4] = { 0, 0, 0, 0 }, n = 0; ULONG got = 0; o_[0] = 0; h = CoCreateInstance(&cl[i], NULL, CLSCTX_INPROC_SERVER, &flt, &f); SAY("CoCreateInstance=%08lX ", h); if (f) { h = VT(f, 11, HRESULT(WINAPI *)(void *, const WCHAR *, void **))(f, L"In", &pin); SAY("FindPin(In)=%08lX ", h); if (!pin) { h = VT(f, 10, m1_t)(f, &en); if (en) { h = VT(en, 3, HRESULT(WINAPI *)(void *, ULONG, void **, ULONG *))(en, 1, &pin, &got); SAY("first_pin=%08lX ", h); } } }
        if (pin) { h = VT(pin, 0, qi_t)(pin, &ovl, &ov); SAY("QueryInterface(IOverlay)=%08lX | ", h); }
        if (ov && k == 0) { h = VT(ov, 5, m1_t)(ov, key); SAY("GetDefaultColorKey=%08lX/type%lX,%lX,%lX,%lX ", h, key[0], key[1], key[2], key[3]); memset(key, 0, sizeof key); h = VT(ov, 6, m1_t)(ov, key); SAY("GetColorKey=%08lX/type%lX,%lX,%lX,%lX ", h, key[0], key[1], key[2], key[3]); key[0] = 2; key[1] = 0; key[2] = key[3] = 0x112233; h = VT(ov, 7, m1_t)(ov, key); SAY("SetColorKey=%08lX ", h); memset(key, 0, sizeof key); h = VT(ov, 6, m1_t)(ov, key); SAY("GetColorKey=%08lX/type%lX,%lX,%lX,%lX ", h, key[0], key[1], key[2], key[3]); }
        if (ov && k == 1) { HRESULT(WINAPI *adv)(void *, void *, DWORD) = VT(ov, 11, HRESULT(WINAPI *)(void *, void *, DWORD)); m0_t un = VT(ov, 12, m0_t); SAY("Unadvise=%08lX ", un(ov)); SAY("Advise(1)=%08lX ", adv(ov, &n_o, 1)); SAY("Advise(1)_again=%08lX ", adv(ov, &n_o, 1)); SAY("Unadvise=%08lX ", un(ov)); SAY("Unadvise_again=%08lX ", un(ov)); SAY("Advise(0)=%08lX ", adv(ov, &n_o, 0)); SAY("Advise(F)=%08lX ", adv(ov, &n_o, 15)); SAY("Unadvise=%08lX ", un(ov)); SAY("Advise(10h)=%08lX ", adv(ov, &n_o, 16)); SAY("Unadvise=%08lX ", un(ov)); }
        if (ov && k == 2) { PALETTEENTRY pal[2] = { { 10, 20, 30, 0 }, { 40, 50, 60, 0 } }, *po = NULL; RECT s = { 1, 2, 3, 4 }, d = { 1, 2, 3, 4 }; RGNDATA *rg = NULL; HWND w = (HWND)1; h = VT(ov, 4, HRESULT(WINAPI *)(void *, DWORD, PALETTEENTRY *))(ov, 2, pal); SAY("SetPalette=%08lX ", h); h = VT(ov, 3, HRESULT(WINAPI *)(void *, DWORD *, PALETTEENTRY **))(ov, &n, &po); SAY("GetPalette=%08lX/%lu ", h, n); h = VT(ov, 8, m1_t)(ov, &w); SAY("GetWindowHandle=%08lX/%s ", h, !w ? "none" : w == (HWND)1 ? "kept" : "a_window"); h = VT(ov, 10, HRESULT(WINAPI *)(void *, RECT *, RECT *))(ov, &s, &d); SAY("GetVideoPosition=%08lX/%ld,%ld,%ld,%ld/%ld,%ld,%ld,%ld ", h, s.left, s.top, s.right, s.bottom, d.left, d.top, d.right, d.bottom); h = VT(ov, 9, HRESULT(WINAPI *)(void *, RECT *, RECT *, RGNDATA **))(ov, &s, &d, &rg); SAY("GetClipList=%08lX/%ld_rectangles ", h, rg ? (long)rg->rdh.nCount : -1L); }
        put_row(); NEXT_PROCESS();
    }
}
/* ---- (c) ---- */
static void grp_mf(int arg)
{
    static const WCHAR *const nm[] = { L"mfplat.dll", L"mf.dll", L"q264_none.dll", L"kernel32.dll", L"" }; static const GUID id[3] = { { 0x4a724bca, 0xff6a, 0x4c07, { 0x8e, 0x0d, 0x7a, 0x35, 0x84, 0x21, 0xcf, 0x06 } }, { 0x4a724aa9, 0xadda, 0x48b4, { 0xa3, 0xc8, 0x91, 0x69, 0x6c, 0xd3, 0xd1, 0x66 } }, { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } };
    int i, k; HMODULE m; HRESULT(WINAPI *f)(const WCHAR *, void **); (void)arg; m = LoadLibraryW(L"mf.dll"); f = (HRESULT(WINAPI *)(const WCHAR *, void **))GET(m, "MFLoadSignedLibrary"); for (i = 0; i < 5; i++) if (CASE("MFLoadSignedLibrary(%ls)", nm[i])) { void *o = NULL, *q, *p; HRESULT h; o_[0] = 0; if (!f) { SKIPROW(m ? "not_exported" : "no_mf.dll"); continue; } CoInitializeEx(NULL, 0); h = f(nm[i], &o); SAY("result=%08lX object=%d ", h, o != NULL); if (o) { for (k = 0; k < 3; k++) { q = NULL; h = VT(o, 0, qi_t)(o, &id[k], &q); SAY("QueryInterface(%08lX)=%08lX ", id[k].Data1, h); } p = NULL; h = VT(o, 3, HRESULT(WINAPI *)(void *, const char *, void **))(o, i == 0 ? "MFStartup" : "MFLoadSignedLibrary", &p); SAY("GetProcedureAddress=%08lX/%d ", h, p != NULL); } put_row(); NEXT_PROCESS(); }
}
/* ---- (d) ---- */
static void grp_color(int arg)
{
    static const DWORD in[] = { 2, 0x209, 0x505, 0x506, 0x601, 0x50A, 3, 2, 2, 2 }, out[] = { 2, 2, 2, 2, 2, 2, 2, 0x209, 0x505, 0x506 }; int i, how; typedef struct { DWORD type; void *data; DWORD n; } Prof; static WCHAR path[MAX_PATH]; static BYTE a[8192], b[8192]; Prof p; HANDLE h, t, hs[2]; HMODULE m = LoadLibraryW(L"mscms.dll"); (void)arg;
    GetSystemDirectoryW(path, MAX_PATH - 80); wcscat(path, L"\\spool\\drivers\\color\\sRGB Color Space Profile.icm"); p.type = 1; p.data = path; p.n = sizeof path; h = ((HANDLE(WINAPI *)(Prof *, DWORD, DWORD, DWORD))GET(m, "OpenColorProfileW"))(&p, 1, 1, 3); hs[0] = hs[1] = h;
    for (how = 0; how < 3; how++) for (i = 0; i < 10; i++) if (CASE("%s.%lX_to_%lX", how == 0 ? "CreateMultiProfileTransform" : how == 1 ? "CreateColorTransformW.target_the_same" : "CreateColorTransformW.no_target", in[i], out[i])) {
        DWORD intent[2] = { 0, 0 }, e; BOOL ok; LOGCOLORSPACEW lc; o_[0] = 0; if (!h) { SKIPROW("no_sRGB_profile"); continue; } memset(&lc, 0, sizeof lc); lc.lcsSignature = LCS_SIGNATURE; lc.lcsVersion = 0x400; lc.lcsSize = sizeof lc; lc.lcsCSType = LCS_sRGB; lc.lcsIntent = LCS_GM_IMAGES; SetLastError(0);
        t = how ? ((HANDLE(WINAPI *)(LOGCOLORSPACEW *, HANDLE, HANDLE, DWORD))GET(m, "CreateColorTransformW"))(&lc, h, how == 1 ? h : NULL, 1) : ((HANDLE(WINAPI *)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD))GET(m, "CreateMultiProfileTransform"))(hs, 2, intent, 2, 1, 0); e = GetLastError(); if (!t) { SAY("no_transform error=%lu", e); put_row(); continue; }
        SetLastError(0); ok = ((BOOL(WINAPI *)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM))GET(m, "TranslateBitmapBits"))(t, a, in[i], 4, 4, 0, b, out[i], 0, NULL, 0); e = GetLastError(); SAY("transform=1 ok=%d error=%lu", ok, ok ? 0 : e); put_row(); ((BOOL(WINAPI *)(HANDLE))GET(m, "DeleteColorTransform"))(t);
    }
}
/* ---- (e) ---- */
static HCRYPTPROV c_p; static const WCHAR c_box[] = L"q1440ctl";
static PCCERT_CONTEXT c_cert(const char *cn)
{
    BYTE nm[80]; DWORD n = sizeof nm; char x[60]; CERT_NAME_BLOB b; CRYPT_KEY_PROV_INFO k; CRYPT_ALGORITHM_IDENTIFIER al; snprintf(x, sizeof x, "CN=%s", cn); if (!CertStrToNameA(X509_ASN_ENCODING, x, CERT_X500_NAME_STR, NULL, nm, &n, NULL)) return NULL; b.cbData = n; b.pbData = nm; memset(&k, 0, sizeof k); k.pwszContainerName = (WCHAR *)c_box; k.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; k.dwProvType = PROV_RSA_AES; k.dwKeySpec = AT_SIGNATURE; memset(&al, 0, sizeof al); al.pszObjId = (char *)szOID_RSA_SHA256RSA; return CertCreateSelfSignCertificate(c_p, &b, 0, &k, &al, NULL, NULL, NULL);
}
static void grp_ctl(int arg)
{
    static const char *const cn[] = { "listed", "not_listed", "not_listed.usage_of_no_list", "not_listed.store_without_a_list", "not_listed.no_store", "not_listed.VERIFY_TRUSTED_SIGNERS", "listed.VERIFY_TRUSTED_SIGNERS", "SubjectType_1.listed_hash", "SubjectType_1.other_hash", "SubjectType_3", "SubjectType_0", "listed.usage_of_no_list" };
    PCCERT_CONTEXT c[2]; HCERTSTORE st[2] = { NULL, NULL }; BYTE hash[2][20]; char *use[2] = { (char *)"1.2.3.1440", (char *)"1.2.3.1441" }; HCRYPTKEY key = 0; DWORD n, e; BYTE *enc = NULL; int i, k; char setup[200]; CTL_INFO in; CTL_ENTRY en; CMSG_SIGNED_ENCODE_INFO sg; CMSG_SIGNER_ENCODE_INFO si; CERT_BLOB cb; (void)arg;
    CryptAcquireContextW(&c_p, c_box, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET); c_p = 0; if (!CryptAcquireContextW(&c_p, c_box, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) c_p = 0; CryptGenKey(c_p, AT_SIGNATURE, 0x08000001, &key); c[0] = c_cert("q1440 listed"); c[1] = c_cert("q1440 not listed"); for (i = 0; i < 2; i++) { n = 20; if (c[i]) CertGetCertificateContextProperty(c[i], CERT_SHA1_HASH_PROP_ID, hash[i], &n); }
    memset(&en, 0, sizeof en); en.SubjectIdentifier.cbData = 20; en.SubjectIdentifier.pbData = hash[0]; memset(&in, 0, sizeof in); in.SubjectUsage.cUsageIdentifier = 1; in.SubjectUsage.rgpszUsageIdentifier = use; GetSystemTimeAsFileTime(&in.ThisUpdate); in.SubjectAlgorithm.pszObjId = (char *)szOID_OIWSEC_sha1; in.cCTLEntry = 1; in.rgCTLEntry = &en;
    setup[0] = 0; for (i = 0; i < 2; i++) st[i] = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL); if (c[0] && c[1]) { memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.pCertInfo = c[0]->pCertInfo; si.hCryptProv = c_p; si.dwKeySpec = AT_SIGNATURE; si.HashAlgorithm.pszObjId = (char *)szOID_NIST_sha256; memset(&sg, 0, sizeof sg); sg.cbSize = sizeof sg; sg.cSigners = 1; sg.rgSigners = &si; cb.cbData = c[0]->cbCertEncoded; cb.pbData = c[0]->pbCertEncoded; sg.cCertEncoded = 1; sg.rgCertEncoded = &cb; n = 0; if (CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &in, &sg, 0, NULL, &n)) { enc = malloc(n); if (!CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &in, &sg, 0, enc, &n)) enc = NULL; } if (!enc) snprintf(setup, sizeof setup, "no_CTL(%08lX)", GetLastError()); else if (!CertAddEncodedCTLToStore(st[0], X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, enc, n, CERT_STORE_ADD_ALWAYS, NULL)) snprintf(setup, sizeof setup, "CTL_not_added(%08lX)", GetLastError()); } else snprintf(setup, sizeof setup, "no_certificate(%08lX)", GetLastError());
    for (i = 0; i < 12; i++) if (CASE("CertVerifyCTLUsage.%s", cn[i])) {
        CTL_USAGE u; CTL_VERIFY_USAGE_PARA p; CTL_VERIFY_USAGE_STATUS s; CTL_ANY_SUBJECT_INFO any; PCCTL_CONTEXT ctl = NULL; PCCERT_CONTEXT signer = NULL; BOOL ok; DWORD type = i == 7 || i == 8 ? 1 : i == 9 ? 3 : i == 10 ? 0 : 2; o_[0] = 0; if (*setup) { SKIPROW(setup); continue; } u.cUsageIdentifier = 1; u.rgpszUsageIdentifier = &use[i == 2 || i == 11]; memset(&p, 0, sizeof p); p.cbSize = sizeof p; p.cCtlStore = i == 4 ? 0 : 1; p.rghCtlStore = &st[i == 3]; memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.dwError = 0x1440; s.ppCtl = &ctl; s.ppSigner = &signer; s.dwCtlEntryIndex = s.dwSignerIndex = 0x1440; memset(&any, 0, sizeof any); any.SubjectAlgorithm.pszObjId = (char *)szOID_OIWSEC_sha1; any.SubjectIdentifier.cbData = 20; any.SubjectIdentifier.pbData = hash[i == 8]; k = i == 0 || i == 6 || i == 11 ? 0 : 1;
        SetLastError(0); ok = CertVerifyCTLUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, type, type == 1 ? (void *)&any : (void *)c[k], &u, i == 5 || i == 6 ? CERT_VERIFY_TRUSTED_SIGNERS_FLAG : 0, &p, &s); e = GetLastError(); SAY("result=%d error=%08lX dwError=%08lX dwFlags=%lX list=%d entry=%lX signer=%d signer_index=%lX", ok, ok ? 0 : e, s.dwError, s.dwFlags, ctl != NULL, s.dwCtlEntryIndex, signer != NULL, s.dwSignerIndex); put_row();
    }
    if (c_p) CryptReleaseContext(c_p, 0); CryptAcquireContextW(&c_p, c_box, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}
static const Group groups[] = { { "overlay", grp_overlay, 0, 0, 15000 }, { "mf", grp_mf, 0, 0, 12000 }, { "color", grp_color, 0, 0, 12000 }, { "ctl", grp_ctl, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440media"); }
