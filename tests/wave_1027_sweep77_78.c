/* Wave 1027: Win11 26100 parity for Sweep Packs 77 and 78 (tools/win_probe/sweep{77,78}_oracle.c):
 *   PathCch (a failed StripToRoot/AppendEx empties the buffer, RemoveFileSpec of exactly cch characters,
 *   RenameExtension of "a.tar.gz", "C:" with DO_NOT_NORMALIZE_SEGMENTS), ILCreateFromPathW of a ".." path,
 *   NCrypt error order (unknown export blob, PKCS1 on ECC, ECDSA signature size, policy size after finalizing,
 *   Length of a generated key, RSA blob name over ECC data, a failed property's size), D3DGetBlobPart of a
 *   chunkless container, oleacc (state text, the frame object's children and state), IDN names in
 *   DnsValidateName, ParseNetworkString ("[::1]", a dotted name), LZNT1 stored chunks cut at the buffer end,
 *   compression workspace sizes, RtlComputeCrc32(NULL), WS_EX_TOPMOST through SetWindowLong,
 *   InitializeCriticalSectionEx's spin count, msacm PCM byte rate, acmStreamSize(0), serialized property order.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>      /* before iphlpapi.h: it gates ParseNetworkString */
#include <iphlpapi.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <mmreg.h>
#include <msacm.h>
#include <oleacc.h>
#include <shlobj.h>
#include <pathcch.h>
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

/* ------------------------------------------------------------------ PathCch, ILCreateFromPathW */
static void test_pathcch(void)
{
    WCHAR b[MAX_PATH + 8];
    HRESULT hr;

    wcscpy(b, L"C:\\a");
    hr = PathCchStripToRoot(b, 1);
    CHECK(hr == E_INVALIDARG && b[0] == 0, "StripToRoot cch=1: %08lx [%ls]", hr, b);

    wcscpy(b, L"ab");   /* exactly cch characters, the terminator just past them */
    hr = PathCchRemoveFileSpec(b, 2);
    CHECK(SUCCEEDED(hr), "RemoveFileSpec(\"ab\", 2): %08lx", hr);
    wcscpy(b, L"abc");
    hr = PathCchRemoveFileSpec(b, 2);
    CHECK(hr == E_INVALIDARG, "RemoveFileSpec(\"abc\", 2): %08lx", hr);

    WCHAR more[300];
    for (int i = 0; i < 299; i++) more[i] = L'b';
    more[299] = 0;
    wcscpy(b, L"C:\\a");
    hr = PathCchAppendEx(b, MAX_PATH, more, 0);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && b[0] == 0, "AppendEx too long: %08lx [%.8ls]", hr, b);

    wcscpy(b, L"file.tar.gz");
    hr = PathCchRenameExtension(b, ARRAYSIZE(b), L".zip");
    CHECK(hr == S_OK && !wcscmp(b, L"file.tar.zip"), "RenameExtension: %08lx [%ls]", hr, b);
    wcscpy(b, L"file.tar.gz");
    hr = PathCchAddExtension(b, ARRAYSIZE(b), L".zip");
    CHECK(hr == S_FALSE && !wcscmp(b, L"file.tar.gz"), "AddExtension: %08lx [%ls]", hr, b);

    hr = PathCchCanonicalizeEx(b, ARRAYSIZE(b), L"C:", PATHCCH_DO_NOT_NORMALIZE_SEGMENTS);
    CHECK(hr == S_OK && !wcscmp(b, L"C:\\"), "Canonicalize(\"C:\", 8): %08lx [%ls]", hr, b);
    hr = PathCchCanonicalizeEx(b, ARRAYSIZE(b), L"C:", 0);
    CHECK(hr == S_OK && !wcscmp(b, L"C:\\"), "Canonicalize(\"C:\", 0, full): %08lx [%ls]", hr, b);
    hr = PathCchCanonicalizeEx(b, 3, L"C:", 0);
    CHECK(hr == S_OK && !wcscmp(b, L"C:"), "Canonicalize(\"C:\", 0, cch=3): %08lx [%ls]", hr, b);

    PIDLIST_ABSOLUTE p = ILCreateFromPathW(L"C:\\Windows\\..\\Windows");
    CHECK(p == NULL, "ILCreateFromPathW with \"..\" gave a PIDL");
    if (p) ILFree(p);
    GetModuleFileNameW(NULL, b, ARRAYSIZE(b));
    p = ILCreateFromPathW(b);
    CHECK(p != NULL, "ILCreateFromPathW(%ls)", b);
    if (p) ILFree(p);
}

/* ------------------------------------------------------------------ NCrypt */
static NCRYPT_KEY_HANDLE new_key(NCRYPT_PROV_HANDLE prov, const WCHAR *alg, DWORD bits, BOOL finalize)
{
    NCRYPT_KEY_HANDLE k = 0;
    if (NCryptCreatePersistedKey(prov, &k, alg, NULL, 0, 0)) return 0;
    if (bits) NCryptSetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&bits, 4, 0);
    if (finalize && NCryptFinalizeKey(k, 0)) { NCryptFreeObject(k); return 0; }
    return k;
}

static void test_ncrypt(void)
{
    NCRYPT_PROV_HANDLE prov = 0;
    SECURITY_STATUS s = NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0);
    CHECK(s == 0, "open KSP: %08lx", s);
    if (s) return;
    NCRYPT_KEY_HANDLE ec = new_key(prov, NCRYPT_ECDSA_P256_ALGORITHM, 0, TRUE);
    NCRYPT_KEY_HANDLE rsa = new_key(prov, NCRYPT_RSA_ALGORITHM, 1024, TRUE);
    NCRYPT_KEY_HANDLE pend = new_key(prov, NCRYPT_ECDSA_P256_ALGORITHM, 0, FALSE);
    CHECK(ec && rsa && pend, "keys %p %p %p", (void *)ec, (void *)rsa, (void *)pend);
    if (!ec || !rsa || !pend) goto out;

    BYTE hash[32] = { 1, 2, 3 }, sig[128] = { 0 }, blob[512];
    DWORD cb = 0xdead, v = 0;
    s = NCryptExportKey(ec, 0, L"NOSUCHBLOB", NULL, NULL, 0, &cb, 0);
    CHECK(s == NTE_INVALID_PARAMETER, "export of an unknown blob: %08lx", s);

    s = NCryptSignHash(ec, NULL, hash, 32, NULL, 0, &cb, BCRYPT_PAD_PKCS1);
    CHECK(s == NTE_INVALID_PARAMETER, "ECDSA sign with PKCS1: %08lx", s);
    s = NCryptSignHash(pend, NULL, hash, 32, NULL, 0, &cb, BCRYPT_PAD_PKCS1);
    CHECK(s == NTE_INVALID_PARAMETER, "unfinalized ECDSA sign with PKCS1 (before the state): %08lx", s);
    s = NCryptVerifySignature(ec, NULL, hash, 32, sig, 64, BCRYPT_PAD_PSS);
    CHECK(s == NTE_INVALID_PARAMETER, "ECDSA verify with PSS: %08lx", s);
    s = NCryptVerifySignature(ec, NULL, hash, 32, sig, 63, 0);
    CHECK(s == NTE_INVALID_PARAMETER, "ECDSA verify of a 63-byte signature: %08lx", s);
    s = NCryptVerifySignature(ec, NULL, hash, 32, sig, 64, 0);
    CHECK(s == NTE_BAD_SIGNATURE, "ECDSA verify of a zero signature: %08lx", s);

    s = NCryptSetProperty(ec, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 2, 0);
    CHECK(s == NTE_BAD_DATA, "finalized: Export Policy of 2 bytes: %08lx", s);
    s = NCryptSetProperty(pend, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 2, 0);
    CHECK(s == NTE_INVALID_PARAMETER, "pending: Export Policy of 2 bytes: %08lx", s);
    s = NCryptSetProperty(ec, NCRYPT_KEY_USAGE_PROPERTY, (BYTE *)&v, 8, 0);
    CHECK(s == NTE_BAD_DATA, "finalized: Key Usage of 8 bytes: %08lx", s);

    v = 1000;
    s = NCryptSetProperty(rsa, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0);
    CHECK(s == NTE_NOT_SUPPORTED, "finalized RSA: Length 1000: %08lx", s);
    v = 1024;
    s = NCryptSetProperty(rsa, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0);
    CHECK(s == 0, "finalized RSA: its own Length: %08lx", s);
    v = 256;
    s = NCryptSetProperty(ec, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0);
    CHECK(s == 0, "finalized P-256: Length 256: %08lx", s);

    cb = 0xdead;
    s = NCryptGetProperty(ec, L"No Such Property", blob, sizeof blob, &cb, 0);
    CHECK(s != 0 && cb == 0, "unknown key property: %08lx cb=%lu", s, cb);

    cb = 0;
    s = NCryptExportKey(ec, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, sizeof blob, &cb, 0);
    CHECK(s == 0 && cb, "export ECC public: %08lx", s);
    if (!s) {
        NCRYPT_KEY_HANDLE im = 0;
        s = NCryptImportKey(prov, 0, BCRYPT_RSAPUBLIC_BLOB, NULL, &im, blob, cb, 0);
        CHECK(s == NTE_BAD_DATA, "ECC data under an RSA blob name: %08lx", s);
        if (!s) NCryptFreeObject(im);
    }
out:
    if (ec) NCryptFreeObject(ec);
    if (rsa) NCryptFreeObject(rsa);
    if (pend) NCryptFreeObject(pend);
    NCryptFreeObject(prov);
}

/* ------------------------------------------------------------------ D3DGetBlobPart */
static void test_blobpart(void)
{
    typedef HRESULT (WINAPI *gbp_t)(const void *, SIZE_T, int, UINT, void **);
    gbp_t gbp = (gbp_t)gp("d3dcompiler_47.dll", "D3DGetBlobPart");
    if (!gbp) { printf("skip: D3DGetBlobPart unavailable\n"); return; }
    BYTE dxbc[32] = { 'D', 'X', 'B', 'C' };
    dxbc[20] = 1;    /* version 1, 32 bytes, no chunks */
    dxbc[24] = 32;
    void *out = (void *)(uintptr_t)0x1234;
    HRESULT hr = gbp(dxbc, sizeof dxbc, 0 /* D3D_BLOB_INPUT_SIGNATURE_BLOB */, 0, &out);
    CHECK(hr == E_FAIL && out == (void *)(uintptr_t)0x1234, "chunkless container: %08lx", hr);
    hr = gbp(dxbc, sizeof dxbc, 0x7777, 3, &out);   /* before the part and flags */
    CHECK(hr == E_FAIL, "chunkless container, bad part and flags: %08lx", hr);
    hr = gbp(dxbc, 16, 0, 0, &out);
    CHECK(hr == (HRESULT)0x8876086C /* D3DERR_INVALIDCALL */, "short container: %08lx", hr);
}

/* ------------------------------------------------------------------ oleacc */
static const IID IID_IAccessible_ = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static void test_oleacc(void)
{
    UINT n = GetStateTextW(STATE_SYSTEM_MULTISELECTABLE, NULL, 0);
    WCHAR t[64] = { 0 };
    GetStateTextW(STATE_SYSTEM_MULTISELECTABLE, t, ARRAYSIZE(t));
    CHECK(n == 19 && !wcscmp(t, L"multiple selectable"), "state text: %u [%ls]", n, t);

    HWND h = CreateWindowExW(0, L"STATIC", L"w1027", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW");
    if (!h) return;
    IAccessible *acc = NULL;
    HRESULT hr = AccessibleObjectFromWindow(h, (DWORD)OBJID_WINDOW, &IID_IAccessible_, (void **)&acc);
    CHECK(hr == S_OK && acc, "AccessibleObjectFromWindow(OBJID_WINDOW): %08lx", hr);
    if (acc) {
        long c = -1;
        hr = IAccessible_get_accChildCount(acc, &c);
        CHECK(hr == S_OK && c == 7, "frame children: %08lx %ld", hr, c);
        VARIANT self, st;
        VariantInit(&self); VariantInit(&st);
        self.vt = VT_I4; self.lVal = CHILDID_SELF;
        hr = IAccessible_get_accState(acc, self, &st);
        CHECK(hr == S_OK && st.vt == VT_I4 && (st.lVal & (STATE_SYSTEM_SIZEABLE | STATE_SYSTEM_MOVEABLE)) == (STATE_SYSTEM_SIZEABLE | STATE_SYSTEM_MOVEABLE),
              "frame state: %08lx %08lx", hr, st.lVal);
        IAccessible_Release(acc);
    }
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ dnsapi, iphlpapi */
static void test_net(void)
{
    typedef DNS_STATUS (WINAPI *dvn_t)(PCWSTR, DNS_NAME_FORMAT);   /* i686 MinGW's dnsapi lacks it */
    dvn_t DnsValidateName_W_ = (dvn_t)gp("dnsapi.dll", "DnsValidateName_W");
    CHECK(DnsValidateName_W_ != NULL, "DnsValidateName_W");
    if (!DnsValidateName_W_) return;
    DNS_STATUS d = DnsValidateName_W_(L"\x00fc" L"ber.de", DnsNameDomain);
    CHECK(d == 0, "IDN domain: %ld", d);
    d = DnsValidateName_W_(L"\x00fc" L"ber.de", DnsNameHostnameFull);
    CHECK(d == 0, "IDN host: %ld", d);
    d = DnsValidateName_W_(L"a_b.de", DnsNameHostnameFull);
    CHECK(d == DNS_ERROR_NON_RFC_NAME, "underscore host: %ld", d);

    NET_ADDRESS_INFO ai;
    memset(&ai, 0xcc, sizeof ai);
    DWORD r = ParseNetworkString(L"[::1]", NET_STRING_IPV6_ADDRESS, &ai, NULL, NULL);
    CHECK(r == 0 && ai.Format == NET_ADDRESS_IPV6, "\"[::1]\" as an IPv6 address: %lu fmt %d", r, ai.Format);
    memset(&ai, 0xcc, sizeof ai);
    r = ParseNetworkString(L"192.168.1.1", NET_STRING_NAMED_ADDRESS, &ai, NULL, NULL);
    CHECK(r == 0 && ai.Format == NET_ADDRESS_DNS_NAME, "dotted quad as a name: %lu fmt %d", r, ai.Format);
    r = ParseNetworkString(L"[::1", NET_STRING_IPV6_ADDRESS, NULL, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "\"[::1\": %lu", r);
    r = ParseNetworkString(L"1.2.3.4:0", NET_STRING_ANY_SERVICE, &ai, NULL, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "\"1.2.3.4:0\" as any service: %lu", r);
}

/* ------------------------------------------------------------------ ntdll compression, CRC */
static void test_rtl(void)
{
    typedef NTSTATUS (WINAPI *ws_t)(USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *dec_t)(USHORT, UCHAR *, ULONG, const UCHAR *, ULONG, ULONG *);
    typedef DWORD (WINAPI *crc_t)(DWORD, const void *, ULONG);
    ws_t ws = (ws_t)gp("ntdll.dll", "RtlGetCompressionWorkSpaceSize");
    dec_t dec = (dec_t)gp("ntdll.dll", "RtlDecompressBuffer");
    crc_t crc = (crc_t)gp("ntdll.dll", "RtlComputeCrc32");
    CHECK(ws && dec && crc, "ntdll exports");
    if (!ws || !dec || !crc) return;

    static const ULONG want[4][2] = {
#ifdef _WIN64
        { 65568, 4096 }, { 61223, 0 }, { 166495, 5161 }, { 33629472, 38488 }
#else
        { 32784, 4096 }, { 30611, 0 }, { 123575, 5157 }, { 33594776, 37972 }
#endif
    };
    for (USHORT f = 2; f <= 5; f++) {
        ULONG c = 0xdead, dw = 0xdead;
        NTSTATUS st = ws(f, &c, &dw);
        CHECK(st == 0 && c == want[f - 2][0] && dw == want[f - 2][1], "workspace %u: %08lx %lu %lu", f, st, c, dw);
    }
    ULONG c = 0, dw = 0;
    NTSTATUS st = ws(0x0102 /* LZNT1 | ENGINE_MAXIMUM */, &c, &dw);
    CHECK(st == 0 && c == 4 * sizeof(void *) && dw == 4096, "LZNT1 max engine: %08lx %lu %lu", st, c, dw);

    /* a stored (uncompressed) 4-byte chunk: header 0x3003 */
    static const UCHAR src[] = { 0x03, 0x30, 'a', 'b', 'c', 'd' };
    UCHAR out[8] = { 0 };
    ULONG fin = 0xdead;
    st = dec(2, out, 1, src, sizeof src, &fin);
    CHECK(st == 0 && fin == 1 && out[0] == 'a', "stored chunk into 1 byte: %08lx %lu", st, fin);
    fin = 0xdead;
    st = dec(2, out, 0, src, sizeof src, &fin);
    CHECK(st == 0 && fin == 0, "stored chunk into 0 bytes: %08lx %lu", st, fin);
    fin = 0;
    st = dec(2, out, sizeof out, src, sizeof src, &fin);
    CHECK(st == 0 && fin == 4 && !memcmp(out, "abcd", 4), "stored chunk whole: %08lx %lu", st, fin);

    CHECK(crc(0x12345678, NULL, 0) == 0, "RtlComputeCrc32(x, NULL, 0) = %08lx", crc(0x12345678, NULL, 0));
    CHECK(crc(0, "a", 1) == 0xE8B7BE43, "RtlComputeCrc32(\"a\") = %08lx", crc(0, "a", 1));
}

/* ------------------------------------------------------------------ user32, kernel32 */
static void test_user_k32(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"w1027b", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW");
    if (h) {
        SetWindowLongW(h, GWL_EXSTYLE, WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
        LONG ex = GetWindowLongW(h, GWL_EXSTYLE);
        CHECK(!(ex & WS_EX_TOPMOST) && (ex & WS_EX_TOOLWINDOW), "SetWindowLong set WS_EX_TOPMOST: %08lx", ex);
        CHECK(SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos(TOPMOST)");
        SetWindowLongW(h, GWL_EXSTYLE, 0);
        ex = GetWindowLongW(h, GWL_EXSTYLE);
        CHECK(ex & WS_EX_TOPMOST, "SetWindowLong cleared WS_EX_TOPMOST: %08lx", ex);
        CHECK(SetWindowPos(h, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos(NOTOPMOST)");
        ex = GetWindowLongW(h, GWL_EXSTYLE);
        CHECK(!(ex & WS_EX_TOPMOST), "HWND_NOTOPMOST kept WS_EX_TOPMOST: %08lx", ex);
        DestroyWindow(h);
    }
    h = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"w1027c", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW(WS_EX_TOPMOST)");
    if (h) {
        LONG ex = GetWindowLongW(h, GWL_EXSTYLE);
        CHECK(ex & WS_EX_TOPMOST, "CreateWindowEx dropped WS_EX_TOPMOST: %08lx", ex);
        DestroyWindow(h);
    }

    CRITICAL_SECTION cs;
    SetLastError(0);
    BOOL ok = InitializeCriticalSectionEx(&cs, 0x01000000, 0);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "spin 0x01000000: %d", ok);
    ok = InitializeCriticalSectionEx(&cs, 0x00FFFFFF, 0);
    CHECK(ok, "spin 0x00FFFFFF");
    if (ok) DeleteCriticalSection(&cs);
}

/* ------------------------------------------------------------------ msacm */
static void pcm(WAVEFORMATEX *w, WORD ch, DWORD rate, WORD bits)
{
    memset(w, 0, sizeof *w);
    w->wFormatTag = WAVE_FORMAT_PCM; w->nChannels = ch; w->nSamplesPerSec = rate; w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * bits / 8); w->nAvgBytesPerSec = rate * w->nBlockAlign;
}

static void test_msacm(void)
{
    WAVEFORMATEX s, d;
    pcm(&s, 2, 44100, 16);
    s.nAvgBytesPerSec += 4;   /* the byte rate disagrees with the block align */
    memset(&d, 0, sizeof d);
    d.wFormatTag = WAVE_FORMAT_PCM;
    MMRESULT m = acmFormatSuggest(NULL, &s, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG);
    CHECK(m == ACMERR_NOTPOSSIBLE, "suggest from a bad byte rate: %u", m);
    pcm(&d, 2, 44100, 8);
    HACMSTREAM hs = NULL;
    m = acmStreamOpen(&hs, NULL, &s, &d, NULL, 0, 0, ACM_STREAMOPENF_NONREALTIME);
    CHECK(m == ACMERR_NOTPOSSIBLE, "open from a bad byte rate: %u", m);
    if (!m) acmStreamClose(hs, 0);

    pcm(&s, 2, 44100, 16);
    m = acmFormatSuggest(NULL, &s, &d, sizeof d, ACM_FORMATSUGGESTF_WFORMATTAG);
    CHECK(m == 0, "suggest from good PCM: %u", m);
    pcm(&d, 2, 44100, 8);
    hs = NULL;
    m = acmStreamOpen(&hs, NULL, &s, &d, NULL, 0, 0, ACM_STREAMOPENF_NONREALTIME);
    CHECK(m == 0 && hs, "open 16 -> 8 bit: %u", m);
    if (!m) {
        DWORD out = 0xdead;
        m = acmStreamSize(hs, 0, &out, ACM_STREAMSIZEF_SOURCE);
        CHECK(m == MMSYSERR_INVALPARAM && out == 0, "size of 0 bytes: %u out=%lu", m, out);
        acmStreamClose(hs, 0);
    }
}

/* ------------------------------------------------------------------ crypt32 */
static void test_crypt32(void)
{
    BYTE nb[128]; DWORD nl = sizeof nb;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Wave 1027", CERT_X500_NAME_STR, NULL, nb, &nl, NULL), "CertStrToNameW");
    CERT_NAME_BLOB subject = { nl, nb };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(0, &subject, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(c != NULL, "CertCreateSelfSignCertificate");
    if (!c) return;
    BYTE h[32]; DWORD hl = sizeof h;
    CHECK(CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &hl), "SHA-1 hash");
    hl = sizeof h;
    CHECK(CertGetCertificateContextProperty(c, CERT_SHA256_HASH_PROP_ID, h, &hl), "SHA-256 hash");
    DWORD n = 0;
    CHECK(CertSerializeCertificateStoreElement(c, 0, NULL, &n) && n > 12, "serialize size");
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n);
    if (buf && CertSerializeCertificateStoreElement(c, 0, buf, &n)) {
        /* elements: DWORD id, DWORD encoding, DWORD size, bytes; the newest property comes first */
        int i256 = -1, i1 = -1, idx = 0;
        for (DWORD off = 0; off + 12 <= n; idx++) {
            DWORD id, sz;
            memcpy(&id, buf + off, 4); memcpy(&sz, buf + off + 8, 4);
            if (id == CERT_SHA256_HASH_PROP_ID) i256 = idx;
            if (id == CERT_SHA1_HASH_PROP_ID) i1 = idx;
            if (sz > n - off - 12) break;
            off += 12 + sz;
        }
        CHECK(i256 >= 0 && i1 >= 0 && i256 < i1, "SHA-256 at %d, SHA-1 at %d", i256, i1);
    } else CHECK(0, "serialize");
    HeapFree(GetProcessHeap(), 0, buf);
    CertFreeCertificateContext(c);
}

int main(void)
{
    test_pathcch();
    test_ncrypt();
    test_blobpart();
    test_oleacc();
    test_net();
    test_rtl();
    test_user_k32();
    test_msacm();
    test_crypt32();
    if (g_fail) { printf("WAVE_1027 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1027 OK\n");
    return 0;
}
