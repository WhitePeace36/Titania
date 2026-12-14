/* Wave 954: Win11 10.0.26100 Sweep Pack 13 Parity
 * Covers: Base64/Hex/PEM (crypt32), ASN.1 DER (crypt32), NT Compression (ntdll),
 * XML Lite (xmllite), MSVC Symbol Demangling (dbghelp/vcruntime), Version Info ANSI16 (version). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=0x%lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

/* ---- 1. Base64 / Hex / PEM ---- */
static void test_b64_hex(void)
{
    typedef BOOL (WINAPI *b2sw_t)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *b2sa_t)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
    typedef BOOL (WINAPI *s2bw_t)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *s2ba_t)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

    b2sw_t pB2SW = (b2sw_t)gpa(L"crypt32.dll", "CryptBinaryToStringW");
    b2sa_t pB2SA = (b2sa_t)gpa(L"crypt32.dll", "CryptBinaryToStringA");
    s2bw_t pS2BW = (s2bw_t)gpa(L"crypt32.dll", "CryptStringToBinaryW");
    s2ba_t pS2BA = (s2ba_t)gpa(L"crypt32.dll", "CryptStringToBinaryA");
    CHECK(pB2SW && pB2SA && pS2BW && pS2BA);
    if (!pB2SW || !pB2SA || !pS2BW || !pS2BA) return;

    static const BYTE p3[3] = { 'A', 'B', 'C' };
    /* Invalid flag with NULL output zeroes *pcch; with non-NULL leaves *pcch unchanged */
    DWORD cch = 0xDEADBEEFu;
    CHECK(!pB2SW(p3, 3, 0x99u, NULL, &cch) && GetLastError() == ERROR_INVALID_PARAMETER && cch == 0);
    cch = 0xDEADBEEFu;
    CHECK(!pB2SA(p3, 3, 0x99u, NULL, &cch) && GetLastError() == ERROR_INVALID_PARAMETER && cch == 0);
    WCHAR wbuf[16]; char abuf[16];
    memset(wbuf, 0xA5, sizeof wbuf);
    cch = 4;
    CHECK(!pB2SW(p3, 3, 0x40000001u /* BASE64|NOCRLF */, wbuf, &cch) && GetLastError() == ERROR_MORE_DATA && cch == 5 && wbuf[0] == 0xA5A5);
    cch = 0;
    CHECK(!pB2SW(p3, 3, 0x40000001u, wbuf, &cch) && GetLastError() == ERROR_INVALID_PARAMETER && cch == 0);
    cch = 0;
    CHECK(!pB2SA(p3, 3, 0x40000001u, abuf, &cch) && GetLastError() == ERROR_MORE_DATA && cch == 0);

    /* CryptStringToBinary: 1-char base64, short buffer -> ERROR_MORE_DATA + skip/fl zeroed, HEXRAW ws, HEX_ANY addr */
    BYTE out[32];
    DWORD cb = sizeof out, sk = 0xDEADBEEFu, fl = 0xDEADBEEFu;
    CHECK(pS2BA("Q", 0, 1u, out, &cb, &sk, &fl) && cb == 1 && out[0] == 0x44);
    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    CHECK(pS2BW(L"Q", 0, 1u, out, &cb, &sk, &fl) && cb == 1 && out[0] == 0x44);

    cb = 2; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    CHECK(!pS2BA("QUJD", 0, 1u, out, &cb, &sk, &fl) && GetLastError() == ERROR_MORE_DATA && cb == 2 && sk == 0 && fl == 0);
    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    CHECK(!pS2BW(L"QU!D", 0, 1u, out, &cb, &sk, &fl) && GetLastError() == ERROR_INVALID_DATA && sk == 0 && fl == 0);

    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    CHECK(pS2BA("41 42", 0, 0xCu /* HEXRAW */, out, &cb, &sk, &fl) && cb == 2 && out[0] == 'A' && out[1] == 'B' && fl == 0xCu);

    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    SetLastError(0x55AA1234u);
    CHECK(pS2BA("0000\t41 42 43   ABC\r\n", 0, 8u /* HEX_ANY */, out, &cb, &sk, &fl) &&
          cb == 3 && memcmp(out, "ABC", 3) == 0 && fl == 0xBu && GetLastError() == ERROR_INVALID_DATA);

    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    SetLastError(0x55AA1234u);
    CHECK(pS2BW(L"41 42 43", 0, 8u /* HEX_ANY */, out, &cb, &sk, &fl) &&
          cb == 3 && memcmp(out, "ABC", 3) == 0 && fl == 4u && GetLastError() == ERROR_INVALID_DATA);

    cb = sizeof out; sk = 0xDEADBEEFu; fl = 0xDEADBEEFu;
    SetLastError(0x55AA1234u);
    CHECK(pS2BA("QUJD", 0, 6u /* BASE64_ANY */, out, &cb, &sk, &fl) &&
          cb == 3 && fl == 1u && GetLastError() == ERROR_INVALID_DATA);
}

/* ---- 2. ASN.1 DER ---- */
static void test_asn1(void)
{
    typedef BOOL (WINAPI *enc_t)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *);
    typedef BOOL (WINAPI *dec_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
    enc_t pEnc = (enc_t)gpa(L"crypt32.dll", "CryptEncodeObjectEx");
    dec_t pDec = (dec_t)gpa(L"crypt32.dll", "CryptDecodeObjectEx");
    CHECK(pEnc && pDec);
    if (!pEnc || !pDec) return;

    int32_t v = 42;
    BYTE *ep = NULL; DWORD ecb = 0;
    CHECK(pEnc(1u, (LPCSTR)(uintptr_t)27u, &v, 0x8000u, NULL, &ep, &ecb) && ep && ecb == 3);
    /* ALLOC decode clears LastError */
    void *dp = NULL; DWORD dcb = 0;
    SetLastError(0x55AA1234u);
    CHECK(pDec(1u, (LPCSTR)(uintptr_t)27u, ep, ecb, 0x8000u, NULL, &dp, &dcb) && dp && dcb >= 4 && GetLastError() == 0);
    LocalFree(ep);
    LocalFree(dp);

    /* Error paths zero *pcb */
    BYTE out[32]; DWORD cb = 32;
    CHECK(!pEnc(0u, (LPCSTR)(uintptr_t)27u, &v, 0, NULL, out, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND && cb == 0);
    cb = 32;
    CHECK(!pEnc(1u, (LPCSTR)(uintptr_t)27u, NULL, 0, NULL, out, &cb) && GetLastError() == 0xC0000005u && cb == 0);
    /* Short encode buffer writes partial DER before returning ERROR_MORE_DATA */
    memset(out, 0xA5, sizeof out); cb = 1;
    CHECK(!pEnc(1u, (LPCSTR)(uintptr_t)27u, &v, 0, NULL, out, &cb) && GetLastError() == ERROR_MORE_DATA && cb == 3 && out[0] == 0x02);

    /* Decode: 1-byte truncated & NULL input both return CRYPT_E_ASN1_EOD and zero *pcb */
    BYTE trunc1[1] = { 0x02 };
    cb = 64;
    CHECK(!pDec(1u, (LPCSTR)(uintptr_t)27u, trunc1, 1, 0, NULL, out, &cb) && GetLastError() == 0x80093102u && cb == 0);
    cb = 64;
    CHECK(!pDec(1u, (LPCSTR)(uintptr_t)27u, NULL, 3, 0, NULL, out, &cb) && GetLastError() == 0x80093102u && cb == 0);
}

/* ---- 3. NT Compression ---- */
static void test_compression(void)
{
    typedef LONG (WINAPI *ws_t)(USHORT, PULONG, PULONG);
    typedef LONG (WINAPI *comp_t)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
    typedef LONG (WINAPI *decx_t)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
    ws_t pWS = (ws_t)gpa(L"ntdll.dll", "RtlGetCompressionWorkSpaceSize");
    comp_t pComp = (comp_t)gpa(L"ntdll.dll", "RtlCompressBuffer");
    decx_t pDecEx = (decx_t)gpa(L"ntdll.dll", "RtlDecompressBufferEx");
    CHECK(pWS && pComp && pDecEx);
    if (!pWS || !pComp || !pDecEx) return;

    ULONG cbws = 0, cfws = 0;
    CHECK(pWS(4u, &cbws, &cfws) == 0);
    void *ws = malloc(cbws > cfws ? cbws : cfws);
    BYTE in[256], cbuf[1024], dbuf[1024];
    memset(in, 'A', sizeof in);
    ULONG clen = 0, dlen = 0;

    /* LZNT1 empty -> STATUS_BUFFER_ALL_ZEROS (0x117) */
    CHECK(pComp(2u, in, 0, cbuf, sizeof cbuf, 4096, &clen, ws) == 0x00000117L && clen == 0);
    /* LZNT1 decompress into too-small buffer -> STATUS_BAD_COMPRESSION_BUFFER */
    CHECK(pComp(2u, in, sizeof in, cbuf, sizeof cbuf, 4096, &clen, ws) == 0 && clen > 0);
    CHECK(pDecEx(2u, dbuf, 8, cbuf, clen, &dlen, ws) == (LONG)0xC0000242L);

    /* XPRESS empty/1-byte -> STATUS_BUFFER_TOO_SMALL */
    CHECK(pComp(3u, in, 0, cbuf, sizeof cbuf, 4096, &clen, ws) == (LONG)0xC0000023L);
    CHECK(pComp(3u, in, 1, cbuf, sizeof cbuf, 4096, &clen, ws) == (LONG)0xC0000023L);

    /* XPRESS_HUFF decompress: exact size succeeds, oversized returns STATUS_BAD_COMPRESSION_BUFFER */
    CHECK(pComp(4u, in, sizeof in, cbuf, sizeof cbuf, 4096, &clen, ws) == 0 && clen > 0);
    CHECK(pDecEx(4u, dbuf, sizeof in, cbuf, clen, &dlen, ws) == 0 && dlen == sizeof in && memcmp(in, dbuf, sizeof in) == 0);
    CHECK(pDecEx(4u, dbuf, sizeof dbuf, cbuf, clen, &dlen, ws) == (LONG)0xC0000242L);
    free(ws);
}

/* ---- 4. XML Lite ---- */
typedef struct W_IXmlReader W_IXmlReader;
typedef struct W_IXmlWriter W_IXmlWriter;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(W_IXmlReader *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(W_IXmlReader *);
    ULONG   (STDMETHODCALLTYPE *Release)(W_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *SetInput)(W_IXmlReader *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(W_IXmlReader *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(W_IXmlReader *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *Read)(W_IXmlReader *, UINT *);
} W_IXmlReaderVtbl;
struct W_IXmlReader { const W_IXmlReaderVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(W_IXmlWriter *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(W_IXmlWriter *);
    ULONG   (STDMETHODCALLTYPE *Release)(W_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *SetOutput)(W_IXmlWriter *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(W_IXmlWriter *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(W_IXmlWriter *, UINT, LONG_PTR);
    void *pad[9];
    HRESULT (STDMETHODCALLTYPE *WriteEndElement)(W_IXmlWriter *);
} W_IXmlWriterVtbl;
struct W_IXmlWriter { const W_IXmlWriterVtbl *lpVtbl; };

static const GUID W_IID_IXmlReader = { 0x7279FC81u, 0x709Du, 0x4095u, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID W_IID_IXmlWriter = { 0x7279FC88u, 0x709Du, 0x4095u, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };

static void test_xmllite(void)
{
    typedef HRESULT (STDAPICALLTYPE *cs_t)(HGLOBAL, BOOL, IStream **);
    typedef HRESULT (STDAPICALLTYPE *cr_t)(REFIID, void **, void *);
    cs_t pCS = (cs_t)gpa(L"ole32.dll", "CreateStreamOnHGlobal");
    cr_t pCR = (cr_t)gpa(L"xmllite.dll", "CreateXmlReader");
    cr_t pCW = (cr_t)gpa(L"xmllite.dll", "CreateXmlWriter");
    CHECK(pCS && pCR && pCW);
    if (!pCS || !pCR || !pCW) return;

    struct { const char *xml; HRESULT hr; int nodes; } cases[] = {
        { "",                        (HRESULT)0xC00CEE3Au, 0 },
        { "<a/><b/>",                (HRESULT)0xC00CEE3Au, 1 },
        { "<?xml version=\"2.0\"?><a/>", (HRESULT)0xC00CEE40u, 0 },
        { "<a><!-- oops</a>",        (HRESULT)0xC00CEE2Fu, 2 },
        { "<a><![CDATA[oops</a>",    (HRESULT)0xC00CEE2Eu, 2 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        IStream *stm = NULL;
        W_IXmlReader *rd = NULL;
        CHECK(SUCCEEDED(pCS(NULL, TRUE, &stm)) && stm);
        if (cases[i].xml[0]) {
            ULONG wr = 0;
            stm->lpVtbl->Write(stm, cases[i].xml, (ULONG)strlen(cases[i].xml), &wr);
            LARGE_INTEGER z = { { 0, 0 } };
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
        }
        CHECK(SUCCEEDED(pCR(&W_IID_IXmlReader, (void **)&rd, NULL)) && rd);
        rd->lpVtbl->SetInput(rd, (IUnknown *)stm);
        HRESULT hr = S_OK; int n = 0; UINT nt = 0;
        while (n < 16 && (hr = rd->lpVtbl->Read(rd, &nt)) == S_OK) n++;
        CHECK(hr == cases[i].hr && n == cases[i].nodes);
        rd->lpVtbl->Release(rd);
        stm->lpVtbl->Release(stm);
    }

    /* Writer: WriteEndElement with no open element -> E_INVALIDARG */
    IStream *wstm = NULL; W_IXmlWriter *wr = NULL;
    CHECK(SUCCEEDED(pCS(NULL, TRUE, &wstm)) && SUCCEEDED(pCW(&W_IID_IXmlWriter, (void **)&wr, NULL)));
    wr->lpVtbl->SetOutput(wr, (IUnknown *)wstm);
    CHECK(wr->lpVtbl->WriteEndElement(wr) == E_INVALIDARG);
    wr->lpVtbl->Release(wr);
    wstm->lpVtbl->Release(wstm);
}

/* ---- 5. MSVC Symbol Demangling ---- */
static void test_undec(void)
{
    typedef DWORD (WINAPI *ua_t)(LPCSTR, LPSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *uw_t)(LPCWSTR, LPWSTR, DWORD, DWORD);
    ua_t pUA = (ua_t)gpa(L"dbghelp.dll", "UnDecorateSymbolName");
    uw_t pUW = (uw_t)gpa(L"dbghelp.dll", "UnDecorateSymbolNameW");
    CHECK(pUA && pUW);
    if (!pUA || !pUW) return;

    char aout[128]; WCHAR wout[128];
    CHECK(pUA("?", aout, sizeof aout, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pUW(L"?", wout, 128, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pUA("??", aout, sizeof aout, 0) == 7 && strcmp(aout, " ?? ?? ") == 0);
    CHECK(pUA("?foo@@INVALID", aout, sizeof aout, 0) == 41 && strcmp(aout, "protected: unsigned int const volatile & ") == 0);
    CHECK(pUA("?size@?$vector@HV?$alloc@H@@@std@@QBEIXZ", aout, sizeof aout, 0x1000u) == 34 &&
          strcmp(aout, "std::vector<int,alloc<int> >::size") == 0);

    /* Wide truncation parity & edge cases */
    CHECK(pUW(L"?foo@@YAHH@Z", wout, 21, 0) == 19 && wcscmp(wout, L"int __cdecl foo(int") == 0);
    CHECK(pUW(L"?foo@@YAHH@Z", wout, 20, 0) == 18 && wcscmp(wout, L"int __cdecl foo(in") == 0);
    CHECK(pUW(L"?foo@@YAHH@Z", wout, 8, 0) == 6 && wcscmp(wout, L"int __") == 0);
    memset(aout, 0xA5, sizeof aout);
    CHECK(pUA("?foo@@YAHH@Z", aout, 1, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && (BYTE)aout[0] == 0xA5);
    CHECK(pUW(L"?foo@@YAHH@Z", wout, 1, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && wout[0] == 0);
    CHECK(pUW(NULL, wout, 64, 0) == 0 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(pUW(L"?foo@@YAHH@Z", NULL, 64, 0) == 20 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Guard-page truncated mangled inputs must never read past NUL */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL);
    if (pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
        static const char *const truncs[] = {
            "?foo@@YKH_", "?foo@@YKHPA", "?foo@@YKHV??_",
            "?foo@@", "?foo@@$", "?$?", "?$?_", "??_", "??_R", "??__"
        };
        for (size_t i = 0; i < sizeof(truncs) / sizeof(truncs[0]); i++) {
            size_t len = strlen(truncs[i]) + 1;
            char *p = (char *)(pg + 4096 - len);
            memcpy(p, truncs[i], len);
            DWORD r = pUA(p, aout, sizeof aout, 0);
            CHECK(r > 0);
        }
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* ---- 6. Version Info 16-bit ANSI ---- */
typedef struct { BYTE *buf; size_t pos, cap; } vb_t;
static void vb_al4(vb_t *v) { while (v->pos & 3u) v->buf[v->pos++] = 0; }
static void vb_u16(vb_t *v, WORD x) { v->buf[v->pos++] = (BYTE)x; v->buf[v->pos++] = (BYTE)(x >> 8); }
static size_t vb_beg_a(vb_t *v, WORD vlen, const char *k)
{
    vb_al4(v); size_t s = v->pos; vb_u16(v, 0); vb_u16(v, vlen);
    size_t kl = strlen(k) + 1; memcpy(v->buf + v->pos, k, kl); v->pos += kl; vb_al4(v); return s;
}
static void vb_end(vb_t *v, size_t s) { WORD l = (WORD)(v->pos - s); v->buf[s] = (BYTE)l; v->buf[s + 1] = (BYTE)(l >> 8); }

static void test_version_ansi16(void)
{
    typedef BOOL (WINAPI *vqva_t)(LPCVOID, LPCSTR, LPVOID *, PUINT);
    vqva_t pVQVA = (vqva_t)gpa(L"version.dll", "VerQueryValueA");
    CHECK(pVQVA != NULL);
    if (!pVQVA) return;

    BYTE blk[1024]; memset(blk, 0, sizeof blk);
    vb_t vb = { blk, 0, sizeof blk };
    DWORD ffi[13] = { 0xFEEF04BDu, 0x00010000u, 0x00010002u, 0x00030004u };
    size_t root = vb_beg_a(&vb, sizeof ffi, "VS_VERSION_INFO");
    memcpy(vb.buf + vb.pos, ffi, sizeof ffi); vb.pos += sizeof ffi;
    size_t sfi = vb_beg_a(&vb, 0, "StringFileInfo");
    size_t st  = vb_beg_a(&vb, 0, "040904b0");
    size_t cn  = vb_beg_a(&vb, 13, "CompanyName");
    memcpy(vb.buf + vb.pos, "Titania Corp", 13); vb.pos += 13; vb_end(&vb, cn);
    vb_end(&vb, st); vb_end(&vb, sfi);
    size_t vfi = vb_beg_a(&vb, 0, "VarFileInfo");
    size_t tr  = vb_beg_a(&vb, 4, "Translation");
    WORD lang[2] = { 0x0409u, 0x04B0u };
    memcpy(vb.buf + vb.pos, lang, 4); vb.pos += 4; vb_end(&vb, tr);
    vb_end(&vb, vfi); vb_end(&vb, root);

    void *ptr = NULL; UINT len = 0;
    CHECK(pVQVA(blk, "\\", &ptr, &len) && len == 52 && *(DWORD *)ptr == 0xFEEF04BDu);
    CHECK(pVQVA(blk, "\\VarFileInfo\\Translation", &ptr, &len) && len == 4 && ((WORD *)ptr)[0] == 0x0409u && ((WORD *)ptr)[1] == 0x04B0u);
    CHECK(pVQVA(blk, "\\StringFileInfo\\040904b0\\CompanyName", &ptr, &len) && len == 13 && strcmp((char *)ptr, "Titania Corp") == 0);
    CHECK(!pVQVA(blk, "\\StringFileInfo\\040904b0\\NoSuch", &ptr, &len) && len == 0 && GetLastError() == 1813);
}

int main(void)
{
    test_b64_hex();
    test_asn1();
    test_compression();
    test_xmllite();
    test_undec();
    test_version_ansi16();
    if (fails) { printf("WAVE_954 FAILED (%d failures)\n", fails); return 1; }
    printf("WAVE_954 OK\n");
    return 0;
}
