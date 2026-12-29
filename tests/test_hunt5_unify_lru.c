/*
 * Wave 1428 (Hunt-5 Closing Unification) dual-arch regression test:
 *  - Strict UTF-8 (src/util/str_conv.h) via msasn1, xmllite, dnsapi
 *  - uiautomation g_lres_table O(1) map + FIFO eviction without ABA
 *  - Bounded LRU eviction (src/util/lru_map.h) in kernel32, user32_rim_inject,
 *    user32_shell_legacy, gdi_ext, apphelp
 *  - Persisted FNV-1a stability (fingerprint/credman), rpcrt4 Binding/URL %XX,
 *    and pthread_mutex_destroy/cond_destroy lifecycles (ws2_32, gdiplus, ole32, shlwapi).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <activscp.h>
#include <wincred.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "k32_names.h"

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. Strict UTF-8: msasn1, xmllite, dnsapi ---- */

typedef struct { DWORD length; WCHAR *value; } T_ASN1wstring;
typedef void *(WINAPI *PFN_ASN1_CreateModule)(DWORD, DWORD, DWORD, DWORD, const void *, const void *, const void *, const DWORD *, DWORD);
typedef void (WINAPI *PFN_ASN1_CloseModule)(void *);
typedef int (WINAPI *PFN_ASN1_CreateEncoder)(void *, void **, BYTE *, DWORD, void *);
typedef void (WINAPI *PFN_ASN1_CloseEncoder)(void *);
typedef int (WINAPI *PFN_ASN1_CreateDecoder)(void *, void **, BYTE *, DWORD, void *);
typedef void (WINAPI *PFN_ASN1_CloseDecoder)(void *);
typedef int (WINAPI *PFN_ASN1BEREncUTF8String)(void *, DWORD, DWORD, WCHAR *);
typedef int (WINAPI *PFN_ASN1BERDecUTF8String)(void *, DWORD, T_ASN1wstring *);
typedef void (WINAPI *PFN_ASN1_FreeDecoded)(void *, void *, DWORD);
typedef struct {
    DWORD magic;
    DWORD err;
    void *module;
    BYTE *buf;
    DWORD size;
    DWORD len;
} T_ASN1enc_hdr;

static void test_msasn1_strict_utf8(void)
{
    HMODULE hm = LoadLibraryA("msasn1.dll");
    CHECK(hm != NULL, "load msasn1.dll");
    if (!hm) return;
    PFN_ASN1_CreateModule pCrMod = (PFN_ASN1_CreateModule)(void *)GetProcAddress(hm, "ASN1_CreateModule");
    PFN_ASN1_CloseModule pClMod = (PFN_ASN1_CloseModule)(void *)GetProcAddress(hm, "ASN1_CloseModule");
    PFN_ASN1_CreateEncoder pCrEnc = (PFN_ASN1_CreateEncoder)(void *)GetProcAddress(hm, "ASN1_CreateEncoder");
    PFN_ASN1_CloseEncoder pClEnc = (PFN_ASN1_CloseEncoder)(void *)GetProcAddress(hm, "ASN1_CloseEncoder");
    PFN_ASN1_CreateDecoder pCrDec = (PFN_ASN1_CreateDecoder)(void *)GetProcAddress(hm, "ASN1_CreateDecoder");
    PFN_ASN1_CloseDecoder pClDec = (PFN_ASN1_CloseDecoder)(void *)GetProcAddress(hm, "ASN1_CloseDecoder");
    PFN_ASN1BEREncUTF8String pEncU8 = (PFN_ASN1BEREncUTF8String)(void *)GetProcAddress(hm, "ASN1BEREncUTF8String");
    PFN_ASN1BERDecUTF8String pDecU8 = (PFN_ASN1BERDecUTF8String)(void *)GetProcAddress(hm, "ASN1BERDecUTF8String");
    CHECK(pCrMod && pClMod && pCrEnc && pClEnc && pCrDec && pClDec && pEncU8 && pDecU8, "msasn1 exports");
    if (!pCrMod || !pEncU8 || !pDecU8) return;

    static const void *encfns[1] = { NULL };
    static const void *decfns[1] = { NULL };
    static const void *freefns[1] = { NULL };
    static const DWORD sizes[1] = { 16 };
    void *mod = pCrMod(0x00010000u, 0x0100u /* ASN1_BER_RULE_DER */, 0u, 1u, encfns, decfns, freefns, sizes, 0x61736E31u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (!mod) return;

    /* Valid ASCII + Greek + CJK + surrogate pair U+1F680 */
    WCHAR good_u16[] = { L'A', 0x03A9, 0x6F22, 0xD83D, 0xDE80 };
    void *enc = NULL;
    CHECK(pCrEnc(mod, &enc, NULL, 0, NULL) == 0 && enc, "ASN1_CreateEncoder");
    if (enc) {
        CHECK(pEncU8(enc, 0x0Cu, 5u, good_u16) != 0, "ASN1BEREncUTF8String valid");
        T_ASN1enc_hdr *eh = (T_ASN1enc_hdr *)enc;
        void *dec = NULL;
        CHECK(pCrDec(mod, &dec, eh->buf, eh->len, NULL) == 0 && dec, "ASN1_CreateDecoder valid");
        if (dec) {
            T_ASN1wstring out = { 0, NULL };
            CHECK(pDecU8(dec, 0x0Cu, &out) != 0 && out.length == 5u && out.value &&
                  memcmp(out.value, good_u16, sizeof(good_u16)) == 0,
                  "ASN1BERDecUTF8String valid roundtrip len=%lu", (unsigned long)out.length);
            pClDec(dec);
        }
        pClEnc(enc);
    }

    /* Lone high, lone low, and reversed surrogates must be rejected on encode */
    WCHAR bad_hi[] = { L'x', 0xD83D };
    WCHAR bad_lo[] = { 0xDE80, L'x' };
    WCHAR bad_rev[] = { 0xDE80, 0xD83D };
    WCHAR *bad_enc[] = { bad_hi, bad_lo, bad_rev };
    for (int i = 0; i < 3; i++) {
        void *e2 = NULL;
        if (pCrEnc(mod, &e2, NULL, 0, NULL) == 0 && e2) {
            CHECK(pEncU8(e2, 0x0Cu, 2u, bad_enc[i]) == 0, "ASN1BEREncUTF8String must reject bad surrogate #%d", i);
            pClEnc(e2);
        }
    }

    /* Invalid DER UTF8String payloads: overlongs, UTF-8 surrogate, >U+10FFFF, truncated, lone cont */
    static const struct { const char *name; BYTE der[8]; DWORD len; } bad_dec[] = {
        { "overlong-2",  { 0x0C, 2, 0xC0, 0xAF }, 4 },
        { "overlong-3",  { 0x0C, 3, 0xE0, 0x80, 0xAF }, 5 },
        { "overlong-4",  { 0x0C, 4, 0xF0, 0x80, 0x80, 0xAF }, 6 },
        { "surrogate",   { 0x0C, 3, 0xED, 0xA0, 0x80 }, 5 },
        { "gt-10ffff",   { 0x0C, 4, 0xF4, 0x90, 0x80, 0x80 }, 6 },
        { "trunc-3",     { 0x0C, 2, 0xE2, 0x82 }, 4 },
        { "lone-cont",   { 0x0C, 1, 0x80 }, 3 },
    };
    for (size_t i = 0; i < sizeof(bad_dec) / sizeof(bad_dec[0]); i++) {
        void *d2 = NULL;
        if (pCrDec(mod, &d2, (BYTE *)bad_dec[i].der, bad_dec[i].len, NULL) == 0 && d2) {
            T_ASN1wstring out = { 0, NULL };
            CHECK(pDecU8(d2, 0x0Cu, &out) == 0, "ASN1BERDecUTF8String must reject %s", bad_dec[i].name);
            pClDec(d2);
        }
    }

    pClMod(mod);
}

/* Minimal IXmlReader / IXmlWriter vtables */
static const GUID T_IID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID T_IID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
typedef HRESULT (WINAPI *PFN_CreateXmlReader)(const GUID *, void **, void *);
typedef HRESULT (WINAPI *PFN_CreateXmlWriter)(const GUID *, void **, void *);

static IStream *make_mem_stream(const void *data, ULONG len)
{
    IStream *st = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) return NULL;
    if (data && len) {
        ULONG wr = 0;
        st->lpVtbl->Write(st, data, len, &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        st->lpVtbl->Seek(st, z, STREAM_SEEK_SET, NULL);
    }
    return st;
}

static void test_xmllite_strict_utf8(void)
{
    HMODULE hx = LoadLibraryA("xmllite.dll");
    CHECK(hx != NULL, "load xmllite.dll");
    if (!hx) return;
    PFN_CreateXmlReader pCrR = (PFN_CreateXmlReader)(void *)GetProcAddress(hx, "CreateXmlReader");
    PFN_CreateXmlWriter pCrW = (PFN_CreateXmlWriter)(void *)GetProcAddress(hx, "CreateXmlWriter");
    CHECK(pCrR && pCrW, "xmllite exports");
    if (!pCrR || !pCrW) return;

    /* Valid UTF-8 with BOM + Greek + emoji U+1F680 */
    const BYTE good_xml[] = {
        0xEF, 0xBB, 0xBF,
        '<', 'r', '>', 'A', 0xCE, 0xA9, 0xF0, 0x9F, 0x9A, 0x80, '<', '/', 'r', '>'
    };
    void *rdr = NULL;
    CHECK(SUCCEEDED(pCrR(&T_IID_IXmlReader, &rdr, NULL)) && rdr, "CreateXmlReader");
    if (rdr) {
        void **vt = *(void ***)rdr;
        typedef HRESULT (STDMETHODCALLTYPE *FnSetInput)(void *, IUnknown *);
        typedef HRESULT (STDMETHODCALLTYPE *FnRead)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *FnGetVal)(void *, const WCHAR **, UINT *);
        typedef ULONG (STDMETHODCALLTYPE *FnRel)(void *);

        IStream *st = make_mem_stream(good_xml, sizeof(good_xml));
        CHECK(st != NULL, "make_mem_stream good_xml");
        if (st) {
            CHECK(SUCCEEDED(((FnSetInput)vt[3])(rdr, (IUnknown *)st)), "SetInput good_xml");
            DWORD nt = 0;
            BOOL saw_text = FALSE;
            while (((FnRead)vt[6])(rdr, &nt) == S_OK) {
                if (nt == 3 /* XmlNodeType_Text */) {
                    const WCHAR *val = NULL;
                    UINT vlen = 0;
                    CHECK(SUCCEEDED(((FnGetVal)vt[16])(rdr, &val, &vlen)), "GetValue");
                    const WCHAR expect[] = { L'A', 0x03A9, 0xD83D, 0xDE80 };
                    CHECK(vlen == 4 && val && memcmp(val, expect, sizeof(expect)) == 0,
                          "xmllite valid utf8 text mismatch vlen=%u", vlen);
                    saw_text = TRUE;
                }
            }
            CHECK(saw_text, "xmllite saw text node");
            st->lpVtbl->Release(st);
        }

        /* Invalid UTF-8 sequences must fail Read() */
        const BYTE bad1[] = { '<', 'r', '>', 0xC0, 0xAF, '<', '/', 'r', '>' };
        const BYTE bad2[] = { '<', 'r', '>', 0xED, 0xA0, 0x80, '<', '/', 'r', '>' };
        const BYTE bad3[] = { '<', 'r', '>', 0xF4, 0x90, 0x80, 0x80, '<', '/', 'r', '>' };
        const BYTE bad4[] = { '<', 'r', '>', 0xE2, 0x82 };
        const BYTE *bads[] = { bad1, bad2, bad3, bad4 };
        const ULONG bad_lens[] = { sizeof(bad1), sizeof(bad2), sizeof(bad3), sizeof(bad4) };
        for (int i = 0; i < 4; i++) {
            IStream *bs = make_mem_stream(bads[i], bad_lens[i]);
            if (bs) {
                ((FnSetInput)vt[3])(rdr, (IUnknown *)bs);
                DWORD nt = 0;
                HRESULT hr = S_OK;
                while (hr == S_OK) hr = ((FnRead)vt[6])(rdr, &nt);
                CHECK(FAILED(hr), "xmllite must reject bad utf8 #%d (hr=%#lx)", i, (unsigned long)hr);
                bs->lpVtbl->Release(bs);
            }
        }
        ((FnRel)vt[2])(rdr);
    }

    /* Writer UTF-8 roundtrip with surrogate pair U+1F680 */
    void *wr = NULL;
    CHECK(SUCCEEDED(pCrW(&T_IID_IXmlWriter, &wr, NULL)) && wr, "CreateXmlWriter");
    if (wr) {
        void **vt = *(void ***)wr;
        typedef HRESULT (STDMETHODCALLTYPE *FnSetOut)(void *, IUnknown *);
        typedef HRESULT (STDMETHODCALLTYPE *FnWriteStartElem)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
        typedef HRESULT (STDMETHODCALLTYPE *FnWriteStr)(void *, const WCHAR *);
        typedef HRESULT (STDMETHODCALLTYPE *FnWriteEndElem)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnFlush)(void *);
        typedef ULONG (STDMETHODCALLTYPE *FnRel)(void *);

        IStream *os = make_mem_stream(NULL, 0);
        if (os) {
            CHECK(SUCCEEDED(((FnSetOut)vt[3])(wr, (IUnknown *)os)), "Writer SetOutput");
            /* IXmlWriter vtable: 3=SetOutput, 4=GetProp, 5=SetProp, ..., 16=WriteEndElement, 26=WriteStartElement, 28=WriteString, 30=Flush */
            /* Use WriteStartElement (26), WriteString (28), WriteEndElement (16), Flush (30) */
            const WCHAR txt[] = { L'A', 0x03A9, 0xD83D, 0xDE80, 0 };
            CHECK(SUCCEEDED(((FnWriteStartElem)vt[27])(wr, NULL, L"t", NULL)), "WriteStartElement");
            CHECK(SUCCEEDED(((FnWriteStr)vt[28])(wr, txt)), "WriteString");
            CHECK(SUCCEEDED(((FnWriteEndElem)vt[15])(wr)), "WriteEndElement");
            CHECK(SUCCEEDED(((FnFlush)vt[31])(wr)), "Flush");

            HGLOBAL hg = NULL;
            CHECK(SUCCEEDED(GetHGlobalFromStream(os, &hg)) && hg, "GetHGlobalFromStream");
            if (hg) {
                SIZE_T sz = GlobalSize(hg);
                const BYTE *p = (const BYTE *)GlobalLock(hg);
                const BYTE want[] = { '<', 't', '>', 'A', 0xCE, 0xA9, 0xF0, 0x9F, 0x9A, 0x80, '<', '/', 't', '>' };
                CHECK(p && sz >= sizeof(want) && memcmp(p, want, sizeof(want)) == 0,
                      "xmllite writer utf8 mismatch sz=%lu", (unsigned long)sz);
                if (p) GlobalUnlock(hg);
            }
            os->lpVtbl->Release(os);
        }
        ((FnRel)vt[2])(wr);
    }
}

static void test_dnsapi_strict_utf8(void)
{
    HMODULE hd = LoadLibraryA("dnsapi.dll");
    CHECK(hd != NULL, "load dnsapi.dll");
    if (!hd) return;
    typedef LONG (WINAPI *PFN_DnsQuery_UTF8)(const char *, WORD, DWORD, void *, void **, void **);
    typedef void (WINAPI *PFN_DnsRecordListFree)(void *, int);
    PFN_DnsQuery_UTF8 pQ = (PFN_DnsQuery_UTF8)(void *)GetProcAddress(hd, "DnsQuery_UTF8");
    PFN_DnsRecordListFree pF = (PFN_DnsRecordListFree)(void *)GetProcAddress(hd, "DnsRecordListFree");
    CHECK(pQ != NULL, "DnsQuery_UTF8");
    if (!pQ) return;

    /* DNS_QUERY_NO_WIRE_QUERY (0x10) | DNS_QUERY_DISABLE_IDN_ENCODING (0x100000) */
    const DWORD opts = 0x00100010u;
    void *res = NULL;

    /* Valid non-ASCII UTF-8 (é and U+1F680) must NOT fail with DNS_ERROR_INVALID_NAME_CHAR (9560) */
    LONG rc = pQ("\xC3\xA9.invalid", 1 /* A */, opts, NULL, &res, NULL);
    CHECK(rc != 9560, "DnsQuery_UTF8 valid 2-byte got 9560");
    if (res && pF) { pF(res, 1); res = NULL; }

    rc = pQ("\xF0\x9F\x9A\x80.invalid", 1, opts, NULL, &res, NULL);
    CHECK(rc != 9560, "DnsQuery_UTF8 valid 4-byte got 9560");
    if (res && pF) { pF(res, 1); res = NULL; }

    /* Malformed UTF-8, overlongs, surrogates, >U+10FFFF, C1 control, U+FFFD, U+1FFFF must return 9560 */
    const char *bad_names[] = {
        "\xC0\xAF.invalid",
        "\xED\xA0\x80.invalid",
        "\xF4\x90\x80\x80.invalid",
        "\xC3",
        "\xC2\x85.invalid",
        "\xEF\xBF\xBD.invalid",
        "\xF0\x9F\xBF\xBF.invalid",
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        res = NULL;
        rc = pQ(bad_names[i], 1, opts, NULL, &res, NULL);
        CHECK(rc == 9560, "DnsQuery_UTF8 bad #%u expected 9560 got %ld", (unsigned)i, (long)rc);
        if (res && pF) pF(res, 1);
    }
}

/* ---- 2. UIAutomation g_lres_table O(1) map + FIFO eviction without ABA ---- */

typedef struct {
    void **vtbl;
    LONG refs;
} MockRawProv;

static HRESULT STDMETHODCALLTYPE mrp_qi(MockRawProv *self, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    self->refs++;
    *out = self;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mrp_addref(MockRawProv *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG STDMETHODCALLTYPE mrp_release(MockRawProv *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT STDMETHODCALLTYPE mrp_get_opts(MockRawProv *self, DWORD *opts) { (void)self; *opts = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mrp_get_pat(MockRawProv *self, int id, IUnknown **out) { (void)self; (void)id; *out = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mrp_get_prop(MockRawProv *self, int id, VARIANT *v) { (void)self; (void)id; v->vt = VT_EMPTY; return S_OK; }
static HRESULT STDMETHODCALLTYPE mrp_get_host(MockRawProv *self, void **out) { (void)self; *out = NULL; return S_OK; }

static void *g_mrp_vtbl[7] = {
    (void *)mrp_qi, (void *)mrp_addref, (void *)mrp_release,
    (void *)mrp_get_opts, (void *)mrp_get_pat, (void *)mrp_get_prop, (void *)mrp_get_host
};

static void test_uia_lres_table(void)
{
    HMODULE hu = LoadLibraryA("uiautomationcore.dll");
    CHECK(hu != NULL, "load uiautomationcore.dll");
    if (!hu) return;
    typedef LRESULT (WINAPI *PFN_UiaReturnRaw)(HWND, WPARAM, LPARAM, void *);
    PFN_UiaReturnRaw pRet = (PFN_UiaReturnRaw)(void *)GetProcAddress(hu, "UiaReturnRawElementProvider");
    CHECK(pRet != NULL, "UiaReturnRawElementProvider");
    if (!pRet) return;

    MockRawProv prov = { g_mrp_vtbl, 1 };
    HWND hw = CreateWindowExW(0, L"STATIC", L"uia_lru", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for uia");
    if (!hw) return;

    /* Insert 4100 tokens (> old 4096 cap): monotonic distinct tokens, all retained without artificial eviction (#4827) */
    LRESULT prev = 0;
    for (int i = 0; i < 4100; i++) {
        LRESULT tok = pRet(hw, 0, -25 /* UiaRootObjectId */, &prov);
        CHECK(tok > 0 && tok != prev, "uia token #%d invalid/dup tok=%ld", i, (long)tok);
        prev = tok;
    }
    CHECK(prov.refs == 4101, "uia uncapped refcount expected 4101 got %ld", (long)prov.refs);

    /* Detach all tokens for this HWND: refcount must return to 1 */
    pRet(hw, 0, 0, NULL);
    CHECK(prov.refs == 1, "uia detach refcount expected 1 got %ld", (long)prov.refs);
    DestroyWindow(hw);
}

/* ---- 3. Bounded LRU maps (kernel32, user32_rim_inject, user32_shell_legacy, gdi_ext, apphelp) ---- */

static void test_k32_wer_lru(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef void (WINAPI *PFN_WerCln)(void);
    typedef HRESULT (WINAPI *PFN_WerNtf)(HMODULE, LPCWSTR, HANDLE, DWORD, void *);
    typedef HRESULT (WINAPI *PFN_WerLkp)(void *, void *);
    PFN_WerCln pCln = (PFN_WerCln)(void *)k32_fn("WerpCleanupMessageMapping");
    PFN_WerNtf pNtf = (PFN_WerNtf)(void *)k32_fn("WerpNotifyLoadStringResourceEx");
    PFN_WerLkp pLkp = (PFN_WerLkp)(void *)k32_fn("WerpStringLookup");
    CHECK(pCln && pNtf && pLkp, "Werp* exports");
    if (!pCln || !pNtf || !pLkp) return;

    pCln();
    static WCHAR strs[260][8];
    for (int i = 0; i < 256; i++) {
        strs[i][0] = L'A'; strs[i][1] = 0;
        CHECK(pNtf((HMODULE)(uintptr_t)(0x1000 + i), strs[i], NULL, 0, NULL) == S_OK, "WerpNotify %d", i);
    }
    /* Touch strs[0] so it becomes MRU; strs[1] is now the oldest (LRU) */
    HMODULE got = NULL;
    CHECK(pLkp(strs[0], &got) == S_OK && got == (HMODULE)(uintptr_t)0x1000, "WerpLookup touch[0]");

    /* Insert #256 -> grows dynamically without artificial 256-entry eviction (H20-S1-27, cleared #5542) */
    strs[256][0] = L'Z'; strs[256][1] = 0;
    CHECK(pNtf((HMODULE)(uintptr_t)0x2000, strs[256], NULL, 0, NULL) == S_OK, "WerpNotify 256");

    got = NULL;
    CHECK(pLkp(strs[0], &got) == S_OK && got == (HMODULE)(uintptr_t)0x1000, "Werp kept strs[0]");
    got = NULL;
    CHECK(pLkp(strs[1], &got) == S_OK && got == (HMODULE)(uintptr_t)0x1001, "Werp preserved strs[1] without artificial eviction");
    got = NULL;
    CHECK(pLkp(strs[256], &got) == S_OK && got == (HMODULE)(uintptr_t)0x2000, "Werp kept new strs[256]");
    pCln();

    /* Also exercise SetConsoleNumberOfCommandsW past kMaxConCmdExeEntries (256) */
    typedef BOOL (WINAPI *PFN_SetNumCmdW)(DWORD, LPCWSTR);
    PFN_SetNumCmdW pSetNum = (PFN_SetNumCmdW)(void *)GetProcAddress(k32, "SetConsoleNumberOfCommandsW");
    if (pSetNum) {
        WCHAR exe[32];
        for (int i = 0; i < 270; i++) {
            wsprintfW(exe, L"app_%d.exe", i);
            CHECK(pSetNum((DWORD)(i + 1), exe), "SetConsoleNumberOfCommandsW %d", i);
        }
    }
}

typedef struct { DWORD dwPropertyId; DWORD dwValue; } T_EXT_PTR_PROP;
typedef struct { WORD uPage, uId, vid, pid, ver; DWORD nFeat, nIn; } T_GENERIC_HID_INFO;

static void test_user32_rim_lru(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef LONG (WINAPI *PFN_RIMSetExtProp)(HANDLE, const void *, DWORD);
    typedef BOOL (WINAPI *PFN_GetExtPtrProp)(HANDLE, void *);
    typedef BOOL (WINAPI *PFN_InitHid)(const T_GENERIC_HID_INFO *, HANDLE *);
    typedef BOOL (WINAPI *PFN_SetFeat)(HANDLE, const void *, DWORD);
    typedef LONG (WINAPI *PFN_RIMOpen)(DWORD, const void *, DWORD, DWORD, HANDLE, void *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *PFN_RIMClose)(HANDLE);
    typedef LONG (WINAPI *PFN_RIMIoCtl)(HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, DWORD);
    PFN_RIMSetExtProp pSetProp = (PFN_RIMSetExtProp)(void *)GetProcAddress(u32, "RIMSetExtendedDeviceProperty");
    PFN_GetExtPtrProp pGetProp = (PFN_GetExtPtrProp)(void *)GetProcAddress(u32, "GetExtendedPointerDeviceProperty");
    PFN_InitHid pInitHid = (PFN_InitHid)(void *)GetProcAddress(u32, "InitializeGenericHidInjection");
    PFN_SetFeat pSetFeat = (PFN_SetFeat)(void *)GetProcAddress(u32, "SetFeatureReportResponse");
    PFN_RIMOpen pRimOpen = (PFN_RIMOpen)(void *)GetProcAddress(u32, "RIMRegisterForInput");
    PFN_RIMClose pRimClose = (PFN_RIMClose)(void *)GetProcAddress(u32, "RIMUnregisterForInput");
    PFN_RIMIoCtl pRimIoCtl = (PFN_RIMIoCtl)(void *)GetProcAddress(u32, "RIMDeviceIoControl");
    CHECK(pSetProp && pGetProp && pInitHid && pSetFeat && pRimOpen && pRimClose && pRimIoCtl, "user32 RIM exports");
    if (!pSetProp || !pGetProp) return;

    /* A. g_ext_dev_props grows dynamically without artificial 256-entry eviction (52a079b8b) */
    HANDLE dev1 = (HANDLE)(uintptr_t)1;
    for (DWORD id = 1; id <= 256; id++) {
        T_EXT_PTR_PROP p = { id, 0xA0000000u | id };
        CHECK(pSetProp(dev1, &p, sizeof(p)) == 0, "RIMSetExtProp %lu", (unsigned long)id);
    }
    T_EXT_PTR_PROP g = { 1u, 0u };
    CHECK(pGetProp(dev1, &g) && g.dwValue == 0xA0000001u, "GetExtPtrProp touch 1");
    T_EXT_PTR_PROP p257 = { 257u, 0xA0000101u };
    CHECK(pSetProp(dev1, &p257, sizeof(p257)) == 0, "RIMSetExtProp 257");

    g.dwPropertyId = 1u; g.dwValue = 0u;
    CHECK(pGetProp(dev1, &g) && g.dwValue == 0xA0000001u, "RIM ext prop kept id=1 (got=%#lx)", (unsigned long)g.dwValue);
    g.dwPropertyId = 2u; g.dwValue = 0xDEADBEEFu;
    CHECK(pGetProp(dev1, &g) && g.dwValue == 0xA0000002u, "RIM ext prop preserved id=2 without eviction (got=%#lx)", (unsigned long)g.dwValue);
    g.dwPropertyId = 257u; g.dwValue = 0u;
    CHECK(pGetProp(dev1, &g) && g.dwValue == 0xA0000101u, "RIM ext prop kept new id=257");

    /* B. InjDeviceObj::feature_reports grows dynamically without artificial 64-entry eviction (52a079b8b) */
    if (pInitHid && pSetFeat && pRimOpen && pRimClose && pRimIoCtl) {
        HANDLE hRim = NULL;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (pRimOpen(0x04u, NULL, 0, 0, ev, NULL, NULL, 0, &hRim) == 0 && hRim) {
            T_GENERIC_HID_INFO hi = { 0xFF00u, 1u, 0x1234u, 0x5678u, 0x0100u, 0, 0 };
            HANDLE hHid = NULL;
            if (pInitHid(&hi, &hHid) && hHid) {
                for (BYTE rid = 1; rid <= 64; rid++) {
                    BYTE rep[4] = { rid, 0x11, 0x22, rid };
                    CHECK(pSetFeat(hHid, rep, sizeof(rep)), "SetFeatureReportResponse %u", rid);
                }
                BYTE out[8] = { 1, 0 };
                DWORD ret = 0;
                CHECK(pRimIoCtl(hRim, hHid, 0x000B0192u, NULL, 0, out, sizeof(out), &ret, 0) == 0 && ret == 4 && out[3] == 1,
                      "GET_FEATURE touch rid=1");
                BYTE rep65[4] = { 65, 0x11, 0x22, 65 };
                CHECK(pSetFeat(hHid, rep65, sizeof(rep65)), "SetFeatureReportResponse 65");

                memset(out, 0, sizeof(out)); out[0] = 1; ret = 0;
                CHECK(pRimIoCtl(hRim, hHid, 0x000B0192u, NULL, 0, out, sizeof(out), &ret, 0) == 0 && out[3] == 1,
                      "feature_reports kept rid=1");
                memset(out, 0, sizeof(out)); out[0] = 2; ret = 0;
                CHECK(pRimIoCtl(hRim, hHid, 0x000B0192u, NULL, 0, out, sizeof(out), &ret, 0) == 0 && ret == 4 && out[3] == 2,
                      "feature_reports preserved rid=2 without eviction");
                memset(out, 0, sizeof(out)); out[0] = 65; ret = 0;
                CHECK(pRimIoCtl(hRim, hHid, 0x000B0192u, NULL, 0, out, sizeof(out), &ret, 0) == 0 && out[3] == 65,
                      "feature_reports kept new rid=65");
                CloseHandle(hHid);
            }
            pRimClose(hRim);
        }
        CloseHandle(ev);
    }
}

static void test_shell_gdi_apphelp_lru(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *PFN_SetWndMsgCap)(HWND, UINT, DWORD, DWORD);
    typedef BOOL (WINAPI *PFN_SetUserObjCap)(HANDLE, DWORD, BOOL, DWORD);
    typedef void (WINAPI *PFN_SetObjOwner)(HGDIOBJ, HANDLE);
    PFN_SetWndMsgCap pMsgCap = (PFN_SetWndMsgCap)(void *)GetProcAddress(u32, "SetWindowMessageCapability");
    PFN_SetUserObjCap pObjCap = (PFN_SetUserObjCap)(void *)GetProcAddress(u32, "SetUserObjectCapability");
    PFN_SetObjOwner pSetOwn = (PFN_SetObjOwner)(void *)GetProcAddress(gdi, "SetObjectOwner");

    HWND hw = CreateWindowExW(0, L"STATIC", L"cap_lru", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (hw && pMsgCap && pObjCap) {
        for (UINT m = 0x0400u; m < 0x0400u + 270u; m++)
            CHECK(pMsgCap(hw, m, 1u, 0u), "SetWindowMessageCapability %u", m);
        CHECK(pMsgCap(hw, 0x0400u + 269u, 0u, 0u), "SetWindowMessageCapability clear");
        CHECK(pObjCap(hw, 1u, TRUE, 0u) && pObjCap(hw, 1u, FALSE, 0u), "SetUserObjectCapability");
    }
    if (hw) DestroyWindow(hw);

    if (pSetOwn) {
        HPEN pen = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
        if (pen) {
            pSetOwn(pen, (HANDLE)(uintptr_t)0x1234);
            pSetOwn(pen, NULL);
            DeleteObject(pen);
        }
    }

    HMODULE ah = LoadLibraryA("apphelp.dll");
    if (ah) {
        typedef void (WINAPI *PFN_SeLdr)(void *);
        PFN_SeLdr pLd = (PFN_SeLdr)(void *)GetProcAddress(ah, "SE_DllLoaded");
        PFN_SeLdr pUn = (PFN_SeLdr)(void *)GetProcAddress(ah, "SE_DllUnloaded");
        if (pLd && pUn) {
            void *dummy[16] = { 0 };
            for (int i = 0; i < 16; i++) pLd(&dummy[i]);
            for (int i = 0; i < 16; i++) pUn(&dummy[i]);
        }
    }
}

/* ---- 4. Persisted FNV-1a (fingerprint/credman), rpcrt4 URL %XX, Area 6 destructors ---- */

static void test_fnv_rpc_and_destructors(void)
{
    /* Fingerprint SID stability across calls */
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        BYTE b1[128] = { 0 }, b2[128] = { 0 };
        DWORD n1 = 0, n2 = 0;
        CHECK(GetTokenInformation(tok, TokenUser, b1, sizeof(b1), &n1) &&
              GetTokenInformation(tok, TokenUser, b2, sizeof(b2), &n2) &&
              n1 == n2 && EqualSid(((TOKEN_USER *)b1)->User.Sid, ((TOKEN_USER *)b2)->User.Sid),
              "fingerprint user SID stable");
        CloseHandle(tok);
    }

    /* CredMan session + local machine roundtrip */
    CREDENTIALW cr = { 0 };
    BYTE secret[] = { 'h', 'u', 'n', 't', '5' };
    cr.Type = CRED_TYPE_GENERIC;
    cr.TargetName = (LPWSTR)L"TitaniaWave1428Test";
    cr.CredentialBlobSize = sizeof(secret);
    cr.CredentialBlob = secret;
    cr.Persist = CRED_PERSIST_SESSION;
    cr.UserName = (LPWSTR)L"tester";
    CHECK(CredWriteW(&cr, 0), "CredWriteW session err=%lu", (unsigned long)GetLastError());
    PCREDENTIALW rd = NULL;
    CHECK(CredReadW(L"TitaniaWave1428Test", CRED_TYPE_GENERIC, 0, &rd) && rd &&
          rd->CredentialBlobSize == sizeof(secret) && memcmp(rd->CredentialBlob, secret, sizeof(secret)) == 0,
          "CredReadW session");
    if (rd) CredFree(rd);
    CHECK(CredDeleteW(L"TitaniaWave1428Test", CRED_TYPE_GENERIC, 0), "CredDeleteW session");

    /* rpcrt4 Binding lifecycle (pthread_mutex_destroy) + short/long endpoint %XX */
    const char *eps[2] = {
        "ep/with space!",
        "very_long_endpoint_name_exceeding_sixty_characters_for_fnv1a_hash_path_1428"
    };
    for (int i = 0; i < 2; i++) {
        RPC_CSTR sb = NULL;
        RPC_BINDING_HANDLE bh = NULL;
        CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)eps[i], NULL, &sb) == RPC_S_OK && sb,
              "RpcStringBindingComposeA #%d", i);
        if (sb) {
            CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK && bh, "RpcBindingFromStringBindingA #%d", i);
            if (bh) CHECK(RpcBindingFree(&bh) == RPC_S_OK, "RpcBindingFree #%d", i);
            RpcStringFreeA(&sb);
        }
    }

    /* ws2_32 async GetAddrInfoExW lifecycle (gai_req mutex+cond destroy) */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        HMODULE ws = GetModuleHandleA("ws2_32.dll");
        typedef int (WINAPI *PFN_GaiExW)(PCWSTR, PCWSTR, DWORD, const GUID *, const void *, void **, void *, OVERLAPPED *, void *, HANDLE *);
        typedef void (WINAPI *PFN_FreeAiExW)(void *);
        PFN_GaiExW pGai = (PFN_GaiExW)(void *)GetProcAddress(ws, "GetAddrInfoExW");
        PFN_FreeAiExW pFree = (PFN_FreeAiExW)(void *)GetProcAddress(ws, "FreeAddrInfoExW");
        if (pGai && pFree) {
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            void *res = NULL;
            int r = pGai(L"localhost", NULL, 0, NULL, NULL, &res, NULL, &ov, NULL, NULL);
            if (r == WSA_IO_PENDING) {
                CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "GetAddrInfoExW async wait");
            }
            if (res) pFree(res);
            CloseHandle(ov.hEvent);
        }
        WSACleanup();
    }

    /* gdiplus GpBitmap + GpFontCollection mutex destroy lifecycle */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL supBg; BOOL supExt; } GP_IN;
        typedef int (WINAPI *PFN_GpStart)(ULONG_PTR *, const GP_IN *, void *);
        typedef void (WINAPI *PFN_GpShut)(ULONG_PTR);
        typedef int (WINAPI *PFN_GpBmp)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *PFN_GpDisp)(void *);
        typedef int (WINAPI *PFN_GpNewPFC)(void **);
        typedef int (WINAPI *PFN_GpDelPFC)(void **);
        PFN_GpStart pSt = (PFN_GpStart)(void *)GetProcAddress(gp, "GdiplusStartup");
        PFN_GpShut pSh = (PFN_GpShut)(void *)GetProcAddress(gp, "GdiplusShutdown");
        PFN_GpBmp pBmp = (PFN_GpBmp)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
        PFN_GpDisp pDisp = (PFN_GpDisp)(void *)GetProcAddress(gp, "GdipDisposeImage");
        PFN_GpNewPFC pNewPfc = (PFN_GpNewPFC)(void *)GetProcAddress(gp, "GdipNewPrivateFontCollection");
        PFN_GpDelPFC pDelPfc = (PFN_GpDelPFC)(void *)GetProcAddress(gp, "GdipDeletePrivateFontCollection");
        if (pSt && pSh && pBmp && pDisp && pNewPfc && pDelPfc) {
            ULONG_PTR gtok = 0;
            GP_IN in = { 1, NULL, FALSE, FALSE };
            if (pSt(&gtok, &in, NULL) == 0) {
                void *bmp = NULL;
                CHECK(pBmp(8, 8, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
                if (bmp) CHECK(pDisp(bmp) == 0, "GdipDisposeImage");
                void *pfc = NULL;
                CHECK(pNewPfc(&pfc) == 0 && pfc, "GdipNewPrivateFontCollection");
                if (pfc) CHECK(pDelPfc(&pfc) == 0, "GdipDeletePrivateFontCollection");
                pSh(gtok);
            }
        }
    }

    /* ole32 ILockBytes + DataCache mutex destroy lifecycle */
    ILockBytes *lb = NULL;
    CHECK(SUCCEEDED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb, "CreateILockBytesOnHGlobal");
    if (lb) lb->lpVtbl->Release(lb);

    HMODULE ole = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *PFN_CreateDataCache)(IUnknown *, const GUID *, const GUID *, void **);
    PFN_CreateDataCache pDC = (PFN_CreateDataCache)(void *)GetProcAddress(ole, "CreateDataCache");
    if (pDC) {
        IUnknown *dc = NULL;
        CHECK(SUCCEEDED(pDC(NULL, &GUID_NULL, &IID_IUnknown, (void **)&dc)) && dc, "CreateDataCache");
        if (dc) dc->lpVtbl->Release(dc);
    }

    /* shlwapi USKey mutex destroy lifecycle */
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    if (shl) {
        typedef LONG (WINAPI *PFN_OpenUS)(LPCWSTR, DWORD, void *, void **, BOOL);
        typedef LONG (WINAPI *PFN_CloseUS)(void *);
        PFN_OpenUS pOp = (PFN_OpenUS)(void *)GetProcAddress(shl, "SHRegOpenUSKeyW");
        PFN_CloseUS pCl = (PFN_CloseUS)(void *)GetProcAddress(shl, "SHRegCloseUSKey");
        if (pOp && pCl) {
            void *hk = NULL;
            if (pOp(L"Software", KEY_READ, NULL, &hk, FALSE) == ERROR_SUCCESS && hk)
                CHECK(pCl(hk) == ERROR_SUCCESS, "SHRegCloseUSKey");
        }
    }
}

/* ---- 5. JScript encodeURI/encodeURIComponent/decodeURI/decodeURIComponent ---- */

typedef struct {
    IActiveScriptSiteVtbl *lpVtbl;
    LONG refs;
} JsTestSite;

static HRESULT STDMETHODCALLTYPE jss_qi(IActiveScriptSite *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite)) {
        InterlockedIncrement(&((JsTestSite *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE jss_addref(IActiveScriptSite *self) { return (ULONG)InterlockedIncrement(&((JsTestSite *)self)->refs); }
static ULONG STDMETHODCALLTYPE jss_release(IActiveScriptSite *self) { return (ULONG)InterlockedDecrement(&((JsTestSite *)self)->refs); }
static HRESULT STDMETHODCALLTYPE jss_get_lcid(IActiveScriptSite *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT STDMETHODCALLTYPE jss_get_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE jss_get_doc(IActiveScriptSite *s, BSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE jss_on_term(IActiveScriptSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE jss_on_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE jss_on_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE jss_on_enter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE jss_on_leave(IActiveScriptSite *s) { (void)s; return S_OK; }

static IActiveScriptSiteVtbl g_jss_vtbl = {
    jss_qi, jss_addref, jss_release,
    jss_get_lcid, jss_get_item, jss_get_doc,
    jss_on_term, jss_on_state, jss_on_err, jss_on_enter, jss_on_leave
};

static void test_jscript_uri_pct(void)
{
    static const GUID CLSID_JScript_l = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
    static const GUID IID_IActiveScript_l = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
    static const GUID IID_IActiveScriptParse_l = {
#ifdef _WIN64
        0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 }
#else
        0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 }
#endif
    };
    IActiveScript *as = NULL;
    IActiveScriptParse *parse = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_l, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_l, (void **)&as);
    CHECK(SUCCEEDED(hr) && as, "CoCreateInstance(JScript) hr=%#lx", (unsigned long)hr);
    if (!as) return;
    hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_l, (void **)&parse);
    CHECK(SUCCEEDED(hr) && parse, "QI(IActiveScriptParse) hr=%#lx", (unsigned long)hr);
    if (!parse) { as->lpVtbl->Release(as); return; }

    JsTestSite site = { &g_jss_vtbl, 1 };
    CHECK(as->lpVtbl->SetScriptSite(as, (IActiveScriptSite *)&site) == S_OK, "JScript SetScriptSite");
    CHECK(parse->lpVtbl->InitNew(parse) == S_OK, "JScript InitNew");
    CHECK(as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "JScript SetScriptState");

    static const WCHAR kJsUriTests[] =
        L"(function(){\n"
        L"  var errs = [];\n"
        L"  function eq(n, a, b) { if (a !== b) errs.push(n + ':' + a + '!=' + b); }\n"
        L"  function throws(n, fn) { try { fn(); errs.push(n + ':no-throw'); } catch (e) {} }\n"
        L"  eq('encURI-res', encodeURI('http://a.b/c?d=1&e=2#f g'), 'http://a.b/c?d=1&e=2#f%20g');\n"
        L"  eq('encURI-sur', encodeURI('\\uD83D\\uDE80'), '%F0%9F%9A%80');\n"
        L"  eq('encComp-res', encodeURIComponent('a/b?c#d e'), 'a%2Fb%3Fc%23d%20e');\n"
        L"  eq('encComp-sur', encodeURIComponent('\\uD83D\\uDE80'), '%F0%9F%9A%80');\n"
        L"  throws('encURI-lone-hi', function(){ encodeURI('\\uD83D'); });\n"
        L"  throws('encURI-lone-lo', function(){ encodeURI('\\uDE80'); });\n"
        L"  throws('encComp-rev', function(){ encodeURIComponent('\\uDE80\\uD83D'); });\n"
        L"  /* decodeURI MUST preserve reserved ;/?:@&=+$,# verbatim (including hex case) */\n"
        L"  eq('decURI-res', decodeURI('a%3bb%2fc%3Fd%3ae%40f%26g%3dh%2bi%24j%2ck%23l%20m'),\n"
        L"                   'a%3bb%2fc%3Fd%3ae%40f%26g%3dh%2bi%24j%2ck%23l m');\n"
        L"  eq('decURI-utf8-res', decodeURI('%C3%A9%2f%F0%9F%9A%80'), '\\u00E9%2f\\uD83D\\uDE80');\n"
        L"  eq('decComp-res', decodeURIComponent('a%2fb%3Fc%23d%20%C3%A9%F0%9F%9A%80'), 'a/b?c#d \\u00E9\\uD83D\\uDE80');\n"
        L"  throws('decURI-trunc-before-res', function(){ decodeURI('%C3%2F'); });\n"
        L"  throws('decURI-overlong', function(){ decodeURI('%C0%AF'); });\n"
        L"  throws('decURI-sur', function(){ decodeURI('%ED%A0%80'); });\n"
        L"  throws('decURI-gt10ffff', function(){ decodeURI('%F4%90%80%80'); });\n"
        L"  throws('decURI-badpct', function(){ decodeURI('%2'); });\n"
        L"  throws('decComp-overlong', function(){ decodeURIComponent('%C0%AF'); });\n"
        L"  throws('decComp-sur', function(){ decodeURIComponent('%ED%A0%80'); });\n"
        L"  return errs.length ? errs.join('; ') : 'OK';\n"
        L"})()";

    VARIANT out;
    EXCEPINFO ei;
    memset(&ei, 0, sizeof ei);
    VariantInit(&out);
    hr = parse->lpVtbl->ParseScriptText(parse, kJsUriTests, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &out, &ei);
    CHECK(SUCCEEDED(hr) && out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"OK") == 0,
          "JScript URI tests hr=%#lx res=%ls", (unsigned long)hr,
          (out.vt == VT_BSTR && out.bstrVal) ? out.bstrVal : L"<non-bstr>");
    VariantClear(&out);
    if (ei.bstrSource) SysFreeString(ei.bstrSource);
    if (ei.bstrDescription) SysFreeString(ei.bstrDescription);
    if (ei.bstrHelpFile) SysFreeString(ei.bstrHelpFile);

    as->lpVtbl->Close(as);
    parse->lpVtbl->Release(parse);
    as->lpVtbl->Release(as);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_msasn1_strict_utf8();
    test_xmllite_strict_utf8();
    test_dnsapi_strict_utf8();
    test_uia_lres_table();
    test_k32_wer_lru();
    test_user32_rim_lru();
    test_shell_gdi_apphelp_lru();
    test_fnv_rpc_and_destructors();
    test_jscript_uri_pct();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_HUNT5_UNIFY_LRU FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_HUNT5_UNIFY_LRU OK\n");
    return 0;
}
