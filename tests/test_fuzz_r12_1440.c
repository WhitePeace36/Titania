/*
 * Pass-2 Wave R12 Win11 26100 Parity Regression Test (#62-#67):
 *   #62 (ndr.cpp / ndr_ext.cpp): NdrConformantStringUnmarshall raises RPC_S_INVALID_BOUND (1734)
 *       on bound/offset/actual/overflow/NUL-terminator violations after the 12-byte header, while
 *       keeping RPC_X_BAD_STUB_DATA (1783) on truncated (<12B) headers and full round-trip parity.
 *   #63 (oleaut32_ext.cpp): VarFormat(VT_EMPTY/VT_NULL, "Yes/No"|"True/False"|"On/Off") returns
 *       S_OK with *pbstrOut == NULL, while non-empty values format to Yes/No/True/False/On/Off
 *       and numeric patterns with VT_EMPTY still return allocated L"".
 *   #64 (oleaut32_var.cpp): VarMul(VT_DECIMAL(-112), VT_EMPTY) returns positive DECIMAL 0
 *       (sign=0, scale=0), while direct VarDecMul(-1, 0) keeps signed zero (sign=DECIMAL_NEG).
 *   #65 (shlwapi_path.cpp / shlwapi_url.cpp): PathCombineW/PathCanonicalizeA UNC root is "\\"
 *       (\\srv\shr + ..\..\k.ini -> \\k.ini); UrlCombineW/A preserves drive in file:///C:/ + /abs;
 *       UrlEscapeW leaves http/https authority unescaped and appends '/' to bare http/https authority.
 *   #66 (shlwapi_ext.cpp): SHCreatePropertyBagOnMemory Write(VT_EMPTY) / SHPropertyBag_Delete
 *       actually removes the key and missing reads return E_FAIL (0x80004005), including reg bags.
 *   #67 (url_dll.cpp / shdocvw.cpp): TranslateURLW/A returns URL_E_INVALID_SYNTAX (0x80041001) on
 *       NULL/empty/unparseable URLs and S_OK with LocalAlloc copy when a scheme is already present;
 *       InetIsOffline checks HKCU GlobalUserOffline (FALSE by default); CLSID_InternetShortcut
 *       IPersistFile Save+Load works across fresh instances and returns E_FAIL on reload of bound obj.
 *
 * Prints TEST_FUZZ_R12_1440 OK.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID

#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <shlwapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Portable VEH + setjmp helper for RPC/NDR exceptions ---- */
static jmp_buf g_jb;
static volatile LONG g_in_try = 0;
static volatile DWORD g_exc_code = 0;

static LONG CALLBACK rpc_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_in_try, 0, 0) && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if ((c >= 1700UL && c <= 1999UL) || c == ERROR_OUTOFMEMORY || c == EXCEPTION_ACCESS_VIOLATION) {
            g_exc_code = c;
            InterlockedExchange(&g_in_try, 0);
            longjmp(g_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *WINAPI test_rpc_alloc(size_t sz) { return (sz > 65536u) ? NULL : HeapAlloc(GetProcessHeap(), 0, sz); }
static void  WINAPI test_rpc_free(void *p)    { if (p) HeapFree(GetProcessHeap(), 0, p); }

static void init_ndr_msg(MIDL_STUB_MESSAGE *msg, MIDL_STUB_DESC *sd, RPC_MESSAGE *rm, BYTE *buf, ULONG len)
{
    memset(msg, 0, sizeof *msg);
    memset(sd, 0, sizeof *sd);
    memset(rm, 0, sizeof *rm);
    sd->pfnAllocate = test_rpc_alloc;
    sd->pfnFree = test_rpc_free;
    sd->Version = 0x50002;
    rm->Buffer = buf;
    rm->BufferLength = len;
    rm->DataRepresentation = 0x00000010u;
    msg->RpcMsg = rm;
    msg->Buffer = buf;
    msg->BufferStart = buf;
    msg->BufferEnd = buf + len;
    msg->pfnAllocate = test_rpc_alloc;
    msg->pfnFree = test_rpc_free;
    msg->StubDesc = sd;
    msg->IsClient = 0;
}

static DWORD run_unmarshal_expect_exc(const BYTE *wire_in, ULONG len, const unsigned char *fmt, unsigned char **out_pp)
{
    union { uint64_t align; BYTE b[64]; } wire;
    memset(wire.b, 0, sizeof wire.b);
    if (len > sizeof wire.b) len = sizeof wire.b;
    memcpy(wire.b, wire_in, len);

    MIDL_STUB_MESSAGE msg;
    MIDL_STUB_DESC sd;
    RPC_MESSAGE rm;
    init_ndr_msg(&msg, &sd, &rm, wire.b, len);

    unsigned char *out = NULL;
    g_exc_code = 0;
    if (setjmp(g_jb) == 0) {
        InterlockedExchange(&g_in_try, 1);
        NdrConformantStringUnmarshall(&msg, &out, fmt, 1);
        InterlockedExchange(&g_in_try, 0);
    }
    if (out_pp) *out_pp = out;
    else if (out) test_rpc_free(out);
    return g_exc_code;
}

/* =========================================================================
 * #62: NdrConformantStringUnmarshall RPC_S_INVALID_BOUND vs RPC_X_BAD_STUB_DATA
 * ========================================================================= */
static void test_62_ndr_conformant_string(void)
{
    static const unsigned char kFmtW[] = { 0x25 /* FC_C_WSTRING */, 0x5C /* FC_PAD */ };
    static const unsigned char kFmtA[] = { 0x22 /* FC_C_CSTRING */, 0x5C /* FC_PAD */ };

    /* Happy-path end-to-end round-trip (wide & narrow) */
    {
        union { uint64_t a; BYTE b[128]; } wire;
        memset(wire.b, 0, sizeof wire.b);
        MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
        init_ndr_msg(&msg, &sd, &rm, wire.b, sizeof wire.b);
        WCHAR src_w[] = L"WaveR12NdrTest";
        NdrConformantStringBufferSize(&msg, (unsigned char *)src_w, kFmtW);
        CHECK(msg.BufferLength >= 12u + (wcslen(src_w) + 1) * sizeof(WCHAR), "W BufferLength=%lu", (unsigned long)msg.BufferLength);
        msg.Buffer = wire.b;
        NdrConformantStringMarshall(&msg, (unsigned char *)src_w, kFmtW);
        msg.Buffer = wire.b;
        unsigned char *out_w = NULL;
        g_exc_code = 0;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_in_try, 1);
            NdrConformantStringUnmarshall(&msg, &out_w, kFmtW, 1);
            InterlockedExchange(&g_in_try, 0);
        }
        CHECK(g_exc_code == 0 && out_w != NULL && wcscmp((const WCHAR *)out_w, src_w) == 0,
              "W roundtrip exc=%lu", (unsigned long)g_exc_code);
        if (out_w) test_rpc_free(out_w);

        memset(wire.b, 0, sizeof wire.b);
        init_ndr_msg(&msg, &sd, &rm, wire.b, sizeof wire.b);
        char src_a[] = "NarrowR12";
        NdrConformantStringMarshall(&msg, (unsigned char *)src_a, kFmtA);
        msg.Buffer = wire.b;
        unsigned char *out_a = NULL;
        g_exc_code = 0;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_in_try, 1);
            NdrConformantStringUnmarshall(&msg, &out_a, kFmtA, 1);
            InterlockedExchange(&g_in_try, 0);
        }
        CHECK(g_exc_code == 0 && out_a != NULL && strcmp((const char *)out_a, src_a) == 0,
              "A roundtrip exc=%lu", (unsigned long)g_exc_code);
        if (out_a) test_rpc_free(out_a);
    }

    /* Truncated header (<12 bytes) -> RPC_X_BAD_STUB_DATA (1783) */
    {
        static const BYTE kHdr4[4]   = { 0xFF, 0xFF, 0xFF, 0x7F };
        static const BYTE kHdr11[11] = { 4,0,0,0, 0,0,0,0, 4,0,0 };
        DWORD c4 = run_unmarshal_expect_exc(kHdr4, sizeof kHdr4, kFmtW, NULL);
        DWORD c11 = run_unmarshal_expect_exc(kHdr11, sizeof kHdr11, kFmtW, NULL);
        CHECK(c4 == RPC_X_BAD_STUB_DATA, "4B trunc got=%lu want=%lu", (unsigned long)c4, (unsigned long)RPC_X_BAD_STUB_DATA);
        CHECK(c11 == RPC_X_BAD_STUB_DATA, "11B trunc got=%lu want=%lu", (unsigned long)c11, (unsigned long)RPC_X_BAD_STUB_DATA);
    }

    /* Bound violations after 12-byte header -> RPC_S_INVALID_BOUND (1734) */
    {
        /* MaxCount=0x7FFFFFFF, Off=0, Act=0x10 on 16B buffer */
        static const BYTE kBadMax[16] = { 0xFF,0xFF,0xFF,0x7F, 0,0,0,0, 0x10,0,0,0, 0,0,0,0 };
        DWORD c = run_unmarshal_expect_exc(kBadMax, sizeof kBadMax, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kBadMax got=%lu want=1734", (unsigned long)c);

        /* MaxCount=0x40000004 (2*MaxCount > 2GiB overflow), valid Off=0 Act=4 tail */
        static const BYTE kOvfMax[24] = { 4,0,0,0x40, 0,0,0,0, 4,0,0,0, 'A',0,'B',0,'C',0,0,0, 0,0,0,0 };
        c = run_unmarshal_expect_exc(kOvfMax, sizeof kOvfMax, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kOvfMax got=%lu want=1734", (unsigned long)c);

        /* Non-zero Offset */
        static const BYTE kBadOff[24] = { 4,0,0,0, 1,0,0,0, 4,0,0,0, 'A',0,'B',0,'C',0,0,0, 0,0,0,0 };
        c = run_unmarshal_expect_exc(kBadOff, sizeof kBadOff, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kBadOff got=%lu want=1734", (unsigned long)c);

        /* ActualCount == 0 */
        static const BYTE kActZero[12] = { 4,0,0,0, 0,0,0,0, 0,0,0,0 };
        c = run_unmarshal_expect_exc(kActZero, sizeof kActZero, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kActZero got=%lu want=1734", (unsigned long)c);

        /* ActualCount > MaxCount (MaxCount=0, Act=4) */
        static const BYTE kActGtMax[24] = { 0,0,0,0, 0,0,0,0, 4,0,0,0, 'A',0,'B',0,'C',0,0,0, 0,0,0,0 };
        c = run_unmarshal_expect_exc(kActGtMax, sizeof kActGtMax, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kActGtMax got=%lu want=1734", (unsigned long)c);

        /* Truncated payload after 12B header (len=19, need 12+8=20) */
        static const BYTE kTruncData[19] = { 4,0,0,0, 0,0,0,0, 4,0,0,0, 'A',0,'B',0,'C',0,0 };
        c = run_unmarshal_expect_exc(kTruncData, sizeof kTruncData, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kTruncData got=%lu want=1734", (unsigned long)c);

        /* Missing NUL terminator (wide & narrow) */
        static const BYTE kNoNulW[24] = { 4,0,0,0, 0,0,0,0, 4,0,0,0, 'A',0,'B',0,'C',0,0,4, 0,0,0,0 };
        c = run_unmarshal_expect_exc(kNoNulW, sizeof kNoNulW, kFmtW, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kNoNulW got=%lu want=1734", (unsigned long)c);

        static const BYTE kNoNulA[16] = { 4,0,0,0, 0,0,0,0, 4,0,0,0, 'A','B','C','D' };
        c = run_unmarshal_expect_exc(kNoNulA, sizeof kNoNulA, kFmtA, NULL);
        CHECK(c == RPC_S_INVALID_BOUND, "kNoNulA got=%lu want=1734", (unsigned long)c);

        /* Review R1 #1: caller-provided buffer (fMustAlloc == 0, bypasses wire_memsize) on truncated payload
         * must still raise RPC_S_INVALID_BOUND (1734), not RPC_X_BAD_STUB_DATA (1783). */
        {
            union { uint64_t a; BYTE b[19]; } tw;
            memcpy(tw.b, kTruncData, sizeof kTruncData);
            MIDL_STUB_MESSAGE msg; MIDL_STUB_DESC sd; RPC_MESSAGE rm;
            init_ndr_msg(&msg, &sd, &rm, tw.b, sizeof kTruncData);
            WCHAR prebuf[16];
            memset(prebuf, 0, sizeof prebuf);
            unsigned char *pp = (unsigned char *)prebuf;
            g_exc_code = 0;
            if (setjmp(g_jb) == 0) {
                InterlockedExchange(&g_in_try, 1);
                NdrConformantStringUnmarshall(&msg, &pp, kFmtW, 0);
                InterlockedExchange(&g_in_try, 0);
            }
            CHECK(g_exc_code == RPC_S_INVALID_BOUND, "caller-buf trunc payload got=%lu want=1734", (unsigned long)g_exc_code);
        }
    }
}

/* =========================================================================
 * #63: VarFormat boolean named formats with VT_EMPTY / VT_NULL & values
 * ========================================================================= */
static void test_63_varformat_bool_named(void)
{
    static const WCHAR *const kFmts[3] = { L"Yes/No", L"True/False", L"On/Off" };
    static const WCHAR *const kTrue[3] = { L"Yes", L"True", L"On" };
    static const WCHAR *const kFalse[3] = { L"No", L"False", L"Off" };

    for (int i = 0; i < 3; i++) {
        VARIANT v;
        BSTR out = (BSTR)(uintptr_t)0x1;
        VariantInit(&v);
        HRESULT hr = VarFormat(&v, (LPOLESTR)kFmts[i], 1, 1, 0, &out);
        CHECK(hr == S_OK && out == NULL, "VT_EMPTY %ls hr=0x%lx out=%p", kFmts[i], (unsigned long)hr, (void *)out);
        if (out) SysFreeString(out);

        V_VT(&v) = VT_NULL;
        out = (BSTR)(uintptr_t)0x1;
        hr = VarFormat(&v, (LPOLESTR)kFmts[i], 1, 1, 0, &out);
        CHECK(hr == S_OK && out == NULL, "VT_NULL %ls hr=0x%lx out=%p", kFmts[i], (unsigned long)hr, (void *)out);
        if (out) SysFreeString(out);

        V_VT(&v) = VT_I4; V_I4(&v) = 1;
        out = NULL;
        hr = VarFormat(&v, (LPOLESTR)kFmts[i], 1, 1, 0, &out);
        CHECK(hr == S_OK && out != NULL && wcscmp(out, kTrue[i]) == 0,
              "I4(1) %ls got=%ls", kFmts[i], out ? out : L"(null)");
        if (out) SysFreeString(out);

        V_VT(&v) = VT_I4; V_I4(&v) = 0;
        out = NULL;
        hr = VarFormat(&v, (LPOLESTR)kFmts[i], 1, 1, 0, &out);
        CHECK(hr == S_OK && out != NULL && wcscmp(out, kFalse[i]) == 0,
              "I4(0) %ls got=%ls", kFmts[i], out ? out : L"(null)");
        if (out) SysFreeString(out);
    }

    /* Numeric format with VT_EMPTY still returns non-NULL empty BSTR "" */
    {
        VARIANT v; VariantInit(&v);
        BSTR out = NULL;
        HRESULT hr = VarFormat(&v, (LPOLESTR)L"\"x\"0;(0);\"zero\"", 0, 0, 0, &out);
        CHECK(hr == S_OK && out != NULL && out[0] == 0, "VT_EMPTY numeric hr=0x%lx out=%p", (unsigned long)hr, (void *)out);
        if (out) SysFreeString(out);
    }
}

/* =========================================================================
 * #64: VarMul(VT_DECIMAL, VT_EMPTY) returns positive 0 (sign=0, scale=0)
 * ========================================================================= */
static void test_64_varmul_decimal_empty(void)
{
    VARIANT a, b, r;
    VariantInit(&a); VariantInit(&b); VariantInit(&r);
    V_VT(&a) = VT_DECIMAL;
    VarDecFromI4(-112, &V_DECIMAL(&a));

    HRESULT hr = VarMul(&a, &b, &r);
    CHECK(hr == S_OK && V_VT(&r) == VT_DECIMAL &&
          V_DECIMAL(&r).Lo64 == 0 && V_DECIMAL(&r).Hi32 == 0 &&
          V_DECIMAL(&r).sign == 0 && V_DECIMAL(&r).scale == 0,
          "VarMul(DEC(-112), EMPTY) hr=0x%lx vt=%u sign=0x%x scale=%u",
          (unsigned long)hr, (unsigned)V_VT(&r), (unsigned)V_DECIMAL(&r).sign, (unsigned)V_DECIMAL(&r).scale);
    VariantClear(&r);

    hr = VarMul(&b, &a, &r);
    CHECK(hr == S_OK && V_VT(&r) == VT_DECIMAL &&
          V_DECIMAL(&r).Lo64 == 0 && V_DECIMAL(&r).Hi32 == 0 &&
          V_DECIMAL(&r).sign == 0 && V_DECIMAL(&r).scale == 0,
          "VarMul(EMPTY, DEC(-112)) hr=0x%lx sign=0x%x", (unsigned long)hr, (unsigned)V_DECIMAL(&r).sign);
    VariantClear(&r);

    /* Non-empty multiplication preserves sign & value */
    V_VT(&b) = VT_I4; V_I4(&b) = 3;
    hr = VarMul(&a, &b, &r);
    CHECK(hr == S_OK && V_VT(&r) == VT_DECIMAL &&
          V_DECIMAL(&r).Lo64 == 336 && V_DECIMAL(&r).sign == DECIMAL_NEG,
          "VarMul(DEC(-112), I4(3)) hr=0x%lx lo=%llu sign=0x%x",
          (unsigned long)hr, (unsigned long long)V_DECIMAL(&r).Lo64, (unsigned)V_DECIMAL(&r).sign);
    VariantClear(&r);

    /* Direct VarDecMul(-1, 0) keeps signed zero */
    DECIMAL da, db, dr;
    VarDecFromI4(-1, &da); VarDecFromI4(0, &db); memset(&dr, 0, sizeof dr);
    hr = VarDecMul(&da, &db, &dr);
    CHECK(hr == S_OK && dr.Lo64 == 0 && dr.sign == DECIMAL_NEG, "VarDecMul(-1,0) sign=0x%x", (unsigned)dr.sign);

    /* Invalid BSTR with VT_EMPTY still fails */
    VariantInit(&a);
    V_VT(&b) = VT_BSTR; V_BSTR(&b) = SysAllocString(L"not_num");
    hr = VarMul(&a, &b, &r);
    CHECK(hr == DISP_E_TYPEMISMATCH, "VarMul(EMPTY, bad BSTR) hr=0x%lx", (unsigned long)hr);
    VariantClear(&b); VariantClear(&r);

    /* Review R1 #2: corrupt DECIMAL (scale > 28 or bad sign bits) * VT_EMPTY must still fail E_INVALIDARG */
    VariantInit(&a); VariantInit(&b); VariantInit(&r);
    memset(&V_DECIMAL(&a), 0, sizeof(DECIMAL));
    V_VT(&a) = VT_DECIMAL;
    V_DECIMAL(&a).scale = 29;
    hr = VarMul(&a, &b, &r);
    CHECK(hr == E_INVALIDARG, "VarMul(DEC{scale=29}, EMPTY) hr=0x%lx want E_INVALIDARG", (unsigned long)hr);
    VariantClear(&r);

    V_DECIMAL(&a).scale = 0;
    V_DECIMAL(&a).sign = 0x01;
    hr = VarMul(&b, &a, &r);
    CHECK(hr == E_INVALIDARG, "VarMul(EMPTY, DEC{sign=1}) hr=0x%lx want E_INVALIDARG", (unsigned long)hr);
    VariantClear(&r);
}

/* =========================================================================
 * #65: shlwapi PathCombine/PathCanonicalize UNC, UrlCombine file:///C:, UrlEscape authority
 * ========================================================================= */
static void test_65_shlwapi_path_url(void)
{
    /* PathCombineW / PathCanonicalizeA UNC root */
    WCHAR pout[MAX_PATH];
    memset(pout, 0, sizeof pout);
    CHECK(PathCombineW(pout, L"\\\\srv\\shr", L"..\\..\\k.ini") == pout && wcscmp(pout, L"\\\\k.ini") == 0,
          "PathCombineW UNC ..\\.. got=%ls", pout);
    CHECK(PathCombineW(pout, L"\\\\srv\\shr", L"..\\f.txt") == pout && wcscmp(pout, L"\\\\srv\\f.txt") == 0,
          "PathCombineW UNC .. got=%ls", pout);
    CHECK(PathCombineW(pout, L"C:\\a\\b", L"..\\..\\k.ini") == pout && wcscmp(pout, L"C:\\k.ini") == 0,
          "PathCombineW drive ..\\.. got=%ls", pout);
    char pa[MAX_PATH];
    CHECK(PathCanonicalizeA(pa, "\\\\srv\\share\\..\\..\\x") && strcmp(pa, "\\\\x") == 0,
          "PathCanonicalizeA UNC got=%s", pa);

    /* UrlCombineW / UrlCombineA file:///C:/ + /abs */
    WCHAR uout[256]; DWORD ulen = 256;
    HRESULT hr = UrlCombineW(L"file:///C:/dir/", L"/abs/t#h", uout, &ulen, 0);
    CHECK(hr == S_OK && ulen == 18 && wcscmp(uout, L"file:///C:/abs/t#h") == 0,
          "UrlCombineW file:///C: hr=0x%lx len=%lu got=%ls", (unsigned long)hr, (unsigned long)ulen, uout);
    ulen = 256;
    hr = UrlCombineW(L"file:///C:/dir/", L"../q?a=1", uout, &ulen, 0);
    CHECK(hr == S_OK && wcscmp(uout, L"file:///C:/q?a=1") == 0, "UrlCombineW file:///C: rel got=%ls", uout);
    ulen = 256;
    hr = UrlCombineW(L"file://host/share/dir/", L"/abs", uout, &ulen, 0);
    CHECK(hr == S_OK && wcscmp(uout, L"file://host/abs") == 0, "UrlCombineW UNC file got=%ls", uout);

    char ua[256]; DWORD ualen = 256;
    hr = UrlCombineA("file:///C:/dir/", "/abs/t#h", ua, &ualen, 0);
    CHECK(hr == S_OK && ualen == 18 && strcmp(ua, "file:///C:/abs/t#h") == 0, "UrlCombineA file:///C: got=%s", ua);

    /* UrlEscapeW: http/https authority unescaped, bare authority appends '/' */
    ulen = 256;
    hr = UrlEscapeW(L"https://user:pw@exampl", uout, &ulen, URL_ESCAPE_PERCENT);
    CHECK(hr == S_OK && wcscmp(uout, L"https://user:pw@exampl/") == 0,
          "UrlEscapeW bare authority got=%ls", uout);

    ulen = 256;
    hr = UrlEscapeW(L"https://user:pw@ex\x00e1mple.com:8443/a/b/../c%20d?k=v#frag", uout, &ulen, URL_ESCAPE_PERCENT);
    CHECK(hr == S_OK && wcscmp(uout, L"https://user:pw@ex\x00e1mple.com:8443/a/b/../c%2520d?k=v#frag") == 0,
          "UrlEscapeW non-ASCII authority got=%ls", uout);

    ulen = 256;
    hr = UrlEscapeW(L"https://use\x00ff\x007fpw@example.com:8443/a/b/../c%20d__\x0001\x0080#frag", uout, &ulen, URL_ESCAPE_PERCENT);
    CHECK(hr == S_OK && wcscmp(uout, L"https://use\x00ff\x007fpw@example.com:8443/a/b/../c%2520d__%01%80#frag") == 0,
          "UrlEscapeW auth vs path got=%ls", uout);

    /* URL_ESCAPE_SEGMENT_ONLY still escapes authority chars */
    ulen = 256;
    hr = UrlEscapeW(L"https://a/b", uout, &ulen, URL_ESCAPE_SEGMENT_ONLY);
    CHECK(hr == S_OK && wcscmp(uout, L"https:%2F%2Fa%2Fb") == 0, "UrlEscapeW SEGMENT_ONLY got=%ls", uout);

    /* URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO still escapes spaces in http authority (Win11 26100) */
    ulen = 256;
    hr = UrlEscapeW(L"http://a b/c d?e f#g h", uout, &ulen, URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && wcscmp(uout, L"http://a%20b/c%20d?e f#g h") == 0,
          "UrlEscapeW SPACES_ONLY authority got=%ls", uout);
    ulen = 256;
    hr = UrlCanonicalizeW(L"http://a b/c d?e f", uout, &ulen, URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && wcscmp(uout, L"http://a%20b/c%20d?e f") == 0,
          "UrlCanonicalizeW SPACES_ONLY authority got=%ls", uout);
}

/* =========================================================================
 * #66: SHCreatePropertyBagOnMemory Delete + missing Read E_FAIL
 * ========================================================================= */
static void test_66_shlwapi_propbag(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    if (!shl) shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "shlwapi loaded");
    if (!shl) return;

    typedef HRESULT (WINAPI *fn_create_mem)(DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *fn_create_reg)(HKEY, LPCWSTR, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *fn_wstr)(IUnknown *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *fn_rstr)(IUnknown *, LPCWSTR, LPWSTR, int);
    typedef HRESULT (WINAPI *fn_wlong)(IUnknown *, LPCWSTR, LONG);
    typedef HRESULT (WINAPI *fn_rlong)(IUnknown *, LPCWSTR, LONG *);
    typedef HRESULT (WINAPI *fn_del)(IUnknown *, LPCWSTR);

    fn_create_mem pCreateMem = (fn_create_mem)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)477);
    fn_create_reg pCreateReg = (fn_create_reg)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)471);
    fn_rstr  pReadStr  = (fn_rstr)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)494);
    fn_wstr  pWriteStr = (fn_wstr)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)495);
    fn_rlong pReadLong = (fn_rlong)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)496);
    fn_wlong pWriteLong = (fn_wlong)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)497);
    fn_del   pDelete   = (fn_del)(void *)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)535);
    CHECK(pCreateMem && pReadStr && pWriteStr && pReadLong && pWriteLong && pDelete, "propbag ordinals");
    if (!pCreateMem || !pReadStr || !pWriteStr || !pReadLong || !pWriteLong || !pDelete) return;

    IUnknown *bag = NULL;
    HRESULT hr = pCreateMem(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag);
    CHECK(hr == S_OK && bag != NULL, "SHCreatePropertyBagOnMemory hr=0x%lx", (unsigned long)hr);
    if (bag) {
        WCHAR buf[64] = { 0 };
        /* Missing key -> E_FAIL (0x80004005), not E_INVALIDARG */
        hr = pReadStr(bag, L"NoSuchKey", buf, 64);
        CHECK(hr == E_FAIL, "missing ReadStr hr=0x%lx want E_FAIL", (unsigned long)hr);

        /* Write + Read + Case-insensitive Read */
        CHECK(pWriteStr(bag, L"Title", L"R12Bag") == S_OK, "WriteStr");
        CHECK(pReadStr(bag, L"title", buf, 64) == S_OK && wcscmp(buf, L"R12Bag") == 0, "ReadStr ci=%ls", buf);
        LONG lv = 0;
        CHECK(pWriteLong(bag, L"Count", 9001) == S_OK && pReadLong(bag, L"Count", &lv) == S_OK && lv == 9001, "LONG rt");

        /* Delete removes key -> subsequent ReadStr returns E_FAIL */
        CHECK(pDelete(bag, L"Title") == S_OK, "Delete existing");
        hr = pReadStr(bag, L"Title", buf, 64);
        CHECK(hr == E_FAIL, "ReadStr after Delete hr=0x%lx want E_FAIL", (unsigned long)hr);

        /* Delete missing key -> S_OK; re-write restores key */
        CHECK(pDelete(bag, L"Title") == S_OK, "Delete missing");
        CHECK(pWriteStr(bag, L"Title", L"Restored") == S_OK, "re-WriteStr");
        CHECK(pReadStr(bag, L"Title", buf, 64) == S_OK && wcscmp(buf, L"Restored") == 0, "re-ReadStr=%ls", buf);

        IUnknown_Release(bag);
    }

    /* Registry property bag missing key also returns E_FAIL */
    if (pCreateReg) {
        WCHAR sub[96];
        _snwprintf(sub, 96, L"Software\\TitaniaTestR12_%lu", (unsigned long)GetCurrentProcessId());
        IUnknown *rbag = NULL;
        hr = pCreateReg(HKEY_CURRENT_USER, sub, STGM_READWRITE | STGM_CREATE, &IID_IPropertyBag, (void **)&rbag);
        if (SUCCEEDED(hr) && rbag) {
            WCHAR rb[32] = { 0 };
            hr = pReadStr(rbag, L"MissingRegVal", rb, 32);
            CHECK(hr == E_FAIL, "reg bag missing ReadStr hr=0x%lx want E_FAIL", (unsigned long)hr);
            IUnknown_Release(rbag);
        }
        SHDeleteKeyW(HKEY_CURRENT_USER, sub);
    }
}

/* =========================================================================
 * #67: url.dll TranslateURLW/A & InetIsOffline + shdocvw CLSID_InternetShortcut
 * ========================================================================= */
typedef struct R12UrlLocW R12UrlLocW;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(R12UrlLocW *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(R12UrlLocW *);
    ULONG   (STDMETHODCALLTYPE *Release)(R12UrlLocW *);
    HRESULT (STDMETHODCALLTYPE *SetURL)(R12UrlLocW *, LPCWSTR, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetURL)(R12UrlLocW *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *InvokeCommand)(R12UrlLocW *, void *);
} R12UrlLocWVtbl;
struct R12UrlLocW { const R12UrlLocWVtbl *lpVtbl; };

static const GUID kCLSID_IntShcut  = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84,0x88,0x00,0xAA,0x00,0x3E,0x56,0xF8 } };
static const GUID kIID_IUrlLocW    = { 0xCABB0DA0, 0xDA57, 0x11CF, { 0x99,0x74,0x00,0x20,0xAF,0xD7,0x97,0x62 } };

typedef struct {
    IPersistFile *pf;
    const WCHAR  *path;
    HANDLE        go_ev;
    volatile LONG *ready;
    HRESULT       hr;
} ConcurrentLoadCtx;

static DWORD WINAPI concurrent_load_worker(LPVOID arg)
{
    ConcurrentLoadCtx *c = (ConcurrentLoadCtx *)arg;
    InterlockedIncrement(c->ready);
    WaitForSingleObject(c->go_ev, 5000);
    c->hr = IPersistFile_Load(c->pf, c->path, STGM_READ);
    return 0;
}

static void test_67_url_dll_and_shdocvw(void)
{
    static const HRESULT kUrlInvalidSyntax = (HRESULT)0x80041001;
    HMODULE u = LoadLibraryA("url.dll");
    CHECK(u != NULL, "LoadLibrary url.dll");
    if (u) {
        typedef HRESULT (WINAPI *fn_trw)(LPCWSTR, DWORD, LPWSTR *);
        typedef HRESULT (WINAPI *fn_tra)(LPCSTR, DWORD, LPSTR *);
        typedef BOOL    (WINAPI *fn_off)(DWORD);
        fn_trw pTrW = (fn_trw)(void *)GetProcAddress(u, "TranslateURLW");
        fn_tra pTrA = (fn_tra)(void *)GetProcAddress(u, "TranslateURLA");
        fn_off pOff = (fn_off)(void *)GetProcAddress(u, "InetIsOffline");
        CHECK(pTrW && pTrA && pOff, "url.dll exports");

        if (pTrW && pTrA) {
            LPWSTR ow = (LPWSTR)(uintptr_t)0x1;
            CHECK(pTrW(NULL, 1, &ow) == kUrlInvalidSyntax && ow == NULL, "TranslateURLW(NULL)");
            ow = (LPWSTR)(uintptr_t)0x1;
            CHECK(pTrW(L"", 1, &ow) == kUrlInvalidSyntax && ow == NULL, "TranslateURLW(empty)");
            CHECK(pTrW(L"www.example.org", 1, NULL) == E_POINTER, "TranslateURLW(NULL out)");

            ow = NULL;
            CHECK(pTrW(L"www.example.org", 1, &ow) == S_OK && ow && wcscmp(ow, L"http://www.example.org") == 0,
                  "TranslateURLW www");
            if (ow) LocalFree(ow);

            /* Existing scheme -> S_OK + exact LocalAlloc copy */
            ow = NULL;
            CHECK(pTrW(L"https://example.org/a", 1, &ow) == S_OK && ow && wcscmp(ow, L"https://example.org/a") == 0,
                  "TranslateURLW https://");
            if (ow) LocalFree(ow);

            ow = NULL;
            CHECK(pTrW(L"https:opaque_payload", 1, &ow) == S_OK && ow && wcscmp(ow, L"https:opaque_payload") == 0,
                  "TranslateURLW https:opaque");
            if (ow) LocalFree(ow);

            /* Unparseable/non-guessable without DEFAULT -> URL_E_INVALID_SYNTAX */
            ow = (LPWSTR)(uintptr_t)0x1;
            CHECK(pTrW(L"ht__s://example.com", 1, &ow) == kUrlInvalidSyntax && ow == NULL, "TranslateURLW bad scheme");
            ow = (LPWSTR)(uintptr_t)0x1;
            CHECK(pTrW(L"barehost", 1, &ow) == kUrlInvalidSyntax && ow == NULL, "TranslateURLW barehost guess");
            ow = NULL;
            CHECK(pTrW(L"barehost", 2, &ow) == S_OK && ow && wcscmp(ow, L"http://barehost") == 0, "TranslateURLW default");
            if (ow) LocalFree(ow);

            /* ANSI parity */
            LPSTR oa = (LPSTR)(uintptr_t)0x1;
            CHECK(pTrA(NULL, 1, &oa) == kUrlInvalidSyntax && oa == NULL, "TranslateURLA(NULL)");
            oa = NULL;
            CHECK(pTrA("https://example.org/a", 1, &oa) == S_OK && oa && strcmp(oa, "https://example.org/a") == 0,
                  "TranslateURLA https://");
            if (oa) LocalFree(oa);
            oa = (LPSTR)(uintptr_t)0x1;
            CHECK(pTrA("ht__s://example.com", 1, &oa) == kUrlInvalidSyntax && oa == NULL, "TranslateURLA bad scheme");
        }

        if (pOff) {
            /* Default online (FALSE) even inside network-isolated sandbox; honors GlobalUserOffline */
            CHECK(pOff(0) == FALSE, "InetIsOffline default must be FALSE");
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER,
                                L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                                0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                DWORD had = 0, old_val = 0, old_type = 0, old_cb = sizeof old_val;
                if (RegQueryValueExW(hk, L"GlobalUserOffline", NULL, &old_type, (BYTE *)&old_val, &old_cb) == ERROR_SUCCESS)
                    had = 1;
                DWORD one = 1;
                if (RegSetValueExW(hk, L"GlobalUserOffline", 0, REG_DWORD, (const BYTE *)&one, sizeof one) == ERROR_SUCCESS) {
                    CHECK(pOff(0) == TRUE, "InetIsOffline with GlobalUserOffline=1");
                }
                if (had) RegSetValueExW(hk, L"GlobalUserOffline", 0, old_type, (const BYTE *)&old_val, old_cb);
                else RegDeleteValueW(hk, L"GlobalUserOffline");
                RegCloseKey(hk);
                CHECK(pOff(0) == FALSE, "InetIsOffline restored");
            }
        }
        FreeLibrary(u);
    }

    /* shdocvw CLSID_InternetShortcut: Save + fresh Load succeeds, re-Load on bound instance returns E_FAIL */
    {
        WCHAR tmp[MAX_PATH], upath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        _snwprintf(upath, MAX_PATH, L"%lsr12_sc_%lu.url", tmp, (unsigned long)GetCurrentProcessId());
        upath[MAX_PATH - 1] = 0;

        R12UrlLocW *url = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_IntShcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IUrlLocW, (void **)&url);
        CHECK(hr == S_OK && url != NULL, "CoCreate InternetShortcut hr=0x%lx", (unsigned long)hr);
        if (url) {
            CHECK(url->lpVtbl->SetURL(url, L"https://example.com/r12", 0) == S_OK, "SetURL");
            LPWSTR got = NULL;
            CHECK(url->lpVtbl->GetURL(url, &got) == S_OK && got && wcscmp(got, L"https://example.com/r12") == 0, "GetURL");
            if (got) CoTaskMemFree(got);

            IPersistFile *pf = NULL;
            hr = url->lpVtbl->QueryInterface(url, &IID_IPersistFile, (void **)&pf);
            CHECK(hr == S_OK && pf != NULL, "QI IPersistFile");
            if (pf) {
                CHECK(IPersistFile_Save(pf, upath, TRUE) == S_OK, "Save(TRUE)");
                /* Re-loading on the same already-bound shortcut returns E_FAIL on Win11 26100 */
                HRESULT hreload = IPersistFile_Load(pf, upath, STGM_READ);
                CHECK(hreload == E_FAIL, "Load after Save(TRUE) on same obj hr=0x%lx want E_FAIL", (unsigned long)hreload);
                IPersistFile_Release(pf);
            }
            url->lpVtbl->Release(url);
        }

        /* Fresh instance loads saved file cleanly */
        R12UrlLocW *url2 = NULL;
        hr = CoCreateInstance(&kCLSID_IntShcut, NULL, CLSCTX_INPROC_SERVER, &kIID_IUrlLocW, (void **)&url2);
        CHECK(hr == S_OK && url2 != NULL, "CoCreate fresh InternetShortcut");
        if (url2) {
            IPersistFile *pf2 = NULL;
            if (SUCCEEDED(url2->lpVtbl->QueryInterface(url2, &IID_IPersistFile, (void **)&pf2)) && pf2) {
                CHECK(IPersistFile_Load(pf2, upath, STGM_READ) == S_OK, "fresh Load");
                LPWSTR got2 = NULL;
                CHECK(url2->lpVtbl->GetURL(url2, &got2) == S_OK && got2 && wcscmp(got2, L"https://example.com/r12") == 0,
                      "fresh GetURL=%ls", got2 ? got2 : L"(null)");
                if (got2) CoTaskMemFree(got2);
                /* Second Load on already-loaded instance also returns E_FAIL */
                CHECK(IPersistFile_Load(pf2, upath, STGM_READ) == E_FAIL, "second Load returns E_FAIL");
                IPersistFile_Release(pf2);
            }
            url2->lpVtbl->Release(url2);
        }

        /* Review R1 #3: concurrent IPersistFile::Load on same unbound shortcut — exactly 1 S_OK, 1 E_FAIL */
        for (int round = 0; round < 16; round++) {
            IPersistFile *pfc = NULL;
            hr = CoCreateInstance(&kCLSID_IntShcut, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistFile, (void **)&pfc);
            CHECK(hr == S_OK && pfc != NULL, "concurrent round %d CoCreate", round);
            if (pfc) {
                HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
                volatile LONG ready = 0;
                ConcurrentLoadCtx c0 = { pfc, upath, go, &ready, E_UNEXPECTED };
                ConcurrentLoadCtx c1 = { pfc, upath, go, &ready, E_UNEXPECTED };
                HANDLE t0 = CreateThread(NULL, 0, concurrent_load_worker, &c0, 0, NULL);
                HANDLE t1 = CreateThread(NULL, 0, concurrent_load_worker, &c1, 0, NULL);
                while (InterlockedCompareExchange(&ready, 0, 0) < 2) Sleep(0);
                SetEvent(go);
                if (t0) { WaitForSingleObject(t0, 5000); CloseHandle(t0); }
                if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
                CloseHandle(go);
                int ok_cnt = (c0.hr == S_OK ? 1 : 0) + (c1.hr == S_OK ? 1 : 0);
                int ef_cnt = (c0.hr == E_FAIL ? 1 : 0) + (c1.hr == E_FAIL ? 1 : 0);
                CHECK(ok_cnt == 1 && ef_cnt == 1,
                      "concurrent Load round %d: c0=0x%lx c1=0x%lx", round, (unsigned long)c0.hr, (unsigned long)c1.hr);
                IPersistFile_Release(pfc);
            }
        }
        DeleteFileW(upath);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, rpc_veh);
    HRESULT co = OleInitialize(NULL);
    CHECK(SUCCEEDED(co), "OleInitialize hr=0x%lx", (unsigned long)co);

    test_62_ndr_conformant_string();
    test_63_varformat_bool_named();
    test_64_varmul_decimal_empty();
    test_65_shlwapi_path_url();
    test_66_shlwapi_propbag();
    test_67_url_dll_and_shdocvw();

    if (SUCCEEDED(co)) OleUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_FUZZ_R12_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R12_1440 OK\n");
    return 0;
}
