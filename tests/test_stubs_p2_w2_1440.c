/*
 * Regression tests for P2 Unimplemented Stubs Wave 2 + Verified Real Bugs + Sweep 143 Wave 1:
 *  1. src/p3_zero_empty.cpp: ApplyDeltaB(DELTA_APPLY_ALLOW_PA19) exact 11-arg ApplyPatchToFileByBuffers ABI + VirtualFree
 *  2. src/wbemdisp.cpp: SWbemServices::Invoke dispid 15 (ExecNotificationQuery) omitted iFlags default 0x30
 *  3. src/kernelbase_nls_ext.cpp (S143-OPEN-9): EnumSystemGeoNames full table + ERROR_INVALID_FLAGS (1004)
 *  4. src/thread_profiling.cpp (S12 P2 #40 + S143-OPEN-11): DisableThreadProfiling(0xDEAD) -> 998 + WaitReasonBitMap
 *  5. src/user32_misc.cpp (S143-OPEN-14): GetWindowInfo(cbSize=0) -> TRUE + LastError=87
 *  6. src/ole32_propset.cpp (S143-OPEN-15): PropVariantClear(VT_ILLEGAL) -> S_OK
 *  7. src/nls_geo.cpp + nls_geo_table.inc (S12 P2 #41): GetGeoInfoW/A GEO_LATITUDE/LONGITUDE/OFFICIALNAME for all GEOIDs
 *  8. src/xps.cpp (S12 P2 #45 + S143-OPEN-10): FileHandleStream SetSize/CopyTo(>64KiB)/Revert/Clone + CLSID_XpsOMObjectFactory
 *  9. src/dwrite_layout.cpp (S12 P2 #44): AnalysisSink::SetNumberSubstitution per-run digit substitution
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include "abi32.h"

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ============================================================================
 * 1. msdelta!ApplyDeltaB PA19 fallback (11-arg ApplyPatchToFileByBuffers ABI)
 * ============================================================================ */
typedef struct {
    union {
        const void *lpcStart;
        void *lpStart;
    };
    SIZE_T uSize;
    BOOL Editable;
} DELTA_INPUT_T;

typedef struct {
    void *lpStart;
    SIZE_T uSize;
} DELTA_OUTPUT_T;

static uint32_t test_crc32(uint32_t init, const uint8_t *data, size_t len)
{
    uint32_t crc = ~init;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

static size_t append_uvli(uint8_t *p, uint64_t v)
{
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v == 0) b |= 0x80u;
        p[n++] = b;
    } while (v != 0);
    return n;
}

static size_t append_svli(uint8_t *p, int64_t v)
{
    bool neg = v < 0;
    uint64_t u = neg ? (uint64_t)(-v) : (uint64_t)v;
    uint8_t b0 = (uint8_t)((u & 0x3Fu) | (neg ? 0x40u : 0u));
    u >>= 6;
    if (u == 0) { p[0] = (uint8_t)(b0 | 0x80u); return 1; }
    p[0] = b0;
    return 1 + append_uvli(p + 1, u);
}

static size_t build_pa19_patch(uint8_t *out, const uint8_t *old_data, size_t old_len,
                               const uint8_t *new_data, size_t new_len)
{
    uint8_t lzx[1024];
    memset(lzx, 0, sizeof lzx);
    uint16_t w0 = (uint16_t)((3u << 13) | ((new_len >> 11) & 0x1FFFu));
    uint16_t w1 = (uint16_t)((new_len & 0x7FFu) << 5);
    uint32_t bits = ((uint32_t)w0 << 16 | w1) >> 1;
    w0 = (uint16_t)(bits >> 16);
    w1 = (uint16_t)bits;
    size_t lp = 0;
    size_t chunk = 4 + 12 + new_len + (new_len & 1);
    lzx[lp++] = (uint8_t)chunk;
    lzx[lp++] = (uint8_t)(chunk >> 8);
    lzx[lp++] = (uint8_t)(w0 & 0xFF);
    lzx[lp++] = (uint8_t)(w0 >> 8);
    lzx[lp++] = (uint8_t)(w1 & 0xFF);
    lzx[lp++] = (uint8_t)(w1 >> 8);
    uint32_t r[3] = { 1, 1, 1 };
    memcpy(lzx + lp, r, 12); lp += 12;
    memcpy(lzx + lp, new_data, new_len); lp += new_len;
    if (new_len & 1) lzx[lp++] = 0;

    size_t pos = 0;
    memcpy(out + pos, "PA19", 4); pos += 4;
    uint32_t opts = 0x00000001u | 0x00040000u | 0x00800000u | 0x00400000u;
    memcpy(out + pos, &opts, 4); pos += 4;
    uint32_t ts = 0x5CBAA5C5u;
    memcpy(out + pos, &ts, 4); pos += 4;
    pos += append_uvli(out + pos, new_len);
    uint32_t new_crc = test_crc32(0, new_data, new_len);
    memcpy(out + pos, &new_crc, 4); pos += 4;
    out[pos++] = 1;
    pos += append_svli(out + pos, (int64_t)old_len - (int64_t)new_len);
    uint32_t old_crc = test_crc32(0, old_data, old_len);
    memcpy(out + pos, &old_crc, 4); pos += 4;
    out[pos++] = 0;
    out[pos++] = 0;
    pos += append_uvli(out + pos, 0);
    pos += append_uvli(out + pos, lp);
    memcpy(out + pos, lzx, lp); pos += lp;
    uint32_t fix = ~test_crc32(0, out, pos);
    memcpy(out + pos, &fix, 4); pos += 4;
    return pos;
}

static void test_msdelta_pa19(void)
{
    HMODULE hm = LoadLibraryA("msdelta.dll");
    CHECK(hm != NULL, "LoadLibrary(msdelta.dll) err=%lu", GetLastError());
    if (!hm) return;
    typedef BOOL (WINAPI *apply_b_t)(uint64_t, DELTA_INPUT_T, DELTA_INPUT_T, DELTA_OUTPUT_T *);
    typedef BOOL (WINAPI *free_t)(void *);
    apply_b_t pApplyB = (apply_b_t)GetProcAddress(hm, "ApplyDeltaB");
    free_t pFree = (free_t)GetProcAddress(hm, "DeltaFree");
    CHECK(pApplyB && pFree, "msdelta exports missing");
    if (!pApplyB || !pFree) { FreeLibrary(hm); return; }

    static const uint8_t old_bytes[] = "Titania PA19 old source payload 0123456789";
    static const uint8_t new_bytes[] = "Titania PA19 NEW target payload ABCDEFGHIJKLMN!";
    uint8_t patch[2048];
    size_t plen = build_pa19_patch(patch, old_bytes, sizeof(old_bytes) - 1,
                                   new_bytes, sizeof(new_bytes) - 1);

    DELTA_INPUT_T src = { { old_bytes }, sizeof(old_bytes) - 1, FALSE };
    DELTA_INPUT_T del = { { patch }, plen, FALSE };
    DELTA_OUTPUT_T out = { NULL, 0 };

    /* Without DELTA_APPLY_ALLOW_PA19 (1), PA19 must be rejected */
    SetLastError(0);
    BOOL ok0 = pApplyB(0, src, del, &out);
    CHECK(!ok0 && GetLastError() == ERROR_INVALID_DATA && out.lpStart == NULL,
          "ApplyDeltaB(0) on PA19 ok=%d err=%lu", (int)ok0, GetLastError());

    /* With DELTA_APPLY_ALLOW_PA19 (1), must decode cleanly on both x64 and i386 */
    SetLastError(0);
    BOOL ok1 = pApplyB(1 /* DELTA_APPLY_ALLOW_PA19 */, src, del, &out);
    CHECK(ok1 && out.lpStart != NULL && out.uSize == sizeof(new_bytes) - 1 &&
          memcmp(out.lpStart, new_bytes, sizeof(new_bytes) - 1) == 0,
          "ApplyDeltaB(ALLOW_PA19) ok=%d err=%lu sz=%zu", (int)ok1, GetLastError(), (size_t)out.uSize);
    if (out.lpStart) CHECK(pFree(out.lpStart), "DeltaFree");

    FreeLibrary(hm);
}

/* ============================================================================
 * 2. wbemdisp SWbemServices::Invoke dispid 15 omitted iFlags default 0x30
 * ============================================================================ */
static const CLSID kCLSID_SWbemLocator = {
    0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 }
};
static const IID kIID_ISWbemLocator = {
    0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 }
};

static void test_wbemdisp_invoke_dispid15(void)
{
    void *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !loc) return;

    void **lv = *(void ***)loc;
    typedef HRESULT (WINAPI *fn_Connect)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, void **);
    typedef ULONG (WINAPI *fn_Rel)(void *);
    BSTR ns = SysAllocString(L"root\\cimv2");
    void *svc = NULL;
    hr = ((fn_Connect)lv[7])(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && svc) {
        IDispatch *disp = (IDispatch *)svc;
        LPOLESTR name = (LPOLESTR)L"ExecNotificationQuery";
        DISPID id = -1;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &name, 1, 0, &id);
        CHECK(hr == S_OK && id == 15, "GetIDsOfNames(ExecNotificationQuery) hr=0x%08lx id=%ld",
              (unsigned long)hr, (long)id);

        /* Omit iFlags (only 1 arg: query) -> must default to 0x30 and succeed */
        VARIANT arg;
        VariantInit(&arg);
        arg.vt = VT_BSTR;
        arg.bstrVal = SysAllocString(L"SELECT * FROM __InstanceCreationEvent");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        VARIANT res;
        VariantInit(&res);
        hr = IDispatch_Invoke(disp, 15, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
              "Invoke(15) omitted iFlags hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
        VariantClear(&res);

        /* Explicit iFlags=0 -> must fail WBEM_E_INVALID_PARAMETER (0x80041008) */
        VARIANT args3[3];
        VariantInit(&args3[0]); VariantInit(&args3[1]); VariantInit(&args3[2]);
        args3[2].vt = VT_BSTR; args3[2].bstrVal = arg.bstrVal; /* arg 0: query */
        args3[1].vt = VT_BSTR; args3[1].bstrVal = SysAllocString(L"WQL"); /* arg 1: lang */
        args3[0].vt = VT_I4;   args3[0].lVal = 0; /* arg 2: iFlags = 0 */
        DISPPARAMS dp3 = { args3, NULL, 3, 0 };
        VariantInit(&res);
        hr = IDispatch_Invoke(disp, 15, &IID_NULL, 0, DISPATCH_METHOD, &dp3, &res, NULL, NULL);
        CHECK(hr == (HRESULT)0x80041008L, "Invoke(15) iFlags=0 expected 0x80041008 got 0x%08lx", (unsigned long)hr);
        VariantClear(&res);
        SysFreeString(args3[1].bstrVal);
        SysFreeString(arg.bstrVal);

        ((fn_Rel)(*(void ***)svc)[2])(svc);
    }
    ((fn_Rel)lv[2])(loc);
}

/* ============================================================================
 * 3. kernel32!EnumSystemGeoNames (S143-OPEN-9)
 * ============================================================================ */
typedef struct {
    int count;
    int saw_us, saw_de, saw_jp, saw_nz, saw_za, saw_001, saw_039;
    int dups;
    char seen[512][4];
    int stop_at;
} GeoEnumCtx;

static BOOL CALLBACK geo_name_cb(LPWSTR name, LPARAM data)
{
    GeoEnumCtx *c = (GeoEnumCtx *)data;
    char a[4] = { 0, 0, 0, 0 };
    for (int i = 0; i < 3 && name[i]; i++) a[i] = (char)name[i];
    for (int i = 0; i < c->count && i < 512; i++) {
        if (!strcmp(c->seen[i], a)) c->dups++;
    }
    if (c->count < 512) memcpy(c->seen[c->count], a, 4);
    c->count++;
    if (!strcmp(a, "US")) c->saw_us = 1;
    if (!strcmp(a, "DE")) c->saw_de = 1;
    if (!strcmp(a, "JP")) c->saw_jp = 1;
    if (!strcmp(a, "NZ")) c->saw_nz = 1;
    if (!strcmp(a, "ZA")) c->saw_za = 1;
    if (!strcmp(a, "001")) c->saw_001 = 1;
    if (!strcmp(a, "039")) c->saw_039 = 1;
    if (c->stop_at > 0 && c->count >= c->stop_at) return FALSE;
    return TRUE;
}

static void test_enum_system_geo_names(void)
{
    typedef BOOL (WINAPI *fn_enum_t)(DWORD, BOOL (CALLBACK *)(LPWSTR, LPARAM), LPARAM);
    fn_enum_t pEnum = (fn_enum_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "EnumSystemGeoNames");
    CHECK(pEnum != NULL, "EnumSystemGeoNames export");
    if (!pEnum) return;

    GeoEnumCtx c = { 0 };
    CHECK(pEnum(16 /* GEOCLASS_NATION */, geo_name_cb, (LPARAM)&c), "EnumSystemGeoNames(NATION)");
    CHECK(c.count >= 200 && c.saw_us && c.saw_de && c.saw_jp && c.saw_nz && c.saw_za && c.dups == 0,
          "NATION count=%d us=%d nz=%d za=%d dups=%d", c.count, c.saw_us, c.saw_nz, c.saw_za, c.dups);

    GeoEnumCtx r = { 0 };
    CHECK(pEnum(14 /* GEOCLASS_REGION */, geo_name_cb, (LPARAM)&r), "EnumSystemGeoNames(REGION)");
    CHECK(r.count >= 20 && r.saw_001 && r.saw_039 && r.dups == 0,
          "REGION count=%d 001=%d 039=%d dups=%d", r.count, r.saw_001, r.saw_039, r.dups);

    GeoEnumCtx a = { 0 };
    CHECK(pEnum(0 /* GEOCLASS_ALL */, geo_name_cb, (LPARAM)&a), "EnumSystemGeoNames(ALL)");
    CHECK(a.count == c.count + r.count && a.dups == 0,
          "ALL count=%d expected=%d dups=%d", a.count, c.count + r.count, a.dups);

    GeoEnumCtx s1 = { 0 };
    s1.stop_at = 1;
    SetLastError(0x13579u);
    CHECK(pEnum(16, geo_name_cb, (LPARAM)&s1) && s1.count == 1 && GetLastError() == 0x13579u,
          "stop_at=1 count=%d err=%lu", s1.count, GetLastError());

    SetLastError(0);
    CHECK(!pEnum(99, geo_name_cb, (LPARAM)&c) && GetLastError() == ERROR_INVALID_FLAGS,
          "bad geoClass err=%lu (expected 1004)", GetLastError());

    SetLastError(0);
    CHECK(!pEnum(16, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "NULL cb err=%lu (expected 87)", GetLastError());

    SetLastError(0);
    CHECK(!pEnum(99, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "bad class + NULL cb err=%lu (expected 87)", GetLastError());
}

/* ============================================================================
 * 4. thread_profiling: DisableThreadProfiling(0xDEAD) -> 998 & WaitReasonBitMap
 * ============================================================================ */
typedef struct {
    WORD Size;
    BYTE Version, HwCountersCount;
    DWORD ContextSwitchCount;
    DWORD64 WaitReasonBitMap, CycleTime;
    DWORD RetryCount, Reserved;
    struct { DWORD Type, Reserved; DWORD64 Value; } Hw[16];
} PERF_DATA_T;

static HANDLE g_tp_ready, g_tp_go, g_tp_h;
static DWORD WINAPI tp_waiter(void *unused)
{
    typedef DWORD (WINAPI *en_t)(HANDLE, DWORD, DWORD64, HANDLE *);
    en_t pEn = (en_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "EnableThreadProfiling");
    (void)unused;
    if (pEn) pEn(GetCurrentThread(), 1, 0, &g_tp_h);
    SetEvent(g_tp_ready);
    WaitForSingleObject(g_tp_go, 5000);
    return 0;
}

static void test_thread_profiling(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE n = GetModuleHandleA("ntdll.dll");
    typedef DWORD (WINAPI *en_t)(HANDLE, DWORD, DWORD64, HANDLE *);
    typedef DWORD (WINAPI *dis_t)(HANDLE);
    typedef DWORD (WINAPI *rd_t)(HANDLE, DWORD, PERF_DATA_T *);
    typedef LONG (WINAPI *rdis_t)(HANDLE);
    en_t pEn = (en_t)GetProcAddress(k, "EnableThreadProfiling");
    dis_t pDis = (dis_t)GetProcAddress(k, "DisableThreadProfiling");
    rd_t pRd = (rd_t)GetProcAddress(k, "ReadThreadProfilingData");
    rdis_t rDis = (rdis_t)GetProcAddress(n, "RtlDisableThreadProfiling");
    CHECK(pEn && pDis && pRd && rDis, "thread profiling exports");
    if (!pEn || !pDis || !pRd || !rDis) return;

    /* S143-OPEN-11: unmapped bogus handle returns ERROR_NOACCESS (998) / STATUS_ACCESS_VIOLATION */
    DWORD d_dead = pDis((HANDLE)(uintptr_t)0xDEAD);
    CHECK(d_dead == ERROR_NOACCESS, "DisableThreadProfiling(0xDEAD) got %lu expected 998", (unsigned long)d_dead);
    LONG rd_dead = rDis((HANDLE)(uintptr_t)0xDEAD);
    CHECK(rd_dead == (LONG)0xC0000005, "RtlDisableThreadProfiling(0xDEAD) got 0x%08lx", (unsigned long)rd_dead);

    /* S12 P2 #40: WaitReasonBitMap after Sleep(5) */
    HANDLE h = NULL;
    CHECK(pEn(GetCurrentThread(), 1, 0, &h) == 0 && h != NULL, "EnableThreadProfiling");
    Sleep(5);
    PERF_DATA_T pd;
    memset(&pd, 0, sizeof pd); pd.Size = sizeof pd; pd.Version = 1;
    CHECK(pRd(h, 0, &pd) == 0 && pd.WaitReasonBitMap == 0,
          "Read(flags=0) WaitReasonBitMap=%llx expected 0", (unsigned long long)pd.WaitReasonBitMap);

    memset(&pd, 0, sizeof pd); pd.Size = sizeof pd; pd.Version = 1;
    CHECK(pRd(h, 1, &pd) == 0 && (pd.WaitReasonBitMap & (1ULL << 4)) != 0,
          "Read(flags=1) after Sleep WaitReasonBitMap=0x%llx expected bit 4 (0x10)",
          (unsigned long long)pd.WaitReasonBitMap);

    memset(&pd, 0, sizeof pd); pd.Size = sizeof pd; pd.Version = 1;
    CHECK(pRd(h, 1, &pd) == 0 && pd.WaitReasonBitMap == 0,
          "Read(flags=1) immediately after WaitReasonBitMap=0x%llx expected 0",
          (unsigned long long)pd.WaitReasonBitMap);
    CHECK(pDis(h) == 0, "DisableThreadProfiling");

    /* Cross-thread read while worker is blocked in WaitForSingleObject -> bit 6 (UserRequest) */
    g_tp_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tp_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tp_h = NULL;
    HANDLE wt = CreateThread(NULL, 0, tp_waiter, NULL, 0, NULL);
    CHECK(wt && WaitForSingleObject(g_tp_ready, 5000) == WAIT_OBJECT_0 && g_tp_h != NULL, "worker ready");
    if (wt && g_tp_h) {
        Sleep(15); /* let worker enter WaitForSingleObject */
        memset(&pd, 0, sizeof pd); pd.Size = sizeof pd; pd.Version = 1;
        CHECK(pRd(g_tp_h, 1, &pd) == 0 && (pd.WaitReasonBitMap & (1ULL << 6)) != 0,
              "cross-thread blocked waiter WaitReasonBitMap=0x%llx expected bit 6 (0x40)",
              (unsigned long long)pd.WaitReasonBitMap);
        SetEvent(g_tp_go);
        WaitForSingleObject(wt, 5000);
        CHECK(pDis(g_tp_h) == 0, "disable worker prof");
    }
    if (wt) CloseHandle(wt);
    CloseHandle(g_tp_ready);
    CloseHandle(g_tp_go);
}

/* ============================================================================
 * 5. user32!GetWindowInfo(cbSize=0) -> TRUE + LastError=87 (S143-OPEN-14)
 * ============================================================================ */
static void test_get_window_info(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"s143_wi", WS_OVERLAPPEDWINDOW,
                              10, 20, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW err=%lu", GetLastError());
    if (!hw) return;

    /* S143-OPEN-14 + S144-OPEN-7: cbSize != 60 -> TRUE + LastError=87 without overwriting cbSize;
     * pwi == NULL -> FALSE + LastError=1400; unwritable non-NULL -> FALSE + LastError=998 */
    static const DWORD bad_sizes[] = { 0, 1, 59, 64 };
    for (int i = 0; i < 4; i++) {
        WINDOWINFO wi;
        memset(&wi, 0, sizeof wi);
        wi.cbSize = bad_sizes[i];
        SetLastError(0x24680u);
        BOOL ok = GetWindowInfo(hw, &wi);
        DWORD err = GetLastError();
        CHECK(ok && err == ERROR_INVALID_PARAMETER && wi.cbSize == bad_sizes[i] &&
              (wi.dwStyle & WS_OVERLAPPEDWINDOW) == WS_OVERLAPPEDWINDOW,
              "GetWindowInfo(cbSize=%lu) ok=%d err=%lu out_cb=%lu",
              (unsigned long)bad_sizes[i], (int)ok, (unsigned long)err, (unsigned long)wi.cbSize);
    }

    WINDOWINFO wi;
    memset(&wi, 0, sizeof wi);
    wi.cbSize = sizeof(WINDOWINFO);
    SetLastError(0x24680u);
    BOOL ok = GetWindowInfo(hw, &wi);
    DWORD err = GetLastError();
    CHECK(ok && err == 0x24680u && wi.cbSize == sizeof(WINDOWINFO),
          "GetWindowInfo(cbSize=60) ok=%d err=0x%lx", (int)ok, (unsigned long)err);

    SetLastError(0);
    ok = GetWindowInfo(hw, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetWindowInfo(hw, NULL) ok=%d err=%lu (expected 1400)", (int)ok, GetLastError());

    SetLastError(0);
    ok = GetWindowInfo(hw, (WINDOWINFO *)(uintptr_t)0x1);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "GetWindowInfo(hw, 0x1) ok=%d err=%lu (expected 998)", (int)ok, GetLastError());

    SetLastError(0);
    ok = GetWindowInfo((HWND)(uintptr_t)0xDEAD, &wi);
    CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetWindowInfo(bad) ok=%d err=%lu", (int)ok, GetLastError());

    DestroyWindow(hw);
}

/* ============================================================================
 * 6. ole32!PropVariantClear(VT_ILLEGAL) -> S_OK (S143-OPEN-15)
 * ============================================================================ */
static void test_propvariant_clear_illegal(void)
{
    PROPVARIANT pv, dst;
    memset(&pv, 0, sizeof pv);
    memset(&dst, 0, sizeof dst);
    pv.vt = VT_ILLEGAL; /* 0xFFFF */
    HRESULT hcp = PropVariantCopy(&dst, &pv);
    CHECK(hcp == DISP_E_BADVARTYPE, "PropVariantCopy(VT_ILLEGAL) hr=0x%08lx", (unsigned long)hcp);

    HRESULT hcl = PropVariantClear(&pv);
    CHECK(hcl == S_OK && pv.vt == VT_EMPTY,
          "PropVariantClear(VT_ILLEGAL) hr=0x%08lx vt=%u", (unsigned long)hcl, (unsigned)pv.vt);

    /* Non-VT_ILLEGAL invalid VARTYPE stays STG_E_INVALIDPARAMETER */
    memset(&pv, 0, sizeof pv);
    pv.vt = 0x0FFF;
    HRESULT hbad = PropVariantClear(&pv);
    CHECK(hbad == STG_E_INVALIDPARAMETER && pv.vt == VT_EMPTY,
          "PropVariantClear(0x0FFF) hr=0x%08lx", (unsigned long)hbad);
}

/* ============================================================================
 * 7. nls_geo: GetGeoInfoW/A GEO_LATITUDE, GEO_LONGITUDE, GEO_OFFICIALNAME
 * ============================================================================ */
static int g_geo_all_cnt = 0;
static int g_geo_lat_fail = 0;
static int g_geo_lon_fail = 0;
static int g_geo_off_fail = 0;

static BOOL CALLBACK check_all_geoid_cb(GEOID id)
{
    WCHAR buf[128];
    g_geo_all_cnt++;
    if (!GetGeoInfoW(id, GEO_LATITUDE, buf, 128, 0) || !buf[0]) g_geo_lat_fail++;
    if (!GetGeoInfoW(id, GEO_LONGITUDE, buf, 128, 0) || !buf[0]) g_geo_lon_fail++;
    if (!GetGeoInfoW(id, GEO_OFFICIALNAME, buf, 128, 0) || !buf[0]) g_geo_off_fail++;
    return TRUE;
}

static void test_nls_geo_coords_official(void)
{
    WCHAR w[128];
    char a[128];

    /* US exact coordinates preserved */
    CHECK(GetGeoInfoA(244, GEO_LATITUDE, a, sizeof a, 0) > 0 && !strcmp(a, "39.450"), "US lat='%s'", a);
    CHECK(GetGeoInfoA(244, GEO_LONGITUDE, a, sizeof a, 0) > 0 && !strcmp(a, "-98.908"), "US lon='%s'", a);
    CHECK(GetGeoInfoW(244, GEO_OFFICIALNAME, w, 128, 0) > 0 && !wcscmp(w, L"United States of America"),
          "US official");

    /* Non-US countries: Russia (203), Germany (94), Japan (122), Australia (12), Brazil (32) */
    CHECK(GetGeoInfoA(203, GEO_LATITUDE, a, sizeof a, 0) > 0 && atof(a) > 50.0 && atof(a) < 70.0, "RU lat='%s'", a);
    CHECK(GetGeoInfoA(203, GEO_LONGITUDE, a, sizeof a, 0) > 0 && atof(a) > 80.0 && atof(a) < 120.0, "RU lon='%s'", a);
    CHECK(GetGeoInfoW(203, GEO_OFFICIALNAME, w, 128, 0) > 0 && !wcscmp(w, L"Russian Federation"), "RU official");
    CHECK(GetGeoInfoW(203, GEO_FRIENDLYNAME, w, 128, 0) > 0 && !wcscmp(w, L"Russia"), "RU friendly");

    CHECK(GetGeoInfoA(94, GEO_LATITUDE, a, sizeof a, 0) > 0 && atof(a) > 47.0 && atof(a) < 55.0, "DE lat='%s'", a);
    CHECK(GetGeoInfoA(94, GEO_LONGITUDE, a, sizeof a, 0) > 0 && atof(a) > 5.0 && atof(a) < 16.0, "DE lon='%s'", a);
    CHECK(GetGeoInfoW(94, GEO_OFFICIALNAME, w, 128, 0) > 0 && !wcscmp(w, L"Federal Republic of Germany"), "DE official");

    CHECK(GetGeoInfoA(12, GEO_LATITUDE, a, sizeof a, 0) > 0 && atof(a) < -15.0 && atof(a) > -35.0, "AU lat='%s'", a);
    CHECK(GetGeoInfoA(12, GEO_LONGITUDE, a, sizeof a, 0) > 0 && atof(a) > 120.0 && atof(a) < 150.0, "AU lon='%s'", a);

    CHECK(GetGeoInfoA(122, GEO_LATITUDE, a, sizeof a, 0) > 0 && atof(a) > 30.0 && atof(a) < 45.0, "JP lat='%s'", a);
    CHECK(GetGeoInfoA(122, GEO_LONGITUDE, a, sizeof a, 0) > 0 && atof(a) > 130.0 && atof(a) < 145.0, "JP lon='%s'", a);

    /* Every single GEOID in the table must succeed for LAT/LON/OFFICIALNAME */
    g_geo_all_cnt = g_geo_lat_fail = g_geo_lon_fail = g_geo_off_fail = 0;
    CHECK(EnumSystemGeoID(GEOCLASS_ALL, 0, check_all_geoid_cb), "EnumSystemGeoID(ALL)");
    CHECK(g_geo_all_cnt > 280 && g_geo_lat_fail == 0 && g_geo_lon_fail == 0 && g_geo_off_fail == 0,
          "all=%d lat_fail=%d lon_fail=%d off_fail=%d",
          g_geo_all_cnt, g_geo_lat_fail, g_geo_lon_fail, g_geo_off_fail);
}

/* ============================================================================
 * 8. xps: FileHandleStream SetSize/CopyTo/Revert/Clone + CLSID_XpsOMObjectFactory
 * ============================================================================ */
static const CLSID kCLSID_XpsOMObjectFactory = {
    0xe974d26d, 0x3d9b, 0x4d47, { 0x88, 0xcc, 0x38, 0x72, 0xf2, 0xdc, 0x35, 0x85 }
};
static const IID kIID_IXpsOMObjectFactory = {
    0xf9b2a685, 0xa50d, 0x4fc2, { 0xb7, 0x64, 0xb5, 0x6e, 0x09, 0x3e, 0xa0, 0xca }
};
static const IID kIID_IXpsOMObjectFactory1 = {
    0x0a91b617, 0xd612, 0x4181, { 0xbf, 0x7c, 0xbe, 0x58, 0x24, 0xe9, 0xcc, 0x8f }
};

typedef struct {
    IStream *s;
    HANDLE started;
    BYTE buf[8];
    ULONG got;
    HRESULT hr;
} PipeReadCtx;

static DWORD WINAPI pipe_reader_proc(void *arg)
{
    PipeReadCtx *c = (PipeReadCtx *)arg;
    SetEvent(c->started);
    c->hr = IStream_Read(c->s, c->buf, 8, &c->got);
    return 0;
}

static void test_xps(void)
{
    /* S143-OPEN-10: CoCreateInstance(CLSID_XpsOMObjectFactory) */
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XpsOMObjectFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IXpsOMObjectFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(CLSID_XpsOMObjectFactory) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fac) {
        IUnknown *u = (IUnknown *)fac;
        void *fac1 = NULL;
        hr = IUnknown_QueryInterface(u, &kIID_IXpsOMObjectFactory1, &fac1);
        CHECK(hr == S_OK && fac1 != NULL, "QI(IXpsOMObjectFactory1) hr=0x%08lx", (unsigned long)hr);
        if (fac1) IUnknown_Release((IUnknown *)fac1);

        /* Slot 38 = CreatePartUri, Slot 39 = CreateReadOnlyStreamOnFile */
        void **fv = *(void ***)fac;
        typedef HRESULT (WINAPI *fn_CreatePartUri)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *fn_CreateROStream)(void *, LPCWSTR, IStream **);
        void *puri = NULL;
        hr = ((fn_CreatePartUri)fv[38])(fac, L"/FixedDocSeq.fdseq", &puri);
        CHECK(hr == S_OK && puri != NULL, "CreatePartUri hr=0x%08lx", (unsigned long)hr);
        if (puri) IUnknown_Release((IUnknown *)puri);

        IUnknown_Release(u);
    }

    /* S12 P2 #45: FileHandleStream SetSize, CopyTo (>64KiB), Revert, Clone */
    HMODULE hx = LoadLibraryA("xpssvcs.dll");
    CHECK(hx != NULL, "LoadLibrary(xpssvcs.dll)");
    if (!hx) return;
    typedef HRESULT (WINAPI *fn_on_fh)(HANDLE, void **);
    fn_on_fh pSender = (fn_on_fh)GetProcAddress(hx, "CreateStreamSenderOnFileHandle");
    fn_on_fh pReceiver = (fn_on_fh)GetProcAddress(hx, "CreateStreamReceiverOnFileHandle");
    CHECK(pSender && pReceiver, "xpssvcs stream exports");
    if (!pSender || !pReceiver) { FreeLibrary(hx); return; }

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"xps", 0, tpath);

    const ULONG TOTAL = 131072u + 29u; /* > 2 x 64 KiB streaming chunks */
    uint8_t *payload = (uint8_t *)malloc(TOTAL);
    CHECK(payload != NULL, "malloc payload");
    for (ULONG i = 0; i < TOTAL; i++) payload[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);

    /* Writable stream: Write, SetSize (truncate + extend), Revert */
    HANDLE hw = CreateFileW(tpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE, "CreateFileW write");
    if (hw != INVALID_HANDLE_VALUE) {
        IStream *ws = NULL;
        hr = pSender(hw, (void **)&ws);
        CHECK(hr == S_OK && ws != NULL, "CreateStreamSenderOnFileHandle hr=0x%08lx", (unsigned long)hr);
        if (ws) {
            ULONG wr = 0;
            CHECK(IStream_Write(ws, payload, TOTAL, &wr) == S_OK && wr == TOTAL, "Write TOTAL");
            ULARGE_INTEGER sz;
            sz.QuadPart = 100000;
            CHECK(IStream_SetSize(ws, sz) == S_OK, "SetSize(100000)");
            STATSTG st;
            memset(&st, 0, sizeof st);
            CHECK(IStream_Stat(ws, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 100000,
                  "Stat after truncate=%llu", (unsigned long long)st.cbSize.QuadPart);
            /* Seek cursor must be preserved at TOTAL across SetSize */
            LARGE_INTEGER z0 = { 0 };
            ULARGE_INTEGER cur = { 0 };
            CHECK(IStream_Seek(ws, z0, STREAM_SEEK_CUR, &cur) == S_OK && cur.QuadPart == TOTAL,
                  "pos preserved across SetSize=%llu", (unsigned long long)cur.QuadPart);
            /* Rewrite full payload */
            CHECK(IStream_Seek(ws, z0, STREAM_SEEK_SET, &cur) == S_OK, "Seek(0)");
            CHECK(IStream_Write(ws, payload, TOTAL, &wr) == S_OK && wr == TOTAL, "Rewrite TOTAL");
            CHECK(IStream_Revert(ws) == S_OK, "Revert writable");
            IStream_Release(ws);
        }
        CloseHandle(hw);
    }

    /* Read-only stream: SetSize denied, Revert OK, Clone independent offset, CopyTo >64KiB */
    HANDLE hr_f = CreateFileW(tpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hr_f != INVALID_HANDLE_VALUE, "CreateFileW read");
    if (hr_f != INVALID_HANDLE_VALUE) {
        IStream *rs = NULL;
        hr = pReceiver(hr_f, (void **)&rs);
        CHECK(hr == S_OK && rs != NULL, "CreateStreamReceiverOnFileHandle hr=0x%08lx", (unsigned long)hr);
        if (rs) {
            ULARGE_INTEGER sz; sz.QuadPart = 10;
            CHECK(IStream_SetSize(rs, sz) == STG_E_ACCESSDENIED, "SetSize on read-only denied");
            CHECK(IStream_Revert(rs) == S_OK, "Revert read-only");

            LARGE_INTEGER pos10; pos10.QuadPart = 10;
            ULARGE_INTEGER np = { 0 };
            CHECK(IStream_Seek(rs, pos10, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 10, "Seek(10)");

            IStream *cloned = NULL;
            hr = IStream_Clone(rs, &cloned);
            CHECK(hr == S_OK && cloned != NULL, "Clone hr=0x%08lx", (unsigned long)hr);
            if (cloned) {
                /* Advance original by 16 bytes -> cloned MUST still read from offset 10! */
                uint8_t b1[16] = { 0 }, b2[16] = { 0 };
                ULONG rd1 = 0, rd2 = 0;
                CHECK(IStream_Read(rs, b1, 16, &rd1) == S_OK && rd1 == 16, "orig Read(16)");
                CHECK(IStream_Read(cloned, b2, 16, &rd2) == S_OK && rd2 == 16, "clone Read(16)");
                CHECK(memcmp(b1, payload + 10, 16) == 0 && memcmp(b2, payload + 10, 16) == 0,
                      "Clone independent offset content mismatch");
                IStream_Release(cloned);
            }

            /* CopyTo > 64 KiB into HGLOBAL IStream */
            LARGE_INTEGER z0 = { 0 };
            CHECK(IStream_Seek(rs, z0, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "Seek(0) before CopyTo");
            IStream *dst = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &dst) == S_OK && dst != NULL, "CreateStreamOnHGlobal");
            if (dst) {
                ULARGE_INTEGER cb, cr = { 0 }, cw = { 0 };
                cb.QuadPart = TOTAL;
                hr = IStream_CopyTo(rs, dst, cb, &cr, &cw);
                CHECK(hr == S_OK && cr.QuadPart == TOTAL && cw.QuadPart == TOTAL,
                      "CopyTo hr=0x%08lx rd=%llu wr=%llu", (unsigned long)hr,
                      (unsigned long long)cr.QuadPart, (unsigned long long)cw.QuadPart);
                HGLOBAL hg = NULL;
                if (GetHGlobalFromStream(dst, &hg) == S_OK && hg) {
                    const uint8_t *dp = (const uint8_t *)GlobalLock(hg);
                    CHECK(dp != NULL && memcmp(dp, payload, TOTAL) == 0, "CopyTo payload exact match");
                    if (dp) GlobalUnlock(hg);
                }
                IStream_Release(dst);
            }
            IStream_Release(rs);
        }
        /* Original handle must still be valid (not closed by FileHandleStream or Clone) */
        CHECK(GetFileType(hr_f) == FILE_TYPE_DISK, "original handle still valid");
        CloseHandle(hr_f);
    }

    /* Also test IXpsOMObjectFactory::CreateReadOnlyStreamOnFile on tpath */
    fac = NULL;
    if (CoCreateInstance(&kCLSID_XpsOMObjectFactory, NULL, CLSCTX_INPROC_SERVER,
                         &kIID_IXpsOMObjectFactory, &fac) == S_OK && fac) {
        void **fv = *(void ***)fac;
        typedef HRESULT (WINAPI *fn_CreateROStream)(void *, LPCWSTR, IStream **);
        IStream *ros = NULL;
        hr = ((fn_CreateROStream)fv[39])(fac, tpath, &ros);
        CHECK(hr == S_OK && ros != NULL, "CreateReadOnlyStreamOnFile hr=0x%08lx", (unsigned long)hr);
        if (ros) {
            uint8_t head[16] = { 0 };
            ULONG rd = 0;
            CHECK(IStream_Read(ros, head, 16, &rd) == S_OK && rd == 16 && memcmp(head, payload, 16) == 0,
                  "CreateReadOnlyStreamOnFile read");
            IStream_Release(ros);
        }
        IUnknown_Release((IUnknown *)fac);
    }

    /* R1 review #2: non-seekable pipe Read must not hold lock_->mu across blocking ReadFile (concurrent Clone must not deadlock) */
    HANDLE hp_r = NULL, hp_w = NULL;
    if (CreatePipe(&hp_r, &hp_w, NULL, 0)) {
        IStream *pr = NULL, *pw = NULL;
        CHECK(pReceiver(hp_r, (void **)&pr) == S_OK && pr != NULL, "pipe Receiver");
        CHECK(pSender(hp_w, (void **)&pw) == S_OK && pw != NULL, "pipe Sender");
        if (pr && pw) {
            PipeReadCtx prc;
            memset(&prc, 0, sizeof prc);
            prc.s = pr;
            prc.started = CreateEventW(NULL, FALSE, FALSE, NULL);
            HANDLE rt = CreateThread(NULL, 0, pipe_reader_proc, &prc, 0, NULL);
            CHECK(rt && WaitForSingleObject(prc.started, 2000) == WAIT_OBJECT_0, "pipe reader started");
            Sleep(15); /* let reader block inside ReadFile on empty pipe */
            /* Clone() on main thread while reader is blocked MUST succeed immediately (no lock_->mu deadlock) */
            IStream *pcl = NULL;
            CHECK(IStream_Clone(pr, &pcl) == S_OK && pcl != NULL, "concurrent pipe Clone while Read blocked");
            if (pcl) IStream_Release(pcl);
            /* Unblock reader by writing 8 bytes */
            ULONG wr = 0;
            CHECK(IStream_Write(pw, "PIPE1234", 8, &wr) == S_OK && wr == 8, "pipe Write");
            if (rt) {
                CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "pipe reader finished");
                CHECK(prc.hr == S_OK && prc.got == 8 && memcmp(prc.buf, "PIPE1234", 8) == 0,
                      "pipe Read hr=0x%08lx got=%lu", (unsigned long)prc.hr, (unsigned long)prc.got);
                CloseHandle(rt);
            }
            CloseHandle(prc.started);
        }
        if (pr) IStream_Release(pr);
        if (pw) IStream_Release(pw);
        CloseHandle(hp_r);
        CloseHandle(hp_w);
    }

    DeleteFileW(tpath);
    free(payload);
    FreeLibrary(hx);
}

/* ============================================================================
 * 9. dwrite_layout: AnalysisSink::SetNumberSubstitution per-run digit subst
 * ============================================================================ */
static const IID kIID_IDWriteFactory = {
    0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 }
};
static const IID kIID_IDWriteTextRenderer = {
    0xef8a8135, 0x5cc6, 0x45fe, { 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19 }
};

typedef struct {
    void *fontFace;
    float fontEmSize;
    UINT32 glyphCount;
    const UINT16 *glyphIndices;
    const float *glyphAdvances;
    const void *glyphOffsets;
    BOOL isSideways;
    UINT32 bidiLevel;
} DW_GLYPH_RUN;

typedef struct {
    const WCHAR *localeName;
    const WCHAR *string;
    UINT32 stringLength;
    const UINT16 *clusterMap;
    UINT32 textPosition;
} DW_GLYPH_RUN_DESC;

typedef struct {
    void **vtbl;
    LONG refs;
    int runs;
    int digit_runs;
    UINT16 got_glyphs[3];
    void *digit_face;
} DigitCaptureRenderer;

static HRESULT WINAPI dcr_QI(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IDWriteTextRenderer)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dcr_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((DigitCaptureRenderer *)self)->refs); }
static ULONG WINAPI dcr_Release(void *self) { return (ULONG)InterlockedDecrement(&((DigitCaptureRenderer *)self)->refs); }
static HRESULT WINAPI dcr_IsPixelSnappingDisabled(void *self, void *ctx, BOOL *disabled)
{ (void)self; (void)ctx; *disabled = TRUE; return S_OK; }
static HRESULT WINAPI dcr_GetCurrentTransform(void *self, void *ctx, void *mat)
{
    float id[6] = { 1, 0, 0, 1, 0, 0 };
    (void)self; (void)ctx;
    memcpy(mat, id, sizeof id);
    return S_OK;
}
static HRESULT WINAPI dcr_GetPixelsPerDip(void *self, void *ctx, float *ppd)
{ (void)self; (void)ctx; *ppd = 1.0f; return S_OK; }
static HRESULT WINAPI dcr_DrawGlyphRun(void *self, void *ctx, float x, float y, int mm,
                                       const DW_GLYPH_RUN *run, const DW_GLYPH_RUN_DESC *desc, IUnknown *eff)
{
    DigitCaptureRenderer *r = (DigitCaptureRenderer *)self;
    (void)ctx; (void)x; (void)y; (void)mm; (void)eff;
    r->runs++;
    if (desc && desc->string && desc->stringLength >= 3 && run && run->glyphCount >= 3 && run->fontFace) {
        /* Look for the "123" substring inside this run */
        for (UINT32 i = 0; i + 3 <= desc->stringLength; i++) {
            if (desc->string[i] == L'1' && desc->string[i + 1] == L'2' && desc->string[i + 2] == L'3') {
                UINT16 g0 = desc->clusterMap ? desc->clusterMap[i] : (UINT16)i;
                UINT16 g1 = desc->clusterMap ? desc->clusterMap[i + 1] : (UINT16)(i + 1);
                UINT16 g2 = desc->clusterMap ? desc->clusterMap[i + 2] : (UINT16)(i + 2);
                if (g0 < run->glyphCount && g1 < run->glyphCount && g2 < run->glyphCount) {
                    r->got_glyphs[0] = run->glyphIndices[g0];
                    r->got_glyphs[1] = run->glyphIndices[g1];
                    r->got_glyphs[2] = run->glyphIndices[g2];
                    if (r->digit_face) IUnknown_Release((IUnknown *)r->digit_face);
                    r->digit_face = run->fontFace;
                    IUnknown_AddRef((IUnknown *)r->digit_face);
                    r->digit_runs++;
                }
                break;
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI dcr_DrawUnderline(void *s, void *c, float x, float y, const void *u, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT WINAPI dcr_DrawStrikethrough(void *s, void *c, float x, float y, const void *st, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)st; (void)e; return S_OK; }
static HRESULT WINAPI dcr_DrawInlineObject(void *s, void *c, float x, float y, void *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }

static void *g_dcr_vtbl[10] = {
    (void *)dcr_QI, (void *)dcr_AddRef, (void *)dcr_Release,
    (void *)dcr_IsPixelSnappingDisabled, (void *)dcr_GetCurrentTransform, (void *)dcr_GetPixelsPerDip,
    (void *)dcr_DrawGlyphRun, (void *)dcr_DrawUnderline, (void *)dcr_DrawStrikethrough, (void *)dcr_DrawInlineObject
};

/* R1 review #3: custom IDWriteFontFallback calling Analysis::GetNumberSubstitution with invalid non-NULL pointers */
static const IID kIID_IDWriteTextFormat1 = {
    0x5f174b49, 0x0d8b, 0x4cfb, { 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67 }
};
typedef struct {
    void **vtbl;
    LONG refs;
    int called;
    HRESULT hr_bad_n;
    HRESULT hr_bad_s;
} BadProbeFallback;

static HRESULT WINAPI bpf_QI(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bpf_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((BadProbeFallback *)self)->refs); }
static ULONG WINAPI bpf_Release(void *self) { return (ULONG)InterlockedDecrement(&((BadProbeFallback *)self)->refs); }
static HRESULT WINAPI bpf_MapCharacters(void *self, void *src, UINT32 pos, UINT32 len, void *coll,
                                        const WCHAR *fam, int w, int st, int str,
                                        UINT32 *mapped, void **font, float *scale)
{
    BadProbeFallback *fb = (BadProbeFallback *)self;
    (void)coll; (void)fam; (void)w; (void)st; (void)str;
    if (src) {
        /* IDWriteTextAnalysisSource slot 7 = GetNumberSubstitution */
        typedef HRESULT (WINAPI *fn_gns_t)(void *, UINT32, UINT32 *, void **);
        fn_gns_t pGns = (fn_gns_t)(*(void ***)src)[7];
        UINT32 n = 0;
        void *sub = NULL;
        fb->hr_bad_n = pGns(src, pos, (UINT32 *)(uintptr_t)0x1234, &sub);
        fb->hr_bad_s = pGns(src, pos, &n, (void **)(uintptr_t)0x1234);
        fb->called++;
    }
    *mapped = len;
    *font = NULL;
    *scale = 1.0f;
    return S_OK;
}
static void *g_bpf_vtbl[4] = { (void *)bpf_QI, (void *)bpf_AddRef, (void *)bpf_Release, (void *)bpf_MapCharacters };

static void test_dwrite_number_substitution(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    typedef HRESULT (WINAPI *fn_create_t)(int, REFIID, void **);
    fn_create_t pCreate = (fn_create_t)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) { FreeLibrary(hdw); return; }

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) { FreeLibrary(hdw); return; }

    void **fv = *(void ***)fac;
    /* IDWriteFactory: slot 15 = CreateTextFormat, slot 18 = CreateTextLayout */
    typedef HRESULT (WINAPI *fn_ctf_t)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_ctl_t)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    /* IDWriteTextLayout: slot 51 = Draw (IUnknown 3 + IDWriteTextFormat 25 = 28, + 23 layout methods -> let's verify via vtable!) */
    /* Wait: IDWriteTextFormat has 25 methods (slots 3..27); IDWriteTextLayout starts at slot 28:
     * 28 SetMaxWidth, 29 SetMaxHeight, 30 SetFontCollection, 31 SetFontFamilyName, 32 SetFontWeight,
     * 33 SetFontStyle, 34 SetFontStretch, 35 SetFontSize, 36 SetUnderline, 37 SetStrikethrough,
     * 38 SetDrawingEffect, 39 SetInlineObject, 40 SetTypography, 41 SetLocaleName,
     * 42 GetMaxWidth, 43 GetMaxHeight, 44 GetFontCollection, 45 GetFontFamilyNameLength, 46 GetFontFamilyName,
     * 47 GetFontWeight, 48 GetFontStyle, 49 GetFontStretch, 50 GetFontSize, 51 GetUnderline, 52 GetStrikethrough,
     * 53 GetDrawingEffect, 54 GetInlineObject, 55 GetTypography, 56 GetLocaleNameLength, 57 GetLocaleName,
     * 58 Draw */
    typedef HRESULT (WINAPI *fn_draw_t)(void *, void *, void *, float, float);
    /* IDWriteFontFace: slot 11 = GetGlyphIndices */
    typedef HRESULT (WINAPI *fn_ggi_t)(void *, const UINT32 *, UINT32, UINT16 *);

    /* Arabic letters + space + ASCII digits "123" */
    static const WCHAR sample[] = { 0x0627, 0x0644, L' ', L'1', L'2', L'3', 0 };
    const UINT32 ascii_cps[3]  = { '1', '2', '3' };
    const UINT32 arabic_cps[3] = { 0x0661, 0x0662, 0x0663 };

    /* 1. ar-SA layout: Win11 26100 (p8s3/dw_numsubst) preserves ASCII digits in IDWriteTextLayout
     * without explicit IDWriteNumberSubstitution. */
    void *fmt_ar = NULL, *lay_ar = NULL;
    hr = ((fn_ctf_t)fv[15])(fac, L"DejaVu Sans", NULL, 400, 0, 5, 16.0f, L"ar-SA", &fmt_ar);
    CHECK(hr == S_OK && fmt_ar != NULL, "CreateTextFormat(ar-SA) hr=0x%08lx", (unsigned long)hr);
    if (fmt_ar) {
        hr = ((fn_ctl_t)fv[18])(fac, sample, 6, fmt_ar, 400.0f, 100.0f, &lay_ar);
        CHECK(hr == S_OK && lay_ar != NULL, "CreateTextLayout(ar-SA) hr=0x%08lx", (unsigned long)hr);
        if (lay_ar) {
            DigitCaptureRenderer r = { g_dcr_vtbl, 1, 0, 0, { 0, 0, 0 }, NULL };
            hr = ((fn_draw_t)(*(void ***)lay_ar)[58])(lay_ar, NULL, &r, 0.0f, 0.0f);
            CHECK(hr == S_OK && r.digit_runs >= 1 && r.digit_face != NULL,
                  "Draw(ar-SA) hr=0x%08lx runs=%d digit_runs=%d", (unsigned long)hr, r.runs, r.digit_runs);
            if (r.digit_face) {
                UINT16 g_ascii[3] = { 0 }, g_arab[3] = { 0 };
                fn_ggi_t pGgi = (fn_ggi_t)(*(void ***)r.digit_face)[11];
                CHECK(pGgi(r.digit_face, ascii_cps, 3, g_ascii) == S_OK, "GetGlyphIndices ascii");
                CHECK(pGgi(r.digit_face, arabic_cps, 3, g_arab) == S_OK, "GetGlyphIndices arabic");
                CHECK(g_arab[0] != 0 && g_arab[0] != g_ascii[0],
                      "font has distinct Arabic-Indic digits (ascii=%u arab=%u)", g_ascii[0], g_arab[0]);
                CHECK(r.got_glyphs[0] == g_ascii[0] && r.got_glyphs[1] == g_ascii[1] && r.got_glyphs[2] == g_ascii[2],
                      "ar-SA layout digits should stay ASCII on Win11 26100: got=(%u,%u,%u) expected ascii=(%u,%u,%u)",
                      r.got_glyphs[0], r.got_glyphs[1], r.got_glyphs[2],
                      g_ascii[0], g_ascii[1], g_ascii[2]);
                IUnknown_Release((IUnknown *)r.digit_face);
            }
            IUnknown_Release((IUnknown *)lay_ar);
        }
        IUnknown_Release((IUnknown *)fmt_ar);
    }

    /* 2. en-US layout on same string: digits must remain ASCII '1','2','3' */
    void *fmt_en = NULL, *lay_en = NULL;
    hr = ((fn_ctf_t)fv[15])(fac, L"DejaVu Sans", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt_en);
    CHECK(hr == S_OK && fmt_en != NULL, "CreateTextFormat(en-US) hr=0x%08lx", (unsigned long)hr);
    if (fmt_en) {
        hr = ((fn_ctl_t)fv[18])(fac, sample, 6, fmt_en, 400.0f, 100.0f, &lay_en);
        CHECK(hr == S_OK && lay_en != NULL, "CreateTextLayout(en-US) hr=0x%08lx", (unsigned long)hr);
        if (lay_en) {
            DigitCaptureRenderer r = { g_dcr_vtbl, 1, 0, 0, { 0, 0, 0 }, NULL };
            hr = ((fn_draw_t)(*(void ***)lay_en)[58])(lay_en, NULL, &r, 0.0f, 0.0f);
            CHECK(hr == S_OK && r.digit_runs >= 1 && r.digit_face != NULL,
                  "Draw(en-US) hr=0x%08lx digit_runs=%d", (unsigned long)hr, r.digit_runs);
            if (r.digit_face) {
                UINT16 g_ascii[3] = { 0 };
                fn_ggi_t pGgi = (fn_ggi_t)(*(void ***)r.digit_face)[11];
                CHECK(pGgi(r.digit_face, ascii_cps, 3, g_ascii) == S_OK, "GetGlyphIndices ascii en-US");
                CHECK(r.got_glyphs[0] == g_ascii[0] && r.got_glyphs[1] == g_ascii[1] && r.got_glyphs[2] == g_ascii[2],
                      "en-US digits should stay ASCII: got=(%u,%u,%u) expected=(%u,%u,%u)",
                      r.got_glyphs[0], r.got_glyphs[1], r.got_glyphs[2],
                      g_ascii[0], g_ascii[1], g_ascii[2]);
                IUnknown_Release((IUnknown *)r.digit_face);
            }
            IUnknown_Release((IUnknown *)lay_en);
        }
        IUnknown_Release((IUnknown *)fmt_en);
    }

    /* 3. BCP-47 tag with script subtag ("ar-Arab-SA") also preserves ASCII digits in IDWriteTextLayout */
    void *fmt_bcp = NULL, *lay_bcp = NULL;
    hr = ((fn_ctf_t)fv[15])(fac, L"DejaVu Sans", NULL, 400, 0, 5, 16.0f, L"ar-Arab-SA", &fmt_bcp);
    CHECK(hr == S_OK && fmt_bcp != NULL, "CreateTextFormat(ar-Arab-SA) hr=0x%08lx", (unsigned long)hr);
    if (fmt_bcp) {
        hr = ((fn_ctl_t)fv[18])(fac, sample, 6, fmt_bcp, 400.0f, 100.0f, &lay_bcp);
        CHECK(hr == S_OK && lay_bcp != NULL, "CreateTextLayout(ar-Arab-SA) hr=0x%08lx", (unsigned long)hr);
        if (lay_bcp) {
            DigitCaptureRenderer r = { g_dcr_vtbl, 1, 0, 0, { 0, 0, 0 }, NULL };
            hr = ((fn_draw_t)(*(void ***)lay_bcp)[58])(lay_bcp, NULL, &r, 0.0f, 0.0f);
            CHECK(hr == S_OK && r.digit_runs >= 1 && r.digit_face != NULL, "Draw(ar-Arab-SA)");
            if (r.digit_face) {
                UINT16 g_ascii[3] = { 0 };
                fn_ggi_t pGgi = (fn_ggi_t)(*(void ***)r.digit_face)[11];
                CHECK(pGgi(r.digit_face, ascii_cps, 3, g_ascii) == S_OK &&
                      r.got_glyphs[0] == g_ascii[0] && r.got_glyphs[1] == g_ascii[1] && r.got_glyphs[2] == g_ascii[2],
                      "ar-Arab-SA digits got=(%u,%u,%u) expected=(%u,%u,%u)",
                      r.got_glyphs[0], r.got_glyphs[1], r.got_glyphs[2], g_ascii[0], g_ascii[1], g_ascii[2]);
                IUnknown_Release((IUnknown *)r.digit_face);
            }
            IUnknown_Release((IUnknown *)lay_bcp);
        }
        IUnknown_Release((IUnknown *)fmt_bcp);
    }

    /* 4. R1 review #3: custom IDWriteFontFallback calling GetNumberSubstitution with bad non-NULL pointers under lock */
    void *fmt_fb = NULL, *lay_fb = NULL;
    hr = ((fn_ctf_t)fv[15])(fac, L"DejaVu Sans", NULL, 400, 0, 5, 16.0f, L"ar-SA", &fmt_fb);
    if (hr == S_OK && fmt_fb) {
        void *fmt1 = NULL;
        if (IUnknown_QueryInterface((IUnknown *)fmt_fb, &kIID_IDWriteTextFormat1, &fmt1) == S_OK && fmt1) {
            BadProbeFallback bpf = { g_bpf_vtbl, 1, 0, S_OK, S_OK };
            /* IDWriteTextFormat1: slots 28..35 -> slot 34 = SetFontFallback */
            typedef HRESULT (WINAPI *fn_sff_t)(void *, void *);
            hr = ((fn_sff_t)(*(void ***)fmt1)[34])(fmt1, &bpf);
            CHECK(hr == S_OK, "SetFontFallback hr=0x%08lx", (unsigned long)hr);
            /* Use a codepoint unlikely to exist in DejaVu Sans (U+E000 PUA) to force fallback MapCharacters */
            static const WCHAR pua_str[] = { 0xE000, L'1', 0 };
            hr = ((fn_ctl_t)fv[18])(fac, pua_str, 2, fmt_fb, 400.0f, 100.0f, &lay_fb);
            if (hr == S_OK && lay_fb) {
                DigitCaptureRenderer r = { g_dcr_vtbl, 1, 0, 0, { 0, 0, 0 }, NULL };
                hr = ((fn_draw_t)(*(void ***)lay_fb)[58])(lay_fb, NULL, &r, 0.0f, 0.0f);
                CHECK(hr == S_OK && bpf.called >= 1 && bpf.hr_bad_n == E_INVALIDARG && bpf.hr_bad_s == E_INVALIDARG,
                      "GetNumberSubstitution bad ptr probe called=%d hr_n=0x%08lx hr_s=0x%08lx",
                      bpf.called, (unsigned long)bpf.hr_bad_n, (unsigned long)bpf.hr_bad_s);
                if (r.digit_face) IUnknown_Release((IUnknown *)r.digit_face);
                IUnknown_Release((IUnknown *)lay_fb);
            }
            IUnknown_Release((IUnknown *)fmt1);
        }
        IUnknown_Release((IUnknown *)fmt_fb);
    }

    IUnknown_Release((IUnknown *)fac);
    FreeLibrary(hdw);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_msdelta_pa19();
    test_wbemdisp_invoke_dispid15();
    test_enum_system_geo_names();
    test_thread_profiling();
    test_get_window_info();
    test_propvariant_clear_illegal();
    test_nls_geo_coords_official();
    test_xps();
    test_dwrite_number_substitution();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_STUBS_P2_W2_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_STUBS_P2_W2_1440 OK\n");
    return 0;
}
