/* Focused regression tests for Sweep 123 Wave 2 (Win11 26100 parity):
 *   CMS-25 (P0): VariantChangeTypeEx VT_UI8 & VT_DECIMAL exact 64-bit precision/overflow
 *   CMS-23 (P1): SafeArrayCopyData differing POD cbElements without dst overflow
 *   CMS-18 (P1): CreateItemMoniker accepts lpszItem == NULL as empty
 *   CMS-19 (P2): PointerMoniker::IsRunning returns S_OK when obj == NULL
 *   CMS-17 (P2): IBindCtx::GetBindOptions accepts cbStruct >= sizeof(DWORD)
 *   CMS-20 (P2): GetRunningObjectTable ignores reserved (> 1 returns S_OK)
 *   CMS-43 (P2): D3DSetBlobPart unsupported part returns D3DERR_INVALIDCALL
 *   CMS-45 (P2): UnDecorateSymbolName sets ERROR_INVALID_PARAMETER on n == 2 / rlen == 0
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- CMS-25: VariantChangeTypeEx VT_UI8 & VT_DECIMAL exact 64-bit precision ---- */
static void test_cms25_vctex_ui8_decimal(void)
{
    VARIANT src, dst;

    /* VT_UI8(UINT64_MAX) -> VT_DECIMAL & VT_BSTR & VT_I8 */
    VariantInit(&src); VariantInit(&dst);
    V_VT(&src) = VT_UI8;
    V_UI8(&src) = 0xFFFFFFFFFFFFFFFFULL;
    HRESULT hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_DECIMAL);
    CHECK(hr == S_OK && V_VT(&dst) == VT_DECIMAL &&
          V_DECIMAL(&dst).Hi32 == 0 && V_DECIMAL(&dst).Lo64 == 0xFFFFFFFFFFFFFFFFULL &&
          V_DECIMAL(&dst).scale == 0 && V_DECIMAL(&dst).sign == 0,
          "UI8(MAX)->DEC hr=0x%08lx hi=%lu lo=0x%016llx sc=%u sg=%u",
          (unsigned long)hr, (unsigned long)V_DECIMAL(&dst).Hi32,
          (unsigned long long)V_DECIMAL(&dst).Lo64,
          (unsigned)V_DECIMAL(&dst).scale, (unsigned)V_DECIMAL(&dst).sign);
    VariantClear(&dst);

    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_BSTR);
    CHECK(hr == S_OK && V_VT(&dst) == VT_BSTR && V_BSTR(&dst) &&
          wcscmp(V_BSTR(&dst), L"18446744073709551615") == 0,
          "UI8(MAX)->BSTR hr=0x%08lx str='%ls'", (unsigned long)hr,
          V_BSTR(&dst) ? V_BSTR(&dst) : L"(null)");
    VariantClear(&dst);

    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_I8 && V_I8(&dst) == -1LL,
          "UI8(MAX)->I8 bit-for-bit hr=0x%08lx val=%lld", (unsigned long)hr, (long long)V_I8(&dst));
    VariantClear(&dst);

    /* Odd UI8 just above INT64_MAX (loses bits through double) */
    V_VT(&src) = VT_UI8;
    V_UI8(&src) = 0x8000000000000001ULL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_DECIMAL);
    CHECK(hr == S_OK && V_DECIMAL(&dst).Hi32 == 0 &&
          V_DECIMAL(&dst).Lo64 == 0x8000000000000001ULL && V_DECIMAL(&dst).scale == 0,
          "UI8(2^63+1)->DEC hr=0x%08lx lo=0x%016llx", (unsigned long)hr,
          (unsigned long long)V_DECIMAL(&dst).Lo64);
    VariantClear(&dst);

    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_BSTR);
    CHECK(hr == S_OK && V_BSTR(&dst) && wcscmp(V_BSTR(&dst), L"9223372036854775809") == 0,
          "UI8(2^63+1)->BSTR hr=0x%08lx str='%ls'", (unsigned long)hr,
          V_BSTR(&dst) ? V_BSTR(&dst) : L"(null)");
    VariantClear(&dst);

    /* UI8 -> smaller int & CY overflow boundaries */
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI4);
    CHECK(hr == DISP_E_OVERFLOW, "UI8(2^63+1)->UI4 hr=0x%08lx", (unsigned long)hr);
    V_UI8(&src) = 922337203685477ULL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_CY);
    CHECK(hr == S_OK && V_CY(&dst).int64 == 9223372036854770000LL,
          "UI8(CY max)->CY hr=0x%08lx", (unsigned long)hr);
    VariantClear(&dst);
    V_UI8(&src) = 922337203685478ULL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_CY);
    CHECK(hr == DISP_E_OVERFLOW, "UI8(CY max+1)->CY hr=0x%08lx", (unsigned long)hr);

    /* VT_DECIMAL(UINT64_MAX) -> VT_UI8 (S_OK) and -> VT_I8 (DISP_E_OVERFLOW) */
    VariantInit(&src);
    V_VT(&src) = VT_DECIMAL;
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).Lo64 = 0xFFFFFFFFFFFFFFFFULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_UI8 && V_UI8(&dst) == 0xFFFFFFFFFFFFFFFFULL,
          "DEC(UINT64_MAX)->UI8 hr=0x%08lx val=0x%016llx",
          (unsigned long)hr, (unsigned long long)V_UI8(&dst));
    VariantClear(&dst);

    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(UINT64_MAX)->I8 hr=0x%08lx", (unsigned long)hr);

    /* VT_DECIMAL(INT64_MAX) -> VT_I8 (S_OK, exact 0x7FFFFFFFFFFFFFFF) */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).Lo64 = 0x7FFFFFFFFFFFFFFFULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == S_OK && V_VT(&dst) == VT_I8 && V_I8(&dst) == 0x7FFFFFFFFFFFFFFFLL,
          "DEC(INT64_MAX)->I8 hr=0x%08lx val=0x%016llx",
          (unsigned long)hr, (unsigned long long)V_I8(&dst));
    VariantClear(&dst);

    /* VT_DECIMAL(INT64_MAX + 1) -> VT_I8 (DISP_E_OVERFLOW) */
    V_DECIMAL(&src).Lo64 = 0x8000000000000000ULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(2^63)->I8 hr=0x%08lx", (unsigned long)hr);

    /* VT_DECIMAL(INT64_MIN) -> VT_I8 (S_OK) and -> VT_UI8 (DISP_E_OVERFLOW) */
    V_DECIMAL(&src).sign = DECIMAL_NEG;
    V_DECIMAL(&src).Lo64 = 0x8000000000000000ULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == S_OK && V_I8(&dst) == INT64_MIN,
          "DEC(INT64_MIN)->I8 hr=0x%08lx val=0x%016llx",
          (unsigned long)hr, (unsigned long long)V_I8(&dst));
    VariantClear(&dst);
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(INT64_MIN)->UI8 hr=0x%08lx", (unsigned long)hr);

    /* VT_DECIMAL(INT64_MIN - 1) -> VT_I8 (DISP_E_OVERFLOW) */
    V_DECIMAL(&src).Lo64 = 0x8000000000000001ULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(INT64_MIN-1)->I8 hr=0x%08lx", (unsigned long)hr);

    /* VT_DECIMAL(2^64) -> VT_UI8 (DISP_E_OVERFLOW) */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).Hi32 = 1;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(2^64)->UI8 hr=0x%08lx", (unsigned long)hr);

    /* Banker's rounding on 96-bit DECIMAL -> VT_UI8 / VT_I8 / VT_I4 */
    /* 18446744073709551615.4 -> UINT64_MAX (184467440737095516154 * 10^-1 = Hi32=9, Lo64=0xFFFFFFFFFFFFFFFA) */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 1;
    V_DECIMAL(&src).Hi32 = 9;
    V_DECIMAL(&src).Lo64 = 0xFFFFFFFFFFFFFFFAULL; /* 10 * UINT64_MAX + 4 = 9*2^64 + (2^64 - 6) */
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == S_OK && V_UI8(&dst) == 0xFFFFFFFFFFFFFFFFULL,
          "DEC(UINT64_MAX.4)->UI8 hr=0x%08lx val=0x%016llx",
          (unsigned long)hr, (unsigned long long)V_UI8(&dst));
    VariantClear(&dst);

    /* 18446744073709551615.5 -> rounds up to 2^64 (odd) -> DISP_E_OVERFLOW */
    V_DECIMAL(&src).Lo64 = 0xFFFFFFFFFFFFFFFBULL;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(UINT64_MAX.5)->UI8 hr=0x%08lx", (unsigned long)hr);

    /* -9223372036854775808.5 -> ties-to-even -> INT64_MIN (S_OK) */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 1;
    V_DECIMAL(&src).sign = DECIMAL_NEG;
    V_DECIMAL(&src).Hi32 = 5;
    V_DECIMAL(&src).Lo64 = 5; /* 10 * 2^63 + 5 = 5 * 2^64 + 5 */
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == S_OK && V_I8(&dst) == INT64_MIN,
          "DEC(-2^63.5)->I8 hr=0x%08lx val=0x%016llx",
          (unsigned long)hr, (unsigned long long)V_I8(&dst));
    VariantClear(&dst);

    /* -0.4 -> VT_UI8 (rounds to 0 -> S_OK) vs -0.6 -> DISP_E_OVERFLOW */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 1;
    V_DECIMAL(&src).sign = DECIMAL_NEG;
    V_DECIMAL(&src).Lo64 = 4;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == S_OK && V_UI8(&dst) == 0, "DEC(-0.4)->UI8 hr=0x%08lx val=%llu",
          (unsigned long)hr, (unsigned long long)V_UI8(&dst));
    VariantClear(&dst);

    V_DECIMAL(&src).Lo64 = 6;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_UI8);
    CHECK(hr == DISP_E_OVERFLOW, "DEC(-0.6)->UI8 hr=0x%08lx", (unsigned long)hr);

    /* 2.5 -> 2, 3.5 -> 4, 2.51 -> 3 */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 1; V_DECIMAL(&src).Lo64 = 25; V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I4);
    CHECK(hr == S_OK && V_I4(&dst) == 2, "DEC(2.5)->I4 got %ld", (long)V_I4(&dst));
    V_DECIMAL(&src).Lo64 = 35; V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I4);
    CHECK(hr == S_OK && V_I4(&dst) == 4, "DEC(3.5)->I4 got %ld", (long)V_I4(&dst));
    V_DECIMAL(&src).scale = 2; V_DECIMAL(&src).Lo64 = 251; V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I4);
    CHECK(hr == S_OK && V_I4(&dst) == 3, "DEC(2.51)->I4 got %ld", (long)V_I4(&dst));

    /* VT_R8(2^63) -> VT_I8 must overflow (not wrap to INT64_MIN) */
    VariantInit(&src);
    V_VT(&src) = VT_R8;
    V_R8(&src) = 9223372036854775808.0;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == DISP_E_OVERFLOW, "R8(2^63)->I8 hr=0x%08lx", (unsigned long)hr);

    /* Invalid DECIMAL scale/sign rejected */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 29;
    V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_I8);
    CHECK(hr == E_INVALIDARG, "DEC(scale=29)->I8 hr=0x%08lx", (unsigned long)hr);

    /* Tiny DECIMAL -> VT_BOOL */
    memset(&V_DECIMAL(&src), 0, sizeof(DECIMAL));
    V_DECIMAL(&src).scale = 28; V_DECIMAL(&src).Lo64 = 1; V_VT(&src) = VT_DECIMAL;
    hr = VariantChangeTypeEx(&dst, &src, 0x409, 0, VT_BOOL);
    CHECK(hr == S_OK && V_BOOL(&dst) == VARIANT_TRUE, "DEC(1e-28)->BOOL hr=0x%08lx v=%d",
          (unsigned long)hr, (int)V_BOOL(&dst));
}

/* ---- CMS-23: SafeArrayCopyData differing POD cbElements ---- */
static void test_cms23_safearray_copydata_pod(void)
{
    SAFEARRAY *sa4 = SafeArrayCreateVector(VT_I4, 0, 3);
    SAFEARRAY *sa2 = SafeArrayCreateVector(VT_I2, 0, 3);
    SAFEARRAY *sa4_4 = SafeArrayCreateVector(VT_I4, 0, 4);
    SAFEARRAY *sb = SafeArrayCreateVector(VT_BSTR, 0, 3);
    CHECK(sa4 && sa2 && sa4_4 && sb, "SafeArrayCreateVector");
    if (!sa4 || !sa2 || !sa4_4 || !sb) return;

    int32_t *p4 = NULL; int16_t *p2 = NULL;
    SafeArrayAccessData(sa4, (void **)&p4);
    p4[0] = 0x00020001; p4[1] = 0x00040003; p4[2] = 0x00060005;
    SafeArrayUnaccessData(sa4);

    /* VT_I4[3] -> VT_I2[3]: Win11 returns S_OK; must NOT overflow 6-byte dst */
    HRESULT hr = SafeArrayCopyData(sa4, sa2);
    CHECK(hr == S_OK, "SafeArrayCopyData(I4[3]->I2[3]) hr=0x%08lx", (unsigned long)hr);
    SafeArrayAccessData(sa2, (void **)&p2);
    CHECK(p2[0] == 1 && p2[1] == 2 && p2[2] == 3, "dst I2[3]=%d,%d,%d", p2[0], p2[1], p2[2]);
    SafeArrayUnaccessData(sa2);

    /* Guard-page check: dst pvData at end of page (6 bytes before NOACCESS page) must not fault */
    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD pgsz = si.dwPageSize;
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, pgsz * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + pgsz, pgsz, PAGE_NOACCESS, &oldp);
        SAFEARRAY sa_guard = { 0 };
        sa_guard.cDims = 1;
        sa_guard.cbElements = 2;
        sa_guard.pvData = pages + pgsz - 6;
        sa_guard.rgsabound[0].cElements = 3;
        hr = SafeArrayCopyData(sa4, &sa_guard);
        CHECK(hr == S_OK, "SafeArrayCopyData(I4[3]->guard I2[3]) hr=0x%08lx", (unsigned long)hr);
        const int16_t *gp = (const int16_t *)sa_guard.pvData;
        CHECK(gp[0] == 1 && gp[1] == 2 && gp[2] == 3, "guard dst=%d,%d,%d", gp[0], gp[1], gp[2]);

        /* Reverse direction: guard-page src (6 bytes) -> I4[3] (12 bytes) must not OOB-read src */
        hr = SafeArrayCopyData(&sa_guard, sa4);
        CHECK(hr == S_OK, "SafeArrayCopyData(guard I2[3]->I4[3]) hr=0x%08lx", (unsigned long)hr);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Mismatched cElements still E_INVALIDARG */
    hr = SafeArrayCopyData(sa4, sa4_4);
    CHECK(hr == E_INVALIDARG, "SafeArrayCopyData(I4[3]->I4[4]) hr=0x%08lx", (unsigned long)hr);

    /* Non-POD with mismatched cbElements still E_INVALIDARG */
    hr = SafeArrayCopyData(sb, sa2);
    CHECK(hr == E_INVALIDARG, "SafeArrayCopyData(BSTR[3]->I2[3]) hr=0x%08lx", (unsigned long)hr);
    hr = SafeArrayCopyData(sa2, sb);
    CHECK(hr == E_INVALIDARG, "SafeArrayCopyData(I2[3]->BSTR[3]) hr=0x%08lx", (unsigned long)hr);

    /* Zero-element POD mismatch */
    SAFEARRAY *z4 = SafeArrayCreateVector(VT_I4, 0, 0);
    SAFEARRAY *z2 = SafeArrayCreateVector(VT_I2, 0, 0);
    CHECK(SafeArrayCopyData(z4, z2) == S_OK, "SafeArrayCopyData(I4[0]->I2[0])");
    SafeArrayDestroy(z4); SafeArrayDestroy(z2);
    SafeArrayDestroy(sa4); SafeArrayDestroy(sa2); SafeArrayDestroy(sa4_4); SafeArrayDestroy(sb);
}

/* ---- CMS-17, CMS-18, CMS-19, CMS-20: BindCtx, ItemMoniker, PointerMoniker, ROT ---- */
static void test_cms17_18_19_20_com_monikers(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* CMS-17: IBindCtx::GetBindOptions cbStruct >= 4 */
    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        struct { DWORD cb; DWORD flags; DWORD mode; DWORD deadline; DWORD canary; } buf;
        memset(&buf, 0xCC, sizeof(buf));
        buf.cb = 4;
        hr = IBindCtx_GetBindOptions(bc, (BIND_OPTS *)&buf);
        CHECK(hr == S_OK && buf.cb == 4 && buf.flags == 0xCCCCCCCCu,
              "GetBindOptions(cb=4) hr=0x%08lx cb=%lu flags=0x%08lx",
              (unsigned long)hr, (unsigned long)buf.cb, (unsigned long)buf.flags);

        memset(&buf, 0xCC, sizeof(buf));
        buf.cb = 12;
        hr = IBindCtx_GetBindOptions(bc, (BIND_OPTS *)&buf);
        CHECK(hr == S_OK && buf.cb == 12 && buf.mode == STGM_READWRITE && buf.deadline == 0xCCCCCCCCu,
              "GetBindOptions(cb=12) hr=0x%08lx cb=%lu mode=%lu dl=0x%08lx",
              (unsigned long)hr, (unsigned long)buf.cb, (unsigned long)buf.mode, (unsigned long)buf.deadline);

        buf.cb = 3;
        hr = IBindCtx_GetBindOptions(bc, (BIND_OPTS *)&buf);
        CHECK(hr == E_INVALIDARG, "GetBindOptions(cb=3) hr=0x%08lx", (unsigned long)hr);
        buf.cb = 0;
        hr = IBindCtx_GetBindOptions(bc, (BIND_OPTS *)&buf);
        CHECK(hr == E_INVALIDARG, "GetBindOptions(cb=0) hr=0x%08lx", (unsigned long)hr);

        /* CMS-18: CreateItemMoniker(L"!", NULL, &mk) & (NULL, NULL, &mk) */
        IMoniker *mi = NULL;
        hr = CreateItemMoniker(L"!", NULL, &mi);
        CHECK(hr == S_OK && mi != NULL, "CreateItemMoniker(L\"!\", NULL) hr=0x%08lx", (unsigned long)hr);
        if (mi) {
            DWORD sys = 0;
            LPOLESTR dn = NULL;
            CHECK(IMoniker_IsSystemMoniker(mi, &sys) == S_OK && sys == MKSYS_ITEMMONIKER,
                  "ItemMoniker sys=%lu", (unsigned long)sys);
            hr = IMoniker_GetDisplayName(mi, bc, NULL, &dn);
            CHECK(hr == S_OK && dn && wcscmp(dn, L"!") == 0,
                  "ItemMoniker(NULL item) dn='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK) {
                CHECK(IMoniker_Save(mi, stm, TRUE) == S_OK, "ItemMoniker(NULL item) Save");
                IStream_Release(stm);
            }
            IMoniker_Release(mi);
        }
        mi = NULL;
        hr = CreateItemMoniker(NULL, NULL, &mi);
        CHECK(hr == S_OK && mi != NULL, "CreateItemMoniker(NULL, NULL) hr=0x%08lx", (unsigned long)hr);
        if (mi) {
            LPOLESTR dn = NULL;
            hr = IMoniker_GetDisplayName(mi, bc, NULL, &dn);
            CHECK(hr == S_OK && dn && dn[0] == 0, "ItemMoniker(NULL,NULL) dn='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IMoniker_Release(mi);
        }
        CHECK(CreateItemMoniker(L"!", NULL, NULL) == E_INVALIDARG, "CreateItemMoniker out==NULL");

        /* CMS-19: PointerMoniker(NULL)->IsRunning returns S_OK; ROT::Register still rejects NULL ptr moniker with E_INVALIDARG */
        IMoniker *pm = NULL;
        hr = CreatePointerMoniker(NULL, &pm);
        CHECK(hr == S_OK && pm != NULL, "CreatePointerMoniker(NULL) hr=0x%08lx", (unsigned long)hr);
        if (pm) {
            hr = IMoniker_IsRunning(pm, bc, NULL, NULL);
            CHECK(hr == S_OK, "PointerMoniker(NULL)->IsRunning hr=0x%08lx", (unsigned long)hr);
            IUnknown *u = (IUnknown *)(uintptr_t)1;
            hr = IMoniker_BindToObject(pm, bc, NULL, &IID_IUnknown, (void **)&u);
            CHECK(hr == E_UNEXPECTED && u == NULL, "PointerMoniker(NULL)->BindToObject hr=0x%08lx", (unsigned long)hr);
            IRunningObjectTable *rot_pm = NULL;
            if (GetRunningObjectTable(0, &rot_pm) == S_OK && rot_pm) {
                DWORD ck = 0;
                hr = IRunningObjectTable_Register(rot_pm, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)pm, pm, &ck);
                CHECK(hr == E_INVALIDARG, "ROT::Register(PointerMoniker(NULL)) hr=0x%08lx", (unsigned long)hr);
                IRunningObjectTable_Release(rot_pm);
            }
            IMoniker_Release(pm);
        }
        IBindCtx_Release(bc);
    }

    /* CMS-20: GetRunningObjectTable ignores reserved > 1 */
    DWORD vals[4] = { 0, 1, 2, 0xDEADu };
    for (int k = 0; k < 4; k++) {
        IRunningObjectTable *rot = NULL;
        hr = GetRunningObjectTable(vals[k], &rot);
        CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable(0x%lx) hr=0x%08lx",
              (unsigned long)vals[k], (unsigned long)hr);
        if (rot) IRunningObjectTable_Release(rot);
    }

    CoUninitialize();
}

/* ---- CMS-43: D3DSetBlobPart unsupported part -> D3DERR_INVALIDCALL ---- */
typedef struct TestBlob TestBlob;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestBlob *, REFIID, void **);
    ULONG (WINAPI *AddRef)(TestBlob *);
    ULONG (WINAPI *Release)(TestBlob *);
    void *(WINAPI *GetBufferPointer)(TestBlob *);
    SIZE_T (WINAPI *GetBufferSize)(TestBlob *);
} TestBlobVtbl;
struct TestBlob { const TestBlobVtbl *lpVtbl; };

typedef HRESULT (WINAPI *pD3DSetBlobPart_t)(LPCVOID, SIZE_T, int, UINT, LPCVOID, SIZE_T, TestBlob **);
typedef HRESULT (WINAPI *pD3DGetBlobPart_t)(LPCVOID, SIZE_T, int, UINT, TestBlob **);

static const unsigned char k_ps_dxbc[] = {
    0x44, 0x58, 0x42, 0x43, 0x4b, 0xd0, 0xdb, 0x3a, 0xd1, 0x43, 0x89, 0xa3, 0x82, 0xe0, 0x06, 0x97,
    0xb8, 0xbb, 0xd8, 0x2b, 0x01, 0x00, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x2c, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x49, 0x53, 0x47, 0x4e,
    0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0f, 0x0f, 0x00, 0x00, 0x43, 0x4f, 0x4c, 0x4f, 0x52, 0x00, 0xab, 0xab, 0x4f, 0x53, 0x47, 0x4e,
    0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0f, 0x00, 0x00, 0x00, 0x53, 0x56, 0x5f, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0xab, 0xab,
    0x53, 0x48, 0x44, 0x52, 0x4c, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
    0x65, 0x00, 0x00, 0x03, 0xf2, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x10, 0x00, 0x03,
    0xf2, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x0a, 0xf2, 0x20, 0x10, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x46, 0x1e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x40, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
    0x3e, 0x00, 0x00, 0x01
};

static void test_cms43_d3dsetblobpart(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(m != NULL, "LoadLibrary d3dcompiler_47");
    if (!m) return;
    pD3DSetBlobPart_t pSet = (pD3DSetBlobPart_t)(void *)GetProcAddress(m, "D3DSetBlobPart");
    pD3DGetBlobPart_t pGet = (pD3DGetBlobPart_t)(void *)GetProcAddress(m, "D3DGetBlobPart");
    CHECK(pSet && pGet, "D3DSetBlobPart/D3DGetBlobPart found");
    if (!pSet || !pGet) return;

    TestBlob *b = (TestBlob *)(uintptr_t)1;
    HRESULT hr = pSet(k_ps_dxbc, sizeof(k_ps_dxbc), 0 /* INPUT_SIGNATURE */, 0, "abc", 3, &b);
    CHECK(hr == (HRESULT)0x8876086C && b == NULL,
          "D3DSetBlobPart(part=0) hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);

    b = (TestBlob *)(uintptr_t)1;
    hr = pSet(k_ps_dxbc, sizeof(k_ps_dxbc), 9 /* DEBUG_NAME */, 0, "abc", 3, &b);
    CHECK(hr == (HRESULT)0x8876086C && b == NULL,
          "D3DSetBlobPart(part=9) hr=0x%08lx b=%p", (unsigned long)hr, (void *)b);

    b = NULL;
    hr = pSet(k_ps_dxbc, sizeof(k_ps_dxbc), 10 /* PRIVATE_DATA */, 0, "S123PRIV", 8, &b);
    CHECK(hr == S_OK && b != NULL, "D3DSetBlobPart(PRIVATE_DATA) hr=0x%08lx", (unsigned long)hr);
    if (b) {
        TestBlob *g = NULL;
        hr = pGet(b->lpVtbl->GetBufferPointer(b), b->lpVtbl->GetBufferSize(b), 10, 0, &g);
        CHECK(hr == S_OK && g && g->lpVtbl->GetBufferSize(g) == 8 &&
              memcmp(g->lpVtbl->GetBufferPointer(g), "S123PRIV", 8) == 0,
              "D3DGetBlobPart(PRIVATE_DATA) roundtrip");
        if (g) g->lpVtbl->Release(g);
        b->lpVtbl->Release(b);
    }
}

/* ---- CMS-45: UnDecorateSymbolName(W) tiny buffer sets ERROR_INVALID_PARAMETER ---- */
typedef DWORD (WINAPI *pUnDecA_t)(const char *, char *, DWORD, DWORD);
typedef DWORD (WINAPI *pUnDecW_t)(const WCHAR *, WCHAR *, DWORD, DWORD);

static void test_cms45_undecorate(void)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    CHECK(m != NULL, "LoadLibrary dbghelp");
    if (!m) return;
    pUnDecA_t pA = (pUnDecA_t)(void *)GetProcAddress(m, "UnDecorateSymbolName");
    pUnDecW_t pW = (pUnDecW_t)(void *)GetProcAddress(m, "UnDecorateSymbolNameW");
    CHECK(pA && pW, "UnDecorateSymbolName(W) found");
    if (!pA || !pW) return;

    char buf[64];
    WCHAR wbuf[64];

    /* n == 2: returns 0 AND sets ERROR_INVALID_PARAMETER (87) */
    strcpy(buf, "ZZZZ");
    SetLastError(0x1234);
    DWORD r = pA("?foo@@YAHH@Z", buf, 2, 0);
    DWORD le = GetLastError();
    CHECK(r == 0 && le == ERROR_INVALID_PARAMETER && buf[0] == '\0',
          "UnDecA(n=2) r=%lu le=%lu b0=0x%02x", (unsigned long)r, (unsigned long)le, (unsigned char)buf[0]);

    /* Plain & empty inputs with n == 2 also return 0 + 87 */
    strcpy(buf, "ZZZZ");
    SetLastError(0x1234);
    r = pA("plain", buf, 2, 0);
    le = GetLastError();
    CHECK(r == 0 && le == ERROR_INVALID_PARAMETER && buf[0] == '\0',
          "UnDecA(plain,n=2) r=%lu le=%lu", (unsigned long)r, (unsigned long)le);

    strcpy(buf, "ZZZZ");
    SetLastError(0x1234);
    r = pA("", buf, 2, 0);
    le = GetLastError();
    CHECK(r == 0 && le == ERROR_INVALID_PARAMETER && buf[0] == '\0',
          "UnDecA(empty,n=2) r=%lu le=%lu", (unsigned long)r, (unsigned long)le);

    /* n == 6: succeeds with 4 chars and preserves LastError */
    SetLastError(0x1234);
    r = pA("?foo@@YAHH@Z", buf, 6, 0);
    le = GetLastError();
    CHECK(r == 4 && le == 0x1234 && strcmp(buf, "int ") == 0,
          "UnDecA(n=6) r=%lu le=0x%lx buf='%s'", (unsigned long)r, (unsigned long)le, buf);

    /* UnDecorateSymbolNameW n == 2 also sets 87; NULL out returns 20 + 87; NULL name returns 0 + 8 */
    wbuf[0] = L'Z'; wbuf[1] = 0;
    SetLastError(0x1234);
    r = pW(L"?foo@@YAHH@Z", wbuf, 2, 0);
    le = GetLastError();
    CHECK(r == 0 && le == ERROR_INVALID_PARAMETER,
          "UnDecW(n=2) r=%lu le=%lu", (unsigned long)r, (unsigned long)le);

    SetLastError(0x1234);
    r = pW(L"?foo@@YAHH@Z", NULL, 64, 0);
    le = GetLastError();
    CHECK(r == 20 && le == ERROR_INVALID_PARAMETER,
          "UnDecW(NULL out) r=%lu le=%lu", (unsigned long)r, (unsigned long)le);

    SetLastError(0x1234);
    r = pW(NULL, wbuf, 64, 0);
    le = GetLastError();
    CHECK(r == 0 && le == ERROR_NOT_ENOUGH_MEMORY,
          "UnDecW(NULL name) r=%lu le=%lu", (unsigned long)r, (unsigned long)le);
}

int main(void)
{
    test_cms25_vctex_ui8_decimal();
    test_cms23_safearray_copydata_pod();
    test_cms17_18_19_20_com_monikers();
    test_cms43_d3dsetblobpart();
    test_cms45_undecorate();
    if (g_fail) {
        printf("TEST_S123_W2_COM_OLE_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_S123_W2_COM_OLE_1440 OK (%d passed)\n", g_pass);
    return 0;
}
