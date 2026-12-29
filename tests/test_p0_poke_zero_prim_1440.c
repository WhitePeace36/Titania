/*
 * Regression test for systemic tt_poke_zero / tt_poke_copy partial-write stack/heap smash fix:
 *   1. tt_poke_zero(!done) pre-checks tt_mem_writable(dst, n) (including wraparound):
 *      - RtlGetSystemBootStatusEx, RtlQueryImageMitigationPolicy, RtlQueryResourcePolicy
 *      - Writable page + PAGE_NOACCESS / PAGE_GUARD boundary: canary bytes stay 100% unmodified
 *      - Stack canary + huge/wrapping lengths (0x40000001, 0xFFFFFFFF): 0 stack corruption
 *   2. IEnumVARIANT::Next (wbemdisp VariantEnum pattern):
 *      - Writable page + PAGE_NOACCESS boundary & huge celt (0x40000001, 0xFFFFFFFF): E_POINTER, 0 corruption
 *   3. tt_poke_copy(!done) pre-checks multi-page & address-wrapping destinations:
 *      - PropVariantToBuffer (VT_BLOB & VT_VECTOR|VT_UI1) & PropVariantToUInt32Vector (VT_VECTOR|VT_UI4)
 *      - Writable page + PAGE_NOACCESS / PAGE_GUARD boundary: E_POINTER, canary bytes 100% unmodified
 *      - Valid multi-page copy still succeeds cleanly; PAGE_GUARD consumed on first fault, succeeds on retry
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propvarutil.h>
#include <wbemcli.h>
#include <wbemdisp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005u)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001u)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034u)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND ((NTSTATUS)0xC0000225u)
#endif

static const GUID CLSID_SWbemLocator_t = {
    0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 }
};

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pfn_RtlGetSystemBootStatusEx)(ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlQueryImageMitigationPolicy)(const void *, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlQueryResourcePolicy)(ULONG, const void *, void *, ULONG);

static int all_bytes_eq(const uint8_t *p, size_t n, uint8_t v)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != v) return 0;
    }
    return 1;
}

static uint8_t *alloc_guarded_pair(DWORD page1_prot)
{
    uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0xA5, 8192);
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, page1_prot, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void test_rtl_poke_zero(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    pfn_RtlGetSystemBootStatusEx pBootEx =
        (pfn_RtlGetSystemBootStatusEx)GetProcAddress(nt, "RtlGetSystemBootStatusEx");
    pfn_RtlQueryImageMitigationPolicy pMit =
        (pfn_RtlQueryImageMitigationPolicy)GetProcAddress(nt, "RtlQueryImageMitigationPolicy");
    pfn_RtlQueryResourcePolicy pRes =
        (pfn_RtlQueryResourcePolicy)GetProcAddress(nt, "RtlQueryResourcePolicy");

    CHECK(pBootEx != NULL, "RtlGetSystemBootStatusEx export");
    CHECK(pMit != NULL, "RtlQueryImageMitigationPolicy export");
    CHECK(pRes != NULL, "RtlQueryResourcePolicy export");
    if (!pBootEx || !pMit || !pRes) return;

    /* 1. Writable page followed by PAGE_NOACCESS: canary must stay 100% unmodified */
    uint8_t *pair = alloc_guarded_pair(PAGE_NOACCESS);
    CHECK(pair != NULL, "alloc_guarded_pair(PAGE_NOACCESS)");
    if (pair) {
        NTSTATUS st;

        st = pBootEx(0, pair + 4096 - 64, 128);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlGetSystemBootStatusEx straddle st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "RtlGetSystemBootStatusEx straddle left canary intact");

        st = pBootEx(0, pair, 4097);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlGetSystemBootStatusEx 4097 st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "RtlGetSystemBootStatusEx 4097 left canary intact");

        st = pMit(NULL, 0, 0, pair + 4096 - 64, 128);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlQueryImageMitigationPolicy straddle st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "RtlQueryImageMitigationPolicy straddle left canary intact");

        st = pRes(0, NULL, pair + 4096 - 64, 128);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlQueryResourcePolicy straddle st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "RtlQueryResourcePolicy straddle left canary intact");

        /* Address wraparound (top of address space & UINT32_MAX from valid page) */
        st = pBootEx(0, (void *)(uintptr_t)(-(intptr_t)32), 64);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlGetSystemBootStatusEx top-wrap st=%#lx", (unsigned long)st);

        st = pBootEx(0, pair + 4096 - 4, 0xFFFFFFFFu);
        CHECK(st == STATUS_ACCESS_VIOLATION, "RtlGetSystemBootStatusEx UINT32_MAX st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "RtlGetSystemBootStatusEx UINT32_MAX left canary intact");

        /* Valid writable range still zeros normally */
        st = pBootEx(0, pair + 16, 64);
        CHECK(st == 0, "RtlGetSystemBootStatusEx valid st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(pair, 16, 0xA5) && all_bytes_eq(pair + 16, 64, 0x00) && all_bytes_eq(pair + 80, 4016, 0xA5),
              "RtlGetSystemBootStatusEx valid zeroed exact slice");

        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 2. Writable page followed by PAGE_GUARD: first call fails with 0 canary corruption & consumes guard; retry succeeds */
    uint8_t *gpair = alloc_guarded_pair(PAGE_READWRITE | PAGE_GUARD);
    CHECK(gpair != NULL, "alloc_guarded_pair(PAGE_GUARD)");
    if (gpair) {
        NTSTATUS st = pBootEx(0, gpair + 4096 - 32, 64);
        CHECK(st == STATUS_ACCESS_VIOLATION || st == STATUS_GUARD_PAGE_VIOLATION,
              "RtlGetSystemBootStatusEx guard st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(gpair, 4096, 0xA5), "RtlGetSystemBootStatusEx guard left canary intact");

        st = pBootEx(0, gpair + 4096 - 32, 64);
        CHECK(st == 0, "RtlGetSystemBootStatusEx post-guard retry st=%#lx", (unsigned long)st);
        CHECK(all_bytes_eq(gpair + 4096 - 32, 64, 0x00), "RtlGetSystemBootStatusEx post-guard retry zeroed");
        VirtualFree(gpair, 0, MEM_RELEASE);
    }

    /* 3. Stack canary with huge lengths (0x40000001 and 0xFFFFFFFF): 0 stack corruption */
    volatile uint8_t stack_buf[64];
    memset((void *)stack_buf, 0x5A, sizeof stack_buf);

    CHECK(pBootEx(0, (void *)stack_buf, 0x40000001u) == STATUS_ACCESS_VIOLATION, "BootEx stack 0x40000001");
    CHECK(all_bytes_eq((const uint8_t *)stack_buf, sizeof stack_buf, 0x5A), "BootEx stack 0x40000001 intact");

    CHECK(pBootEx(0, (void *)stack_buf, 0xFFFFFFFFu) == STATUS_ACCESS_VIOLATION, "BootEx stack 0xFFFFFFFF");
    CHECK(all_bytes_eq((const uint8_t *)stack_buf, sizeof stack_buf, 0x5A), "BootEx stack 0xFFFFFFFF intact");

    CHECK(pMit(NULL, 0, 0, (void *)stack_buf, 0x40000001u) == STATUS_ACCESS_VIOLATION, "Mit stack 0x40000001");
    CHECK(all_bytes_eq((const uint8_t *)stack_buf, sizeof stack_buf, 0x5A), "Mit stack 0x40000001 intact");

    CHECK(pRes(0, NULL, (void *)stack_buf, 0x40000001u) == STATUS_ACCESS_VIOLATION, "Res stack 0x40000001");
    CHECK(all_bytes_eq((const uint8_t *)stack_buf, sizeof stack_buf, 0x5A), "Res stack 0x40000001 intact");
}

static void test_ienumvariant_next(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    ISWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance SWbemLocator hr=%#lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"root\\CIMV2");
        ISWbemServices *svc = NULL;
        hr = ISWbemLocator_ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=%#lx", (unsigned long)hr);
        if (svc) {
            BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
            BSTR lang = SysAllocString(L"WQL");
            ISWbemObjectSet *oset = NULL;
            hr = ISWbemServices_ExecQuery(svc, q, lang, 0, NULL, &oset);
            SysFreeString(q);
            SysFreeString(lang);
            CHECK(hr == S_OK && oset != NULL, "ExecQuery hr=%#lx", (unsigned long)hr);
            if (oset) {
                IUnknown *eu = NULL;
                IEnumVARIANT *ev = NULL;
                hr = ISWbemObjectSet_get__NewEnum(oset, &eu);
                CHECK(hr == S_OK && eu != NULL, "get__NewEnum hr=%#lx", (unsigned long)hr);
                if (eu) {
                    hr = IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev);
                    IUnknown_Release(eu);
                    CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=%#lx", (unsigned long)hr);
                }
                if (ev) {
                    /* Boundary straddle into PAGE_NOACCESS */
                    uint8_t *pair = alloc_guarded_pair(PAGE_NOACCESS);
                    CHECK(pair != NULL, "alloc_guarded_pair for IEnumVARIANT");
                    if (pair) {
                        VARIANT *edge = (VARIANT *)(pair + 4096 - sizeof(VARIANT));
                        ULONG got = 0xDEADBEEFu;
                        hr = IEnumVARIANT_Next(ev, 2, edge, &got);
                        CHECK(hr == E_POINTER, "IEnumVARIANT::Next straddle hr=%#lx", (unsigned long)hr);
                        CHECK(all_bytes_eq(pair, 4096, 0xA5), "IEnumVARIANT::Next straddle left canary intact");
                        VirtualFree(pair, 0, MEM_RELEASE);
                    }

                    /* Huge counts on stack buffer */
                    VARIANT stack_vars[2];
                    memset(stack_vars, 0x5A, sizeof stack_vars);
                    ULONG got = 0;
                    hr = IEnumVARIANT_Next(ev, 0x40000001u, stack_vars, &got);
                    CHECK(hr == E_POINTER, "IEnumVARIANT::Next 0x40000001 hr=%#lx", (unsigned long)hr);
                    CHECK(all_bytes_eq((const uint8_t *)stack_vars, sizeof stack_vars, 0x5A),
                          "IEnumVARIANT::Next 0x40000001 left stack canary intact");

                    hr = IEnumVARIANT_Next(ev, 0xFFFFFFFFu, stack_vars, &got);
                    CHECK(hr == E_POINTER, "IEnumVARIANT::Next 0xFFFFFFFF hr=%#lx", (unsigned long)hr);
                    CHECK(all_bytes_eq((const uint8_t *)stack_vars, sizeof stack_vars, 0x5A),
                          "IEnumVARIANT::Next 0xFFFFFFFF left stack canary intact");

                    IEnumVARIANT_Release(ev);
                }
                ISWbemObjectSet_Release(oset);
            }
            ISWbemServices_Release(svc);
        }
        ISWbemLocator_Release(loc);
    }
    CoUninitialize();
}

static void test_propsys_poke_copy(void)
{
    static uint8_t src_blob[8192];
    memset(src_blob, 0x33, sizeof src_blob);

    PROPVARIANT pv_blob;
    memset(&pv_blob, 0, sizeof pv_blob);
    pv_blob.vt = VT_BLOB;
    pv_blob.blob.cbSize = sizeof src_blob;
    pv_blob.blob.pBlobData = src_blob;

    PROPVARIANT pv_vec1;
    memset(&pv_vec1, 0, sizeof pv_vec1);
    pv_vec1.vt = VT_VECTOR | VT_UI1;
    pv_vec1.caub.cElems = sizeof src_blob;
    pv_vec1.caub.pElems = src_blob;

    /* 1. PropVariantToBuffer across writable -> PAGE_NOACCESS */
    uint8_t *pair = alloc_guarded_pair(PAGE_NOACCESS);
    CHECK(pair != NULL, "alloc_guarded_pair(PAGE_NOACCESS) for propsys");
    if (pair) {
        HRESULT hr = PropVariantToBuffer(&pv_blob, pair + 4096 - 64, 128);
        CHECK(hr == E_POINTER, "PropVariantToBuffer VT_BLOB straddle hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "PropVariantToBuffer VT_BLOB straddle left canary intact");

        hr = PropVariantToBuffer(&pv_blob, pair, 4100);
        CHECK(hr == E_POINTER, "PropVariantToBuffer VT_BLOB 4100 hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "PropVariantToBuffer VT_BLOB 4100 left canary intact");

        hr = PropVariantToBuffer(&pv_vec1, pair + 4096 - 64, 128);
        CHECK(hr == E_POINTER, "PropVariantToBuffer VT_VECTOR|VT_UI1 straddle hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "PropVariantToBuffer VT_VECTOR|VT_UI1 straddle left canary intact");

        /* PropVariantToUInt32Vector across writable -> PAGE_NOACCESS */
        ULONG src_u32[64];
        for (ULONG i = 0; i < 64; i++) src_u32[i] = 0x11223344u + i;
        PROPVARIANT pv_u32;
        memset(&pv_u32, 0, sizeof pv_u32);
        pv_u32.vt = VT_VECTOR | VT_UI4;
        pv_u32.caul.cElems = 64;
        pv_u32.caul.pElems = src_u32;

        ULONG got = 0xCAFEu;
        hr = PropVariantToUInt32Vector(&pv_u32, (ULONG *)(pair + 4096 - 32), 64, &got);
        CHECK(hr == E_POINTER && got == 0, "PropVariantToUInt32Vector straddle hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
        CHECK(all_bytes_eq(pair, 4096, 0xA5), "PropVariantToUInt32Vector straddle left canary intact");

        /* Valid multi-page copy works cleanly once page 1 is writable */
        DWORD old = 0;
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READWRITE, &old), "unprotect page 1");
        hr = PropVariantToBuffer(&pv_blob, pair + 4096 - 64, 128);
        CHECK(hr == S_OK, "PropVariantToBuffer valid multi-page hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(pair + 4096 - 64, 128, 0x33), "PropVariantToBuffer valid multi-page data");

        got = 0;
        hr = PropVariantToUInt32Vector(&pv_u32, (ULONG *)(pair + 4096 - 32), 64, &got);
        CHECK(hr == S_OK && got == 64, "PropVariantToUInt32Vector valid multi-page hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
        CHECK(memcmp(pair + 4096 - 32, src_u32, sizeof src_u32) == 0, "PropVariantToUInt32Vector valid multi-page data");

        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 2. PropVariantToBuffer across writable -> PAGE_GUARD: first call fails without corrupting page 0; retry succeeds */
    uint8_t *gpair = alloc_guarded_pair(PAGE_READWRITE | PAGE_GUARD);
    CHECK(gpair != NULL, "alloc_guarded_pair(PAGE_GUARD) for propsys");
    if (gpair) {
        HRESULT hr = PropVariantToBuffer(&pv_blob, gpair + 4096 - 32, 64);
        CHECK(hr == E_POINTER, "PropVariantToBuffer guard hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(gpair, 4096, 0xA5), "PropVariantToBuffer guard left canary intact");

        hr = PropVariantToBuffer(&pv_blob, gpair + 4096 - 32, 64);
        CHECK(hr == S_OK, "PropVariantToBuffer post-guard retry hr=%#lx", (unsigned long)hr);
        CHECK(all_bytes_eq(gpair + 4096 - 32, 64, 0x33), "PropVariantToBuffer post-guard retry data");

        VirtualFree(gpair, 0, MEM_RELEASE);
    }
}

int main(void)
{
    test_rtl_poke_zero();
    test_ienumvariant_next();
    test_propsys_poke_copy();
    if (g_fail) {
        printf("TEST_P0_POKE_ZERO_PRIM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_POKE_ZERO_PRIM_1440 OK\n");
    return 0;
}
