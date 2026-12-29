/* Regression test for H37-PERF-01: WINAPI out-of-line guest_probe.h helpers
 * (tt_probe_out_ptr, tt_probe_read_guid, tt_probe_write_obj, tt_probe_com_iface).
 * Verifies exact NULL, PAGE_NOACCESS, PAGE_READONLY, PAGE_GUARD (consumed without
 * writing), page-straddling zero-partial-write, wraparound, and x64 XMM6-15 preservation. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef CLSCTX_INPROC_SERVER
#define CLSCTX_INPROC_SERVER 0x1
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct IUnknownVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
} IUnknownVtbl_;

typedef struct IUnknown_ {
    const IUnknownVtbl_ *lpVtbl;
} IUnknown_;

static const GUID kIID_IUnknown = {
    0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static const GUID kCLSID_TestReg = {
    0x14403701, 0xBEEF, 0x4001, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 }
};

static DWORD query_prot(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.Protect;
}

static void set_prot(void *p, DWORD prot)
{
    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, prot, &old), "VirtualProtect(%p, 0x%lx)", p, (unsigned long)prot);
}

static int check_sentinel(const BYTE *p, size_t n, BYTE val)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != val) return 0;
    }
    return 1;
}

typedef HRESULT (WINAPI *pDirect3DRMCreate)(void **out);
typedef HRESULT (WINAPI *pDStorageGetFactory)(const GUID *riid, void **ppv);
typedef HRESULT (WINAPI *pMFCreateDXGIDeviceManager)(UINT *token, void **out);
typedef HRESULT (WINAPI *pCoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCoRegisterClassObject)(const GUID *, void *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *pCoRevokeClassObject)(DWORD);

static void test_out_ptr(BYTE *arena, pDirect3DRMCreate fn_create)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    const size_t half = sizeof(void *) / 2;
    void **straddle = (void **)(p0 + 4096 - half);

    /* 1. NULL & wraparound */
    CHECK(FAILED(fn_create(NULL)), "Direct3DRMCreate(NULL) must fail");
    CHECK(FAILED(fn_create((void **)(uintptr_t)(-(intptr_t)2))), "Direct3DRMCreate(wraparound) must fail");

    /* 2. PAGE_NOACCESS */
    set_prot(p1, PAGE_NOACCESS);
    CHECK(FAILED(fn_create((void **)p1)), "Direct3DRMCreate(NOACCESS) must fail");

    /* 3. PAGE_READONLY (contents untouched) */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x5A, 32);
    set_prot(p1, PAGE_READONLY);
    CHECK(FAILED(fn_create((void **)p1)), "Direct3DRMCreate(READONLY) must fail");
    CHECK(check_sentinel(p1, sizeof(void *), 0x5A), "READONLY sentinel untouched");

    /* 4. PAGE_GUARD: fails, consumes guard, does NOT zero sentinel, second call succeeds */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0xA5, 32);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(FAILED(fn_create((void **)p1)), "Direct3DRMCreate(GUARD) must fail");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "PAGE_GUARD must be consumed");
    CHECK(check_sentinel(p1, sizeof(void *), 0xA5), "GUARD sentinel must NOT be zeroed");
    CHECK(SUCCEEDED(fn_create((void **)p1)), "Direct3DRMCreate after consumed GUARD must succeed");
    IUnknown_ *rm = *(IUnknown_ **)p1;
    CHECK(rm != NULL, "Direct3DRMCreate produced non-NULL obj");
    if (rm) rm->lpVtbl->Release(rm);

    /* 5. Page-straddling RW | NOACCESS: fails with ZERO partial write to page 0 */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_NOACCESS);
    memset(p0 + 4096 - 16, 0xC3, 16);
    CHECK(FAILED(fn_create(straddle)), "Direct3DRMCreate(RW|NOACCESS straddle) must fail");
    CHECK(check_sentinel(p0 + 4096 - 16, 16, 0xC3), "RW|NOACCESS zero partial write");

    /* 6. Page-straddling RW | READONLY: fails with ZERO partial write to page 0 */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x3C, 16);
    set_prot(p1, PAGE_READONLY);
    memset(p0 + 4096 - 16, 0xC3, 16);
    CHECK(FAILED(fn_create(straddle)), "Direct3DRMCreate(RW|RO straddle) must fail");
    CHECK(check_sentinel(p0 + 4096 - 16, 16, 0xC3), "RW|RO zero partial write");
    CHECK(check_sentinel(p1, 16, 0x3C), "RW|RO page 1 untouched");

    /* 7. Page-straddling RW | GUARD: fails, ZERO partial write, consumes page 1 guard, retry succeeds */
    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x7E, 16);
    memset(p0 + 4096 - 16, 0xE7, 16);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(FAILED(fn_create(straddle)), "Direct3DRMCreate(RW|GUARD straddle) must fail");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "RW|GUARD page 1 guard consumed");
    CHECK(check_sentinel(p0 + 4096 - 16, 16, 0xE7), "RW|GUARD zero partial write to page 0");
    CHECK(check_sentinel(p1, 16, 0x7E), "RW|GUARD page 1 untouched");
    CHECK(SUCCEEDED(fn_create(straddle)), "Direct3DRMCreate(RW|RW straddle after guard) must succeed");
    void *unaligned_ptr = NULL;
    memcpy(&unaligned_ptr, straddle, sizeof(void *));
    CHECK(unaligned_ptr != NULL, "straddling write stored valid COM pointer");
    if (unaligned_ptr) ((IUnknown_ *)unaligned_ptr)->lpVtbl->Release(unaligned_ptr);

    /* 8. Page-straddling GUARD | RW: fails, consumes page 0 guard, ZERO partial write, retry succeeds */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_READWRITE);
    memset(p0 + 4096 - 16, 0x55, 16);
    memset(p1, 0xAA, 16);
    set_prot(p0, PAGE_READWRITE | PAGE_GUARD);
    CHECK(FAILED(fn_create(straddle)), "Direct3DRMCreate(GUARD|RW straddle) must fail");
    CHECK((query_prot(p0) & PAGE_GUARD) == 0, "GUARD|RW page 0 guard consumed");
    CHECK(check_sentinel(p0 + 4096 - 16, 16, 0x55), "GUARD|RW page 0 untouched");
    CHECK(check_sentinel(p1, 16, 0xAA), "GUARD|RW page 1 untouched");
    CHECK(SUCCEEDED(fn_create(straddle)), "Direct3DRMCreate(after GUARD|RW) must succeed");
    unaligned_ptr = NULL;
    memcpy(&unaligned_ptr, straddle, sizeof(void *));
    CHECK(unaligned_ptr != NULL, "GUARD|RW retry stored valid COM pointer");
    if (unaligned_ptr) ((IUnknown_ *)unaligned_ptr)->lpVtbl->Release(unaligned_ptr);
}

static void test_read_guid(BYTE *arena, pDStorageGetFactory fn_ds)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    void *out = (void *)(uintptr_t)0xDEAD;

    /* NULL / wraparound GUID: ppv was probed+zeroed first, then guid fails with E_POINTER */
    CHECK(fn_ds(NULL, &out) == E_POINTER, "DStorageGetFactory(NULL, &out) == E_POINTER");
    CHECK(out == NULL, "out zeroed by tt_probe_out_ptr before guid fail");

    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)(uintptr_t)(-(intptr_t)8), &out) == E_POINTER, "DStorageGetFactory(wrap guid)");
    CHECK(out == NULL, "out zeroed on wrap guid");

    /* PAGE_NOACCESS GUID */
    set_prot(p1, PAGE_NOACCESS);
    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)p1, &out) == E_POINTER, "DStorageGetFactory(NOACCESS guid)");
    CHECK(out == NULL, "out zeroed on NOACCESS guid");

    /* PAGE_GUARD GUID: fails, consumes guard, second call succeeds */
    set_prot(p1, PAGE_READWRITE);
    memcpy(p1, &kIID_IUnknown, sizeof(GUID));
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)p1, &out) == E_POINTER, "DStorageGetFactory(GUARD guid)");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "GUID PAGE_GUARD consumed");
    CHECK(out == NULL, "out zeroed on GUARD guid");
    CHECK(fn_ds((const GUID *)p1, &out) == S_OK && out != NULL, "DStorageGetFactory after GUARD guid succeeds");
    if (out) ((IUnknown_ *)out)->lpVtbl->Release(out);

    /* Straddling GUID RW | NOACCESS at 4096 - 4 and 4096 - 12 */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_NOACCESS);
    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)(p0 + 4096 - 4), &out) == E_POINTER, "straddle GUID -4 RW|NOACCESS");
    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)(p0 + 4096 - 12), &out) == E_POINTER, "straddle GUID -12 RW|NOACCESS");

    /* Straddling GUID RW | GUARD -> consumes guard, retry succeeds */
    set_prot(p1, PAGE_READWRITE);
    memcpy(p0 + 4096 - 4, &kIID_IUnknown, sizeof(GUID));
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    out = (void *)(uintptr_t)0xDEAD;
    CHECK(fn_ds((const GUID *)(p0 + 4096 - 4), &out) == E_POINTER, "straddle GUID -4 RW|GUARD");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "straddle GUID RW|GUARD consumed");
    CHECK(fn_ds((const GUID *)(p0 + 4096 - 4), &out) == S_OK && out != NULL, "straddle GUID RW|RW succeeds");
    if (out) ((IUnknown_ *)out)->lpVtbl->Release(out);
}

static void test_write_obj(BYTE *arena, pMFCreateDXGIDeviceManager fn_mf)
{
    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    void *mgr = NULL;

    CHECK(fn_mf(NULL, &mgr) == E_POINTER, "MFCreateDXGIDeviceManager(NULL token)");
    set_prot(p1, PAGE_NOACCESS);
    CHECK(fn_mf((UINT *)p1, &mgr) == E_POINTER, "MFCreateDXGIDeviceManager(NOACCESS token)");

    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x6B, 16);
    set_prot(p1, PAGE_READONLY);
    CHECK(fn_mf((UINT *)p1, &mgr) == E_POINTER, "MFCreateDXGIDeviceManager(RO token)");
    CHECK(check_sentinel(p1, 4, 0x6B), "RO token untouched");

    set_prot(p1, PAGE_READWRITE);
    memset(p1, 0x6B, 16);
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(fn_mf((UINT *)p1, &mgr) == E_POINTER, "MFCreateDXGIDeviceManager(GUARD token)");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "token GUARD consumed");
    CHECK(check_sentinel(p1, 4, 0x6B), "GUARD token untouched");
    CHECK(fn_mf((UINT *)p1, &mgr) == S_OK && mgr != NULL, "MFCreateDXGIDeviceManager after GUARD succeeds");
    if (mgr) { ((IUnknown_ *)mgr)->lpVtbl->Release(mgr); mgr = NULL; }

    /* Straddling UINT token RW | NOACCESS */
    set_prot(p0, PAGE_READWRITE);
    set_prot(p1, PAGE_NOACCESS);
    memset(p0 + 4096 - 8, 0xB6, 8);
    CHECK(fn_mf((UINT *)(p0 + 4096 - 2), &mgr) == E_POINTER, "straddle token RW|NOACCESS");
    CHECK(check_sentinel(p0 + 4096 - 8, 8, 0xB6), "straddle token zero partial write");

    /* Straddling RW | RW succeeds */
    set_prot(p1, PAGE_READWRITE);
    CHECK(fn_mf((UINT *)(p0 + 4096 - 2), &mgr) == S_OK && mgr != NULL, "straddle token RW|RW succeeds");
    if (mgr) { ((IUnknown_ *)mgr)->lpVtbl->Release(mgr); mgr = NULL; }
}

static void test_com_iface(BYTE *arena, pDirect3DRMCreate fn_create)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    CHECK(ole != NULL, "LoadLibrary ole32");
    if (!ole) return;
    pCoInitializeEx fn_init = (pCoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    pCoUninitialize fn_uninit = (pCoUninitialize)GetProcAddress(ole, "CoUninitialize");
    pCoRegisterClassObject fn_reg = (pCoRegisterClassObject)GetProcAddress(ole, "CoRegisterClassObject");
    pCoRevokeClassObject fn_rev = (pCoRevokeClassObject)GetProcAddress(ole, "CoRevokeClassObject");
    CHECK(fn_init && fn_uninit && fn_reg && fn_rev, "ole32 exports");
    if (!fn_init || !fn_uninit || !fn_reg || !fn_rev) return;

    fn_init(NULL, 0 /* COINIT_MULTITHREADED */);

    BYTE *p0 = arena;
    BYTE *p1 = arena + 4096;
    DWORD cookie = 0;

    /* NULL / NOACCESS / GUARD obj */
    CHECK(fn_reg(&kCLSID_TestReg, NULL, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(NULL obj)");
    set_prot(p1, PAGE_NOACCESS);
    CHECK(fn_reg(&kCLSID_TestReg, p1, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(NOACCESS obj)");
    set_prot(p1, PAGE_READWRITE);
    *(void **)p1 = NULL;
    set_prot(p1, PAGE_READWRITE | PAGE_GUARD);
    CHECK(fn_reg(&kCLSID_TestReg, p1, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(GUARD obj)");
    CHECK((query_prot(p1) & PAGE_GUARD) == 0, "obj GUARD consumed");

    /* Valid obj with NULL vtbl / NOACCESS vtbl / straddling vtbl / non-executable slot */
    void *fake_obj = NULL;
    CHECK(fn_reg(&kCLSID_TestReg, &fake_obj, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(NULL vtbl)");
    set_prot(p1, PAGE_NOACCESS);
    fake_obj = p1;
    CHECK(fn_reg(&kCLSID_TestReg, &fake_obj, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(NOACCESS vtbl)");
    set_prot(p0, PAGE_READWRITE);
    fake_obj = p0 + 4096 - sizeof(void *); /* slot 0 in p0, slots 1..2 in NOACCESS p1 */
    *(void **)fake_obj = (void *)(uintptr_t)test_com_iface;
    CHECK(fn_reg(&kCLSID_TestReg, &fake_obj, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(straddle vtbl)");

    void *bad_vtbl[3] = { (void *)p0, (void *)p0, (void *)p0 }; /* RW non-exec data pointers */
    fake_obj = bad_vtbl;
    CHECK(fn_reg(&kCLSID_TestReg, &fake_obj, CLSCTX_INPROC_SERVER, 1, &cookie) == E_INVALIDARG, "CoRegister(non-exec vtbl slots)");

    /* Valid COM object succeeds */
    void *rm = NULL;
    CHECK(SUCCEEDED(fn_create(&rm)) && rm != NULL, "Direct3DRMCreate for CoRegister");
    if (rm) {
        cookie = 0;
        CHECK(SUCCEEDED(fn_reg(&kCLSID_TestReg, rm, CLSCTX_INPROC_SERVER, 1, &cookie)) && cookie != 0,
              "CoRegister(valid COM obj)");
        if (cookie) CHECK(SUCCEEDED(fn_rev(cookie)), "CoRevokeClassObject");
        ((IUnknown_ *)rm)->lpVtbl->Release(rm);
    }

    fn_uninit();
}

#ifdef __x86_64__
static void test_xmm6_15_preserved(BYTE *arena, pDirect3DRMCreate fn_create, pDStorageGetFactory fn_ds, pMFCreateDXGIDeviceManager fn_mf)
{
    uint64_t expected[20];
    uint64_t observed[20];
    for (int i = 0; i < 20; i++) expected[i] = 0x1440370000000000ULL + (uint64_t)i * 0x010101010101ULL;

    BYTE *p1 = arena + 4096;
    set_prot(p1, PAGE_NOACCESS);

    void *obj1 = NULL, *obj2 = NULL, *obj3 = NULL;
    UINT tok = 0;
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(expected) : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
    );

    /* Call both failing and succeeding paths across probe helpers */
    (void)fn_create(NULL);
    (void)fn_create((void **)p1);
    (void)fn_create(&obj1);
    (void)fn_ds((const GUID *)p1, &obj2);
    (void)fn_ds(&kIID_IUnknown, &obj2);
    (void)fn_mf((UINT *)p1, &obj3);
    (void)fn_mf(&tok, &obj3);

    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(observed) : "memory"
    );

    CHECK(memcmp(expected, observed, sizeof(expected)) == 0, "XMM6-15 preserved across WINAPI probe helpers");
    if (obj1) ((IUnknown_ *)obj1)->lpVtbl->Release(obj1);
    if (obj2) ((IUnknown_ *)obj2)->lpVtbl->Release(obj2);
    if (obj3) ((IUnknown_ *)obj3)->lpVtbl->Release(obj3);
}
#endif

int main(void)
{
    BYTE *arena = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(arena != NULL, "VirtualAlloc 2-page arena");
    if (!arena) return 1;

    HMODULE d3drm = LoadLibraryW(L"d3drm.dll");
    HMODULE dstorage = LoadLibraryW(L"dstorage.dll");
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    CHECK(d3drm && dstorage && mfplat, "LoadLibrary d3drm/dstorage/mfplat");
    if (!d3drm || !dstorage || !mfplat) return 1;

    pDirect3DRMCreate fn_create = (pDirect3DRMCreate)GetProcAddress(d3drm, "Direct3DRMCreate");
    pDStorageGetFactory fn_ds = (pDStorageGetFactory)GetProcAddress(dstorage, "DStorageGetFactory");
    pMFCreateDXGIDeviceManager fn_mf = (pMFCreateDXGIDeviceManager)GetProcAddress(mfplat, "MFCreateDXGIDeviceManager");
    CHECK(fn_create && fn_ds && fn_mf, "GetProcAddress probe targets");
    if (!fn_create || !fn_ds || !fn_mf) return 1;

    test_out_ptr(arena, fn_create);
    test_read_guid(arena, fn_ds);
    test_write_obj(arena, fn_mf);
    test_com_iface(arena, fn_create);
#ifdef __x86_64__
    test_xmm6_15_preserved(arena, fn_create, fn_ds, fn_mf);
#endif

    VirtualFree(arena, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H37_P1_GUEST_PROBE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H37_P1_GUEST_PROBE_1440 OK\n");
    return 0;
}
