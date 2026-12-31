/* Regression test for Titania Host-Side Native D3D Bridge (Phase 3a, x64 + i386). */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef HRESULT (WINAPI *pfn_D3D12CreateDevice)(void *, UINT, const void *, void **);
typedef HRESULT (WINAPI *pfn_D3D12GetDebugInterface)(const void *, void **);
typedef int (WINAPI *pfn_com_m0)(void *);

static int WINAPI hook_com_method0(void *self)
{
    (void)self;
    return 0x5555;
}

static int test_native(void)
{
    if (!SetEnvironmentVariableA("TT_NATIVE_BRIDGE_WIN_ENV", "win_ok_1440")) {
        printf("FAIL: SetEnvironmentVariableA failed (%lu)\n", GetLastError());
        return 1;
    }

    HMODULE h = LoadLibraryA("d3d12.dll");
    if (!h) {
        printf("FAIL: LoadLibraryA(d3d12.dll) failed (%lu)\n", GetLastError());
        return 1;
    }

    /* Verify GetProcAddress returns an in-image synthetic PE hookable thunk, not a raw host ELF address. */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)h;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((uint8_t *)h + dos->e_lfanew);
    uintptr_t img_lo = (uintptr_t)h;
    uintptr_t img_hi = img_lo + nt->OptionalHeader.SizeOfImage;

    pfn_D3D12CreateDevice pCreate = (pfn_D3D12CreateDevice)GetProcAddress(h, "D3D12CreateDevice");
    pfn_D3D12GetDebugInterface pDebug = (pfn_D3D12GetDebugInterface)GetProcAddress(h, "D3D12GetDebugInterface");
    if (!pCreate || !pDebug) {
        printf("FAIL: GetProcAddress returned NULL (create=%p debug=%p)\n", (void *)pCreate, (void *)pDebug);
        return 1;
    }
    if ((uintptr_t)pCreate < img_lo || (uintptr_t)pCreate >= img_hi) {
        printf("FAIL: D3D12CreateDevice %p outside synthetic PE [%p, %p)\n",
               (void *)pCreate, (void *)img_lo, (void *)img_hi);
        return 1;
    }
#ifdef _WIN64
    const uint8_t *pro = (const uint8_t *)pCreate;
    if (pro[0] == 0xE9 || (pro[0] == 0xFF && pro[1] == 0x25)) {
        printf("FAIL: x64 thunk missing hookable prologue (bytes %02x %02x)\n", pro[0], pro[1]);
        return 1;
    }
#endif

    void *dbg_obj = NULL;
    HRESULT dhr = pDebug(NULL, &dbg_obj);
    if (dhr != (HRESULT)0x00D31201 || !dbg_obj) {
        printf("FAIL: D3D12GetDebugInterface returned 0x%08lx obj=%p\n", (unsigned long)dhr, dbg_obj);
        return 1;
    }

    /* Verify dynamic tt_d3d_resolve fallback for an unlisted export (review #4463 item 1). */
    typedef HRESULT (WINAPI *pfn_resolve_only)(void);
    pfn_resolve_only pResOnly = (pfn_resolve_only)GetProcAddress(h, "D3D12MockResolveOnly1440");
    if (!pResOnly || pResOnly() != (HRESULT)0x00D31299) {
        printf("FAIL: D3D12MockResolveOnly1440 dynamic resolve failed (fn=%p)\n", (void *)pResOnly);
        return 1;
    }

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) {
        printf("FAIL: CreateEventA failed\n");
        return 1;
    }
    void *dev = NULL;
    HRESULT hr = pCreate((void *)ev, 0xB000, NULL, &dev);
    if (hr != (HRESULT)0x00D31242 || !dev) {
        printf("FAIL: D3D12CreateDevice mock bridge check failed hr=0x%08lx dev=%p\n", (unsigned long)hr, dev);
        CloseHandle(ev);
        return 1;
    }
    if (WaitForSingleObject(ev, 0) != WAIT_OBJECT_0) {
        printf("FAIL: api->set_event did not signal Win32 event\n");
        CloseHandle(ev);
        return 1;
    }
    CloseHandle(ev);

    /* Trap 5: VirtualProtect on a COM vtable exported in .data.rel.ro by the native .so. */
    void **vtbl = *(void ***)dev;
    if (!vtbl || !vtbl[0]) {
        printf("FAIL: mock COM vtable is NULL\n");
        return 1;
    }
    if (((pfn_com_m0)vtbl[0])(dev) != 0x1111) {
        printf("FAIL: original COM vtable call mismatch\n");
        return 1;
    }
    /* Anti-cheat hygiene: VirtualQuery on host .so vtable must still hide the ELF mapping as MEM_FREE. */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (VirtualQuery(vtbl, &mbi, sizeof mbi) && mbi.State != MEM_FREE) {
        printf("FAIL: VirtualQuery exposed native .so vtable (State=0x%lx)\n", (unsigned long)mbi.State);
        return 1;
    }
    DWORD oldp = 0, oldp2 = 0;
    /* Review #4463 item 7: PAGE_GUARD on native .so data pages must be rejected cleanly. */
    if (VirtualProtect(vtbl, sizeof(void *), PAGE_READWRITE | PAGE_GUARD, &oldp)) {
        printf("FAIL: VirtualProtect(PAGE_GUARD) on native .so COM vtable unexpectedly succeeded\n");
        return 1;
    }
    oldp = 0;
    if (!VirtualProtect(vtbl, sizeof(void *), PAGE_READWRITE, &oldp)) {
        printf("FAIL: VirtualProtect(PAGE_READWRITE) on native .so COM vtable failed (%lu)\n", GetLastError());
        return 1;
    }
    void *orig = vtbl[0];
    vtbl[0] = (void *)hook_com_method0;
    int hooked_res = ((pfn_com_m0)vtbl[0])(dev);
    vtbl[0] = orig;
    if (hooked_res != 0x5555) {
        printf("FAIL: hooked COM vtable returned 0x%x (expected 0x5555)\n", hooked_res);
        return 1;
    }
    if (!VirtualProtect(vtbl, sizeof(void *), oldp, &oldp2)) {
        printf("FAIL: VirtualProtect(restore 0x%lx) failed (%lu)\n", (unsigned long)oldp, GetLastError());
        return 1;
    }
    if (oldp2 != PAGE_READWRITE) {
        printf("FAIL: VirtualProtect restore reported oldp2=0x%lx (expected PAGE_READWRITE)\n", (unsigned long)oldp2);
        return 1;
    }

    printf("TEST_D3D_NATIVE_BRIDGE_1440 NATIVE OK\n");
    return 0;
}

static int test_fallback(void)
{
    SetLastError(0);
    HMODULE h = LoadLibraryA("d3d12.dll");
    if (h) {
        /* Under TITANIA_BUNDLED=0 + fallback mode, d3d12.dll must not load the mock native .so. */
        pfn_D3D12CreateDevice pCreate = (pfn_D3D12CreateDevice)GetProcAddress(h, "D3D12CreateDevice");
        if (pCreate) {
            void *dev = NULL;
            HRESULT hr = pCreate(NULL, 0xB000, NULL, &dev);
            if (hr == (HRESULT)0x00D31242) {
                printf("FAIL: fallback mode unexpectedly loaded mock native .so\n");
                return 1;
            }
        }
    }
    printf("TEST_D3D_NATIVE_BRIDGE_1440 FALLBACK OK\n");
    return 0;
}

static int test_local_override(void)
{
    HMODULE h = LoadLibraryA("d3d12.dll");
    if (!h) {
        printf("FAIL: local override LoadLibraryA(d3d12.dll) failed (%lu)\n", GetLastError());
        return 1;
    }
    pfn_D3D12CreateDevice pCreate = (pfn_D3D12CreateDevice)GetProcAddress(h, "D3D12CreateDevice");
    if (!pCreate) {
        printf("FAIL: local override missing D3D12CreateDevice\n");
        return 1;
    }
    void *dev = NULL;
    HRESULT hr = pCreate(NULL, 0xB000, NULL, &dev);
    if (hr != (HRESULT)0x000010CA) {
        printf("FAIL: expected local PE override 0x000010CA, got 0x%08lx\n", (unsigned long)hr);
        return 1;
    }
    printf("TEST_D3D_NATIVE_BRIDGE_1440 LOCAL OK\n");
    return 0;
}

static int test_dcomp_hook(void)
{
    static const GUID iid_fac2 = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
    static const GUID iid_media = { 0x41e7d1f2, 0xa591, 0x4f7b, { 0xa2, 0xe5, 0xfa, 0x9c, 0x84, 0x3e, 0x1c, 0x12 } };
    static const GUID iid_dcomp = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

    HMODULE hdxgi = LoadLibraryA("dxgi.dll");
    if (!hdxgi) {
        printf("FAIL: LoadLibraryA(dxgi.dll) failed (%lu)\n", GetLastError());
        return 1;
    }
    typedef HRESULT (WINAPI *cdf1_t)(const GUID *, void **);
    cdf1_t pCdf1 = (cdf1_t)GetProcAddress(hdxgi, "CreateDXGIFactory1");
    if (!pCdf1) {
        printf("FAIL: GetProcAddress(CreateDXGIFactory1) failed\n");
        return 1;
    }
    void *fac = NULL;
    HRESULT hr = pCdf1(&iid_fac2, &fac);
    if (FAILED(hr) || !fac) {
        printf("FAIL: mock CreateDXGIFactory1 failed hr=0x%08lx\n", (unsigned long)hr);
        return 1;
    }
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *csc_t)(void *, void *, const void *, void *, void **);
    void **vt = *(void ***)fac;
    void *sc = NULL;
    if (((csc_t)vt[24])(fac, NULL, NULL, NULL, &sc) != (HRESULT)0x80004001) {
        printf("FAIL: expected unhooked E_NOTIMPL before dcomp\n");
        return 1;
    }

    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    typedef HRESULT (WINAPI *dccd_t)(void *, const GUID *, void **);
    dccd_t pDccd = hdcomp ? (dccd_t)GetProcAddress(hdcomp, "DCompositionCreateDevice") : NULL;
    if (!pDccd) {
        printf("FAIL: dcomp.dll / DCompositionCreateDevice missing\n");
        return 1;
    }
    void *dc = NULL;
    hr = pDccd(NULL, &iid_dcomp, &dc);
    if (FAILED(hr) || !dc) {
        printf("FAIL: DCompositionCreateDevice failed hr=0x%08lx\n", (unsigned long)hr);
        return 1;
    }

    /* dcomp.cpp must recognize native .so vtable ownership and patch slots 0 and 24. */
    hr = ((csc_t)vt[24])(fac, NULL, NULL, NULL, &sc);
    if (hr != (HRESULT)0x887a0001) {
        printf("FAIL: dcomp did not hook native dxgi CreateSwapChainForComposition (hr=0x%08lx, want 0x887a0001)\n", (unsigned long)hr);
        return 1;
    }
    void *media = NULL;
    hr = ((qi_t)vt[0])(fac, &iid_media, &media);
    if (FAILED(hr) || !media) {
        printf("FAIL: dcomp did not hook native dxgi QueryInterface(IDXGIFactoryMedia) (hr=0x%08lx)\n", (unsigned long)hr);
        return 1;
    }
    void **mvt = *(void ***)media;
    ((rel_t)mvt[2])(media);
    void **dvt = *(void ***)dc;
    ((rel_t)dvt[2])(dc);
    printf("TEST_D3D_NATIVE_BRIDGE_1440 DCOMP_HOOK OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "native";
    if (!strcmp(mode, "native")) return test_native();
    if (!strcmp(mode, "fallback")) return test_fallback();
    if (!strcmp(mode, "local")) return test_local_override();
    if (!strcmp(mode, "dcomp_hook")) return test_dcomp_hook();
    printf("FAIL: unknown mode %s\n", mode);
    return 1;
}
