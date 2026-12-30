/*
 * Regression test for H44-PRF-04 (wave 2): hand-rolled COM / tear-off Release() methods in
 * ole32_moniker, msctf, oleaut32_ext, d3drm, shdocvw (and 15 more TUs) now run their last-Release
 * teardown (unregistration, destructor, operator delete) in a cold WINAPI helper instead of inline
 * SysV code. Pins: exact AddRef/Release counts down to 0, tear-off Release routing to the owner,
 * teardown that unregisters (msctf thread manager re-creation, moniker composite/enum), and on x64
 * that XMM6-15 survive every hot and last Release.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <olectl.h>
#include <msctf.h>
#include <d3drm.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

static const GUID IID_IROTData_ = { 0xf29f6bc0, 0x5021, 0x11ce, { 0xaa, 0x15, 0x00, 0x00, 0x69, 0x01, 0x29, 0x3f } };
static const GUID IID_ITfThreadMgr_ = { 0xaa80e801, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
static const GUID IID_IFont_ = { 0xbef6e002, 0xa874, 0x101a, { 0x8b, 0xba, 0x00, 0xaa, 0x00, 0x30, 0x0c, 0xab } };
static const GUID IID_IPersistStream_ = { 0x00000109, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IPersistFile_ = { 0x0000010b, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMarshal_ = { 0x00000003, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID CLSID_InternetShortcut_ = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };

/* AddRef to 2, then Release must count 1 and 0 exactly (last Release runs the cold teardown) */
static void ref_cycle(IUnknown *u, const char *what)
{
    ULONG a = u->lpVtbl->AddRef(u);
    ULONG r1 = u->lpVtbl->Release(u);
    ULONG r0 = u->lpVtbl->Release(u);
    CHECK(a == 2 && r1 == 1 && r0 == 0, "%s: AddRef=%lu Release=%lu,%lu (want 2,1,0)", what, a, r1, r0);
}

/* QI a tear-off: its Release must route to the owner (owner count 2 -> 1) */
static void tearoff_cycle(IUnknown *u, const GUID *iid, const char *what)
{
    IUnknown *t = NULL;
    HRESULT hr = u->lpVtbl->QueryInterface(u, iid, (void **)&t);
    CHECK(hr == S_OK && t, "%s: QI hr=0x%08lx", what, (unsigned long)hr);
    if (hr == S_OK && t) {
        ULONG r = t->lpVtbl->Release(t);
        CHECK(r == 1, "%s: tear-off Release=%lu (want 1)", what, r);
    }
}

static void test_monikers(void)
{
    IMoniker *item = NULL, *file = NULL, *anti = NULL, *comp = NULL;
    CHECK(CreateItemMoniker(L"!", L"tt_h44_item", &item) == S_OK && item, "CreateItemMoniker");
    CHECK(CreateFileMoniker(L"C:\\tt_h44\\file.txt", &file) == S_OK && file, "CreateFileMoniker");
    CHECK(CreateAntiMoniker(&anti) == S_OK && anti, "CreateAntiMoniker");
    if (!item || !file || !anti) return;
    tearoff_cycle((IUnknown *)item, &IID_IROTData_, "ItemMoniker IROTData");
    tearoff_cycle((IUnknown *)file, &IID_IMarshal_, "FileMoniker IMarshal");
    tearoff_cycle((IUnknown *)anti, &IID_IROTData_, "AntiMoniker IROTData");
    CHECK(CreateGenericComposite(file, item, &comp) == S_OK && comp, "CreateGenericComposite");
    if (comp) {
        IEnumMoniker *en = NULL;
        CHECK(IMoniker_Enum(comp, TRUE, &en) == S_OK && en, "Composite Enum");
        if (en) {
            IMoniker *m[3] = { 0 };
            ULONG got = 0;
            CHECK(IEnumMoniker_Next(en, 3, m, &got) == S_FALSE && got == 2, "Enum Next got=%lu", got);
            for (ULONG i = 0; i < got; i++) IMoniker_Release(m[i]);
            ref_cycle((IUnknown *)en, "MonikerEnum");
        }
        tearoff_cycle((IUnknown *)comp, &IID_IROTData_, "CompositeMoniker IROTData");
        ref_cycle((IUnknown *)comp, "CompositeMoniker");   /* drops its parts */
    }
    ref_cycle((IUnknown *)item, "ItemMoniker");
    ref_cycle((IUnknown *)file, "FileMoniker");
    ref_cycle((IUnknown *)anti, "AntiMoniker");
}

static void test_msctf(void)
{
    HMODULE m = LoadLibraryA("msctf.dll");
    HRESULT (WINAPI *create)(ITfThreadMgr **) = m ? (void *)GetProcAddress(m, "TF_CreateThreadMgr") : NULL;
    CHECK(create != NULL, "TF_CreateThreadMgr missing");
    if (!create) return;
    for (int round = 0; round < 3; round++) {   /* last Release unregisters; the next create must be fresh */
        ITfThreadMgr *tm = NULL;
        HRESULT hr = create(&tm);
        CHECK(hr == S_OK && tm, "round %d: TF_CreateThreadMgr hr=0x%08lx", round, (unsigned long)hr);
        if (!tm) continue;
        ITfDocumentMgr *dm = NULL;
        hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
        CHECK(hr == S_OK && dm, "round %d: CreateDocumentMgr hr=0x%08lx", round, (unsigned long)hr);
        if (dm) ref_cycle((IUnknown *)dm, "DocumentMgr");
        IUnknown *again = NULL;
        CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfThreadMgr_, (void **)&again) == S_OK && again, "ThreadMgr QI");
        if (again) again->lpVtbl->Release(again);
        ref_cycle((IUnknown *)tm, "ThreadMgr");
    }
}

static void test_olefont(void)
{
    FONTDESC fd;
    memset(&fd, 0, sizeof fd);
    fd.cbSizeofstruct = sizeof fd;
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 120000;
    fd.sWeight = FW_NORMAL;
    IUnknown *f = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont_, (void **)&f);
    CHECK(hr == S_OK && f, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (!f) return;
    tearoff_cycle(f, &IID_IDispatch, "OleFont IDispatch");
    tearoff_cycle(f, &IID_IPersistStream_, "OleFont IPersistStream");
    ref_cycle(f, "OleFont");
}

static void test_d3drm(void)
{
    HMODULE m = LoadLibraryA("d3drm.dll");
    HRESULT (WINAPI *create)(IDirect3DRM **) = m ? (void *)GetProcAddress(m, "Direct3DRMCreate") : NULL;
    CHECK(create != NULL, "Direct3DRMCreate missing");
    if (!create) return;
    IDirect3DRM *rm = NULL;
    HRESULT hr = create(&rm);
    CHECK(hr == S_OK && rm, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
    if (!rm) return;
    IDirect3DRMFrame *root = NULL, *child = NULL;
    CHECK(IDirect3DRM_CreateFrame(rm, NULL, &root) == S_OK && root, "CreateFrame root");
    if (root) {
        CHECK(IDirect3DRM_CreateFrame(rm, root, &child) == S_OK && child, "CreateFrame child");
        if (child) IDirect3DRMFrame_Release(child);   /* parent still holds it */
        ref_cycle((IUnknown *)root, "D3DRM root frame");   /* drops the child too */
    }
    IDirect3DRMMeshBuilder *mb = NULL;
    CHECK(IDirect3DRM_CreateMeshBuilder(rm, &mb) == S_OK && mb, "CreateMeshBuilder");
    if (mb) ref_cycle((IUnknown *)mb, "D3DRM mesh builder");
    ref_cycle((IUnknown *)rm, "IDirect3DRM");
}

static void test_internet_shortcut(void)
{
    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_InternetShortcut_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u, "CoCreateInstance(InternetShortcut) hr=0x%08lx", (unsigned long)hr);
    if (!u) return;
    tearoff_cycle(u, &IID_IPersistFile_, "InternetShortcut IPersistFile");
    ref_cycle(u, "InternetShortcut");
}

static void run_all(void)
{
    for (int i = 0; i < 4; i++) {
        test_monikers();
        test_msctf();
        test_olefont();
        test_d3drm();
        test_internet_shortcut();
    }
}

#ifdef _WIN64
/* the hot and last Release paths are ms_abi: XMM6-15 must come back unchanged */
__attribute__((noinline)) static void run_xmm_checked(void)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0x5A5A000000000000ULL | (uint64_t)(i + 1) * 0x010101010101ULL;
    __asm__ volatile(
        "movups 0x00(%0), %%xmm6\n\tmovups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\tmovups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\tmovups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\tmovups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\tmovups 0x90(%0), %%xmm15\n\t"
        : : "r"(before) : "memory");
    run_all();
    __asm__ volatile(
        "movups %%xmm6, 0x00(%0)\n\tmovups %%xmm7, 0x10(%0)\n\t"
        "movups %%xmm8, 0x20(%0)\n\tmovups %%xmm9, 0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\tmovups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\tmovups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\tmovups %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory");
    CHECK(memcmp(before, after, sizeof before) == 0, "XMM6-15 clobbered across COM Release paths");
}
#endif

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");
#ifdef _WIN64
    run_xmm_checked();
#else
    run_all();
#endif
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H44_P1_PRF04_REL_W2_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H44_P1_PRF04_REL_W2_1440 OK\n");
    return 0;
}
