/*
 * Regression test for Hunt 46 P0/P1 fixes (dshow_classes, ntdll_rtl_ext, ntdll_memstream):
 *   1. H46-AV-01: FileWriterSink::GetCurFile — faulting ppszFileName/pmt and hostile pUnk->AddRef
 *      clobbering *ppszFileName or flipping pmt/ppszFileName RO (no post-writeback re-read).
 *   2. H46-PKO-04: DirectDrawCreateEx (AllocPresenter::AllocateSurface) & SmartTee FindPin
 *      (CaptureGraphBuilder2::RenderStream) stack-staged IID / pin-name strings (<2 GiB on non-LAA i386).
 *   3. H46-AV-02: RtlAllocateHandle/RtlFreeHandle/RtlIsValidHandle/RtlIsValidIndexHandle with
 *      corrupted/zero HandleSize, out-of-range/misaligned NextFree, exhausted ReservedMemory,
 *      and RtlQueryRegistryValues REG_MULTI_SZ DefaultData mid-callback PAGE_NOACCESS fault.
 *   4. H46-AV-04: Rtl*MemoryStream <2 GiB read-only guest vtables, RtlReadMemoryStream &
 *      RtlQueryInterfaceMemoryStream faults with RefCount rollback on ppvObject poke fault.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <strmif.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static int ptr_is_guest_low(const void *p)
{
#ifdef __x86_64__
    return p != NULL;
#else
    return p != NULL && ((uintptr_t)p < 0x80000000u);
#endif
}

/* ================================================================== GUIDs */
static const GUID kCLSID_FileWriter          = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID kCLSID_AllocPresenter      = { 0x99d54f63, 0x1a69, 0x41ae, { 0xaa,0x4d,0xc9,0x76,0xeb,0x3f,0x07,0x13 } };
static const GUID kCLSID_CaptureGraphBuilder2= { 0xbf87b6e1, 0x8c27, 0x11d0, { 0xb3,0xf0,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID kCLSID_AudioRecord         = { 0xe30629d2, 0x27e5, 0x11ce, { 0x87,0x5d,0x00,0x60,0x8c,0xb7,0x80,0x66 } };
static const GUID kCLSID_SmartTee            = { 0xcc58e280, 0x8aa1, 0x11d1, { 0xb3,0xf1,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID kCLSID_ACMWrapper          = { 0x6a08cf80, 0x0e18, 0x11cf, { 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67 } };
static const GUID kIID_IFileSinkFilter       = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b,0xce,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID kIID_IVMRSurfaceAllocator  = { 0x31ce832e, 0x4484, 0x458b, { 0x8c,0xca,0xf4,0xd7,0xe3,0xdb,0x0b,0x52 } };
static const GUID kIID_ICaptureGraphBuilder2 = { 0x93e5a4e0, 0x2d50, 0x11d2, { 0xab,0xfa,0x00,0xa0,0xc9,0xc6,0xe3,0x8d } };
static const GUID kIID_IBaseFilter           = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kPIN_CATEGORY_CAPTURE      = { 0xfb6c4281, 0x0353, 0x11d1, { 0x90,0x5f,0x00,0x00,0xc0,0xcc,0x16,0xba } };
static const GUID kPIN_CATEGORY_PREVIEW      = { 0xfb6c4282, 0x0353, 0x11d1, { 0x90,0x5f,0x00,0x00,0xc0,0xcc,0x16,0xba } };
static const GUID kMT_Audio                  = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kSub_PCM                   = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID kFmt_None                  = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4,0x3f,0x00,0xa0,0xc9,0x22,0x31,0x96 } };
static const GUID kIID_IUnknown              = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream               = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_Bogus                 = { 0xdead4602, 0xbeef, 0x4321, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, IUnknown *, DWORD, const GUID *, void **);
typedef void    (WINAPI *pfn_CoTaskMemFree)(void *);

static pfn_CoInitializeEx   g_CoInitializeEx;
static pfn_CoUninitialize   g_CoUninitialize;
static pfn_CoCreateInstance g_CoCreateInstance;
static pfn_CoTaskMemFree    g_CoTaskMemFree;

/* ================================================================== 1. H46-AV-01: FileWriterSink::GetCurFile */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int mode; /* 1 = clobber *fn_slot & flip mt_page RO; 2 = flip fn_page RO */
    WCHAR **fn_slot;
    void *mt_page;
    void *fn_page;
} HostileMtUnk;

static HRESULT WINAPI hmt_qi(IUnknown *u, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown)) { IUnknown_AddRef(u); *out = u; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hmt_addref(IUnknown *u)
{
    HostileMtUnk *self = (HostileMtUnk *)u;
    LONG r = InterlockedIncrement(&self->refs);
    DWORD oldp = 0;
    if (self->mode == 1) {
        if (self->fn_slot) *self->fn_slot = (WCHAR *)(uintptr_t)0xDEAD0000u;
        if (self->mt_page) VirtualProtect(self->mt_page, 4096, PAGE_READONLY, &oldp);
    } else if (self->mode == 2) {
        if (self->fn_page) VirtualProtect(self->fn_page, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)r;
}
static ULONG WINAPI hmt_release(IUnknown *u)
{
    HostileMtUnk *self = (HostileMtUnk *)u;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static const IUnknownVtbl g_hmt_vtbl = { hmt_qi, hmt_addref, hmt_release };

static void test_h46_av01_filewriter(void *ro_page, void *na_page)
{
    IFileSinkFilter *sink = NULL;
    HRESULT hr = g_CoCreateInstance(&kCLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSinkFilter, (void **)&sink);
    CHECK(hr == S_OK && sink != NULL, "CoCreateInstance FileWriter hr=%#lx", (unsigned long)hr);
    if (!sink) return;

    void *rw1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rw2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw1 && rw2, "VirtualAlloc rw1/rw2");

    HostileMtUnk unk = { &g_hmt_vtbl, 1, 0, NULL, NULL, NULL };
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = kMT_Audio;
    mt.subtype = kSub_PCM;
    mt.formattype = kFmt_None;
    mt.pUnk = (IUnknown *)&unk;

    const WCHAR path[] = L"C:\\h46_av01_test.bin";
    hr = IFileSinkFilter_SetFileName(sink, path, &mt);
    CHECK(hr == S_OK, "SetFileName hr=%#lx", (unsigned long)hr);
    LONG base_refs = unk.refs;
    CHECK(base_refs == 2, "SetFileName retained pUnk refs=%ld", (long)base_refs);

    /* Direct faulting out pointers */
    CHECK(IFileSinkFilter_GetCurFile(sink, NULL, NULL) == E_POINTER, "GetCurFile NULL ppszFileName");
    CHECK(IFileSinkFilter_GetCurFile(sink, (WCHAR **)na_page, NULL) == E_POINTER, "GetCurFile NA ppszFileName");
    CHECK(IFileSinkFilter_GetCurFile(sink, (WCHAR **)ro_page, NULL) == E_POINTER, "GetCurFile RO ppszFileName");
    WCHAR *out_fn = (WCHAR *)(uintptr_t)0x1234;
    CHECK(IFileSinkFilter_GetCurFile(sink, &out_fn, (AM_MEDIA_TYPE *)ro_page) == E_POINTER, "GetCurFile RO pmt");
    CHECK(IFileSinkFilter_GetCurFile(sink, &out_fn, (AM_MEDIA_TYPE *)na_page) == E_POINTER, "GetCurFile NA pmt");

    /* Mode 1: clobber *ppszFileName with bogus ptr and flip pmt RO inside AddRef */
    WCHAR **fn_slot = (WCHAR **)rw1;
    AM_MEDIA_TYPE *mt_out = (AM_MEDIA_TYPE *)rw2;
    *fn_slot = NULL;
    memset(mt_out, 0, sizeof(*mt_out));
    unk.mode = 1;
    unk.fn_slot = fn_slot;
    unk.mt_page = rw2;
    unk.fn_page = NULL;
    hr = IFileSinkFilter_GetCurFile(sink, fn_slot, mt_out);
    CHECK(hr == E_POINTER, "GetCurFile mode 1 hr=%#lx", (unsigned long)hr);
    CHECK(unk.refs == base_refs, "GetCurFile mode 1 rolled back pUnk refs=%ld (exp %ld)", (long)unk.refs, (long)base_refs);
    DWORD oldp = 0;
    VirtualProtect(rw2, 4096, PAGE_READWRITE, &oldp);

    /* Mode 2: flip ppszFileName page RO inside AddRef -> pmt writeback succeeds then ppszFileName poke fails */
    *fn_slot = NULL;
    memset(mt_out, 0, sizeof(*mt_out));
    unk.mode = 2;
    unk.fn_slot = fn_slot;
    unk.mt_page = NULL;
    unk.fn_page = rw1;
    hr = IFileSinkFilter_GetCurFile(sink, fn_slot, mt_out);
    CHECK(hr == E_POINTER, "GetCurFile mode 2 hr=%#lx", (unsigned long)hr);
    CHECK(unk.refs == base_refs, "GetCurFile mode 2 rolled back pUnk refs=%ld (exp %ld)", (long)unk.refs, (long)base_refs);
    CHECK(mt_out->pUnk == NULL && mt_out->pbFormat == NULL, "GetCurFile mode 2 zeroed pmt on rollback");
    VirtualProtect(rw1, 4096, PAGE_READWRITE, &oldp);

    /* Valid GetCurFile still works cleanly */
    unk.mode = 0;
    *fn_slot = NULL;
    memset(mt_out, 0, sizeof(*mt_out));
    hr = IFileSinkFilter_GetCurFile(sink, fn_slot, mt_out);
    CHECK(hr == S_OK && *fn_slot != NULL && wcscmp(*fn_slot, path) == 0, "GetCurFile valid hr=%#lx", (unsigned long)hr);
    CHECK(mt_out->pUnk == (IUnknown *)&unk, "GetCurFile valid pUnk");
    if (*fn_slot) g_CoTaskMemFree(*fn_slot);
    if (mt_out->pUnk) IUnknown_Release(mt_out->pUnk);

    IFileSinkFilter_Release(sink);
    CHECK(unk.refs == 1, "FileWriter release dropped pUnk refs=%ld", (long)unk.refs);
    VirtualFree(rw1, 0, MEM_RELEASE);
    VirtualFree(rw2, 0, MEM_RELEASE);
}

/* ================================================================== 2. H46-PKO-04: DirectDrawCreateEx & SmartTee FindPin */
typedef struct {
    DWORD dwFlags;
    BITMAPINFOHEADER *lpHdr;
    void *lpPixFmt;
    SIZE szAspectRatio;
    DWORD dwMinBuffers;
    DWORD dwMaxBuffers;
    DWORD dwInterlaceFlags;
    SIZE szNativeSize;
} VMRALLOCATIONINFO_T;

typedef struct IVMRSurfaceAllocator_T IVMRSurfaceAllocator_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVMRSurfaceAllocator_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IVMRSurfaceAllocator_T *);
    ULONG   (WINAPI *Release)(IVMRSurfaceAllocator_T *);
    HRESULT (WINAPI *AllocateSurface)(IVMRSurfaceAllocator_T *, DWORD_PTR, VMRALLOCATIONINFO_T *, DWORD *, void **);
    HRESULT (WINAPI *FreeSurface)(IVMRSurfaceAllocator_T *, DWORD_PTR);
    HRESULT (WINAPI *PrepareSurface)(IVMRSurfaceAllocator_T *, DWORD_PTR, void *, DWORD);
    HRESULT (WINAPI *AdviseNotify)(IVMRSurfaceAllocator_T *, void *);
} IVMRSurfaceAllocator_TVtbl;
struct IVMRSurfaceAllocator_T { const IVMRSurfaceAllocator_TVtbl *lpVtbl; };

typedef struct ICaptureGraphBuilder2_T ICaptureGraphBuilder2_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ICaptureGraphBuilder2_T *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ICaptureGraphBuilder2_T *);
    ULONG   (WINAPI *Release)(ICaptureGraphBuilder2_T *);
    HRESULT (WINAPI *SetFiltergraph)(ICaptureGraphBuilder2_T *, IGraphBuilder *);
    HRESULT (WINAPI *GetFiltergraph)(ICaptureGraphBuilder2_T *, IGraphBuilder **);
    HRESULT (WINAPI *SetOutputFileName)(ICaptureGraphBuilder2_T *, const GUID *, const WCHAR *, IBaseFilter **, IFileSinkFilter **);
    HRESULT (WINAPI *FindInterface)(ICaptureGraphBuilder2_T *, const GUID *, const GUID *, IBaseFilter *, const GUID *, void **);
    HRESULT (WINAPI *RenderStream)(ICaptureGraphBuilder2_T *, const GUID *, const GUID *, IUnknown *, IBaseFilter *, IBaseFilter *);
    HRESULT (WINAPI *ControlStream)(ICaptureGraphBuilder2_T *, const GUID *, const GUID *, IBaseFilter *, REFERENCE_TIME *, REFERENCE_TIME *, WORD, WORD);
    HRESULT (WINAPI *AllocCapFile)(ICaptureGraphBuilder2_T *, const WCHAR *, DWORDLONG);
    HRESULT (WINAPI *CopyCaptureFile)(ICaptureGraphBuilder2_T *, WCHAR *, WCHAR *, int, void *);
    HRESULT (WINAPI *FindPin)(ICaptureGraphBuilder2_T *, IUnknown *, PIN_DIRECTION, const GUID *, const GUID *, BOOL, int, IPin **);
} ICaptureGraphBuilder2_TVtbl;
struct ICaptureGraphBuilder2_T { const ICaptureGraphBuilder2_TVtbl *lpVtbl; };

static void test_h46_pko04_dshow_nonlaa(void)
{
    /* 2a. AllocPresenter::AllocateSurface -> DirectDrawCreateEx(&dd7_iid.g) */
    IVMRSurfaceAllocator_T *alloc = NULL;
    HRESULT hr = g_CoCreateInstance(&kCLSID_AllocPresenter, NULL, CLSCTX_INPROC_SERVER, &kIID_IVMRSurfaceAllocator, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "CoCreateInstance AllocPresenter hr=%#lx", (unsigned long)hr);
    if (alloc) {
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        bih.biWidth = 64;
        bih.biHeight = 64;
        bih.biPlanes = 1;
        bih.biBitCount = 32;
        bih.biCompression = BI_RGB;

        VMRALLOCATIONINFO_T ai;
        memset(&ai, 0, sizeof(ai));
        ai.dwFlags = 1;
        ai.lpHdr = &bih;
        ai.dwMinBuffers = 1;
        ai.dwMaxBuffers = 1;
        DWORD actual = 0;
        IUnknown *surf = NULL;
        hr = alloc->lpVtbl->AllocateSurface(alloc, 1, &ai, &actual, (void **)&surf);
        CHECK(hr == S_OK && surf != NULL && actual >= 1,
              "AllocPresenter::AllocateSurface hr=%#lx actual=%lu surf=%p",
              (unsigned long)hr, (unsigned long)actual, (void *)surf);
        if (surf) IUnknown_Release(surf);
        alloc->lpVtbl->FreeSurface(alloc, 1);
        alloc->lpVtbl->Release(alloc);
    }

    /* 2b. CaptureGraphBuilder2::RenderStream SmartTee FindPin ("Input" / "Capture" / "Preview") */
    ICaptureGraphBuilder2_T *cgb = NULL;
    hr = g_CoCreateInstance(&kCLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER, &kIID_ICaptureGraphBuilder2, (void **)&cgb);
    CHECK(hr == S_OK && cgb != NULL, "CoCreateInstance CaptureGraphBuilder2 hr=%#lx", (unsigned long)hr);
    if (cgb) {
        IBaseFilter *src = NULL, *rend1 = NULL, *rend2 = NULL;
        hr = g_CoCreateInstance(&kCLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&src);
        CHECK(hr == S_OK && src != NULL, "CoCreateInstance AudioRecord hr=%#lx", (unsigned long)hr);
        hr = g_CoCreateInstance(&kCLSID_ACMWrapper, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&rend1);
        CHECK(hr == S_OK && rend1 != NULL, "CoCreateInstance ACMWrapper1 hr=%#lx", (unsigned long)hr);
        hr = g_CoCreateInstance(&kCLSID_ACMWrapper, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&rend2);
        CHECK(hr == S_OK && rend2 != NULL, "CoCreateInstance ACMWrapper2 hr=%#lx", (unsigned long)hr);

        IGraphBuilder *gb = NULL;
        if (src && rend1 && rend2) {
            /* RenderStream on CAPTURE interposes CLSID_SmartTee (FindPin "Input" + "Capture") */
            hr = cgb->lpVtbl->RenderStream(cgb, &kPIN_CATEGORY_CAPTURE, NULL, (IUnknown *)src, NULL, rend1);
            CHECK(hr == S_OK, "RenderStream CAPTURE (SmartTee interpose) hr=%#lx", (unsigned long)hr);

            /* Second RenderStream on PREVIEW exercises the already-connected SmartTee FindPin("Preview") path */
            hr = cgb->lpVtbl->RenderStream(cgb, &kPIN_CATEGORY_PREVIEW, NULL, (IUnknown *)src, NULL, rend2);
            CHECK(hr == (HRESULT)0x0004027E /* VFW_S_NOPREVIEWPIN */ || hr == S_OK,
                  "RenderStream PREVIEW (SmartTee preview pin) hr=%#lx", (unsigned long)hr);

            hr = cgb->lpVtbl->GetFiltergraph(cgb, &gb);
            CHECK(hr == S_OK && gb != NULL, "GetFiltergraph after RenderStream hr=%#lx", (unsigned long)hr);
            int found_tee = 0;
            if (gb) {
                IEnumFilters *ef = NULL;
                if (IGraphBuilder_EnumFilters(gb, &ef) == S_OK && ef) {
                    IBaseFilter *f = NULL;
                    while (IEnumFilters_Next(ef, 1, &f, NULL) == S_OK && f) {
                        CLSID cid;
                        memset(&cid, 0, sizeof(cid));
                        if (IBaseFilter_GetClassID(f, &cid) == S_OK && IsEqualGUID(&cid, &kCLSID_SmartTee))
                            found_tee++;
                        IBaseFilter_Release(f);
                    }
                    IEnumFilters_Release(ef);
                }
                IGraphBuilder_Release(gb);
            }
            CHECK(found_tee == 1, "Graph contains exactly 1 interposed SmartTee (got %d)", found_tee);
        }
        if (rend2) IBaseFilter_Release(rend2);
        if (rend1) IBaseFilter_Release(rend1);
        if (src) IBaseFilter_Release(src);
        cgb->lpVtbl->Release(cgb);
    }
}

/* ================================================================== 3. H46-AV-02: Handle Table & Registry MULTI_SZ */
typedef LONG NTSTATUS_T;
#define ST_SUCCESS           ((NTSTATUS_T)0x00000000)
#define ST_ACCESS_VIOLATION  ((NTSTATUS_T)0xC0000005)

typedef struct _RTL_HANDLE_T { struct _RTL_HANDLE_T *Next; } RTL_HANDLE_T;
typedef struct _RTL_HANDLE_TABLE_T {
    ULONG MaxHandleCount;
    ULONG HandleSize;
    ULONG Unused[2];
    void *NextFree;
    void *FirstHandle;
    void *ReservedMemory;
    void *MaxHandle;
} RTL_HANDLE_TABLE_T;

typedef NTSTATUS_T (WINAPI *pfn_QueryRegRoutine)(const WCHAR *, ULONG, void *, ULONG, void *, void *);
typedef struct _RTL_QUERY_REGISTRY_TABLE_T {
    pfn_QueryRegRoutine QueryRoutine;
    ULONG Flags;
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    void *DefaultData;
    ULONG DefaultLength;
} RTL_QUERY_REGISTRY_TABLE_T;

typedef void       (WINAPI *pfn_RtlInitializeHandleTable)(ULONG, ULONG, RTL_HANDLE_TABLE_T *);
typedef NTSTATUS_T (WINAPI *pfn_RtlDestroyHandleTable)(RTL_HANDLE_TABLE_T *);
typedef RTL_HANDLE_T *(WINAPI *pfn_RtlAllocateHandle)(RTL_HANDLE_TABLE_T *, ULONG *);
typedef BOOLEAN    (WINAPI *pfn_RtlFreeHandle)(RTL_HANDLE_TABLE_T *, RTL_HANDLE_T *);
typedef BOOLEAN    (WINAPI *pfn_RtlIsValidHandle)(const RTL_HANDLE_TABLE_T *, const RTL_HANDLE_T *);
typedef BOOLEAN    (WINAPI *pfn_RtlIsValidIndexHandle)(const RTL_HANDLE_TABLE_T *, ULONG, RTL_HANDLE_T **);
typedef NTSTATUS_T (WINAPI *pfn_RtlQueryRegistryValues)(ULONG, const WCHAR *, RTL_QUERY_REGISTRY_TABLE_T *, void *, void *);

static int g_msz_cb_count = 0;
static NTSTATUS_T WINAPI hostile_msz_cb(const WCHAR *name, ULONG type, void *data, ULONG len, void *ctx, void *entry_ctx)
{
    (void)name; (void)type; (void)data; (void)len; (void)entry_ctx;
    g_msz_cb_count++;
    if (g_msz_cb_count == 1 && ctx) {
        DWORD oldp = 0;
        VirtualProtect(ctx, 4096, PAGE_NOACCESS, &oldp);
    }
    return ST_SUCCESS;
}

static void test_h46_av02_rtl_ext(HMODULE nt, void *ro_page, void *na_page)
{
    pfn_RtlInitializeHandleTable init_ht = (pfn_RtlInitializeHandleTable)GetProcAddress(nt, "RtlInitializeHandleTable");
    pfn_RtlDestroyHandleTable    dest_ht = (pfn_RtlDestroyHandleTable)GetProcAddress(nt, "RtlDestroyHandleTable");
    pfn_RtlAllocateHandle        alloc_h = (pfn_RtlAllocateHandle)GetProcAddress(nt, "RtlAllocateHandle");
    pfn_RtlFreeHandle            free_h  = (pfn_RtlFreeHandle)GetProcAddress(nt, "RtlFreeHandle");
    pfn_RtlIsValidHandle         valid_h = (pfn_RtlIsValidHandle)GetProcAddress(nt, "RtlIsValidHandle");
    pfn_RtlIsValidIndexHandle    valid_i = (pfn_RtlIsValidIndexHandle)GetProcAddress(nt, "RtlIsValidIndexHandle");
    pfn_RtlQueryRegistryValues   qreg    = (pfn_RtlQueryRegistryValues)GetProcAddress(nt, "RtlQueryRegistryValues");
    CHECK(init_ht && dest_ht && alloc_h && free_h && valid_h && valid_i && qreg, "rtl_ext exports present");
    if (!init_ht || !dest_ht || !alloc_h || !free_h || !valid_h || !valid_i || !qreg) return;

    RTL_HANDLE_TABLE_T tab;
    init_ht(16, 32, &tab);
    ULONG idx = 99;
    RTL_HANDLE_T *h0 = alloc_h(&tab, &idx);
    CHECK(h0 != NULL && idx == 0, "RtlAllocateHandle h0=%p idx=%lu", (void *)h0, (unsigned long)idx);
    h0->Next = (RTL_HANDLE_T *)(uintptr_t)1;
    CHECK(valid_h(&tab, h0) == TRUE, "RtlIsValidHandle valid");
    RTL_HANDLE_T *out_h = NULL;
    CHECK(valid_i(&tab, 0, &out_h) == TRUE && out_h == h0, "RtlIsValidIndexHandle valid");

    /* Zero & tiny HandleSize must never host SIGFPE */
    RTL_HANDLE_TABLE_T bad = tab;
    bad.HandleSize = 0;
    CHECK(alloc_h(&bad, NULL) == NULL, "HandleSize=0 alloc returns NULL (no SIGFPE)");
    CHECK(free_h(&bad, h0) == FALSE, "HandleSize=0 free returns FALSE (no SIGFPE)");
    CHECK(valid_h(&bad, h0) == FALSE, "HandleSize=0 valid returns FALSE (no SIGFPE)");
    CHECK(valid_i(&bad, 0, &out_h) == FALSE, "HandleSize=0 valid_idx returns FALSE (no SIGFPE)");

    bad = tab;
    bad.HandleSize = 1;
    CHECK(alloc_h(&bad, NULL) == NULL, "HandleSize=1 alloc returns NULL");
    CHECK(free_h(&bad, h0) == FALSE, "HandleSize=1 free returns FALSE");

    /* Out-of-range / unmapped / misaligned NextFree must fail cleanly */
    bad = tab;
    bad.NextFree = na_page;
    CHECK(alloc_h(&bad, NULL) == NULL, "NextFree=na_page alloc returns NULL");
    bad = tab;
    bad.NextFree = (BYTE *)tab.FirstHandle + 1;
    CHECK(alloc_h(&bad, NULL) == NULL, "NextFree misaligned alloc returns NULL");
    bad = tab;
    bad.NextFree = tab.ReservedMemory;
    CHECK(alloc_h(&bad, NULL) == NULL, "NextFree==ReservedMemory alloc returns NULL");

    /* Exhausted ReservedMemory == MaxHandle with NextFree==NULL must not infinite-loop */
    bad = tab;
    bad.NextFree = NULL;
    bad.ReservedMemory = tab.MaxHandle;
    CHECK(alloc_h(&bad, NULL) == NULL, "Exhausted table returns NULL without loop");

    /* Faulting table / out pointer */
    CHECK(alloc_h((RTL_HANDLE_TABLE_T *)na_page, NULL) == NULL, "NA tab alloc");
    CHECK(alloc_h((RTL_HANDLE_TABLE_T *)ro_page, NULL) == NULL, "RO tab alloc");
    CHECK(valid_i(&tab, 0, (RTL_HANDLE_T **)ro_page) == FALSE, "RO valid_h fails cleanly");

    CHECK(free_h(&tab, h0) == TRUE, "RtlFreeHandle h0");
    CHECK(free_h(&tab, h0) == FALSE, "RtlFreeHandle double-free rejected");
    CHECK(dest_ht(&tab) == ST_SUCCESS, "RtlDestroyHandleTable");

    /* RtlQueryRegistryValues REG_MULTI_SZ DefaultData flipped PAGE_NOACCESS mid-callback */
    void *msz_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(msz_page != NULL, "VirtualAlloc msz_page");
    if (msz_page) {
        const WCHAR msz_data[] = L"one\0two\0three\0";
        memcpy(msz_page, msz_data, sizeof(msz_data));
        RTL_QUERY_REGISTRY_TABLE_T qtab[2];
        memset(qtab, 0, sizeof(qtab));
        qtab[0].QueryRoutine = hostile_msz_cb;
        qtab[0].Flags = 0;
        qtab[0].Name = L"NonExistentValue_H46_1440";
        qtab[0].DefaultType = REG_MULTI_SZ;
        qtab[0].DefaultData = msz_page;
        qtab[0].DefaultLength = (ULONG)sizeof(msz_data);
        g_msz_cb_count = 0;
        NTSTATUS_T st = qreg(5 /* RTL_REGISTRY_USER */, L"", qtab, msz_page, NULL);
        CHECK(g_msz_cb_count == 1 && st == ST_ACCESS_VIOLATION,
              "RtlQueryRegistryValues MULTI_SZ mid-callback NA fault cb=%d st=%#lx",
              g_msz_cb_count, (unsigned long)st);
        VirtualFree(msz_page, 0, MEM_RELEASE);
    }
}

/* ================================================================== 4. H46-AV-04: Rtl*MemoryStream */
typedef struct RTL_MEMORY_STREAM_T {
    const void *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void *FinalRelease;
    HANDLE ProcessHandle;
} RTL_MEMORY_STREAM_T;

typedef void    (WINAPI *pfn_RtlInitMemoryStream)(RTL_MEMORY_STREAM_T *);
typedef HRESULT (WINAPI *pfn_RtlQueryInterfaceMemoryStream)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *pfn_RtlAddRefMemoryStream)(void *);
typedef ULONG   (WINAPI *pfn_RtlReleaseMemoryStream)(void *);
typedef HRESULT (WINAPI *pfn_RtlReadMemoryStream)(void *, void *, ULONG, ULONG *);
typedef HRESULT (WINAPI *pfn_RtlSeekMemoryStream)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);

static void test_h46_av04_memstream(HMODULE nt, void *ro_page, void *na_page)
{
    pfn_RtlInitMemoryStream           init_ms = (pfn_RtlInitMemoryStream)GetProcAddress(nt, "RtlInitMemoryStream");
    pfn_RtlQueryInterfaceMemoryStream qi_ms   = (pfn_RtlQueryInterfaceMemoryStream)GetProcAddress(nt, "RtlQueryInterfaceMemoryStream");
    pfn_RtlAddRefMemoryStream         add_ms  = (pfn_RtlAddRefMemoryStream)GetProcAddress(nt, "RtlAddRefMemoryStream");
    pfn_RtlReleaseMemoryStream        rel_ms  = (pfn_RtlReleaseMemoryStream)GetProcAddress(nt, "RtlReleaseMemoryStream");
    pfn_RtlReadMemoryStream           read_ms = (pfn_RtlReadMemoryStream)GetProcAddress(nt, "RtlReadMemoryStream");
    pfn_RtlSeekMemoryStream           seek_ms = (pfn_RtlSeekMemoryStream)GetProcAddress(nt, "RtlSeekMemoryStream");
    CHECK(init_ms && qi_ms && add_ms && rel_ms && read_ms && seek_ms, "memstream exports present");
    if (!init_ms || !qi_ms || !add_ms || !rel_ms || !read_ms || !seek_ms) return;

    BYTE payload[16] = "0123456789ABCDEF";
    RTL_MEMORY_STREAM_T s;
    init_ms(&s);
    CHECK(ptr_is_guest_low(s.Vtbl), "RtlInitMemoryStream Vtbl=%p is <2 GiB guest ptr", s.Vtbl);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (s.Vtbl && VirtualQuery(s.Vtbl, &mbi, sizeof(mbi))) {
        CHECK((mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) == 0,
              "MemStream Vtbl page is read-only (protect=%#lx)", (unsigned long)mbi.Protect);
    }

    s.Begin = payload;
    s.Current = payload;
    s.End = payload + sizeof(payload);
    s.RefCount = 1;

    /* Valid Read + Seek */
    BYTE out[8] = {0};
    ULONG got = 0;
    HRESULT hr = read_ms(&s, out, 8, &got);
    CHECK(hr == S_OK && got == 8 && memcmp(out, "01234567", 8) == 0, "RtlReadMemoryStream valid");
    LARGE_INTEGER mv; mv.QuadPart = 0;
    ULARGE_INTEGER pos; pos.QuadPart = 99;
    hr = seek_ms(&s, mv, STREAM_SEEK_SET, &pos);
    CHECK(hr == S_OK && pos.QuadPart == 0, "RtlSeekMemoryStream reset");

    /* QI fault on RO/NA ppvObject must not leak RefCount */
    LONG before = s.RefCount;
    CHECK(qi_ms(&s, &kIID_IStream, (void **)ro_page) == E_POINTER, "QI RO ppvObject -> E_POINTER");
    CHECK(s.RefCount == before, "QI RO ppvObject kept RefCount=%ld (exp %ld)", (long)s.RefCount, (long)before);
    CHECK(qi_ms(&s, &kIID_IStream, (void **)na_page) == E_POINTER, "QI NA ppvObject -> E_POINTER");
    CHECK(s.RefCount == before, "QI NA ppvObject kept RefCount=%ld", (long)s.RefCount);
    void *iface = (void *)(uintptr_t)0x1234;
    CHECK(qi_ms(&s, &kIID_Bogus, &iface) == E_NOINTERFACE && iface == NULL, "QI unknown IID");
    CHECK(qi_ms(&s, &kIID_IStream, &iface) == S_OK && iface == &s && s.RefCount == before + 1, "QI valid IStream");
    CHECK(rel_ms(&s) == (ULONG)before, "Release back to before");

    /* Read faults: RO/NA Buffer, RO/NA BytesRead, NA This, NA stream backing memory */
    CHECK(read_ms(&s, ro_page, 8, &got) == E_POINTER, "Read RO Buffer");
    CHECK(read_ms(&s, na_page, 8, &got) == E_POINTER, "Read NA Buffer");
    CHECK(read_ms(&s, out, 8, (ULONG *)ro_page) == E_POINTER, "Read RO BytesRead");
    CHECK(read_ms(na_page, out, 8, &got) == E_INVALIDARG, "Read NA This");

    RTL_MEMORY_STREAM_T bad_s = s;
    bad_s.Begin = (BYTE *)na_page;
    bad_s.Current = (BYTE *)na_page;
    bad_s.End = (BYTE *)na_page + 16;
    hr = read_ms(&bad_s, out, 8, &got);
    CHECK(FAILED(hr) && got == 0 && bad_s.Current == (BYTE *)na_page,
          "Read NA backing buffer hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
}

int main(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ole32 != NULL && ntdll != NULL, "LoadLibrary ole32 & GetModuleHandle ntdll");
    if (!ole32 || !ntdll) return 1;

    g_CoInitializeEx   = (pfn_CoInitializeEx)GetProcAddress(ole32, "CoInitializeEx");
    g_CoUninitialize   = (pfn_CoUninitialize)GetProcAddress(ole32, "CoUninitialize");
    g_CoCreateInstance = (pfn_CoCreateInstance)GetProcAddress(ole32, "CoCreateInstance");
    g_CoTaskMemFree    = (pfn_CoTaskMemFree)GetProcAddress(ole32, "CoTaskMemFree");
    CHECK(g_CoInitializeEx && g_CoUninitialize && g_CoCreateInstance && g_CoTaskMemFree, "ole32 exports");
    if (!g_CoInitializeEx || !g_CoUninitialize || !g_CoCreateInstance || !g_CoTaskMemFree) return 1;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;

    HRESULT hr = g_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_h46_av01_filewriter(ro_page, na_page);
    test_h46_pko04_dshow_nonlaa();
    test_h46_av02_rtl_ext(ntdll, ro_page, na_page);
    test_h46_av04_memstream(ntdll, ro_page, na_page);

    g_CoUninitialize();
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H46_P0_AV01_02_DSH_RTL_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H46_P0_AV01_02_DSH_RTL_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
