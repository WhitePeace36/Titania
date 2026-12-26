/*
 * Hunt-13 Wave 10A-1 Regression Test (Session P0 Overflow, MFPlat P0 Deadlock,
 * CoreMessaging, MFWriter & MFSinks):
 *   - H13P-1  [P0]: WindowsConcatString 32-bit length wrap / huge alloc / bad buf probe
 *   - H13P-2  [P0]: MFSerializeAttributesToStream & MFDeserializeAttributesFromStream
 *                   LockStore unwind deadlock, VT_UNKNOWN leaks, unprobed PROPVARIANT ptrs
 *   - H13P-3  [P1]: CoreMessaging DispatcherQueue drain/shutdown/timer SEH unwind & leaks
 *   - H13P-4  [P1]: Sample::ConvertToContiguousBuffer/GetTotalLength/CopyToBuffer 32-bit
 *                   overflow, SEH unwind lock/pin leaks, faulting buffer ptrs
 *   - H13P-11 [P2]: MFWriter create_writer & CopyMft::ProcessOutput SEH unwind ref leaks
 *   - H13P-12 [P2]: MFSinks SetPresentationClock & ArchiveMediaSink SEH unwind ref leaks
 *   - H13P-13 [P2]: MFCreateD3D12SynchronizationObject out/riid probe & SEH unwind leaks,
 *                   D3D12SyncCommands SEH unwind ref leaks
 *   - H13P-17 [P2]: CoreMessaging MsgBlobCreateShared / MsgStringCreateShared OOM cap & probes
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE013A001u

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        (ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

/* Unmapped address (reserved with PAGE_NOACCESS so reading/writing faults) */
static void *g_bad_page = NULL;

/* ================================================================== Tracked IUnknown */
typedef struct {
    IUnknown iface;
    LONG ref;
} TrackUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&((TrackUnk *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((TrackUnk *)s)->ref); }
static ULONG WINAPI tu_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((TrackUnk *)s)->ref); }
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

/* ================================================================== H13P-1: WindowsConcatString */
typedef struct {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
} FakeHStringHeader;

typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, uint32_t, void **);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(void *);
typedef HRESULT (WINAPI *pfn_WindowsConcatString)(void *, void *, void **);
typedef const WCHAR *(WINAPI *pfn_WindowsGetStringRawBuffer)(void *, uint32_t *);

static void test_h13p1_hstring_concat(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;
    pfn_WindowsCreateString fn_create = (pfn_WindowsCreateString)(void *)GetProcAddress(cb, "WindowsCreateString");
    pfn_WindowsDeleteString fn_del = (pfn_WindowsDeleteString)(void *)GetProcAddress(cb, "WindowsDeleteString");
    pfn_WindowsConcatString fn_concat = (pfn_WindowsConcatString)(void *)GetProcAddress(cb, "WindowsConcatString");
    pfn_WindowsGetStringRawBuffer fn_raw = (pfn_WindowsGetStringRawBuffer)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    CHECK(fn_create && fn_del && fn_concat && fn_raw, "combase HSTRING exports");
    if (!fn_create || !fn_del || !fn_concat || !fn_raw) return;

    /* Valid concat sanity */
    void *sa = NULL, *sb = NULL, *sc = NULL;
    CHECK(fn_create(L"hello", 5, &sa) == S_OK, "create sa");
    CHECK(fn_create(L" world", 6, &sb) == S_OK, "create sb");
    CHECK(fn_concat(sa, sb, &sc) == S_OK && sc != NULL, "valid concat");
    if (sc) {
        uint32_t len = 0;
        const WCHAR *raw = fn_raw(sc, &len);
        CHECK(len == 11 && memcmp(raw, L"hello world", 22) == 0, "valid concat content len=%u", len);
        fn_del(sc);
    }
    if (sa) fn_del(sa);
    if (sb) fn_del(sb);

    /* Crafted reference HSTRING_HEADERs whose lengths wrap 32-bit uint32_t (0x80000001 + 0x80000001 == 2) */
    WCHAR dummy[8] = L"abcd";
    FakeHStringHeader ha = { 1, 0x80000001u, { 0, 0 }, dummy };
    FakeHStringHeader hb = { 1, 0x80000001u, { 0, 0 }, dummy };
    void *out = (void *)(uintptr_t)0x1234;
    HRESULT hr = E_FAIL;
    int caught = CATCH_EXC(hr = fn_concat(&ha, &hb, &out));
    CHECK(!caught && hr == E_OUTOFMEMORY && out == NULL,
          "H13P-1 wrap concat: caught=%d hr=0x%08lx out=%p", caught, (unsigned long)hr, out);

    /* Non-wrapping excessive lengths (0x30000000 + 0x30000000 > max) -> E_OUTOFMEMORY, no abort */
    ha.len = 0x30000000u;
    hb.len = 0x30000000u;
    out = (void *)(uintptr_t)0x1234;
    caught = CATCH_EXC(hr = fn_concat(&ha, &hb, &out));
    CHECK(!caught && hr == E_OUTOFMEMORY && out == NULL,
          "H13P-1 huge concat: caught=%d hr=0x%08lx out=%p", caught, (unsigned long)hr, out);

    /* Bad unmapped buffer pointer in reference HSTRING */
    ha.len = 4; ha.buf = (const WCHAR *)g_bad_page;
    hb.len = 4; hb.buf = dummy;
    out = (void *)(uintptr_t)0x1234;
    caught = CATCH_EXC(hr = fn_concat(&ha, &hb, &out));
    CHECK(!caught && FAILED(hr) && out == NULL,
          "H13P-1 bad buf concat: caught=%d hr=0x%08lx out=%p", caught, (unsigned long)hr, out);
}

/* ================================================================== Minimal MF C interfaces */
DEFINE_GUID(T_IID_IMFAttributes, 0x2cd2d921, 0xc447, 0x44a7, 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3);
DEFINE_GUID(T_IID_IMFMediaType, 0x44ae0fa8, 0xea31, 0x4109, 0x8d, 0x2e, 0x4c, 0xae, 0x49, 0x97, 0xc5, 0x55);
DEFINE_GUID(T_IID_IMFMediaBuffer, 0x045fa593, 0x8799, 0x42b8, 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07);
DEFINE_GUID(T_IID_IMFSample, 0xc40a00f2, 0xb93a, 0x4d80, 0xae, 0x8c, 0x5a, 0x1c, 0x63, 0x4f, 0x58, 0xe4);
DEFINE_GUID(T_IID_IMFByteStream, 0xad4c1b00, 0x4bf7, 0x422f, 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d);
DEFINE_GUID(T_IID_IMFSinkWriterEx, 0x588d72ab, 0x5bc1, 0x496a, 0x87, 0x14, 0xb7, 0x06, 0x17, 0x14, 0x1b, 0x25);
DEFINE_GUID(T_IID_IMFMediaSink, 0x6ef2a660, 0x47c0, 0x4666, 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c);
DEFINE_GUID(T_IID_IMFPresentationClock, 0x868ce85c, 0x8ea9, 0x4f55, 0xab, 0x82, 0xb0, 0x09, 0xa9, 0x10, 0xa8, 0x05);
DEFINE_GUID(T_IID_ID3D12Device, 0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
DEFINE_GUID(T_IID_ID3D12Fence, 0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);
DEFINE_GUID(T_IID_IMFD3D12SyncObj, 0x802302b0, 0x82de, 0x45e1, 0xb4, 0x21, 0xf1, 0x9e, 0xe5, 0xbd, 0xaf, 0x23);
DEFINE_GUID(T_IID_IMFD3D12SyncCmds, 0x09d0f835, 0x92ff, 0x4e53, 0x8e, 0xfa, 0x40, 0xfa, 0xa5, 0x51, 0xf2, 0x33);

DEFINE_GUID(T_MF_TRANSCODE_CONTAINERTYPE, 0x150ff23f, 0x4abc, 0x478b, 0xac, 0x4f, 0xe1, 0x91, 0x6f, 0xba, 0x1c, 0xca);
DEFINE_GUID(T_MF_SW_CB, 0x48cb183e, 0x7b0b, 0x46f4, 0x82, 0x2e, 0x5e, 0x1d, 0x2d, 0xda, 0x43, 0x54);
DEFINE_GUID(T_IID_IMFSinkWriterCallback, 0x666f76de, 0x33d2, 0x41b9, 0xa4, 0x58, 0x29, 0xed, 0x0a, 0x97, 0x2c, 0x58);
DEFINE_GUID(T_MFAudioFormat_AAC, 0x00001610, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MFAudioFormat_FLAC, 0x0000f1ac, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MFTranscodeContainerType_WAVE, 0x64c3453c, 0x0f26, 0x4741, 0xbe, 0x63, 0x87, 0xbd, 0xf8, 0xbb, 0x93, 0x5b);
DEFINE_GUID(T_MF_MT_MAJOR_TYPE, 0x48eba18e, 0xf8c9, 0x4687, 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f);
DEFINE_GUID(T_MF_MT_SUBTYPE, 0xf7e34c9a, 0x42e8, 0x4714, 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5);
DEFINE_GUID(T_MFMediaType_Audio, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MFAudioFormat_PCM, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(T_MF_MT_AUDIO_NUM_CHANNELS, 0x37e48bf5, 0x645e, 0x4c5b, 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a);
DEFINE_GUID(T_MF_MT_AUDIO_SAMPLES_PER_SECOND, 0x5faeeae7, 0x0290, 0x4c31, 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba);
DEFINE_GUID(T_MF_MT_AUDIO_BITS_PER_SAMPLE, 0xf2deb57f, 0x40fa, 0x4764, 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69);
DEFINE_GUID(T_MF_MT_AUDIO_BLOCK_ALIGNMENT, 0x322de230, 0x9eeb, 0x43bd, 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d);
DEFINE_GUID(T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 0x1aab75c8, 0xcfef, 0x451c, 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31);
DEFINE_GUID(T_TEST_KEY1, 0x11111111, 0x2222, 0x3333, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb);
DEFINE_GUID(T_TEST_KEY2, 0x22222222, 0x3333, 0x4444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);

typedef struct T_IMFAttributes T_IMFAttributes;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFAttributes *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFAttributes *);
    ULONG   (WINAPI *Release)(T_IMFAttributes *);
    HRESULT (WINAPI *GetItem)(T_IMFAttributes *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(T_IMFAttributes *, REFGUID, DWORD *);
    HRESULT (WINAPI *CompareItem)(T_IMFAttributes *, REFGUID, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(T_IMFAttributes *, T_IMFAttributes *, int, BOOL *);
    HRESULT (WINAPI *GetUINT32)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(T_IMFAttributes *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(T_IMFAttributes *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(T_IMFAttributes *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(T_IMFAttributes *, REFGUID, WCHAR *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(T_IMFAttributes *, REFGUID, WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(T_IMFAttributes *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(T_IMFAttributes *, REFGUID, BYTE *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(T_IMFAttributes *, REFGUID, BYTE **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(T_IMFAttributes *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(T_IMFAttributes *, REFGUID, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(T_IMFAttributes *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(T_IMFAttributes *);
    HRESULT (WINAPI *SetUINT32)(T_IMFAttributes *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(T_IMFAttributes *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(T_IMFAttributes *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(T_IMFAttributes *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(T_IMFAttributes *, REFGUID, const WCHAR *);
    HRESULT (WINAPI *SetBlob)(T_IMFAttributes *, REFGUID, const BYTE *, UINT32);
    HRESULT (WINAPI *SetUnknown)(T_IMFAttributes *, REFGUID, IUnknown *);
    HRESULT (WINAPI *LockStore)(T_IMFAttributes *);
    HRESULT (WINAPI *UnlockStore)(T_IMFAttributes *);
    HRESULT (WINAPI *GetCount)(T_IMFAttributes *, UINT32 *);
    HRESULT (WINAPI *GetItemByIndex)(T_IMFAttributes *, UINT32, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *CopyAllItems)(T_IMFAttributes *, T_IMFAttributes *);
} T_IMFAttributesVtbl;
struct T_IMFAttributes { const T_IMFAttributesVtbl *lpVtbl; };

typedef struct T_IMFMediaBuffer T_IMFMediaBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFMediaBuffer *);
    ULONG   (WINAPI *Release)(T_IMFMediaBuffer *);
    HRESULT (WINAPI *Lock)(T_IMFMediaBuffer *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(T_IMFMediaBuffer *);
    HRESULT (WINAPI *GetCurrentLength)(T_IMFMediaBuffer *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(T_IMFMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_IMFMediaBuffer *, DWORD *);
} T_IMFMediaBufferVtbl;
struct T_IMFMediaBuffer { const T_IMFMediaBufferVtbl *lpVtbl; };

typedef struct T_IMFSample T_IMFSample;
typedef struct {
    T_IMFAttributesVtbl base;
    HRESULT (WINAPI *GetSampleFlags)(T_IMFSample *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(T_IMFSample *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(T_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(T_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(T_IMFSample *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(T_IMFSample *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(T_IMFSample *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(T_IMFSample *, DWORD, T_IMFMediaBuffer **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(T_IMFSample *, T_IMFMediaBuffer **);
    HRESULT (WINAPI *AddBuffer)(T_IMFSample *, T_IMFMediaBuffer *);
    HRESULT (WINAPI *RemoveBufferByIndex)(T_IMFSample *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(T_IMFSample *);
    HRESULT (WINAPI *GetTotalLength)(T_IMFSample *, DWORD *);
    HRESULT (WINAPI *CopyToBuffer)(T_IMFSample *, T_IMFMediaBuffer *);
} T_IMFSampleVtbl;
struct T_IMFSample { const T_IMFSampleVtbl *lpVtbl; };

/* ================================================================== H13P-2: MFSerialize/DeserializeAttributes */
typedef struct {
    T_IMFAttributes iface;
    LONG ref;
    T_IMFAttributes *inner;
    int throw_on_get_idx;       /* >= 0: raise SEH on GetItemByIndex(idx) */
    int bad_pv_mode;            /* 1..3=unmapped ptr, 4=oversized valid blob, 5=oversized valid wstr */
    int throw_on_set_u32;
    int throw_on_copy_all;
    int throw_on_get_guid_n;    /* throw on N-th GetGUID (1-based) */
    int get_guid_calls;
    void *oversized_ptr;
} WrapAttr;

static HRESULT WINAPI wa_qi(T_IMFAttributes *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFAttributes) || IsEqualIID(iid, &T_IID_IMFMediaType)) {
        InterlockedIncrement(&((WrapAttr *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wa_addref(T_IMFAttributes *s) { return (ULONG)InterlockedIncrement(&((WrapAttr *)s)->ref); }
static ULONG WINAPI wa_release(T_IMFAttributes *s) { return (ULONG)InterlockedDecrement(&((WrapAttr *)s)->ref); }
static HRESULT WINAPI wa_GetItem(T_IMFAttributes *s, REFGUID k, PROPVARIANT *v) { return ((WrapAttr *)s)->inner->lpVtbl->GetItem(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_GetItemType(T_IMFAttributes *s, REFGUID k, DWORD *t) { return ((WrapAttr *)s)->inner->lpVtbl->GetItemType(((WrapAttr *)s)->inner, k, t); }
static HRESULT WINAPI wa_CompareItem(T_IMFAttributes *s, REFGUID k, const PROPVARIANT *v, BOOL *r) { return ((WrapAttr *)s)->inner->lpVtbl->CompareItem(((WrapAttr *)s)->inner, k, v, r); }
static HRESULT WINAPI wa_Compare(T_IMFAttributes *s, T_IMFAttributes *o, int m, BOOL *r) { return ((WrapAttr *)s)->inner->lpVtbl->Compare(((WrapAttr *)s)->inner, o, m, r); }
static HRESULT WINAPI wa_GetUINT32(T_IMFAttributes *s, REFGUID k, UINT32 *v) { return ((WrapAttr *)s)->inner->lpVtbl->GetUINT32(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_GetUINT64(T_IMFAttributes *s, REFGUID k, UINT64 *v) { return ((WrapAttr *)s)->inner->lpVtbl->GetUINT64(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_GetDouble(T_IMFAttributes *s, REFGUID k, double *v) { return ((WrapAttr *)s)->inner->lpVtbl->GetDouble(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_GetGUID(T_IMFAttributes *s, REFGUID k, GUID *v)
{
    WrapAttr *w = (WrapAttr *)s;
    w->get_guid_calls++;
    if (w->throw_on_get_guid_n > 0 && w->get_guid_calls == w->throw_on_get_guid_n)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return w->inner->lpVtbl->GetGUID(w->inner, k, v);
}
static HRESULT WINAPI wa_GetStringLength(T_IMFAttributes *s, REFGUID k, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetStringLength(((WrapAttr *)s)->inner, k, l); }
static HRESULT WINAPI wa_GetString(T_IMFAttributes *s, REFGUID k, WCHAR *b, UINT32 sz, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetString(((WrapAttr *)s)->inner, k, b, sz, l); }
static HRESULT WINAPI wa_GetAllocatedString(T_IMFAttributes *s, REFGUID k, WCHAR **b, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetAllocatedString(((WrapAttr *)s)->inner, k, b, l); }
static HRESULT WINAPI wa_GetBlobSize(T_IMFAttributes *s, REFGUID k, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetBlobSize(((WrapAttr *)s)->inner, k, l); }
static HRESULT WINAPI wa_GetBlob(T_IMFAttributes *s, REFGUID k, BYTE *b, UINT32 sz, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetBlob(((WrapAttr *)s)->inner, k, b, sz, l); }
static HRESULT WINAPI wa_GetAllocatedBlob(T_IMFAttributes *s, REFGUID k, BYTE **b, UINT32 *l) { return ((WrapAttr *)s)->inner->lpVtbl->GetAllocatedBlob(((WrapAttr *)s)->inner, k, b, l); }
static HRESULT WINAPI wa_GetUnknown(T_IMFAttributes *s, REFGUID k, REFIID i, void **o) { return ((WrapAttr *)s)->inner->lpVtbl->GetUnknown(((WrapAttr *)s)->inner, k, i, o); }
static HRESULT WINAPI wa_SetItem(T_IMFAttributes *s, REFGUID k, const PROPVARIANT *v) { return ((WrapAttr *)s)->inner->lpVtbl->SetItem(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_DeleteItem(T_IMFAttributes *s, REFGUID k) { return ((WrapAttr *)s)->inner->lpVtbl->DeleteItem(((WrapAttr *)s)->inner, k); }
static HRESULT WINAPI wa_DeleteAllItems(T_IMFAttributes *s) { return ((WrapAttr *)s)->inner->lpVtbl->DeleteAllItems(((WrapAttr *)s)->inner); }
static HRESULT WINAPI wa_SetUINT32(T_IMFAttributes *s, REFGUID k, UINT32 v)
{
    WrapAttr *w = (WrapAttr *)s;
    if (w->throw_on_set_u32) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return w->inner->lpVtbl->SetUINT32(w->inner, k, v);
}
static HRESULT WINAPI wa_SetUINT64(T_IMFAttributes *s, REFGUID k, UINT64 v) { return ((WrapAttr *)s)->inner->lpVtbl->SetUINT64(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_SetDouble(T_IMFAttributes *s, REFGUID k, double v) { return ((WrapAttr *)s)->inner->lpVtbl->SetDouble(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_SetGUID(T_IMFAttributes *s, REFGUID k, REFGUID v) { return ((WrapAttr *)s)->inner->lpVtbl->SetGUID(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_SetString(T_IMFAttributes *s, REFGUID k, const WCHAR *v) { return ((WrapAttr *)s)->inner->lpVtbl->SetString(((WrapAttr *)s)->inner, k, v); }
static HRESULT WINAPI wa_SetBlob(T_IMFAttributes *s, REFGUID k, const BYTE *b, UINT32 l) { return ((WrapAttr *)s)->inner->lpVtbl->SetBlob(((WrapAttr *)s)->inner, k, b, l); }
static HRESULT WINAPI wa_SetUnknown(T_IMFAttributes *s, REFGUID k, IUnknown *u) { return ((WrapAttr *)s)->inner->lpVtbl->SetUnknown(((WrapAttr *)s)->inner, k, u); }
static HRESULT WINAPI wa_LockStore(T_IMFAttributes *s) { return ((WrapAttr *)s)->inner->lpVtbl->LockStore(((WrapAttr *)s)->inner); }
static HRESULT WINAPI wa_UnlockStore(T_IMFAttributes *s) { return ((WrapAttr *)s)->inner->lpVtbl->UnlockStore(((WrapAttr *)s)->inner); }
static HRESULT WINAPI wa_GetCount(T_IMFAttributes *s, UINT32 *c)
{
    WrapAttr *w = (WrapAttr *)s;
    if (w->bad_pv_mode) { *c = 1; return S_OK; }
    return w->inner->lpVtbl->GetCount(w->inner, c);
}
static HRESULT WINAPI wa_GetItemByIndex(T_IMFAttributes *s, UINT32 i, GUID *k, PROPVARIANT *pv)
{
    WrapAttr *w = (WrapAttr *)s;
    if (w->bad_pv_mode) {
        *k = T_TEST_KEY1;
        memset(pv, 0, sizeof(*pv));
        if (w->bad_pv_mode == 1) { pv->vt = VT_CLSID; pv->puuid = (CLSID *)g_bad_page; }
        else if (w->bad_pv_mode == 2) { pv->vt = VT_LPWSTR; pv->pwszVal = (LPWSTR)g_bad_page; }
        else if (w->bad_pv_mode == 3) { pv->vt = VT_VECTOR | VT_UI1; pv->caub.cElems = 16; pv->caub.pElems = (unsigned char *)g_bad_page; }
        else if (w->bad_pv_mode == 4) {
            pv->vt = VT_VECTOR | VT_UI1;
            pv->caub.cElems = 65u * 1024u * 1024u;
            pv->caub.pElems = (unsigned char *)w->oversized_ptr;
        } else if (w->bad_pv_mode == 5) {
            pv->vt = VT_LPWSTR;
            pv->pwszVal = (LPWSTR)w->oversized_ptr;
        }
        return S_OK;
    }
    if (w->throw_on_get_idx >= 0 && (int)i == w->throw_on_get_idx)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return w->inner->lpVtbl->GetItemByIndex(w->inner, i, k, pv);
}
static HRESULT WINAPI wa_CopyAllItems(T_IMFAttributes *s, T_IMFAttributes *dst)
{
    WrapAttr *w = (WrapAttr *)s;
    if (w->throw_on_copy_all) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return w->inner->lpVtbl->CopyAllItems(w->inner, dst);
}
static const T_IMFAttributesVtbl g_wa_vtbl = {
    wa_qi, wa_addref, wa_release, wa_GetItem, wa_GetItemType, wa_CompareItem, wa_Compare,
    wa_GetUINT32, wa_GetUINT64, wa_GetDouble, wa_GetGUID, wa_GetStringLength, wa_GetString,
    wa_GetAllocatedString, wa_GetBlobSize, wa_GetBlob, wa_GetAllocatedBlob, wa_GetUnknown,
    wa_SetItem, wa_DeleteItem, wa_DeleteAllItems, wa_SetUINT32, wa_SetUINT64, wa_SetDouble,
    wa_SetGUID, wa_SetString, wa_SetBlob, wa_SetUnknown, wa_LockStore, wa_UnlockStore,
    wa_GetCount, wa_GetItemByIndex, wa_CopyAllItems
};

static DWORD WINAPI lock_probe_thread(void *arg)
{
    T_IMFAttributes *a = (T_IMFAttributes *)arg;
    if (a->lpVtbl->LockStore(a) == S_OK) {
        a->lpVtbl->UnlockStore(a);
        return 1;
    }
    return 0;
}

static int verify_store_not_deadlocked(T_IMFAttributes *a)
{
    HANDLE th = CreateThread(NULL, 0, lock_probe_thread, a, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 1200);
    DWORD ec = 0;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    else TerminateThread(th, 0);
    CloseHandle(th);
    return (w == WAIT_OBJECT_0 && ec == 1);
}

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(T_IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(T_IMFAttributes **);
typedef HRESULT (WINAPI *pfn_MFCreateSample)(T_IMFSample **);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, T_IMFMediaBuffer **);
typedef HRESULT (WINAPI *pfn_MFSerializeAttributesToStream)(T_IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFDeserializeAttributesFromStream)(T_IMFAttributes *, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_MFCreateD3D12Sync)(IUnknown *, REFIID, void **);

static HMODULE g_mfplat = NULL;

static void test_h13p2_serialize_deadlock(void)
{
    pfn_MFCreateAttributes fn_attr = (pfn_MFCreateAttributes)(void *)GetProcAddress(g_mfplat, "MFCreateAttributes");
    pfn_MFSerializeAttributesToStream fn_ser = (pfn_MFSerializeAttributesToStream)(void *)GetProcAddress(g_mfplat, "MFSerializeAttributesToStream");
    pfn_MFDeserializeAttributesFromStream fn_deser = (pfn_MFDeserializeAttributesFromStream)(void *)GetProcAddress(g_mfplat, "MFDeserializeAttributesFromStream");
    CHECK(fn_attr && fn_ser && fn_deser, "mfplat serialize exports");
    if (!fn_attr || !fn_ser || !fn_deser) return;

    /* 2a: Serialize SEH unwind -> must unlock store and not leak VT_UNKNOWN */
    T_IMFAttributes *inner = NULL;
    CHECK(fn_attr(&inner, 4) == S_OK && inner, "create inner attr");
    TrackUnk unk = { { &g_tu_vtbl }, 1 };
    CHECK(inner->lpVtbl->SetUnknown(inner, &T_TEST_KEY1, &unk.iface) == S_OK, "SetUnknown");
    CHECK(inner->lpVtbl->SetUINT32(inner, &T_TEST_KEY2, 42) == S_OK, "SetUINT32");
    LONG ref_before = unk.ref;

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");

    WrapAttr wa = { { &g_wa_vtbl }, 1, inner, 1, 0, 0, 0, 0, 0 };
    int caught = CATCH_EXC(fn_ser(&wa.iface, 1 /* UNKNOWN_BYREF */, stm));
    CHECK(caught == 1 && g_caught_code == TEST_EXC_CODE, "H13P-2a ser SEH caught=%d", caught);
    CHECK(verify_store_not_deadlocked(inner), "H13P-2a inner store unlocked after ser SEH");
    CHECK(unk.ref == ref_before, "H13P-2a VT_UNKNOWN refcount=%ld expected=%ld", (long)unk.ref, (long)ref_before);

    /* 2b: Serialize unprobed PROPVARIANT pointers (VT_CLSID, VT_LPWSTR, VT_VECTOR|VT_UI1) */
    for (int mode = 1; mode <= 3; mode++) {
        WrapAttr wb = { { &g_wa_vtbl }, 1, inner, -1, mode, 0, 0, 0, 0, NULL };
        HRESULT hr = S_OK;
        caught = CATCH_EXC(hr = fn_ser(&wb.iface, 0, stm));
        CHECK(!caught && FAILED(hr), "H13P-2b bad pv mode=%d caught=%d hr=0x%08lx", mode, caught, (unsigned long)hr);
        CHECK(verify_store_not_deadlocked(inner), "H13P-2b store unlocked after mode=%d", mode);
    }

    /* 2b-R1: Oversized valid CoTaskMemAlloc blob & wstr rejected with E_INVALIDARG AND freed (no leak) */
    IMalloc *im = NULL;
    CHECK(CoGetMalloc(1, &im) == S_OK && im, "H13P-2b-R1 CoGetMalloc");
    if (im) {
        void *ov_blob = CoTaskMemAlloc(64);
        CHECK(ov_blob != NULL && IMalloc_DidAlloc(im, ov_blob) == 1, "H13P-2b-R1 alloc ov_blob");
        if (ov_blob) {
            memset(ov_blob, 0x5A, 64);
            WrapAttr wb4 = { { &g_wa_vtbl }, 1, inner, -1, 4, 0, 0, 0, 0, ov_blob };
            HRESULT hr = S_OK;
            caught = CATCH_EXC(hr = fn_ser(&wb4.iface, 0, stm));
            CHECK(!caught && hr == E_INVALIDARG && IMalloc_DidAlloc(im, ov_blob) == 0,
                  "H13P-2b-R1 oversized blob freed caught=%d hr=0x%08lx did=%d", caught, (unsigned long)hr, IMalloc_DidAlloc(im, ov_blob));
            CHECK(verify_store_not_deadlocked(inner), "H13P-2b-R1 store unlocked after ov_blob");
        }
        size_t big_w = (64u * 1024u * 1024u) / sizeof(WCHAR) + 4u;
        WCHAR *ov_str = (WCHAR *)CoTaskMemAlloc(big_w * sizeof(WCHAR));
        CHECK(ov_str != NULL && IMalloc_DidAlloc(im, ov_str) == 1, "H13P-2b-R1 alloc ov_str");
        if (ov_str) {
            for (size_t i = 0; i + 1 < big_w; i++) ov_str[i] = L'A';
            ov_str[big_w - 1] = 0;
            IStream *big_stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &big_stm) == S_OK && big_stm, "H13P-2b-R1 create big_stm");
            if (big_stm) {
                WrapAttr wb5 = { { &g_wa_vtbl }, 1, inner, -1, 5, 0, 0, 0, 0, ov_str };
                HRESULT hr = S_OK;
                caught = CATCH_EXC(hr = fn_ser(&wb5.iface, 0, big_stm));
                STATSTG st = { 0 };
                HRESULT shr = IStream_Stat(big_stm, &st, STATFLAG_NONAME);
                /* Release big_stm before DidAlloc: its >64 MiB HGLOBAL can reuse ov_str's freed VA on i386. */
                IStream_Release(big_stm);
                CHECK(!caught && hr == S_OK && shr == S_OK && st.cbSize.QuadPart >= (ULONGLONG)(big_w * sizeof(WCHAR)) &&
                      IMalloc_DidAlloc(im, ov_str) == 0,
                      "H13P-2b-R1 >64MiB valid wstr serialized & freed caught=%d hr=0x%08lx shr=0x%08lx sz=%llu did=%d",
                      caught, (unsigned long)hr, (unsigned long)shr, (unsigned long long)st.cbSize.QuadPart,
                      IMalloc_DidAlloc(im, ov_str));
                CHECK(verify_store_not_deadlocked(inner), "H13P-2b-R1 store unlocked after ov_str");
            }
        }
        IMalloc_Release(im);
    }

    /* 2c: Deserialize SEH unwind -> must unlock store and release unmarshaled VT_UNKNOWN */
    LARGE_INTEGER z = { { 0 } };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    ref_before = unk.ref;
    CHECK(fn_ser(inner, 1, stm) == S_OK, "H13P-2c valid serialize");
    CHECK(unk.ref == ref_before + 1, "H13P-2c marshal holds 1 ref=%ld exp=%ld", (long)unk.ref, (long)(ref_before + 1));
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    T_IMFAttributes *dst_inner = NULL;
    CHECK(fn_attr(&dst_inner, 4) == S_OK && dst_inner, "H13P-2c create dst_inner");
    WrapAttr wd = { { &g_wa_vtbl }, 1, dst_inner, -1, 0, 1, 0, 0, 0 };
    caught = CATCH_EXC(fn_deser(&wd.iface, 1, stm));
    CHECK(caught == 1 && g_caught_code == TEST_EXC_CODE, "H13P-2c deser SEH caught=%d", caught);
    CHECK(verify_store_not_deadlocked(dst_inner), "H13P-2c dst_inner unlocked after deser SEH");
    dst_inner->lpVtbl->DeleteAllItems(dst_inner);
    CHECK(unk.ref == ref_before, "H13P-2c deser VT_UNKNOWN ref=%ld expected=%ld", (long)unk.ref, (long)ref_before);

    dst_inner->lpVtbl->Release(dst_inner);
    IStream_Release(stm);
    inner->lpVtbl->Release(inner);
    CHECK(unk.ref == 1, "H13P-2 final TrackUnk ref=%ld", (long)unk.ref);
}

/* ================================================================== H13P-4: Sample buffers */
typedef struct {
    T_IMFMediaBuffer iface;
    LONG ref;
    DWORD cur_len;
    DWORD max_len;
    BYTE *data;
    int throw_len;
    int throw_lock;
    LONG locks;
    LONG unlocks;
} MockBuf;

static HRESULT WINAPI mb_qi(T_IMFMediaBuffer *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFMediaBuffer)) {
        InterlockedIncrement(&((MockBuf *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(T_IMFMediaBuffer *s) { return (ULONG)InterlockedIncrement(&((MockBuf *)s)->ref); }
static ULONG WINAPI mb_release(T_IMFMediaBuffer *s) { return (ULONG)InterlockedDecrement(&((MockBuf *)s)->ref); }
static HRESULT WINAPI mb_lock(T_IMFMediaBuffer *s, BYTE **p, DWORD *mx, DWORD *cur)
{
    MockBuf *m = (MockBuf *)s;
    if (m->throw_lock) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    InterlockedIncrement(&m->locks);
    if (p) *p = m->data;
    if (mx) *mx = m->max_len;
    if (cur) *cur = m->cur_len;
    return S_OK;
}
static HRESULT WINAPI mb_unlock(T_IMFMediaBuffer *s)
{
    InterlockedIncrement(&((MockBuf *)s)->unlocks);
    return S_OK;
}
static HRESULT WINAPI mb_get_len(T_IMFMediaBuffer *s, DWORD *len)
{
    MockBuf *m = (MockBuf *)s;
    if (m->throw_len) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    *len = m->cur_len;
    return S_OK;
}
static HRESULT WINAPI mb_set_len(T_IMFMediaBuffer *s, DWORD len)
{
    ((MockBuf *)s)->cur_len = len;
    return S_OK;
}
static HRESULT WINAPI mb_get_max(T_IMFMediaBuffer *s, DWORD *len)
{
    *len = ((MockBuf *)s)->max_len;
    return S_OK;
}
static const T_IMFMediaBufferVtbl g_mb_vtbl = { mb_qi, mb_addref, mb_release, mb_lock, mb_unlock, mb_get_len, mb_set_len, mb_get_max };

static void test_h13p4_sample_buffers(void)
{
    pfn_MFCreateSample fn_samp = (pfn_MFCreateSample)(void *)GetProcAddress(g_mfplat, "MFCreateSample");
    CHECK(fn_samp != NULL, "MFCreateSample");
    if (!fn_samp) return;

    /* 4a: 32-bit total length overflow (0x80000010 + 0x80000010) */
    T_IMFSample *s = NULL;
    CHECK(fn_samp(&s) == S_OK && s, "create sample 4a");
    BYTE d1[16] = { 1 }, d2[16] = { 2 }, dst_mem[64] = { 0 };
    MockBuf b1 = { { &g_mb_vtbl }, 1, 0x80000010u, 0x80000010u, d1, 0, 0, 0, 0 };
    MockBuf b2 = { { &g_mb_vtbl }, 1, 0x80000010u, 0x80000010u, d2, 0, 0, 0, 0 };
    MockBuf dst = { { &g_mb_vtbl }, 1, 0, sizeof(dst_mem), dst_mem, 0, 0, 0, 0 };
    s->lpVtbl->AddBuffer(s, &b1.iface);
    s->lpVtbl->AddBuffer(s, &b2.iface);

    DWORD tot = 0;
    HRESULT hr = s->lpVtbl->GetTotalLength(s, &tot);
    CHECK(FAILED(hr), "H13P-4a GetTotalLength overflow hr=0x%08lx tot=%lu", (unsigned long)hr, (unsigned long)tot);

    T_IMFMediaBuffer *contig = NULL;
    hr = s->lpVtbl->ConvertToContiguousBuffer(s, &contig);
    CHECK(hr == E_OUTOFMEMORY && contig == NULL, "H13P-4a ConvertToContiguousBuffer overflow hr=0x%08lx", (unsigned long)hr);
    if (contig) contig->lpVtbl->Release(contig);

    hr = s->lpVtbl->CopyToBuffer(s, &dst.iface);
    CHECK(hr == (HRESULT)0xC00D36B1u /* MF_E_BUFFERTOOSMALL */ && dst.locks == dst.unlocks,
          "H13P-4a CopyToBuffer overflow hr=0x%08lx locks=%ld unlocks=%ld", (unsigned long)hr, (long)dst.locks, (long)dst.unlocks);
    s->lpVtbl->base.Release((T_IMFAttributes *)s);
    CHECK(b1.ref == 1 && b2.ref == 1, "H13P-4a refs b1=%ld b2=%ld", (long)b1.ref, (long)b2.ref);

    /* 4b: SEH unwind during Lock / GetCurrentLength -> dst unlocked & UnkBox pins not leaked */
    s = NULL;
    CHECK(fn_samp(&s) == S_OK && s, "create sample 4b");
    MockBuf c1 = { { &g_mb_vtbl }, 1, 4, 16, d1, 0, 0, 0, 0 };
    MockBuf c2 = { { &g_mb_vtbl }, 1, 4, 16, d2, 0, 1, 0, 0 };
    MockBuf dst2 = { { &g_mb_vtbl }, 1, 0, sizeof(dst_mem), dst_mem, 0, 0, 0, 0 };
    s->lpVtbl->AddBuffer(s, &c1.iface);
    s->lpVtbl->AddBuffer(s, &c2.iface);

    int caught = CATCH_EXC(s->lpVtbl->CopyToBuffer(s, &dst2.iface));
    CHECK(caught == 1 && dst2.locks == 1 && dst2.unlocks == 1,
          "H13P-4b CopyToBuffer SEH caught=%d locks=%ld unlocks=%ld", caught, (long)dst2.locks, (long)dst2.unlocks);

    contig = NULL;
    caught = CATCH_EXC(s->lpVtbl->ConvertToContiguousBuffer(s, &contig));
    CHECK(caught == 1 && contig == NULL, "H13P-4b ConvertToContiguousBuffer SEH caught=%d", caught);

    c2.throw_lock = 0; c2.throw_len = 1;
    caught = CATCH_EXC(s->lpVtbl->GetTotalLength(s, &tot));
    CHECK(caught == 1, "H13P-4b GetTotalLength SEH caught=%d", caught);

    /* 4c: Faulting buffer pointer returned by Lock() -> clean error, buffers unlocked */
    c2.throw_len = 0; c2.data = (BYTE *)g_bad_page;
    hr = S_OK;
    caught = CATCH_EXC(hr = s->lpVtbl->ConvertToContiguousBuffer(s, &contig));
    CHECK(!caught && FAILED(hr) && c2.locks == c2.unlocks,
          "H13P-4c Convert bad ptr caught=%d hr=0x%08lx l=%ld u=%ld", caught, (unsigned long)hr, (long)c2.locks, (long)c2.unlocks);
    hr = S_OK;
    caught = CATCH_EXC(hr = s->lpVtbl->CopyToBuffer(s, &dst2.iface));
    CHECK(!caught && FAILED(hr) && dst2.locks == dst2.unlocks && c2.locks == c2.unlocks,
          "H13P-4c Copy bad ptr caught=%d hr=0x%08lx dl=%ld du=%ld", caught, (unsigned long)hr, (long)dst2.locks, (long)dst2.unlocks);

    s->lpVtbl->base.Release((T_IMFAttributes *)s);
    CHECK(c1.ref == 1 && c2.ref == 1, "H13P-4b/c pins released c1=%ld c2=%ld", (long)c1.ref, (long)c2.ref);
}

/* ================================================================== H13P-13: D3D12 Sync Object */
typedef struct {
    void **vtbl;
    LONG ref;
    UINT64 completed;
} MockFence;

static HRESULT WINAPI mfence_qi(void *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_ID3D12Fence)) {
        InterlockedIncrement(&((MockFence *)s)->ref);
        *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfence_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFence *)s)->ref); }
static ULONG WINAPI mfence_release(void *s) { return (ULONG)InterlockedDecrement(&((MockFence *)s)->ref); }
static HRESULT WINAPI mfence_stub(void *s) { (void)s; return S_OK; }
static UINT64 WINAPI mfence_completed(void *s) { return ((MockFence *)s)->completed; }
static HRESULT WINAPI mfence_set_ev(void *s, UINT64 v, HANDLE ev) { (void)s; (void)v; if (ev) SetEvent(ev); return S_OK; }

static void *g_fence_vtbl[12] = {
    (void *)mfence_qi, (void *)mfence_addref, (void *)mfence_release,
    (void *)mfence_stub, (void *)mfence_stub, (void *)mfence_stub,
    (void *)mfence_stub, (void *)mfence_stub,
    (void *)mfence_completed, (void *)mfence_set_ev, (void *)mfence_stub, (void *)mfence_stub
};

typedef struct {
    void **vtbl;
    LONG ref;
    int create_calls;
    int throw_on_2nd;
    MockFence *f1;
    MockFence *f2;
} MockD3D12Dev;

static HRESULT WINAPI mdev_qi(void *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_ID3D12Device)) {
        InterlockedIncrement(&((MockD3D12Dev *)s)->ref);
        *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdev_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D12Dev *)s)->ref); }
static ULONG WINAPI mdev_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D12Dev *)s)->ref); }
static HRESULT WINAPI mdev_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mdev_create_fence(void *s, UINT64 init, UINT flags, REFIID iid, void **out)
{
    (void)init; (void)flags; (void)iid;
    MockD3D12Dev *d = (MockD3D12Dev *)s;
    d->create_calls++;
    if (d->create_calls == 2 && d->throw_on_2nd)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    MockFence *f = (d->create_calls == 1) ? d->f1 : d->f2;
    InterlockedIncrement(&f->ref);
    *out = f;
    return S_OK;
}
static void *g_dev_vtbl[40];

typedef struct {
    void **vtbl;
    LONG ref;
    int throw_signal;
} MockQueue;

static HRESULT WINAPI mq_qi(void *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mq_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockQueue *)s)->ref); }
static ULONG WINAPI mq_release(void *s) { return (ULONG)InterlockedDecrement(&((MockQueue *)s)->ref); }
static HRESULT WINAPI mq_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mq_signal(void *s, void *fence, UINT64 val)
{
    (void)fence; (void)val;
    if (((MockQueue *)s)->throw_signal) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static void *g_queue_vtbl[18];

typedef struct T_ISyncCmds T_ISyncCmds;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISyncCmds *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISyncCmds *);
    ULONG   (WINAPI *Release)(T_ISyncCmds *);
    HRESULT (WINAPI *EnqueueResourceReady)(T_ISyncCmds *, void *);
    HRESULT (WINAPI *EnqueueResourceReadyWait)(T_ISyncCmds *, void *);
    HRESULT (WINAPI *SignalEventOnResourceReady)(T_ISyncCmds *, HANDLE);
    HRESULT (WINAPI *EnqueueResourceRelease)(T_ISyncCmds *, void *);
} T_ISyncCmdsVtbl;
struct T_ISyncCmds { const T_ISyncCmdsVtbl *lpVtbl; };

static void test_h13p13_d3d12_sync(void)
{
    pfn_MFCreateD3D12Sync fn_sync = (pfn_MFCreateD3D12Sync)(void *)GetProcAddress(g_mfplat, "MFCreateD3D12SynchronizationObject");
    CHECK(fn_sync != NULL, "MFCreateD3D12SynchronizationObject");
    if (!fn_sync) return;

    for (int i = 0; i < 40; i++) g_dev_vtbl[i] = (void *)mdev_stub;
    g_dev_vtbl[0] = (void *)mdev_qi;
    g_dev_vtbl[1] = (void *)mdev_addref;
    g_dev_vtbl[2] = (void *)mdev_release;
    g_dev_vtbl[36] = (void *)mdev_create_fence;

    for (int i = 0; i < 18; i++) g_queue_vtbl[i] = (void *)mq_stub;
    g_queue_vtbl[0] = (void *)mq_qi;
    g_queue_vtbl[1] = (void *)mq_addref;
    g_queue_vtbl[2] = (void *)mq_release;
    g_queue_vtbl[14] = (void *)mq_signal;

    MockFence f1 = { g_fence_vtbl, 1, 0 }, f2 = { g_fence_vtbl, 1, 0 };
    MockD3D12Dev dev = { g_dev_vtbl, 1, 0, 1, &f1, &f2 };

    /* 13a: unmapped out / riid -> E_POINTER, no crash */
    void *obj = NULL;
    HRESULT hr = S_OK;
    int caught = CATCH_EXC(hr = fn_sync((IUnknown *)&dev, &T_IID_IMFD3D12SyncObj, (void **)g_bad_page));
    CHECK(!caught && hr == E_POINTER, "H13P-13a bad out caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    caught = CATCH_EXC(hr = fn_sync((IUnknown *)&dev, (REFIID)g_bad_page, &obj));
    CHECK(!caught && hr == E_POINTER && obj == NULL, "H13P-13a bad riid caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* 13b: 2nd CreateFence raises SEH -> d3d12_dev and 1st fence refs return to 1 */
    dev.create_calls = 0; dev.ref = 1; f1.ref = 1; f2.ref = 1;
    caught = CATCH_EXC(fn_sync((IUnknown *)&dev, &T_IID_IMFD3D12SyncObj, &obj));
    CHECK(caught == 1 && dev.ref == 1 && f1.ref == 1 && f2.ref == 1,
          "H13P-13b 2nd fence SEH caught=%d dev=%ld f1=%ld f2=%ld", caught, (long)dev.ref, (long)f1.ref, (long)f2.ref);

    /* 13c: D3D12SyncCommands::EnqueueResourceReady raises SEH -> o_ ref not leaked */
    dev.create_calls = 0; dev.throw_on_2nd = 0;
    T_ISyncCmds *cmds = NULL;
    hr = fn_sync((IUnknown *)&dev, &T_IID_IMFD3D12SyncCmds, (void **)&cmds);
    CHECK(hr == S_OK && cmds != NULL, "H13P-13c create sync cmds hr=0x%08lx", (unsigned long)hr);
    if (cmds) {
        MockQueue q = { g_queue_vtbl, 1, 1 };
        caught = CATCH_EXC(cmds->lpVtbl->EnqueueResourceReady(cmds, &q));
        CHECK(caught == 1, "H13P-13c EnqueueResourceReady SEH caught=%d", caught);
        cmds->lpVtbl->Release(cmds);
        CHECK(dev.ref == 1 && f1.ref == 1 && f2.ref == 1,
              "H13P-13c sync obj freed dev=%ld f1=%ld f2=%ld", (long)dev.ref, (long)f1.ref, (long)f2.ref);
    }
}

/* ================================================================== H13P-3 & H13P-17: CoreMessaging */
typedef struct { DWORD dwSize; int32_t threadType; int32_t apartmentType; } CM_DQOpts;
typedef struct { int64_t value; } CM_Tok;
typedef struct { int64_t Duration; } CM_TimeSpan;

typedef struct T_IDQHandler T_IDQHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDQHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDQHandler *);
    ULONG   (WINAPI *Release)(T_IDQHandler *);
    HRESULT (WINAPI *Invoke)(T_IDQHandler *);
} T_IDQHandlerVtbl;
struct T_IDQHandler { const T_IDQHandlerVtbl *lpVtbl; };

typedef struct T_ITypedHandler T_ITypedHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ITypedHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ITypedHandler *);
    ULONG   (WINAPI *Release)(T_ITypedHandler *);
    HRESULT (WINAPI *Invoke)(T_ITypedHandler *, void *, void *);
} T_ITypedHandlerVtbl;
struct T_ITypedHandler { const T_ITypedHandlerVtbl *lpVtbl; };

typedef struct T_IAsyncDone T_IAsyncDone;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAsyncDone *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAsyncDone *);
    ULONG   (WINAPI *Release)(T_IAsyncDone *);
    HRESULT (WINAPI *Invoke)(T_IAsyncDone *, void *, int32_t);
} T_IAsyncDoneVtbl;
struct T_IAsyncDone { const T_IAsyncDoneVtbl *lpVtbl; };

typedef struct T_IAsyncAction T_IAsyncAction;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAsyncAction *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAsyncAction *);
    ULONG   (WINAPI *Release)(T_IAsyncAction *);
    HRESULT (WINAPI *GetIids)(T_IAsyncAction *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IAsyncAction *, void **);
    HRESULT (WINAPI *GetTrustLevel)(T_IAsyncAction *, int *);
    HRESULT (WINAPI *put_Completed)(T_IAsyncAction *, T_IAsyncDone *);
    HRESULT (WINAPI *get_Completed)(T_IAsyncAction *, T_IAsyncDone **);
    HRESULT (WINAPI *GetResults)(T_IAsyncAction *);
} T_IAsyncActionVtbl;
struct T_IAsyncAction { const T_IAsyncActionVtbl *lpVtbl; };

typedef struct T_IDQTimer T_IDQTimer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDQTimer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDQTimer *);
    ULONG   (WINAPI *Release)(T_IDQTimer *);
    HRESULT (WINAPI *GetIids)(T_IDQTimer *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IDQTimer *, void **);
    HRESULT (WINAPI *GetTrustLevel)(T_IDQTimer *, int *);
    HRESULT (WINAPI *get_Interval)(T_IDQTimer *, CM_TimeSpan *);
    HRESULT (WINAPI *put_Interval)(T_IDQTimer *, CM_TimeSpan);
    HRESULT (WINAPI *get_IsRunning)(T_IDQTimer *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(T_IDQTimer *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(T_IDQTimer *, BYTE);
    HRESULT (WINAPI *Start)(T_IDQTimer *);
    HRESULT (WINAPI *Stop)(T_IDQTimer *);
    HRESULT (WINAPI *add_Tick)(T_IDQTimer *, T_ITypedHandler *, CM_Tok *);
    HRESULT (WINAPI *remove_Tick)(T_IDQTimer *, CM_Tok);
} T_IDQTimerVtbl;
struct T_IDQTimer { const T_IDQTimerVtbl *lpVtbl; };

typedef struct T_IDQ T_IDQ;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDQ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDQ *);
    ULONG   (WINAPI *Release)(T_IDQ *);
    HRESULT (WINAPI *GetIids)(T_IDQ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IDQ *, void **);
    HRESULT (WINAPI *GetTrustLevel)(T_IDQ *, int *);
    HRESULT (WINAPI *CreateTimer)(T_IDQ *, T_IDQTimer **);
    HRESULT (WINAPI *TryEnqueue)(T_IDQ *, T_IDQHandler *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(T_IDQ *, int32_t, T_IDQHandler *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(T_IDQ *, T_ITypedHandler *, CM_Tok *);
    HRESULT (WINAPI *remove_ShutdownStarting)(T_IDQ *, CM_Tok);
    HRESULT (WINAPI *add_ShutdownCompleted)(T_IDQ *, T_ITypedHandler *, CM_Tok *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(T_IDQ *, CM_Tok);
} T_IDQVtbl;
struct T_IDQ { const T_IDQVtbl *lpVtbl; };

typedef struct T_IDQCtrl T_IDQCtrl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDQCtrl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDQCtrl *);
    ULONG   (WINAPI *Release)(T_IDQCtrl *);
    HRESULT (WINAPI *GetIids)(T_IDQCtrl *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IDQCtrl *, void **);
    HRESULT (WINAPI *GetTrustLevel)(T_IDQCtrl *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(T_IDQCtrl *, T_IDQ **);
    HRESULT (WINAPI *ShutdownQueueAsync)(T_IDQCtrl *, T_IAsyncAction **);
} T_IDQCtrlVtbl;
struct T_IDQCtrl { const T_IDQCtrlVtbl *lpVtbl; };

typedef struct {
    T_IDQHandler iface;
    LONG ref;
    int do_throw;
    int ran;
} MockDQHandler;
static HRESULT WINAPI dqh_qi(T_IDQHandler *s, REFIID i, void **o) { (void)i; *o = s; InterlockedIncrement(&((MockDQHandler *)s)->ref); return S_OK; }
static ULONG WINAPI dqh_addref(T_IDQHandler *s) { return (ULONG)InterlockedIncrement(&((MockDQHandler *)s)->ref); }
static ULONG WINAPI dqh_release(T_IDQHandler *s) { return (ULONG)InterlockedDecrement(&((MockDQHandler *)s)->ref); }
static HRESULT WINAPI dqh_invoke(T_IDQHandler *s)
{
    MockDQHandler *h = (MockDQHandler *)s;
    h->ran++;
    if (h->do_throw) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static const T_IDQHandlerVtbl g_dqh_vtbl = { dqh_qi, dqh_addref, dqh_release, dqh_invoke };

typedef struct {
    T_ITypedHandler iface;
    LONG ref;
    int do_throw;
    int ran;
} MockTypedHandler;
static HRESULT WINAPI th_qi(T_ITypedHandler *s, REFIID i, void **o) { (void)i; *o = s; InterlockedIncrement(&((MockTypedHandler *)s)->ref); return S_OK; }
static ULONG WINAPI th_addref(T_ITypedHandler *s) { return (ULONG)InterlockedIncrement(&((MockTypedHandler *)s)->ref); }
static ULONG WINAPI th_release(T_ITypedHandler *s) { return (ULONG)InterlockedDecrement(&((MockTypedHandler *)s)->ref); }
static HRESULT WINAPI th_invoke(T_ITypedHandler *s, void *sender, void *args)
{
    (void)sender; (void)args;
    MockTypedHandler *h = (MockTypedHandler *)s;
    h->ran++;
    if (h->do_throw) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static const T_ITypedHandlerVtbl g_th_vtbl = { th_qi, th_addref, th_release, th_invoke };

typedef struct {
    T_IAsyncDone iface;
    LONG ref;
    int ran;
    int status;
    int do_throw;
} MockAsyncDone;
static HRESULT WINAPI ad_qi(T_IAsyncDone *s, REFIID i, void **o) { (void)i; *o = s; InterlockedIncrement(&((MockAsyncDone *)s)->ref); return S_OK; }
static ULONG WINAPI ad_addref(T_IAsyncDone *s) { return (ULONG)InterlockedIncrement(&((MockAsyncDone *)s)->ref); }
static ULONG WINAPI ad_release(T_IAsyncDone *s) { return (ULONG)InterlockedDecrement(&((MockAsyncDone *)s)->ref); }
static HRESULT WINAPI ad_invoke(T_IAsyncDone *s, void *info, int32_t st)
{
    (void)info;
    MockAsyncDone *a = (MockAsyncDone *)s;
    a->ran++;
    a->status = st;
    if (a->do_throw) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static const T_IAsyncDoneVtbl g_ad_vtbl = { ad_qi, ad_addref, ad_release, ad_invoke };

typedef HRESULT (WINAPI *pfn_CreateDQCtrl)(CM_DQOpts, T_IDQCtrl **);
typedef HRESULT (WINAPI *pfn_MsgBlobCreateShared)(const void *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_MsgStringCreateShared)(const WCHAR *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_MsgBufferShare)(void *, void **);
typedef HRESULT (WINAPI *pfn_MsgRelease)(void *);

static void pump_messages_catching(int max_msgs)
{
    MSG msg;
    for (int i = 0; i < max_msgs && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&msg);
        CATCH_EXC(DispatchMessageW(&msg));
    }
}

static void test_h13p3_and_17_coremessaging(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "load coremessaging.dll");
    if (!cm) return;
    pfn_CreateDQCtrl fn_create = (pfn_CreateDQCtrl)(void *)GetProcAddress(cm, "CreateDispatcherQueueController");
    pfn_MsgBlobCreateShared fn_blob = (pfn_MsgBlobCreateShared)(void *)GetProcAddress(cm, "MsgBlobCreateShared");
    pfn_MsgStringCreateShared fn_str = (pfn_MsgStringCreateShared)(void *)GetProcAddress(cm, "MsgStringCreateShared");
    pfn_MsgBufferShare fn_share = (pfn_MsgBufferShare)(void *)GetProcAddress(cm, "MsgBufferShare");
    pfn_MsgRelease fn_rel = (pfn_MsgRelease)(void *)GetProcAddress(cm, "MsgRelease");
    CHECK(fn_create && fn_blob && fn_str && fn_share && fn_rel, "coremessaging exports");
    if (!fn_create) return;

    /* 3a: TryEnqueue handler throws SEH -> handler ref released & subsequent item runs */
    CM_DQOpts opts = { sizeof(opts), 2 /* DQTYPE_THREAD_CURRENT */, 0 };
    T_IDQCtrl *ctrl = NULL;
    HRESULT hr = fn_create(opts, &ctrl);
    CHECK(hr == S_OK && ctrl, "H13P-3 create DQ controller hr=0x%08lx", (unsigned long)hr);
    if (ctrl) {
        T_IDQ *dq = NULL;
        CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq) == S_OK && dq, "get_DispatcherQueue");
        MockDQHandler h1 = { { &g_dqh_vtbl }, 1, 1, 0 };
        MockDQHandler h2 = { { &g_dqh_vtbl }, 1, 0, 0 };
        BYTE enq = 0;
        CHECK(dq->lpVtbl->TryEnqueue(dq, &h1.iface, &enq) == S_OK && enq == 1, "TryEnqueue h1");
        pump_messages_catching(8);
        CHECK(h1.ran == 1 && h1.ref == 1, "H13P-3a throwing work item ran=%d ref=%ld", h1.ran, (long)h1.ref);

        enq = 0;
        CHECK(dq->lpVtbl->TryEnqueue(dq, &h2.iface, &enq) == S_OK && enq == 1, "TryEnqueue h2");
        pump_messages_catching(8);
        CHECK(h2.ran == 1 && h2.ref == 1, "H13P-3a second work item ran=%d ref=%ld", h2.ran, (long)h2.ref);

        /* 3c: Timer Tick throws SEH -> handler ref released */
        T_IDQTimer *tmr = NULL;
        CHECK(dq->lpVtbl->CreateTimer(dq, &tmr) == S_OK && tmr, "H13P-3c CreateTimer");
        MockTypedHandler tick_h = { { &g_th_vtbl }, 1, 1, 0 };
        CM_Tok tick_tok = { 0 };
        if (tmr) {
            CM_TimeSpan ts = { 10000 }; /* 1ms */
            tmr->lpVtbl->put_Interval(tmr, ts);
            tmr->lpVtbl->put_IsRepeating(tmr, 0);
            CHECK(tmr->lpVtbl->add_Tick(tmr, &tick_h.iface, &tick_tok) == S_OK, "add_Tick");
            tmr->lpVtbl->Start(tmr);
            DWORD t0 = GetTickCount();
            while (!tick_h.ran && GetTickCount() - t0 < 500) {
                pump_messages_catching(8);
                if (!tick_h.ran) Sleep(5);
            }
            tmr->lpVtbl->Stop(tmr);
            tmr->lpVtbl->remove_Tick(tmr, tick_tok);
            tmr->lpVtbl->Release(tmr);
            CHECK(tick_h.ran == 1 && tick_h.ref == 1, "H13P-3c timer tick SEH ran=%d ref=%ld", tick_h.ran, (long)tick_h.ref);
        }

        /* 3b: ShutdownStarting & ShutdownCompleted handlers throw SEH -> ShutdownQueueAsync still completes! */
        MockTypedHandler ss_h = { { &g_th_vtbl }, 1, 1, 0 };
        MockTypedHandler sc_h = { { &g_th_vtbl }, 1, 1, 0 };
        CM_Tok tok_ss = { 0 }, tok_sc = { 0 };
        CHECK(dq->lpVtbl->add_ShutdownStarting(dq, &ss_h.iface, &tok_ss) == S_OK, "add_ShutdownStarting");
        CHECK(dq->lpVtbl->add_ShutdownCompleted(dq, &sc_h.iface, &tok_sc) == S_OK, "add_ShutdownCompleted");

        T_IAsyncAction *act = NULL;
        CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act) == S_OK && act, "ShutdownQueueAsync");
        MockAsyncDone done_h = { { &g_ad_vtbl }, 1, 0, 0, 0 };
        if (act) CHECK(act->lpVtbl->put_Completed(act, &done_h.iface) == S_OK, "put_Completed");
        pump_messages_catching(16);
        CHECK(ss_h.ran == 1, "H13P-3b ShutdownStarting ran=%d", ss_h.ran);
        CHECK(sc_h.ran == 1, "H13P-3b ShutdownCompleted ran=%d", sc_h.ran);
        CHECK(done_h.ran == 1 && done_h.status == 1, "H13P-3b ShutdownQueueAsync completed ran=%d st=%d", done_h.ran, done_h.status);
        if (act) {
            CHECK(act->lpVtbl->GetResults(act) == S_OK, "H13P-3b GetResults == S_OK");
            act->lpVtbl->Release(act);
        }
        dq->lpVtbl->Release(dq);
        ctrl->lpVtbl->Release(ctrl);
        pump_messages_catching(8);
        CHECK(ss_h.ref == 1 && sc_h.ref == 1 && done_h.ref == 1,
              "H13P-3b refs ss=%ld sc=%ld done=%ld", (long)ss_h.ref, (long)sc_h.ref, (long)done_h.ref);
    }

    /* 3d-R1: Two pending ShutdownQueueAsync actions where act1 Completed handler throws SEH ->
     * act2 must still transition to ASYNC_COMPLETED_ (GetResults == S_OK) and all refs clean */
    T_IDQCtrl *ctrl2 = NULL;
    hr = fn_create(opts, &ctrl2);
    CHECK(hr == S_OK && ctrl2, "H13P-3d-R1 create 2nd DQ controller hr=0x%08lx", (unsigned long)hr);
    if (ctrl2) {
        T_IAsyncAction *act1 = NULL, *act2 = NULL;
        CHECK(ctrl2->lpVtbl->ShutdownQueueAsync(ctrl2, &act1) == S_OK && act1, "H13P-3d-R1 ShutdownQueueAsync #1");
        CHECK(ctrl2->lpVtbl->ShutdownQueueAsync(ctrl2, &act2) == S_OK && act2, "H13P-3d-R1 ShutdownQueueAsync #2");
        MockAsyncDone d1 = { { &g_ad_vtbl }, 1, 0, 0, 1 /* throw */ };
        if (act1) CHECK(act1->lpVtbl->put_Completed(act1, &d1.iface) == S_OK, "H13P-3d-R1 put_Completed act1");
        pump_messages_catching(16);
        CHECK(d1.ran == 1, "H13P-3d-R1 act1 Completed ran=%d", d1.ran);
        if (act2) {
            CHECK(act2->lpVtbl->GetResults(act2) == S_OK, "H13P-3d-R1 act2 GetResults == S_OK after act1 throw");
            act2->lpVtbl->Release(act2);
        }
        if (act1) act1->lpVtbl->Release(act1);
        ctrl2->lpVtbl->Release(ctrl2);
        pump_messages_catching(8);
        CHECK(d1.ref == 1, "H13P-3d-R1 d1 ref=%ld", (long)d1.ref);
    }

    /* H13P-17: MsgBlobCreateShared & MsgStringCreateShared */
    if (fn_blob && fn_str && fn_share && fn_rel) {
        void *mb = NULL, *mb2 = NULL;
        BYTE payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(fn_blob(payload, sizeof(payload), &mb) == S_OK && mb != NULL, "H13P-17 blob create");
        CHECK(fn_share(mb, &mb2) == S_OK && mb2 == mb, "H13P-17 blob share");
        CHECK(fn_rel(mb2) == S_OK && fn_rel(mb) == S_OK, "H13P-17 blob release");
        mb = NULL;
        CHECK(fn_blob(payload, 65u * 1024u * 1024u, &mb) == E_INVALIDARG && mb == NULL, "H13P-17 blob unreadable 65MiB");
        CHECK(fn_str(L"hi", 2, &mb) == S_OK && mb != NULL, "H13P-17 str create");
        if (mb) CHECK(fn_rel(mb) == S_OK, "H13P-17 str release");
        mb = NULL;
        CHECK(fn_str(L"hi", 33u * 1024u * 1024u, &mb) == E_INVALIDARG && mb == NULL, "H13P-17 str unreadable 33M wchar");
    }
}

/* ================================================================== H13P-11 & H13P-12: ByteStream, Writer, Sinks */
typedef struct T_IMFByteStream T_IMFByteStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFByteStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFByteStream *);
    ULONG   (WINAPI *Release)(T_IMFByteStream *);
    HRESULT (WINAPI *GetCapabilities)(T_IMFByteStream *, DWORD *);
    HRESULT (WINAPI *GetLength)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetLength)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(T_IMFByteStream *, BOOL *);
    HRESULT (WINAPI *Read)(T_IMFByteStream *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(T_IMFByteStream *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(T_IMFByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Write)(T_IMFByteStream *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(T_IMFByteStream *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(T_IMFByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(T_IMFByteStream *, int, LONGLONG, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(T_IMFByteStream *);
    HRESULT (WINAPI *Close)(T_IMFByteStream *);
} T_IMFByteStreamVtbl;
struct T_IMFByteStream { const T_IMFByteStreamVtbl *lpVtbl; };

typedef struct {
    T_IMFByteStream iface;
    LONG ref;
    UINT64 pos;
    UINT64 len;
} MockBS;

static HRESULT WINAPI bs_qi(T_IMFByteStream *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &T_IID_IMFByteStream)) {
        InterlockedIncrement(&((MockBS *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bs_addref(T_IMFByteStream *s) { return (ULONG)InterlockedIncrement(&((MockBS *)s)->ref); }
static ULONG WINAPI bs_release(T_IMFByteStream *s) { return (ULONG)InterlockedDecrement(&((MockBS *)s)->ref); }
static HRESULT WINAPI bs_caps(T_IMFByteStream *s, DWORD *c) { (void)s; *c = 7 /* READ|WRITE|SEEK */; return S_OK; }
static HRESULT WINAPI bs_getlen(T_IMFByteStream *s, UINT64 *l) { *l = ((MockBS *)s)->len; return S_OK; }
static HRESULT WINAPI bs_setlen(T_IMFByteStream *s, UINT64 l) { ((MockBS *)s)->len = l; return S_OK; }
static HRESULT WINAPI bs_getpos(T_IMFByteStream *s, UINT64 *p) { *p = ((MockBS *)s)->pos; return S_OK; }
static HRESULT WINAPI bs_setpos(T_IMFByteStream *s, UINT64 p) { ((MockBS *)s)->pos = p; return S_OK; }
static HRESULT WINAPI bs_iseos(T_IMFByteStream *s, BOOL *e) { *e = ((MockBS *)s)->pos >= ((MockBS *)s)->len; return S_OK; }
static HRESULT WINAPI bs_read(T_IMFByteStream *s, BYTE *b, ULONG cb, ULONG *got) { (void)s; (void)b; (void)cb; *got = 0; return S_OK; }
static HRESULT WINAPI bs_bread(T_IMFByteStream *s, BYTE *b, ULONG cb, void *c, IUnknown *st) { (void)s; (void)b; (void)cb; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bs_eread(T_IMFByteStream *s, void *r, ULONG *g) { (void)s; (void)r; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI bs_write(T_IMFByteStream *s, const BYTE *b, ULONG cb, ULONG *wr)
{
    (void)b;
    MockBS *m = (MockBS *)s;
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI bs_bwrite(T_IMFByteStream *s, const BYTE *b, ULONG cb, void *c, IUnknown *st) { (void)s; (void)b; (void)cb; (void)c; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bs_ewrite(T_IMFByteStream *s, void *r, ULONG *w) { (void)s; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bs_seek(T_IMFByteStream *s, int o, LONGLONG off, DWORD f, UINT64 *np) { (void)o; (void)f; ((MockBS *)s)->pos = (UINT64)off; if (np) *np = (UINT64)off; return S_OK; }
static HRESULT WINAPI bs_flush(T_IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI bs_close(T_IMFByteStream *s) { (void)s; return S_OK; }
static const T_IMFByteStreamVtbl g_bs_vtbl = {
    bs_qi, bs_addref, bs_release, bs_caps, bs_getlen, bs_setlen, bs_getpos, bs_setpos,
    bs_iseos, bs_read, bs_bread, bs_eread, bs_write, bs_bwrite, bs_ewrite, bs_seek, bs_flush, bs_close
};

/* Minimal IMFSinkWriter / IMFSinkWriterEx / IMFTransform */
typedef struct T_IMFSinkWriter T_IMFSinkWriter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFSinkWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFSinkWriter *);
    ULONG   (WINAPI *Release)(T_IMFSinkWriter *);
    HRESULT (WINAPI *AddStream)(T_IMFSinkWriter *, T_IMFAttributes *, DWORD *);
    HRESULT (WINAPI *SetInputMediaType)(T_IMFSinkWriter *, DWORD, T_IMFAttributes *, T_IMFAttributes *);
    HRESULT (WINAPI *BeginWriting)(T_IMFSinkWriter *);
    HRESULT (WINAPI *WriteSample)(T_IMFSinkWriter *, DWORD, T_IMFSample *);
    HRESULT (WINAPI *SendStreamTick)(T_IMFSinkWriter *, DWORD, LONGLONG);
    HRESULT (WINAPI *PlaceMarker)(T_IMFSinkWriter *, DWORD, void *);
    HRESULT (WINAPI *NotifyEndOfSegment)(T_IMFSinkWriter *, DWORD);
    HRESULT (WINAPI *Flush)(T_IMFSinkWriter *, DWORD);
    HRESULT (WINAPI *Finalize)(T_IMFSinkWriter *);
    HRESULT (WINAPI *GetServiceForStream)(T_IMFSinkWriter *, DWORD, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetStatistics)(T_IMFSinkWriter *, DWORD, void *);
    HRESULT (WINAPI *GetTransformForStream)(T_IMFSinkWriter *, DWORD, DWORD, GUID *, void **);
} T_IMFSinkWriterVtbl;
struct T_IMFSinkWriter { const T_IMFSinkWriterVtbl *lpVtbl; };

typedef struct {
    DWORD dwStreamID;
    T_IMFSample *pSample;
    DWORD dwStatus;
    void *pEvents;
} T_MFT_OUTPUT_DATA_BUFFER;

typedef struct T_IMFTransform T_IMFTransform;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFTransform *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFTransform *);
    ULONG   (WINAPI *Release)(T_IMFTransform *);
    void *pad[21]; /* slots 3..23 */
    HRESULT (WINAPI *ProcessInput)(T_IMFTransform *, DWORD, T_IMFSample *, DWORD);
    HRESULT (WINAPI *ProcessOutput)(T_IMFTransform *, DWORD, DWORD, T_MFT_OUTPUT_DATA_BUFFER *, DWORD *);
} T_IMFTransformVtbl;
struct T_IMFTransform { const T_IMFTransformVtbl *lpVtbl; };

/* Minimal throwing out_sample for CopyMft::ProcessOutput */
typedef struct {
    T_IMFSample iface;
    LONG ref;
    int throw_get_buf_count;
} ThrowSample;
static HRESULT WINAPI ts_qi(T_IMFAttributes *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &T_IID_IMFSample)) {
        InterlockedIncrement(&((ThrowSample *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(T_IMFAttributes *s) { return (ULONG)InterlockedIncrement(&((ThrowSample *)s)->ref); }
static ULONG WINAPI ts_release(T_IMFAttributes *s) { return (ULONG)InterlockedDecrement(&((ThrowSample *)s)->ref); }
static HRESULT WINAPI ts_stub(T_IMFAttributes *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_get_cnt(T_IMFSample *s, DWORD *cnt)
{
    if (((ThrowSample *)s)->throw_get_buf_count) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    *cnt = 0; return S_OK;
}
static T_IMFSampleVtbl g_ts_vtbl;

typedef HRESULT (WINAPI *pfn_MFCreateSinkWriterFromURL)(const WCHAR *, T_IMFByteStream *, T_IMFAttributes *, T_IMFSinkWriter **);

static T_IMFAttributes *make_pcm_mt(void)
{
    pfn_MFCreateMediaType fn_mt = (pfn_MFCreateMediaType)(void *)GetProcAddress(g_mfplat, "MFCreateMediaType");
    T_IMFAttributes *mt = NULL;
    if (!fn_mt || fn_mt(&mt) < 0 || !mt) return NULL;
    mt->lpVtbl->SetGUID(mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
    mt->lpVtbl->SetGUID(mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_NUM_CHANNELS, 2);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    mt->lpVtbl->SetUINT32(mt, &T_MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    return mt;
}

static HRESULT WINAPI swcb_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFSinkWriterCallback)) {
        InterlockedIncrement(&((TrackUnk *)s)->ref);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

/* Minimal custom IMFMediaSink / IMFStreamSink / IMFMediaTypeHandler for H13P-11 open_sink R1 test */
typedef struct {
    void **vtbl;
    LONG ref;
    T_IMFAttributes *mt;
} OpenSinkMth;
static HRESULT WINAPI osmth_qi(void *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((OpenSinkMth *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI osmth_addref(void *s) { return (ULONG)InterlockedIncrement(&((OpenSinkMth *)s)->ref); }
static ULONG WINAPI osmth_release(void *s) { return (ULONG)InterlockedDecrement(&((OpenSinkMth *)s)->ref); }
static HRESULT WINAPI osmth_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI osmth_get_cur(void *s, T_IMFAttributes **out)
{
    OpenSinkMth *m = (OpenSinkMth *)s;
    m->mt->lpVtbl->AddRef(m->mt);
    *out = m->mt;
    return S_OK;
}
static void *g_osmth_vtbl[10];

typedef struct {
    void **vtbl;
    LONG ref;
    OpenSinkMth *mth;
} OpenSinkStream;
static HRESULT WINAPI oss_qi(void *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((OpenSinkStream *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI oss_addref(void *s) { return (ULONG)InterlockedIncrement(&((OpenSinkStream *)s)->ref); }
static ULONG WINAPI oss_release(void *s) { return (ULONG)InterlockedDecrement(&((OpenSinkStream *)s)->ref); }
static HRESULT WINAPI oss_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI oss_get_id(void *s, DWORD *id) { (void)s; *id = 0; return S_OK; }
static HRESULT WINAPI oss_get_mth(void *s, void **out)
{
    OpenSinkStream *st = (OpenSinkStream *)s;
    InterlockedIncrement(&st->mth->ref);
    *out = st->mth;
    return S_OK;
}
static void *g_oss_vtbl[14];

typedef struct {
    void **vtbl;
    LONG ref;
    int throw_addref;
    OpenSinkStream *stream;
} OpenSinkMock;
static HRESULT WINAPI os_qi(void *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((OpenSinkMock *)s)->ref); *o = s; return S_OK; }
static ULONG WINAPI os_addref(void *s)
{
    OpenSinkMock *m = (OpenSinkMock *)s;
    if (m->throw_addref) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->ref);
}
static ULONG WINAPI os_release(void *s) { return (ULONG)InterlockedDecrement(&((OpenSinkMock *)s)->ref); }
static HRESULT WINAPI os_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI os_get_cnt(void *s, DWORD *cnt) { (void)s; *cnt = 1; return S_OK; }
static HRESULT WINAPI os_get_idx(void *s, DWORD i, void **out)
{
    OpenSinkMock *m = (OpenSinkMock *)s;
    if (i != 0) return E_INVALIDARG;
    InterlockedIncrement(&m->stream->ref);
    *out = m->stream;
    return S_OK;
}
static void *g_os_vtbl[12];

typedef HRESULT (WINAPI *pfn_MFCreateSinkWriterFromMediaSink)(void *, T_IMFAttributes *, T_IMFSinkWriter **);

static void test_h13p11_mfwriter(void)
{
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfrw != NULL, "load mfreadwrite.dll");
    if (!mfrw) return;
    pfn_MFCreateSinkWriterFromURL fn_url = (pfn_MFCreateSinkWriterFromURL)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL");
    pfn_MFCreateSinkWriterFromMediaSink fn_from_sink = (pfn_MFCreateSinkWriterFromMediaSink)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    pfn_MFCreateAttributes fn_attr = (pfn_MFCreateAttributes)(void *)GetProcAddress(g_mfplat, "MFCreateAttributes");
    pfn_MFCreateSample fn_samp = (pfn_MFCreateSample)(void *)GetProcAddress(g_mfplat, "MFCreateSample");
    pfn_MFCreateMemoryBuffer fn_buf = (pfn_MFCreateMemoryBuffer)(void *)GetProcAddress(g_mfplat, "MFCreateMemoryBuffer");
    CHECK(fn_url && fn_from_sink && fn_attr && fn_samp && fn_buf, "mfwriter exports");
    if (!fn_url || !fn_from_sink || !fn_attr || !fn_samp || !fn_buf) return;

    /* 11a: create_writer SEH unwind on 2nd GetGUID -> Writer & callback ref released */
    T_IMFAttributes *inner = NULL;
    CHECK(fn_attr(&inner, 2) == S_OK && inner, "H13P-11a attr");
    inner->lpVtbl->SetGUID(inner, &T_MF_TRANSCODE_CONTAINERTYPE, &T_MFTranscodeContainerType_WAVE);
    /* Attach a tracked callback so we can verify Writer was destroyed on SEH unwind */
    TrackUnk cb_unk = { { &g_tu_vtbl }, 1 };
    /* Put a 5-slot stub so read_attributes keeps callback_ */
    static void *cb_vtbl[8];
    for (int i = 0; i < 8; i++) cb_vtbl[i] = (void *)mfence_stub;
    cb_vtbl[0] = (void *)swcb_qi; cb_vtbl[1] = (void *)tu_addref; cb_vtbl[2] = (void *)tu_release;
    cb_unk.iface.lpVtbl = (IUnknownVtbl *)cb_vtbl;
    inner->lpVtbl->SetUnknown(inner, &T_MF_SW_CB, &cb_unk.iface);
    LONG cb_ref_before = cb_unk.ref;

    WrapAttr wa = { { &g_wa_vtbl }, 1, inner, -1, 0, 0, 0, 2 /* 2nd GetGUID inside create_writer */, 0 };
    MockBS bs = { { &g_bs_vtbl }, 1, 0, 0 };
    T_IMFSinkWriter *w = NULL;
    int caught = CATCH_EXC(fn_url(L"test.wav", &bs.iface, &wa.iface, &w));
    CHECK(caught == 1 && w == NULL, "H13P-11a create_writer SEH caught=%d w=%p", caught, w);
    CHECK(cb_unk.ref == cb_ref_before && bs.ref == 1,
          "H13P-11a Writer destroyed on SEH cb_ref=%ld (exp %ld) bs_ref=%ld", (long)cb_unk.ref, (long)cb_ref_before, (long)bs.ref);
    inner->lpVtbl->Release(inner);
    CHECK(cb_unk.ref == 1, "H13P-11a cb_unk final ref=%ld", (long)cb_unk.ref);

    /* 11b: SinkEncoderMft::ProcessOutput SEH unwind -> src sample ref released */
    MockBS bs2 = { { &g_bs_vtbl }, 1, 0, 0 };
    T_IMFSinkWriter *sw = NULL;
    HRESULT hr = fn_url(L"test.flac", &bs2.iface, NULL, &sw);
    if (hr == S_OK && sw) {
        T_IMFAttributes *in_mt = make_pcm_mt();
        T_IMFAttributes *out_mt = make_pcm_mt();
        if (out_mt) out_mt->lpVtbl->SetGUID(out_mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_FLAC);
        DWORD sidx = 0;
        HRESULT hr_add = (out_mt ? sw->lpVtbl->AddStream(sw, out_mt, &sidx) : E_FAIL);
        HRESULT hr_in = (hr_add == S_OK && in_mt) ? sw->lpVtbl->SetInputMediaType(sw, sidx, in_mt, NULL) : E_FAIL;
        CHECK(hr_add == S_OK && hr_in == S_OK, "H13P-11b flac writer setup add=0x%08lx in=0x%08lx", (unsigned long)hr_add, (unsigned long)hr_in);
        if (hr_in == S_OK) {
            T_IMFTransform *mft = NULL;
            GUID cat = { 0 };
            HRESULT hr_mft = sw->lpVtbl->GetTransformForStream(sw, sidx, 0, &cat, (void **)&mft);
            CHECK(hr_mft == S_OK && mft != NULL, "H13P-11b GetTransformForStream hr=0x%08lx", (unsigned long)hr_mft);
            if (mft) {
                T_IMFSample *src_s = NULL;
                T_IMFMediaBuffer *mb = NULL;
                fn_samp(&src_s); fn_buf(16, &mb);
                if (src_s && mb) {
                    mb->lpVtbl->SetCurrentLength(mb, 8);
                    src_s->lpVtbl->AddBuffer(src_s, mb);
                    mb->lpVtbl->Release(mb);
                    HRESULT hr_pi = mft->lpVtbl->ProcessInput(mft, 0, src_s, 0);
                    CHECK(hr_pi == S_OK, "H13P-11b ProcessInput hr=0x%08lx", (unsigned long)hr_pi);
                    if (hr_pi == S_OK) {
                        void **slots = (void **)&g_ts_vtbl;
                        for (size_t k = 0; k < sizeof(g_ts_vtbl) / sizeof(void *); k++) slots[k] = (void *)ts_stub;
                        g_ts_vtbl.base.QueryInterface = ts_qi;
                        g_ts_vtbl.base.AddRef = ts_addref;
                        g_ts_vtbl.base.Release = ts_release;
                        g_ts_vtbl.GetBufferCount = ts_get_cnt;

                        ThrowSample out_s = { { &g_ts_vtbl }, 1, 1 };
                        T_MFT_OUTPUT_DATA_BUFFER odb = { 0, &out_s.iface, 0, NULL };
                        DWORD st = 0;
                        caught = CATCH_EXC(mft->lpVtbl->ProcessOutput(mft, 0, 1, &odb, &st));
                        CHECK(caught == 1, "H13P-11b ProcessOutput SEH caught=%d", caught);
                        ULONG rem = src_s->lpVtbl->base.Release((T_IMFAttributes *)src_s);
                        CHECK(rem == 0, "H13P-11b src sample refcount after release=%lu", (unsigned long)rem);
                        src_s = NULL;
                    }
                    if (src_s) src_s->lpVtbl->base.Release((T_IMFAttributes *)src_s);
                }
                mft->lpVtbl->Release(mft);
            }
        }
        if (in_mt) in_mt->lpVtbl->Release(in_mt);
        if (out_mt) out_mt->lpVtbl->Release(out_mt);
        sw->lpVtbl->Release(sw);
    }

    /* 11c-R1: Writer::open_sink throwing sink->AddRef (no ref underflow) & throwing CopyAllItems (no ss/mth/mt leak) */
    for (int i = 0; i < 10; i++) g_osmth_vtbl[i] = (void *)osmth_stub;
    g_osmth_vtbl[0] = (void *)osmth_qi; g_osmth_vtbl[1] = (void *)osmth_addref; g_osmth_vtbl[2] = (void *)osmth_release;
    g_osmth_vtbl[7] = (void *)osmth_get_cur;
    for (int i = 0; i < 14; i++) g_oss_vtbl[i] = (void *)oss_stub;
    g_oss_vtbl[0] = (void *)oss_qi; g_oss_vtbl[1] = (void *)oss_addref; g_oss_vtbl[2] = (void *)oss_release;
    g_oss_vtbl[8] = (void *)oss_get_id; g_oss_vtbl[9] = (void *)oss_get_mth;
    for (int i = 0; i < 12; i++) g_os_vtbl[i] = (void *)os_stub;
    g_os_vtbl[0] = (void *)os_qi; g_os_vtbl[1] = (void *)os_addref; g_os_vtbl[2] = (void *)os_release;
    g_os_vtbl[6] = (void *)os_get_cnt; g_os_vtbl[7] = (void *)os_get_idx;

    T_IMFAttributes *pcm_mt = make_pcm_mt();
    WrapAttr throw_mt = { { &g_wa_vtbl }, 1, pcm_mt, -1, 0, 0, 1 /* throw_on_copy_all */, 0, 0, NULL };
    OpenSinkMth mth = { g_osmth_vtbl, 1, &throw_mt.iface };
    OpenSinkStream oss = { g_oss_vtbl, 1, &mth };
    OpenSinkMock osm = { g_os_vtbl, 1, 1 /* throw_addref */, &oss };

    w = NULL;
    caught = CATCH_EXC(fn_from_sink(&osm, NULL, &w));
    CHECK(caught == 1 && w == NULL && osm.ref == 1,
          "H13P-11c-R1 open_sink AddRef SEH no underflow caught=%d ref=%ld", caught, (long)osm.ref);

    osm.throw_addref = 0;
    w = NULL;
    caught = CATCH_EXC(fn_from_sink(&osm, NULL, &w));
    CHECK(caught == 1 && w == NULL && osm.ref == 1 && oss.ref == 1 && mth.ref == 1 && throw_mt.ref == 1,
          "H13P-11c-R1 open_sink CopyAllItems SEH refs sink=%ld ss=%ld mth=%ld mt=%ld",
          (long)osm.ref, (long)oss.ref, (long)mth.ref, (long)throw_mt.ref);
    if (pcm_mt) pcm_mt->lpVtbl->Release(pcm_mt);
}

/* ================================================================== H13P-12: MFSinks */
typedef struct T_IMFPresentationClock T_IMFPresentationClock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFPresentationClock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFPresentationClock *);
    ULONG   (WINAPI *Release)(T_IMFPresentationClock *);
    void *pad[8]; /* slots 3..10 */
    HRESULT (WINAPI *AddClockStateSink)(T_IMFPresentationClock *, void *);
    HRESULT (WINAPI *RemoveClockStateSink)(T_IMFPresentationClock *, void *);
    HRESULT (WINAPI *Start)(T_IMFPresentationClock *, LONGLONG);
} T_IMFPresentationClockVtbl;
struct T_IMFPresentationClock { const T_IMFPresentationClockVtbl *lpVtbl; };

typedef struct {
    T_IMFPresentationClock iface;
    LONG ref;
    int throw_remove;
} MockClock;

static HRESULT WINAPI mc_qi(T_IMFPresentationClock *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &T_IID_IMFPresentationClock)) {
        InterlockedIncrement(&((MockClock *)s)->ref); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mc_addref(T_IMFPresentationClock *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->ref); }
static ULONG WINAPI mc_release(T_IMFPresentationClock *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->ref); }
static HRESULT WINAPI mc_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mc_add_sink(T_IMFPresentationClock *s, void *sk) { (void)s; (void)sk; return S_OK; }
static HRESULT WINAPI mc_rem_sink(T_IMFPresentationClock *s, void *sk)
{
    (void)sk;
    if (((MockClock *)s)->throw_remove) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static T_IMFPresentationClockVtbl g_mc_vtbl;

typedef struct T_IMFMediaSink T_IMFMediaSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFMediaSink *);
    ULONG   (WINAPI *Release)(T_IMFMediaSink *);
    void *pad[6]; /* slots 3..8 */
    HRESULT (WINAPI *SetPresentationClock)(T_IMFMediaSink *, T_IMFPresentationClock *);
    HRESULT (WINAPI *GetPresentationClock)(T_IMFMediaSink *, T_IMFPresentationClock **);
    HRESULT (WINAPI *Shutdown)(T_IMFMediaSink *);
} T_IMFMediaSinkVtbl;
struct T_IMFMediaSink { const T_IMFMediaSinkVtbl *lpVtbl; };

typedef struct T_IMFActivate T_IMFActivate;
typedef struct {
    T_IMFAttributesVtbl base;
    HRESULT (WINAPI *ActivateObject)(T_IMFActivate *, REFIID, void **);
    HRESULT (WINAPI *ShutdownObject)(T_IMFActivate *);
    HRESULT (WINAPI *DetachObject)(T_IMFActivate *);
} T_IMFActivateVtbl;
struct T_IMFActivate { const T_IMFActivateVtbl *lpVtbl; };

typedef HRESULT (WINAPI *pfn_MFCreateGrabberAct)(T_IMFAttributes *, IUnknown *, T_IMFActivate **);
typedef HRESULT (WINAPI *pfn_MFCreateWAVEMediaSink)(T_IMFByteStream *, T_IMFAttributes *, T_IMFMediaSink **);
typedef HRESULT (WINAPI *pfn_MFCreateMPEG4MediaSink)(T_IMFByteStream *, T_IMFAttributes *, T_IMFAttributes *, T_IMFMediaSink **);

static void test_h13p12_mfsinks(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfss = LoadLibraryA("mfsrcsnk.dll");
    CHECK(mf != NULL && mfss != NULL, "load mf.dll and mfsrcsnk.dll");
    if (!mf || !mfss) return;
    pfn_MFCreateGrabberAct fn_grab = (pfn_MFCreateGrabberAct)(void *)GetProcAddress(mf, "MFCreateSampleGrabberSinkActivate");
    pfn_MFCreateMPEG4MediaSink fn_mp4 = (pfn_MFCreateMPEG4MediaSink)(void *)GetProcAddress(mf, "MFCreateMPEG4MediaSink");
    pfn_MFCreateWAVEMediaSink fn_wav = (pfn_MFCreateWAVEMediaSink)(void *)GetProcAddress(mfss, "MFCreateWAVEMediaSink");
    CHECK(fn_grab && fn_mp4 && fn_wav, "mf/mfsrcsnk sink exports");
    if (!fn_grab || !fn_mp4 || !fn_wav) return;

    /* 12a: Sink::SetPresentationClock SEH unwind in RemoveClockStateSink -> old clock ref released */
    void **mc_slots = (void **)&g_mc_vtbl;
    for (size_t i = 0; i < sizeof(g_mc_vtbl) / sizeof(void *); i++) mc_slots[i] = (void *)mc_stub;
    g_mc_vtbl.QueryInterface = mc_qi;
    g_mc_vtbl.AddRef = mc_addref;
    g_mc_vtbl.Release = mc_release;
    g_mc_vtbl.AddClockStateSink = mc_add_sink;
    g_mc_vtbl.RemoveClockStateSink = mc_rem_sink;

    static void *gcb_vtbl[14];
    for (int i = 0; i < 14; i++) gcb_vtbl[i] = (void *)mc_stub;
    gcb_vtbl[0] = (void *)tu_qi; gcb_vtbl[1] = (void *)tu_addref; gcb_vtbl[2] = (void *)tu_release;
    TrackUnk gcb = { { (IUnknownVtbl *)gcb_vtbl }, 1 };

    T_IMFAttributes *pcm = make_pcm_mt();
    T_IMFActivate *act = NULL;
    CHECK(pcm && fn_grab(pcm, &gcb.iface, &act) == S_OK && act, "H13P-12a create grabber activate");
    if (act) {
        T_IMFMediaSink *sink = NULL;
        CHECK(act->lpVtbl->ActivateObject(act, &T_IID_IMFMediaSink, (void **)&sink) == S_OK && sink, "H13P-12a activate grabber");
        if (sink) {
            MockClock clk = { { &g_mc_vtbl }, 1, 1 };
            CHECK(sink->lpVtbl->SetPresentationClock(sink, &clk.iface) == S_OK && clk.ref == 2,
                  "H13P-12a set clock ref=%ld", (long)clk.ref);
            int caught = CATCH_EXC(sink->lpVtbl->SetPresentationClock(sink, NULL));
            CHECK(caught == 1 && clk.ref == 1,
                  "H13P-12a RemoveClockStateSink SEH caught=%d clk.ref=%ld (exp 1)", caught, (long)clk.ref);
            sink->lpVtbl->Shutdown(sink);
            sink->lpVtbl->Release(sink);
        }
        act->lpVtbl->base.Release((T_IMFAttributes *)act);
    }

    /* 12b: MFCreateWAVEMediaSink & MFCreateMPEG4MediaSink SEH unwind in CopyAllItems -> sink & bs ref released */
    MockBS bs = { { &g_bs_vtbl }, 1, 0, 0 };
    WrapAttr wmt = { { &g_wa_vtbl }, 1, pcm, -1, 0, 0, 1 /* throw_on_copy_all */, 0, 0 };
    T_IMFMediaSink *wsink = NULL;
    int caught = CATCH_EXC(fn_wav(&bs.iface, &wmt.iface, &wsink));
    CHECK(caught == 1 && wsink == NULL && bs.ref == 1,
          "H13P-12b MFCreateWAVEMediaSink SEH caught=%d wsink=%p bs.ref=%ld", caught, wsink, (long)bs.ref);

    T_IMFAttributes *aac = make_pcm_mt();
    if (aac) aac->lpVtbl->SetGUID(aac, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_AAC);
    MockBS bs_mp4 = { { &g_bs_vtbl }, 1, 0, 0 };
    WrapAttr wmt_aac = { { &g_wa_vtbl }, 1, aac, -1, 0, 0, 1, 0, 0 };
    wsink = NULL;
    caught = CATCH_EXC(fn_mp4(&bs_mp4.iface, NULL, &wmt_aac.iface, &wsink));
    CHECK(caught == 1 && wsink == NULL && bs_mp4.ref == 1,
          "H13P-12b MFCreateMPEG4MediaSink SEH caught=%d wsink=%p bs.ref=%ld", caught, wsink, (long)bs_mp4.ref);
    if (aac) aac->lpVtbl->Release(aac);

    if (pcm) pcm->lpVtbl->Release(pcm);
}

int main(void)
{
    g_bad_page = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_bad_page != NULL, "alloc PAGE_NOACCESS guard page");
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_mfplat = LoadLibraryA("mfplat.dll");
    CHECK(g_mfplat != NULL, "load mfplat.dll");
    pfn_MFStartup fn_start = g_mfplat ? (pfn_MFStartup)(void *)GetProcAddress(g_mfplat, "MFStartup") : NULL;
    pfn_MFShutdown fn_shut = g_mfplat ? (pfn_MFShutdown)(void *)GetProcAddress(g_mfplat, "MFShutdown") : NULL;
    if (fn_start) CHECK(fn_start(0x00020070u, 0) == S_OK, "MFStartup");

    test_h13p1_hstring_concat();
    if (g_mfplat) {
        test_h13p2_serialize_deadlock();
        test_h13p4_sample_buffers();
        test_h13p13_d3d12_sync();
    }
    test_h13p3_and_17_coremessaging();
    if (g_mfplat) {
        test_h13p11_mfwriter();
        test_h13p12_mfsinks();
    }

    if (fn_shut) fn_shut();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_bad_page) VirtualFree(g_bad_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H13_W10A1_SES_MF_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H13_W10A1_SES_MF_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
