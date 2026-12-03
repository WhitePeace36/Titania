/* DirectStorage on Microsoft's own dstorage.dll + dstoragecore.dll (the Microsoft.Direct3D.DirectStorage NuGet
 * package; tests/redist_dstorage.sh fetches and caches it) over Titania's file I/O and VKD3D-Proton.
 * usage: dstorage.exe [all|nogpu|bench FILE MIB], run from a directory that also holds the package's dstorage.dll and
 * dstoragecore.dll (native/bin/x64 or x86), as games ship them: dstorage.dll looks for dstoragecore.dll in system32, then
 * at the exe's DStorageSDKPath export, then next to the exe
 *   all    factory, files, queues (file -> memory, buffer, texture), fences, status arrays, events, error records,
 *          cancellation, GDeflate through IDStorageCompressionCodec decompressed on the CPU (memory destination) and,
 *          with a D3D12 device, on the GPU (buffer destination); prints DSTORAGE OK
 *   nogpu  DStorageSetConfiguration(DisableGpuDecompression): GDeflate to a buffer through the CPU fallback;
 *          prints DSTORAGE NOGPU OK
 *   bench  FILE (MIB MiB, created if missing) read to memory through DirectStorage and through plain ReadFile:
 *          throughput and process CPU time; prints DSTORAGE BENCH OK
 * Microsoft's dstorage.h is C++ only: the declarations below follow it (SDK 1.4, layout-compatible with 1.1-1.3),
 * the sizes are pinned by static asserts taken from the C++ header. */
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS   /* C wrappers for methods that return structs (GetDesc) */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <initguid.h>
#include <d3d12.h>

/* ---- dstorage.h, in C ---- */
#define DSTORAGE_REQUEST_SOURCE_FILE 0
#define DSTORAGE_REQUEST_SOURCE_MEMORY 1
#define DSTORAGE_REQUEST_DESTINATION_MEMORY 0
#define DSTORAGE_REQUEST_DESTINATION_BUFFER 1
#define DSTORAGE_REQUEST_DESTINATION_TEXTURE_REGION 2
#define DSTORAGE_COMPRESSION_FORMAT_NONE 0
#define DSTORAGE_COMPRESSION_FORMAT_GDEFLATE 1
#define DSTORAGE_PRIORITY_NORMAL 0
#define DSTORAGE_MIN_QUEUE_CAPACITY 0x80
#define DSTORAGE_MAX_QUEUE_CAPACITY 0x2000
#define DSTORAGE_COMMAND_TYPE_REQUEST 0
#define DSTORAGE_COMPRESSION_SUPPORT_GPU_OPTIMIZED 0x01
#define DSTORAGE_COMPRESSION_SUPPORT_GPU_FALLBACK 0x02
#define DSTORAGE_COMPRESSION_SUPPORT_CPU_FALLBACK 0x04
#define DSTORAGE_COMPRESSION_DEFAULT 0
#define E_DSTORAGE_INVALID_QUEUE_CAPACITY ((HRESULT)0x89240003L)
#define E_DSTORAGE_END_OF_FILE ((HRESULT)0x89240007L)
#define E_DSTORAGE_REQUEST_TOO_LARGE ((HRESULT)0x89240008L)
#define E_DSTORAGE_INVALID_DESTINATION_SIZE ((HRESULT)0x8924000FL)
#define E_DSTORAGE_STAGING_BUFFER_LOCKED ((HRESULT)0x8924001FL)
#define E_DSTORAGE_DECOMPRESSION_ERROR ((HRESULT)0x89240030L)

typedef struct { UINT64 SourceType; UINT16 Capacity; INT8 Priority; const CHAR *Name; ID3D12Device *Device; } DSTORAGE_QUEUE_DESC;
typedef struct { DSTORAGE_QUEUE_DESC Desc; UINT16 EmptySlotCount, RequestCountUntilAutoSubmit; } DSTORAGE_QUEUE_INFO;
/* CompressionFormat:8, GaclTransformType:8 (1.4; Reserved before), Reserved1[6]; SourceType:1, DestinationType:7, Reserved:56 */
typedef struct { UINT8 CompressionFormat, GaclTransformType, Reserved1[6]; UINT64 Types; } DSTORAGE_REQUEST_OPTIONS;
#define DS_TYPES(src, dst) ((UINT64)(src) | (UINT64)(dst) << 1)
typedef struct IDStorageFile IDStorageFile;
typedef struct { IDStorageFile *Source; UINT64 Offset; UINT32 Size; } DSTORAGE_SOURCE_FILE;
typedef struct { const void *Source; UINT32 Size; } DSTORAGE_SOURCE_MEMORY;
typedef struct { void *Buffer; UINT32 Size; } DSTORAGE_DESTINATION_MEMORY;
typedef struct { ID3D12Resource *Resource; UINT64 Offset; UINT32 Size; } DSTORAGE_DESTINATION_BUFFER;
typedef struct { ID3D12Resource *Resource; UINT SubresourceIndex; D3D12_BOX Region; } DSTORAGE_DESTINATION_TEXTURE_REGION;
typedef struct { ID3D12Resource *Resource; D3D12_TILED_RESOURCE_COORDINATE Start; D3D12_TILE_REGION_SIZE Size; } DSTORAGE_DESTINATION_TILES;
typedef union { DSTORAGE_SOURCE_MEMORY Memory; DSTORAGE_SOURCE_FILE File; } DSTORAGE_SOURCE;
typedef union { DSTORAGE_DESTINATION_MEMORY Memory; DSTORAGE_DESTINATION_BUFFER Buffer; DSTORAGE_DESTINATION_TEXTURE_REGION Texture;
                DSTORAGE_DESTINATION_TILES Tiles; } DSTORAGE_DESTINATION;
typedef struct { DSTORAGE_REQUEST_OPTIONS Options; DSTORAGE_SOURCE Source; DSTORAGE_DESTINATION Destination;
                 UINT32 UncompressedSize; UINT64 CancellationTag; const CHAR *Name; } DSTORAGE_REQUEST;
typedef struct { HRESULT HResult; INT32 CommandType;
                 union { struct { WCHAR Filename[MAX_PATH]; CHAR RequestName[64]; DSTORAGE_REQUEST Request; } Request;
                         struct { void *StatusArray; UINT32 Index; } Status;
                         struct { ID3D12Fence *Fence; UINT64 Value; } Signal; }; } DSTORAGE_ERROR_FIRST_FAILURE;
typedef struct { UINT32 FailureCount; DSTORAGE_ERROR_FIRST_FAILURE FirstFailure; } DSTORAGE_ERROR_RECORD;
typedef struct { UINT32 NumSubmitThreads; INT32 NumBuiltInCpuDecompressionThreads; BOOL ForceMappingLayer, DisableBypassIO,
                 DisableTelemetry, DisableGpuDecompressionMetacommand, DisableGpuDecompression; } DSTORAGE_CONFIGURATION;
#if defined(_WIN64)
_Static_assert(sizeof(DSTORAGE_REQUEST) == 104, "DSTORAGE_REQUEST");
_Static_assert(sizeof(DSTORAGE_ERROR_RECORD) == 704, "DSTORAGE_ERROR_RECORD");
_Static_assert(sizeof(DSTORAGE_QUEUE_INFO) == 40, "DSTORAGE_QUEUE_INFO");
#endif

#define IUNK(T) HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); ULONG (WINAPI *AddRef)(T *); ULONG (WINAPI *Release)(T *);
struct IDStorageFile { const struct { IUNK(IDStorageFile)
    void (WINAPI *Close)(IDStorageFile *);
    HRESULT (WINAPI *GetFileInformation)(IDStorageFile *, BY_HANDLE_FILE_INFORMATION *); } *lpVtbl; };
typedef struct IDStorageStatusArray { const struct { IUNK(struct IDStorageStatusArray)
    BOOLEAN (WINAPI *IsComplete)(struct IDStorageStatusArray *, UINT32);   /* C++ bool: AL */
    HRESULT (WINAPI *GetHResult)(struct IDStorageStatusArray *, UINT32); } *lpVtbl; } IDStorageStatusArray;
typedef struct IDStorageQueue2 { const struct { IUNK(struct IDStorageQueue2)
    void (WINAPI *EnqueueRequest)(struct IDStorageQueue2 *, const DSTORAGE_REQUEST *);
    void (WINAPI *EnqueueStatus)(struct IDStorageQueue2 *, IDStorageStatusArray *, UINT32);
    void (WINAPI *EnqueueSignal)(struct IDStorageQueue2 *, ID3D12Fence *, UINT64);
    void (WINAPI *Submit)(struct IDStorageQueue2 *);
    void (WINAPI *CancelRequestsWithTag)(struct IDStorageQueue2 *, UINT64, UINT64);
    void (WINAPI *Close)(struct IDStorageQueue2 *);
    HANDLE (WINAPI *GetErrorEvent)(struct IDStorageQueue2 *);
    void (WINAPI *RetrieveErrorRecord)(struct IDStorageQueue2 *, DSTORAGE_ERROR_RECORD *);
    void (WINAPI *Query)(struct IDStorageQueue2 *, DSTORAGE_QUEUE_INFO *);
    void (WINAPI *EnqueueSetEvent)(struct IDStorageQueue2 *, HANDLE);                 /* IDStorageQueue1 */
    UINT32 (WINAPI *GetCompressionSupport)(struct IDStorageQueue2 *, UINT8); } *lpVtbl; } IDStorageQueue2;   /* IDStorageQueue2 */
typedef struct IDStorageFactory { const struct { IUNK(struct IDStorageFactory)
    HRESULT (WINAPI *CreateQueue)(struct IDStorageFactory *, const DSTORAGE_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct IDStorageFactory *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct IDStorageFactory *, UINT32, const char *, REFIID, void **);
    void (WINAPI *SetDebugFlags)(struct IDStorageFactory *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(struct IDStorageFactory *, UINT32); } *lpVtbl; } IDStorageFactory;
typedef struct IDStorageCompressionCodec { const struct { IUNK(struct IDStorageCompressionCodec)
    HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, INT32, void *, size_t, size_t *);
    HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec *, const void *, size_t, void *, size_t, size_t *);
    size_t (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec *, size_t); } *lpVtbl; } IDStorageCompressionCodec;

DEFINE_GUID(IID_IDStorageFactory, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_IDStorageFile, 0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);
DEFINE_GUID(IID_IDStorageQueue, 0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);
DEFINE_GUID(IID_IDStorageQueue2, 0xb1c9d643, 0x3a49, 0x44a2, 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18);
DEFINE_GUID(IID_IDStorageStatusArray, 0x82397587, 0x7cd5, 0x453b, 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56);
DEFINE_GUID(IID_IDStorageCompressionCodec, 0x84ef5121, 0x9b43, 0x4d03, 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d);

static HRESULT (WINAPI *pDStorageGetFactory)(REFIID, void **);
static HRESULT (WINAPI *pDStorageSetConfiguration)(const DSTORAGE_CONFIGURATION *);
static HRESULT (WINAPI *pDStorageCreateCompressionCodec)(UINT8, UINT32, REFIID, void **);
static HRESULT (WINAPI *pD3D12CreateDevice)(IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **);

static int fails;
#define ok(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static WCHAR tmpdir[MAX_PATH];
static void tmpname(WCHAR *out, const WCHAR *name) { swprintf(out, MAX_PATH, L"%ls%ls", tmpdir, name); }
static BOOL write_file(const WCHAR *path, const void *data, DWORD size)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0; BOOL r = WriteFile(f, data, size, &w, NULL) && w == size;
    CloseHandle(f); return r;
}
/* compressible but not trivial: runs of text, counters and noise */
static void fill(unsigned char *p, size_t n, unsigned seed)
{
    unsigned s = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; i++) {
        if ((i >> 12) % 3 == 0) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; p[i] = (unsigned char)s; }
        else if ((i >> 12) % 3 == 1) p[i] = "DirectStorage on Titania "[i % 25];
        else p[i] = (unsigned char)(i / 7 + seed);
    }
}
static double now_s(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart / f.QuadPart; }
static double cpu_s(void)
{
    FILETIME a, b, k, u; GetProcessTimes(GetCurrentProcess(), &a, &b, &k, &u);
    return (((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime)) / 1e7;
}

/* ---- D3D12 (optional: VKD3D-Proton) ---- */
static ID3D12Device *dev;
static ID3D12CommandQueue *cq;
static ID3D12CommandAllocator *ca;
static ID3D12GraphicsCommandList *cl;
static ID3D12Fence *fence;
static UINT64 fence_value;
static HANDLE fence_event;

static BOOL d3d12_init(void)
{
    HMODULE m = LoadLibraryA("d3d12.dll");
    if (!m || !(pD3D12CreateDevice = (void *)GetProcAddress(m, "D3D12CreateDevice"))) return FALSE;
    if (FAILED(pD3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev))) return FALSE;
    D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
    if (FAILED(ID3D12Device_CreateCommandQueue(dev, &qd, &IID_ID3D12CommandQueue, (void **)&cq))) return FALSE;
    if (FAILED(ID3D12Device_CreateCommandAllocator(dev, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&ca))) return FALSE;
    if (FAILED(ID3D12Device_CreateCommandList(dev, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, ca, NULL, &IID_ID3D12GraphicsCommandList, (void **)&cl))) return FALSE;
    ID3D12GraphicsCommandList_Close(cl);
    if (FAILED(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence))) return FALSE;
    fence_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    return TRUE;
}
static ID3D12Resource *make_buffer(UINT64 size, D3D12_HEAP_TYPE type, D3D12_RESOURCE_STATES state)
{
    D3D12_HEAP_PROPERTIES hp = { type, D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_MEMORY_POOL_UNKNOWN, 1, 1 };
    D3D12_RESOURCE_DESC rd = { D3D12_RESOURCE_DIMENSION_BUFFER, 0, size, 1, 1, 1, DXGI_FORMAT_UNKNOWN, { 1, 0 },
                               D3D12_TEXTURE_LAYOUT_ROW_MAJOR, D3D12_RESOURCE_FLAG_NONE };
    ID3D12Resource *r = NULL;
    if (FAILED(ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &rd, state, NULL, &IID_ID3D12Resource, (void **)&r))) return NULL;
    return r;
}
static BOOL wait_fence(ID3D12Fence *f, UINT64 v, DWORD ms)
{
    if (ID3D12Fence_GetCompletedValue(f) >= v) return TRUE;
    ID3D12Fence_SetEventOnCompletion(f, v, fence_event);
    return WaitForSingleObject(fence_event, ms) == WAIT_OBJECT_0;
}
/* copy a buffer (COMMON, as DirectStorage leaves it) or a texture subresource to a readback buffer and map it */
static void *readback(ID3D12Resource *src, BOOL texture, UINT64 size, ID3D12Resource **rb)
{
    *rb = make_buffer(size, D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST);
    if (!*rb) return NULL;
    ID3D12CommandAllocator_Reset(ca);
    ID3D12GraphicsCommandList_Reset(cl, ca, NULL);
    if (texture) {
        D3D12_RESOURCE_DESC td = ID3D12Resource_GetDesc(src);
        D3D12_TEXTURE_COPY_LOCATION d = { *rb, D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT }, s = { src, D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX };
        d.PlacedFootprint.Footprint.Format = td.Format; d.PlacedFootprint.Footprint.Width = (UINT)td.Width;
        d.PlacedFootprint.Footprint.Height = td.Height; d.PlacedFootprint.Footprint.Depth = 1;
        d.PlacedFootprint.Footprint.RowPitch = (UINT)td.Width * 4;
        s.SubresourceIndex = 0;
        ID3D12GraphicsCommandList_CopyTextureRegion(cl, &d, 0, 0, 0, &s, NULL);
    } else ID3D12GraphicsCommandList_CopyBufferRegion(cl, *rb, 0, src, 0, size);
    ID3D12GraphicsCommandList_Close(cl);
    ID3D12CommandQueue_ExecuteCommandLists(cq, 1, (ID3D12CommandList **)&cl);
    ID3D12CommandQueue_Signal(cq, fence, ++fence_value);
    if (!wait_fence(fence, fence_value, 10000)) return NULL;
    void *p = NULL; D3D12_RANGE r = { 0, (SIZE_T)size };
    if (FAILED(ID3D12Resource_Map(*rb, 0, &r, &p))) return NULL;
    return p;
}

/* ---- DirectStorage helpers ---- */
static IDStorageFactory *factory;
static IDStorageQueue2 *make_queue(UINT64 source, ID3D12Device *d, UINT16 cap, HRESULT *hr_out)
{
    DSTORAGE_QUEUE_DESC qd = { source, cap, DSTORAGE_PRIORITY_NORMAL, "titania test", d };
    IDStorageQueue2 *q = (void *)(ULONG_PTR)1;
    HRESULT hr = factory->lpVtbl->CreateQueue(factory, &qd, &IID_IDStorageQueue2, (void **)&q);
    if (hr_out) *hr_out = hr;
    return SUCCEEDED(hr) ? q : NULL;
}
static void req_file_mem(DSTORAGE_REQUEST *r, IDStorageFile *f, UINT64 off, UINT32 size, void *dst, UINT32 dsize, UINT8 fmt, UINT32 usize)
{
    memset(r, 0, sizeof *r);
    r->Options.CompressionFormat = fmt;
    r->Options.Types = DS_TYPES(DSTORAGE_REQUEST_SOURCE_FILE, DSTORAGE_REQUEST_DESTINATION_MEMORY);
    r->Source.File.Source = f; r->Source.File.Offset = off; r->Source.File.Size = size;
    r->Destination.Memory.Buffer = dst; r->Destination.Memory.Size = dsize;
    r->UncompressedSize = usize;
}
/* EnqueueSignal + Submit + wait: the fence DirectStorage signals (from its own threads or the GPU) */
static BOOL submit_wait(IDStorageQueue2 *q, ID3D12Fence *f, UINT64 *v)
{
    q->lpVtbl->EnqueueSignal(q, f, ++*v);
    q->lpVtbl->Submit(q);
    return wait_fence(f, *v, 20000);
}

static void test_cpu(ID3D12Fence *sigf, UINT64 *sigv)
{
    enum { N = 1 << 20 };
    unsigned char *data = malloc(N), *dst = malloc(N);
    fill(data, N, 1);
    WCHAR path[MAX_PATH]; tmpname(path, L"ttds_plain.bin");
    ok(write_file(path, data, N), "write %ls", path);

    /* OpenFile: success, then the IDStorageFile methods */
    IDStorageFile *file = NULL;
    HRESULT hr = factory->lpVtbl->OpenFile(factory, path, &IID_IDStorageFile, (void **)&file);
    ok(hr == S_OK && file, "OpenFile %#lx", hr);
    if (!file) return;
    BY_HANDLE_FILE_INFORMATION bi; memset(&bi, 0xcc, sizeof bi);
    hr = file->lpVtbl->GetFileInformation(file, &bi);
    ok(hr == S_OK && bi.nFileSizeLow == N && bi.nFileSizeHigh == 0 && !(bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
       "GetFileInformation %#lx size %lu:%lu attr %#lx", hr, bi.nFileSizeHigh, bi.nFileSizeLow, bi.dwFileAttributes);
    /* OpenFile failures: a missing file, a directory */
    IDStorageFile *bad = (void *)(ULONG_PTR)1;
    WCHAR missing[MAX_PATH]; tmpname(missing, L"ttds_missing.bin");
    hr = factory->lpVtbl->OpenFile(factory, missing, &IID_IDStorageFile, (void **)&bad);
    ok(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "OpenFile(missing) %#lx", hr);   /* (1.2 leaves *ppv, 1.4 clears it) */
    bad = (void *)(ULONG_PTR)1;
    hr = factory->lpVtbl->OpenFile(factory, L"C:\\ttds_no_such_dir\\x.bin", &IID_IDStorageFile, (void **)&bad);
    ok(hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), "OpenFile(missing dir) %#lx", hr);

    /* CreateQueue: capacity out of range */
    HRESULT qhr;
    ok(!make_queue(DSTORAGE_REQUEST_SOURCE_FILE, NULL, DSTORAGE_MIN_QUEUE_CAPACITY - 1, &qhr) && qhr == E_DSTORAGE_INVALID_QUEUE_CAPACITY,
       "CreateQueue(capacity %u) %#lx", DSTORAGE_MIN_QUEUE_CAPACITY - 1, qhr);

    IDStorageQueue2 *q = make_queue(DSTORAGE_REQUEST_SOURCE_FILE, dev, DSTORAGE_MAX_QUEUE_CAPACITY, &qhr);
    ok(q != NULL, "CreateQueue %#lx", qhr);
    if (!q) return;
    DSTORAGE_QUEUE_INFO qi; memset(&qi, 0xcc, sizeof qi);
    q->lpVtbl->Query(q, &qi);
    ok(qi.Desc.Capacity == DSTORAGE_MAX_QUEUE_CAPACITY && qi.Desc.SourceType == DSTORAGE_REQUEST_SOURCE_FILE && qi.EmptySlotCount >= DSTORAGE_MAX_QUEUE_CAPACITY - 1,
       "Query: capacity %u source %llu empty %u", qi.Desc.Capacity, qi.Desc.SourceType, qi.EmptySlotCount);

    IDStorageStatusArray *st = NULL;
    hr = factory->lpVtbl->CreateStatusArray(factory, 8, "status", &IID_IDStorageStatusArray, (void **)&st);
    ok(hr == S_OK && st, "CreateStatusArray %#lx", hr);

    /* file -> memory: whole file in 64 KiB requests at odd and aligned offsets, plus one unaligned small read */
    memset(dst, 0, N);
    DSTORAGE_REQUEST r;
    for (UINT32 off = 0; off < N; off += 65536) {
        req_file_mem(&r, file, off, 65536, dst + off, 65536, 0, 65536);
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    unsigned char small[1000];
    req_file_mem(&r, file, 12345, sizeof small, small, sizeof small, 0, sizeof small);
    q->lpVtbl->EnqueueRequest(q, &r);
    q->lpVtbl->EnqueueStatus(q, st, 0);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    q->lpVtbl->EnqueueSetEvent(q, ev);
    q->lpVtbl->Query(q, &qi);
    ok(qi.EmptySlotCount < DSTORAGE_MAX_QUEUE_CAPACITY, "Query after enqueue: empty %u", qi.EmptySlotCount);
    BOOL done = submit_wait(q, sigf, sigv);
    ok(done, "fence %llu not signalled", *sigv);
    ok(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "EnqueueSetEvent event not set");
    ok(st->lpVtbl->IsComplete(st, 0) && st->lpVtbl->GetHResult(st, 0) == S_OK, "status 0: complete %d hr %#lx",
       st->lpVtbl->IsComplete(st, 0), st->lpVtbl->GetHResult(st, 0));
    ok(!memcmp(dst, data, N), "file -> memory data differs");
    ok(!memcmp(small, data + 12345, sizeof small), "unaligned read differs");
    ok(WaitForSingleObject(q->lpVtbl->GetErrorEvent(q), 0) == WAIT_TIMEOUT, "error event set after good requests");
    DSTORAGE_ERROR_RECORD er; memset(&er, 0xcc, sizeof er);
    q->lpVtbl->RetrieveErrorRecord(q, &er);
    ok(er.FailureCount == 0, "error record after good requests: %u failures", er.FailureCount);

    /* a read past the end of the file fails the request: status array, error event, error record */
    req_file_mem(&r, file, N - 100, 200, dst, 200, 0, 200);
    r.Name = "past eof";
    q->lpVtbl->EnqueueRequest(q, &r);
    q->lpVtbl->EnqueueStatus(q, st, 1);
    ok(submit_wait(q, sigf, sigv), "fence after the failing request");
    ok(st->lpVtbl->IsComplete(st, 1) && st->lpVtbl->GetHResult(st, 1) == E_DSTORAGE_END_OF_FILE, "status 1 (past eof): hr %#lx",
       st->lpVtbl->GetHResult(st, 1));
    ok(WaitForSingleObject(q->lpVtbl->GetErrorEvent(q), 5000) == WAIT_OBJECT_0, "error event not set");
    memset(&er, 0, sizeof er);
    q->lpVtbl->RetrieveErrorRecord(q, &er);
    ok(er.FailureCount == 1 && er.FirstFailure.HResult == E_DSTORAGE_END_OF_FILE && er.FirstFailure.CommandType == DSTORAGE_COMMAND_TYPE_REQUEST,
       "error record: %u failures, hr %#lx, command %d", er.FailureCount, er.FirstFailure.HResult, er.FirstFailure.CommandType);
    ok(!strcmp(er.FirstFailure.Request.RequestName, "past eof") && wcsstr(er.FirstFailure.Request.Filename, L"ttds_plain.bin")
       && er.FirstFailure.Request.Request.Source.File.Offset == N - 100,
       "error record request: name '%.64s' file '%ls' offset %llu", er.FirstFailure.Request.RequestName,
       er.FirstFailure.Request.Filename, er.FirstFailure.Request.Request.Source.File.Offset);
    /* (a destination size other than UncompressedSize is a caller bug DirectStorage answers with a fail-fast, as on Windows) */

    /* cancellation: tagged requests cancelled before Submit never touch their destination; others complete */
    unsigned char *c = calloc(1, 8 * 4096);
    for (int i = 0; i < 8; i++) {
        req_file_mem(&r, file, (UINT64)i * 4096, 4096, c + i * 4096, 4096, 0, 4096);
        r.CancellationTag = 0x100 | (i & 1);
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    q->lpVtbl->EnqueueStatus(q, st, 3);
    q->lpVtbl->CancelRequestsWithTag(q, 0xfff, 0x101);   /* the odd ones */
    ok(submit_wait(q, sigf, sigv), "fence after cancellation");
    int cancelled_ok = 1;
    for (int i = 0; i < 8; i++) {
        BOOL zero = TRUE;
        for (int j = 0; j < 4096; j++) if (c[i * 4096 + j]) { zero = FALSE; break; }
        if (i & 1) cancelled_ok &= zero;
        else ok(!memcmp(c + i * 4096, data + i * 4096, 4096), "uncancelled request %d data differs", i);
    }
    ok(cancelled_ok, "cancelled requests wrote their destination");
    HRESULT shr = st->lpVtbl->GetHResult(st, 3);
    /* the first failure of the entry's requests: a cancelled one ends with ERROR_OPERATION_ABORTED */
    ok(st->lpVtbl->IsComplete(st, 3) && shr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED), "status 3 (after cancel): hr %#lx", shr);
    free(c);

    /* many requests at once from several threads' worth of queue: 4 KiB each over the whole file, random order */
    memset(dst, 0, N);
    unsigned s = 7;
    UINT32 order[N / 4096];
    for (UINT32 i = 0; i < N / 4096; i++) order[i] = i;
    for (UINT32 i = N / 4096 - 1; i > 0; i--) { s = s * 1103515245u + 12345u; UINT32 j = (s >> 8) % (i + 1), t = order[i]; order[i] = order[j]; order[j] = t; }
    for (UINT32 i = 0; i < N / 4096; i++) {
        req_file_mem(&r, file, (UINT64)order[i] * 4096, 4096, dst + order[i] * 4096, 4096, 0, 4096);
        q->lpVtbl->EnqueueRequest(q, &r);
    }
    q->lpVtbl->EnqueueStatus(q, st, 4);
    ok(submit_wait(q, sigf, sigv), "fence after 256 random requests");
    ok(st->lpVtbl->GetHResult(st, 4) == S_OK && !memcmp(dst, data, N), "random 4 KiB requests: hr %#lx", st->lpVtbl->GetHResult(st, 4));

    /* a memory-source queue: memory -> memory */
    IDStorageQueue2 *mq = make_queue(DSTORAGE_REQUEST_SOURCE_MEMORY, dev, DSTORAGE_MIN_QUEUE_CAPACITY, &qhr);
    ok(mq != NULL, "CreateQueue(memory) %#lx", qhr);
    if (mq) {
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DSTORAGE_REQUEST_SOURCE_MEMORY, DSTORAGE_REQUEST_DESTINATION_MEMORY);
        r.Source.Memory.Source = data + 5; r.Source.Memory.Size = 3000;
        r.Destination.Memory.Buffer = small; r.Destination.Memory.Size = 3000 > sizeof small ? sizeof small : 3000;
        r.Source.Memory.Size = sizeof small; r.UncompressedSize = sizeof small;
        mq->lpVtbl->EnqueueRequest(mq, &r);
        mq->lpVtbl->EnqueueStatus(mq, st, 5);
        ok(submit_wait(mq, sigf, sigv), "fence (memory queue)");
        ok(st->lpVtbl->GetHResult(st, 5) == S_OK && !memcmp(small, data + 5, sizeof small), "memory -> memory: hr %#lx", st->lpVtbl->GetHResult(st, 5));
        mq->lpVtbl->Close(mq); mq->lpVtbl->Release(mq);
    }

    /* GDeflate: compressed with the package's codec, decompressed by the CPU into memory */
    IDStorageCompressionCodec *codec = NULL;
    hr = pDStorageCreateCompressionCodec(DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, 0, &IID_IDStorageCompressionCodec, (void **)&codec);
    ok(hr == S_OK && codec, "DStorageCreateCompressionCodec %#lx", hr);
    IDStorageCompressionCodec *nocodec = (void *)(ULONG_PTR)1;
    hr = pDStorageCreateCompressionCodec(0x55, 0, &IID_IDStorageCompressionCodec, (void **)&nocodec);
    ok(FAILED(hr), "DStorageCreateCompressionCodec(format 0x55) %#lx", hr);
    if (codec) {
        size_t bound = codec->lpVtbl->CompressBufferBound(codec, N), csize = 0;
        unsigned char *comp = malloc(bound);
        hr = codec->lpVtbl->CompressBuffer(codec, data, N, DSTORAGE_COMPRESSION_DEFAULT, comp, bound, &csize);
        ok(hr == S_OK && csize > 0 && csize < N, "CompressBuffer %#lx: %zu -> %zu (bound %zu)", hr, (size_t)N, csize, bound);
        size_t usize = 0;
        hr = codec->lpVtbl->DecompressBuffer(codec, comp, csize, dst, N, &usize);
        ok(hr == S_OK && usize == N && !memcmp(dst, data, N), "DecompressBuffer %#lx size %zu", hr, usize);
        WCHAR cpath[MAX_PATH]; tmpname(cpath, L"ttds_gdeflate.bin");
        ok(write_file(cpath, comp, (DWORD)csize), "write %ls", cpath);
        IDStorageFile *cf = NULL;
        hr = factory->lpVtbl->OpenFile(factory, cpath, &IID_IDStorageFile, (void **)&cf);
        ok(hr == S_OK, "OpenFile(gdeflate) %#lx", hr);
        if (cf) {
            printf("GDeflate support on this queue: %#x\n", q->lpVtbl->GetCompressionSupport(q, DSTORAGE_COMPRESSION_FORMAT_GDEFLATE));
            memset(dst, 0, N);
            req_file_mem(&r, cf, 0, (UINT32)csize, dst, N, DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, N);
            q->lpVtbl->EnqueueRequest(q, &r);
            q->lpVtbl->EnqueueStatus(q, st, 6);
            ok(submit_wait(q, sigf, sigv), "fence (gdeflate -> memory)");
            ok(st->lpVtbl->GetHResult(st, 6) == S_OK && !memcmp(dst, data, N), "GDeflate file -> memory (CPU): hr %#lx", st->lpVtbl->GetHResult(st, 6));
            /* corrupt compressed data: 1.3+ fail the request on the CPU path (1.2 reports success); printed only */
            unsigned char *bad = malloc(csize); memcpy(bad, comp, csize);
            for (size_t i = 64; i < csize; i += 97) bad[i] ^= 0x5a;
            WCHAR bpath[MAX_PATH]; tmpname(bpath, L"ttds_gdeflate_bad.bin");
            write_file(bpath, bad, (DWORD)csize);
            IDStorageFile *bfile = NULL;
            factory->lpVtbl->OpenFile(factory, bpath, &IID_IDStorageFile, (void **)&bfile);
            if (bfile) {
                req_file_mem(&r, bfile, 0, (UINT32)csize, dst, N, DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, N);
                q->lpVtbl->EnqueueRequest(q, &r);
                q->lpVtbl->EnqueueStatus(q, st, 7);
                ok(submit_wait(q, sigf, sigv), "fence (corrupt gdeflate)");
                printf("corrupt GDeflate data: hr %#lx\n", st->lpVtbl->GetHResult(st, 7));
                bfile->lpVtbl->Close(bfile); bfile->lpVtbl->Release(bfile);
            }
            DeleteFileW(bpath); free(bad);
            cf->lpVtbl->Close(cf); cf->lpVtbl->Release(cf);
        }
        DeleteFileW(cpath);
        free(comp);
        codec->lpVtbl->Release(codec);
    }
    st->lpVtbl->Release(st);
    q->lpVtbl->Close(q); q->lpVtbl->Release(q);
    file->lpVtbl->Close(file); file->lpVtbl->Release(file);
    ok(DeleteFileW(path), "DeleteFile after Close: %lu", GetLastError());
    CloseHandle(ev);
    free(data); free(dst);
}

/* file -> D3D12 buffer and texture, plain and GDeflate (GPU decompression where VKD3D-Proton offers it, else the
 * CPU fallback); expect_support: the GetCompressionSupport bits that must be set */
static void test_gpu(UINT32 expect_support)
{
    enum { N = 1 << 20, TW = 64, TH = 64 };
    unsigned char *data = malloc(N);
    fill(data, N, 2);
    WCHAR path[MAX_PATH]; tmpname(path, L"ttds_gpu.bin");
    ok(write_file(path, data, N), "write %ls", path);
    IDStorageFile *file = NULL;
    HRESULT hr = factory->lpVtbl->OpenFile(factory, path, &IID_IDStorageFile, (void **)&file);
    ok(hr == S_OK, "OpenFile %#lx", hr);
    HRESULT qhr;
    IDStorageQueue2 *q = make_queue(DSTORAGE_REQUEST_SOURCE_FILE, dev, DSTORAGE_MAX_QUEUE_CAPACITY, &qhr);
    ok(q != NULL, "CreateQueue(device) %#lx", qhr);
    if (!file || !q) return;
    /* the configuration is fixed while a queue or file exists */
    DSTORAGE_CONFIGURATION cfg = { 0 };
    cfg.DisableGpuDecompression = TRUE;
    hr = pDStorageSetConfiguration(&cfg);
    ok(FAILED(hr), "DStorageSetConfiguration with a queue open %#lx", hr);
    IDStorageStatusArray *st = NULL;
    factory->lpVtbl->CreateStatusArray(factory, 4, NULL, &IID_IDStorageStatusArray, (void **)&st);
    ID3D12Fence *f = NULL; UINT64 v = 0;
    ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&f);

    /* buffer */
    ID3D12Resource *buf = make_buffer(N, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_STATE_COMMON), *rb;
    DSTORAGE_REQUEST r; memset(&r, 0, sizeof r);
    r.Options.Types = DS_TYPES(DSTORAGE_REQUEST_SOURCE_FILE, DSTORAGE_REQUEST_DESTINATION_BUFFER);
    r.Source.File.Source = file; r.Source.File.Size = N;
    r.Destination.Buffer.Resource = buf; r.Destination.Buffer.Size = N; r.UncompressedSize = N;
    q->lpVtbl->EnqueueRequest(q, &r);
    q->lpVtbl->EnqueueStatus(q, st, 0);
    ok(submit_wait(q, f, &v), "fence (file -> buffer)");
    ok(st->lpVtbl->GetHResult(st, 0) == S_OK, "file -> buffer: hr %#lx", st->lpVtbl->GetHResult(st, 0));
    unsigned char *p = readback(buf, FALSE, N, &rb);
    ok(p && !memcmp(p, data, N), "file -> buffer data differs");
    if (rb) ID3D12Resource_Release(rb);

    /* texture region: 64x64 RGBA8, rows of 256 bytes (the copyable footprint's pitch) */
    D3D12_HEAP_PROPERTIES hp = { D3D12_HEAP_TYPE_DEFAULT, D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_MEMORY_POOL_UNKNOWN, 1, 1 };
    D3D12_RESOURCE_DESC td = { D3D12_RESOURCE_DIMENSION_TEXTURE2D, 0, TW, TH, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, { 1, 0 },
                               D3D12_TEXTURE_LAYOUT_UNKNOWN, D3D12_RESOURCE_FLAG_NONE };
    ID3D12Resource *tex = NULL;
    hr = ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &td, D3D12_RESOURCE_STATE_COMMON, NULL, &IID_ID3D12Resource, (void **)&tex);
    ok(hr == S_OK, "CreateCommittedResource(texture) %#lx", hr);
    if (tex) {
        memset(&r, 0, sizeof r);
        r.Options.Types = DS_TYPES(DSTORAGE_REQUEST_SOURCE_FILE, DSTORAGE_REQUEST_DESTINATION_TEXTURE_REGION);
        r.Source.File.Source = file; r.Source.File.Offset = 65536; r.Source.File.Size = TW * TH * 4;
        r.Destination.Texture.Resource = tex; r.Destination.Texture.SubresourceIndex = 0;
        D3D12_BOX box = { 0, 0, 0, TW, TH, 1 }; r.Destination.Texture.Region = box;
        r.UncompressedSize = TW * TH * 4;
        q->lpVtbl->EnqueueRequest(q, &r);
        q->lpVtbl->EnqueueStatus(q, st, 1);
        ok(submit_wait(q, f, &v), "fence (file -> texture)");
        ok(st->lpVtbl->GetHResult(st, 1) == S_OK, "file -> texture: hr %#lx", st->lpVtbl->GetHResult(st, 1));
        p = readback(tex, TRUE, TW * TH * 4, &rb);
        ok(p && !memcmp(p, data + 65536, TW * TH * 4), "file -> texture data differs");
        if (rb) ID3D12Resource_Release(rb);
        ID3D12Resource_Release(tex);
    }

    /* GDeflate -> buffer */
    UINT32 sup = q->lpVtbl->GetCompressionSupport(q, DSTORAGE_COMPRESSION_FORMAT_GDEFLATE);
    printf("GDeflate support with a D3D12 device: %#x (%s)\n", sup, sup & DSTORAGE_COMPRESSION_SUPPORT_GPU_OPTIMIZED ? "GPU, metacommand"
           : sup & DSTORAGE_COMPRESSION_SUPPORT_GPU_FALLBACK ? "GPU, DirectStorage's shader" : "CPU fallback");
    ok((sup & expect_support) == expect_support, "GetCompressionSupport(GDEFLATE) %#x, want %#x", sup, expect_support);
    IDStorageCompressionCodec *codec = NULL;
    pDStorageCreateCompressionCodec(DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, 0, &IID_IDStorageCompressionCodec, (void **)&codec);
    if (codec) {
        size_t bound = codec->lpVtbl->CompressBufferBound(codec, N), csize = 0;
        unsigned char *comp = malloc(bound);
        hr = codec->lpVtbl->CompressBuffer(codec, data, N, DSTORAGE_COMPRESSION_DEFAULT, comp, bound, &csize);
        WCHAR cpath[MAX_PATH]; tmpname(cpath, L"ttds_gpu_gdeflate.bin");
        write_file(cpath, comp, (DWORD)csize);
        IDStorageFile *cf = NULL;
        factory->lpVtbl->OpenFile(factory, cpath, &IID_IDStorageFile, (void **)&cf);
        ID3D12Resource *gb = make_buffer(N, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_STATE_COMMON);
        if (cf && gb) {
            memset(&r, 0, sizeof r);
            r.Options.CompressionFormat = DSTORAGE_COMPRESSION_FORMAT_GDEFLATE;
            r.Options.Types = DS_TYPES(DSTORAGE_REQUEST_SOURCE_FILE, DSTORAGE_REQUEST_DESTINATION_BUFFER);
            r.Source.File.Source = cf; r.Source.File.Size = (UINT32)csize;
            r.Destination.Buffer.Resource = gb; r.Destination.Buffer.Size = N; r.UncompressedSize = N;
            q->lpVtbl->EnqueueRequest(q, &r);
            q->lpVtbl->EnqueueStatus(q, st, 2);
            double t0 = now_s();
            ok(submit_wait(q, f, &v), "fence (gdeflate -> buffer)");
            printf("GDeflate %zu -> %u bytes into a buffer: %.1f ms\n", csize, N, (now_s() - t0) * 1e3);
            ok(st->lpVtbl->GetHResult(st, 2) == S_OK, "GDeflate -> buffer: hr %#lx", st->lpVtbl->GetHResult(st, 2));
            p = readback(gb, FALSE, N, &rb);
            ok(p && !memcmp(p, data, N), "GDeflate -> buffer data differs");
            if (rb) ID3D12Resource_Release(rb);
        }
        if (gb) ID3D12Resource_Release(gb);
        if (cf) { cf->lpVtbl->Close(cf); cf->lpVtbl->Release(cf); }
        DeleteFileW(cpath); free(comp);
        codec->lpVtbl->Release(codec);
    }
    DSTORAGE_ERROR_RECORD er; memset(&er, 0, sizeof er);
    q->lpVtbl->RetrieveErrorRecord(q, &er);
    ok(er.FailureCount == 0, "error record: %u failures, first hr %#lx", er.FailureCount, er.FirstFailure.HResult);
    ID3D12Resource_Release(buf);
    st->lpVtbl->Release(st);
    q->lpVtbl->Close(q); q->lpVtbl->Release(q);
    file->lpVtbl->Close(file); file->lpVtbl->Release(file);
    ID3D12Fence_Release(f);
    DeleteFileW(path);
    free(data);
}

static int bench(const char *pathA, UINT32 mib)
{
    WCHAR path[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, pathA, -1, path, MAX_PATH);
    UINT64 size = (UINT64)mib << 20;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fa) || ((UINT64)fa.nFileSizeHigh << 32 | fa.nFileSizeLow) != size) {
        HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { printf("create %s: %lu\n", pathA, GetLastError()); return 1; }
        unsigned char *blk = malloc(1 << 20); DWORD w;
        for (UINT32 i = 0; i < mib; i++) { fill(blk, 1 << 20, i); WriteFile(h, blk, 1 << 20, &w, NULL); }
        CloseHandle(h); free(blk);
        printf("created %s (%u MiB)\n", pathA, mib);
        return 0;   /* the runner evicts it from the page cache, then runs again */
    }
    const char *which = getenv("TTDS_BENCH");   /* dstorage | readfile | both */
    if (!which) which = "both";
    unsigned char *mem = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { printf("VirtualAlloc %u MiB failed\n", mib); return 1; }
    for (UINT64 i = 0; i < size; i += 4096) mem[i] = 0;   /* fault in: measure I/O, not page faults */
    enum { CHUNK = 1 << 20 };
    if (strcmp(which, "readfile")) {
        IDStorageFile *file = NULL;
        HRESULT hr = factory->lpVtbl->OpenFile(factory, path, &IID_IDStorageFile, (void **)&file);
        if (hr != S_OK) { printf("OpenFile %#lx\n", hr); return 1; }
        HRESULT qhr; IDStorageQueue2 *q = make_queue(DSTORAGE_REQUEST_SOURCE_FILE, NULL, DSTORAGE_MAX_QUEUE_CAPACITY, &qhr);
        if (!q) { printf("CreateQueue %#lx\n", qhr); return 1; }
        IDStorageStatusArray *st = NULL;
        factory->lpVtbl->CreateStatusArray(factory, 1, NULL, &IID_IDStorageStatusArray, (void **)&st);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        double t0 = now_s(), c0 = cpu_s();
        DSTORAGE_REQUEST r;
        for (UINT64 off = 0; off < size; off += CHUNK) {
            req_file_mem(&r, file, off, CHUNK, mem + off, CHUNK, 0, CHUNK);
            q->lpVtbl->EnqueueRequest(q, &r);
        }
        q->lpVtbl->EnqueueStatus(q, st, 0);
        q->lpVtbl->EnqueueSetEvent(q, ev);
        q->lpVtbl->Submit(q);
        DWORD w = WaitForSingleObject(ev, 120000);
        double t = now_s() - t0, c = cpu_s() - c0;
        printf("DirectStorage: %u MiB in %.3f s = %.0f MiB/s, CPU %.3f s (%.0f%% of one core), hr %#lx%s\n", mib, t, mib / t, c, c / t * 100,
               st->lpVtbl->GetHResult(st, 0), w ? " TIMEOUT" : "");
        UINT64 bad = 0; unsigned char *blk = malloc(CHUNK);
        for (UINT32 i = 0; i < mib; i += 97) { fill(blk, CHUNK, i); if (memcmp(blk, mem + (UINT64)i * CHUNK, CHUNK)) bad++; }
        free(blk);
        if (bad || w || st->lpVtbl->GetHResult(st, 0) != S_OK) { printf("DirectStorage data wrong (%llu chunks)\n", bad); return 1; }
        st->lpVtbl->Release(st); q->lpVtbl->Close(q); q->lpVtbl->Release(q); file->lpVtbl->Close(file); file->lpVtbl->Release(file);
    }
    if (strcmp(which, "dstorage")) {
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        double t0 = now_s(), c0 = cpu_s();
        DWORD got;
        for (UINT64 off = 0; off < size; off += CHUNK) if (!ReadFile(h, mem + off, CHUNK, &got, NULL) || got != CHUNK) { printf("ReadFile %lu\n", GetLastError()); return 1; }
        double t = now_s() - t0, c = cpu_s() - c0;
        printf("ReadFile 1 MiB: %u MiB in %.3f s = %.0f MiB/s, CPU %.3f s (%.0f%% of one core)\n", mib, t, mib / t, c, c / t * 100);
        CloseHandle(h);
    }
    printf("DSTORAGE BENCH OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = argc > 1 ? argv[1] : "all";
    HMODULE m = LoadLibraryA("dstorage.dll");
    if (!m) { printf("cannot load dstorage.dll: %lu\nDSTORAGE FAIL\n", GetLastError()); return 1; }
    pDStorageGetFactory = (void *)GetProcAddress(m, "DStorageGetFactory");
    pDStorageSetConfiguration = (void *)GetProcAddress(m, "DStorageSetConfiguration");
    pDStorageCreateCompressionCodec = (void *)GetProcAddress(m, "DStorageCreateCompressionCodec");
    if (!pDStorageGetFactory || !pDStorageSetConfiguration || !pDStorageCreateCompressionCodec) { printf("exports missing\nDSTORAGE FAIL\n"); return 1; }
    GetTempPathW(MAX_PATH, tmpdir);

    if (!strcmp(mode, "nogpu")) {
        DSTORAGE_CONFIGURATION cfg = { 0 };
        cfg.DisableGpuDecompression = TRUE;
        HRESULT hr = pDStorageSetConfiguration(&cfg);
        ok(hr == S_OK, "DStorageSetConfiguration %#lx", hr);
    }
    HRESULT hr = pDStorageGetFactory(&IID_IDStorageFactory, (void **)&factory);
    if (hr != S_OK || !factory) { printf("DStorageGetFactory %#lx\nDSTORAGE FAIL\n", hr); return 1; }
    if (getenv("TTDS_DEBUG")) factory->lpVtbl->SetDebugFlags(factory, 0x05);   /* show errors (OutputDebugString), record names */
    if (!strcmp(mode, "bench")) return argc > 3 ? bench(argv[2], (UINT32)atoi(argv[3])) : 1;
    BOOL have_d3d12 = d3d12_init();
    printf("D3D12 device: %s\n", have_d3d12 ? "yes" : "no (CPU paths only)");

    if (!strcmp(mode, "nogpu")) {
        if (!have_d3d12) { printf("DSTORAGE NOGPU SKIP: no D3D12 device\n"); return 0; }
        test_gpu(DSTORAGE_COMPRESSION_SUPPORT_CPU_FALLBACK);
        printf(fails ? "DSTORAGE NOGPU FAIL (%d)\n" : "DSTORAGE NOGPU OK\n", fails);
        return fails != 0;
    }
    /* the fence DirectStorage signals for CPU-only work: a D3D12 fence needs a device */
    if (!have_d3d12) { printf("DSTORAGE SKIP: no D3D12 device (VKD3D-Proton)\n"); return 0; }
    UINT64 v = 0;
    ID3D12Fence *f = NULL;
    ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&f);
    test_cpu(f, &v);
    test_gpu(0);
    ID3D12Fence_Release(f);
    factory->lpVtbl->Release(factory);
    printf(fails ? "DSTORAGE FAIL (%d)\n" : "DSTORAGE OK\n", fails);
    return fails != 0;
}
