/*
 * sweep72_oracle.c - Sweep Pack 72: D3D12-WARP-CPU/Ole32-Monikers-Stream/GDI-Metafile-EMF/Advapi32-Reg-Adv/
 *                    NT-Section-Sync Fuzzer #38
 *
 * Stateful multi-step fuzzing (200 x 5 = 1,000 steps):
 *   1. fuzz.d3d12_cpu   (200 steps): DXGI WARP adapter -> D3D12CreateDevice(FL 11_0): command allocators/lists/
 *                                    queues, descriptor heaps, fences (CPU + queue signals), committed upload/
 *                                    readback/default buffers with invalid descs, D3D12SerializeRootSignature
 *                                    valid/invalid descs -> blob FNV + CreateRootSignature
 *   2. fuzz.ole_stream  (200 steps): HGLOBAL IStream Read/Write/Seek/SetSize/CopyTo/Stat/Clone +
 *                                    GetHGlobalFromStream, file/item/generic composite monikers: GetDisplayName/
 *                                    ComposeWith/IsEqual/Hash/CommonPrefixWith/RelativePathTo (no binding)
 *   3. fuzz.gdi_emf     (200 steps): a live EMF recorder (lines/rects/ellipses/beziers/SaveDC/RestoreDC/map modes/
 *                                    viewport) -> CloseEnhMetaFile -> header checks, record-type FNV via
 *                                    EnumEnhMetaFile, Get/SetEnhMetaFileBits round trip, PlayEnhMetaFile onto a
 *                                    32x32 32bpp DIB with an 8x8-cell occupancy mask for straight-line/rect frames
 *   4. fuzz.nt_reg_adv  (200 steps): volatile HKCU\Software\TitaniaSweep72_<rnd> tree: all value types,
 *                                    RegGetValueW RRF_RT_* / RRF_NOEXPAND / RRF_ZEROONFAILURE, RegCopyTreeW,
 *                                    RegQueryInfoKeyW, RegEnumValueW, RegDeleteValueW, RegDeleteTreeW (always cleaned)
 *   5. fuzz.nt_alpc_sec (200 steps): NtCreateSection/MapView/UnmapView/ExtendSection/QuerySection, events
 *                                    (set/reset/pulse/query), mutants, semaphores, NtWaitForMultipleObjects with
 *                                    valid and invalid counts/handles (timeout 0 only)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress; IIDs are local
 * copies so no dxguid/uuid import). Each step reseeds the RNG from (domain seed, step) and draws all inputs
 * before any API call or presence check. Never logged: pointers, handles, GPU virtual addresses, adapter data,
 * descriptor increment sizes (only "> 0"), metafile bounds or bytes that depend on the reference screen
 * (pixel checks use cell occupancy tolerant to the frame's DPI scaling), registry timestamps.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Per-step reseed: a step's draws never depend on which APIs earlier steps found. */
static void reseed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending the
 * pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW uses a
 * first-chance VEH + longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t fnv_wz(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

static void put_r(char *val, size_t cap, long r)
{
    size_t l = strlen(val);
    snprintf(val + l, cap - l, "=%ld", r);
}

static void ex_add(char *ex, size_t cap, const char *fmt, unsigned long a, unsigned long b)
{
    size_t l = strlen(ex);
    snprintf(ex + l, cap - l, fmt, a, b);
}

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)
#define REL(p) do { if (p) { (p)->lpVtbl->Release(p); (p) = NULL; } } while (0)

/* =========================================================================
 * DOMAIN 1: D3D12 on the WARP adapter (200 steps)
 * ========================================================================= */
static const GUID kIID_IDXGIFactory4 = { 0x1bc6ea02, 0xef36, 0x464f, { 0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a } };
static const GUID kIID_IDXGIAdapter = { 0x2411e7e1, 0x12ac, 0x4ccf, { 0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0 } };
static const GUID kIID_Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_CmdAlloc = { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24 } };
static const GUID kIID_GfxList = { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55 } };
static const GUID kIID_DescHeap = { 0x8efb471d, 0x616c, 0x4f49, { 0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51 } };
static const GUID kIID_Fence = { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76 } };
static const GUID kIID_Resource = { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID kIID_Queue = { 0x0ec870a6, 0x5d7e, 0x4c22, { 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed } };
static const GUID kIID_RootSig = { 0xc54a6b66, 0x72df, 0x4ee8, { 0x8b, 0xe5, 0xa9, 0x46, 0xa1, 0x42, 0x92, 0x14 } };
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_Bogus = { 0x7171aaaa, 0x7272, 0x4bbb, { 0x8c, 0xcc, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };

typedef HRESULT (WINAPI *PFN_CreateDXGIFactory1)(REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12CreateDevice)(IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12Serialize)(const D3D12_ROOT_SIGNATURE_DESC *, D3D_ROOT_SIGNATURE_VERSION, ID3DBlob **, ID3DBlob **);

static ID3D12Device *g_dev;
static ID3D12CommandQueue *g_q;
static ID3D12Fence *g_qf;
static UINT64 g_qfv;
static HANDLE g_qev;

/* signal the queue's fence and wait (bounded) for the GPU to pass it */
static int queue_drain(void)
{
    if (!g_q || !g_qf || !g_qev) return -1;
    g_qfv++;
    if (FAILED(g_q->lpVtbl->Signal(g_q, g_qf, g_qfv))) return -2;
    if (g_qf->lpVtbl->GetCompletedValue(g_qf) >= g_qfv) return 1;
    if (FAILED(g_qf->lpVtbl->SetEventOnCompletion(g_qf, g_qfv, g_qev))) return -3;
    return WaitForSingleObject(g_qev, 5000) == WAIT_OBJECT_0;
}

static void fuzz_d3d12_cpu(void)
{
    HMODULE dx = LoadLibraryA("dxgi.dll");
    HMODULE dm = LoadLibraryA("d3d12.dll");
    PFN_CreateDXGIFactory1 pFac = (PFN_CreateDXGIFactory1)gp(dx, "CreateDXGIFactory1");
    PFN_D3D12CreateDevice pDev = (PFN_D3D12CreateDevice)gp(dm, "D3D12CreateDevice");
    PFN_D3D12Serialize pSer = (PFN_D3D12Serialize)gp(dm, "D3D12SerializeRootSignature");
    IDXGIFactory4 *fac = NULL;
    IUnknown *ad = NULL;
    HRESULT hf = E_NOTIMPL, ha = E_NOTIMPL, hd = E_NOTIMPL;
    if (pFac) hf = pFac(&kIID_IDXGIFactory4, (void **)&fac);
    if (fac) ha = fac->lpVtbl->EnumWarpAdapter(fac, &kIID_IDXGIAdapter, (void **)&ad);
    if (ad && pDev) hd = pDev(ad, D3D_FEATURE_LEVEL_11_0, &kIID_Device, (void **)&g_dev);
    REL(ad);
    REL(fac);
    if (g_dev) {
        D3D12_COMMAND_QUEUE_DESC qd;
        memset(&qd, 0, sizeof(qd));
        qd.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
        g_dev->lpVtbl->CreateCommandQueue(g_dev, &qd, &kIID_Queue, (void **)&g_q);
        g_dev->lpVtbl->CreateFence(g_dev, 0, D3D12_FENCE_FLAG_NONE, &kIID_Fence, (void **)&g_qf);
        g_qev = CreateEventW(NULL, FALSE, FALSE, NULL);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.d3d12_cpu.%03d", step);
        reseed(0x443344313243505FULL, step);
        STEP_TRY
        uint32_t op = rng_u32(8);
        uint32_t a = rng_u32(8);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t seed = rng_u32(0x10000);
        UINT64 fv = rng_u32(1000) + 1;
        HRESULT hr = S_OK;
        long r = 0;
        snprintf(ex, sizeof(ex), "-");
        if (op != 5 && !g_dev) {
            snprintf(val, sizeof(val), "nodev:%08lX:%08lX:%08lX", (unsigned long)hf, (unsigned long)ha, (unsigned long)hd);
            emit(k, val, "-", "-");
            continue;
        }
        if (op == 5 && !pSer) { emit(k, "noapi", "-", "-"); continue; }

        if (op == 0) {
            static const D3D12_COMMAND_LIST_TYPE kTy[6] = { D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_LIST_TYPE_BUNDLE,
                D3D12_COMMAND_LIST_TYPE_COMPUTE, D3D12_COMMAND_LIST_TYPE_COPY, (D3D12_COMMAND_LIST_TYPE)99, (D3D12_COMMAND_LIST_TYPE)-1 };
            ID3D12CommandAllocator *al = NULL;
            hr = g_dev->lpVtbl->CreateCommandAllocator(g_dev, kTy[a % 6], &kIID_CmdAlloc, (void **)&al);
            HRESULT rs = al ? al->lpVtbl->Reset(al) : E_POINTER;
            r = al != NULL;
            REL(al);
            snprintf(val, sizeof(val), "alloc:%d", (int)kTy[a % 6]);
            snprintf(ex, sizeof(ex), "reset=%08lX", (unsigned long)rs);
        } else if (op == 1) {
            /* list on an allocator of the same or another type; Close twice; Reset */
            static const D3D12_COMMAND_LIST_TYPE kTy[4] = { D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_LIST_TYPE_BUNDLE,
                D3D12_COMMAND_LIST_TYPE_COMPUTE, D3D12_COMMAND_LIST_TYPE_COPY };
            D3D12_COMMAND_LIST_TYPE lt = kTy[a % 4], at = b < 6 ? lt : kTy[(a + 1) % 4];
            ID3D12CommandAllocator *al = NULL;
            ID3D12GraphicsCommandList *cl = NULL;
            HRESULT c1 = E_POINTER, c2 = E_POINTER, rs = E_POINTER, c3 = E_POINTER;
            int ran = -9;
            g_dev->lpVtbl->CreateCommandAllocator(g_dev, at, &kIID_CmdAlloc, (void **)&al);
            hr = al ? g_dev->lpVtbl->CreateCommandList(g_dev, c == 7 ? 2 : 0, lt, al, NULL, &kIID_GfxList, (void **)&cl) : E_POINTER;
            if (cl) {
                c1 = cl->lpVtbl->Close(cl);
                c2 = cl->lpVtbl->Close(cl);
                rs = cl->lpVtbl->Reset(cl, al, NULL);
                c3 = cl->lpVtbl->Close(cl);
                if (lt == D3D12_COMMAND_LIST_TYPE_DIRECT && SUCCEEDED(c3) && g_q) {
                    ID3D12CommandList *lists[1];
                    lists[0] = (ID3D12CommandList *)cl;
                    g_q->lpVtbl->ExecuteCommandLists(g_q, 1, lists);
                    ran = queue_drain();
                }
            }
            r = cl != NULL;
            REL(cl);
            REL(al);
            snprintf(val, sizeof(val), "list:%d:%d:%u", (int)lt, (int)at, c == 7 ? 2u : 0u);
            snprintf(ex, sizeof(ex), "close=%08lX,%08lX:reset=%08lX:%08lX:ran=%d", (unsigned long)c1, (unsigned long)c2,
                     (unsigned long)rs, (unsigned long)c3, ran);
        } else if (op == 2) {
            static const UINT kNum[5] = { 0, 1, 64, 2048, 2049 };
            D3D12_DESCRIPTOR_HEAP_DESC dd;
            ID3D12DescriptorHeap *dh = NULL;
            memset(&dd, 0, sizeof(dd));
            dd.Type = (D3D12_DESCRIPTOR_HEAP_TYPE)(a % 5);   /* 4 = NUM_TYPES (invalid) */
            dd.NumDescriptors = kNum[b % 5];
            dd.Flags = c & 1 ? D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE : D3D12_DESCRIPTOR_HEAP_FLAG_NONE;
            dd.NodeMask = c == 6 ? 4 : 0;
            hr = g_dev->lpVtbl->CreateDescriptorHeap(g_dev, &dd, &kIID_DescHeap, (void **)&dh);
            UINT inc = a % 5 < 4 ? g_dev->lpVtbl->GetDescriptorHandleIncrementSize(g_dev, dd.Type) : 0;
            r = dh != NULL;
            REL(dh);
            snprintf(val, sizeof(val), "dheap:%d:%u:%d:%u", (int)dd.Type, dd.NumDescriptors, (int)dd.Flags, dd.NodeMask);
            snprintf(ex, sizeof(ex), "inc_pos=%d", inc > 0);   /* sizes are implementation specific */
        } else if (op == 3) {
            static const D3D12_FENCE_FLAGS kFf[3] = { D3D12_FENCE_FLAG_NONE, D3D12_FENCE_FLAG_NONE, (D3D12_FENCE_FLAGS)0x80 };
            ID3D12Fence *f = NULL;
            UINT64 init = a < 4 ? 0 : fv * 3;
            hr = g_dev->lpVtbl->CreateFence(g_dev, init, kFf[b % 3], &kIID_Fence, (void **)&f);
            if (f) {
                UINT64 v0 = f->lpVtbl->GetCompletedValue(f);
                HRESULT s1 = f->lpVtbl->Signal(f, fv);
                UINT64 v1 = f->lpVtbl->GetCompletedValue(f);
                int qok = -1;
                if (c & 1 && g_q) {
                    HRESULT qs = g_q->lpVtbl->Signal(g_q, f, fv + 7);
                    qok = SUCCEEDED(qs) ? queue_drain() == 1 && f->lpVtbl->GetCompletedValue(f) == fv + 7 : -2;
                }
                snprintf(ex, sizeof(ex), "v0=%lu:sig=%08lX:v1=%lu:q=%d", (unsigned long)v0, (unsigned long)s1, (unsigned long)v1, qok);
            }
            r = f != NULL;
            REL(f);
            snprintf(val, sizeof(val), "fence:%lu:%X:%lu", (unsigned long)init, (unsigned)kFf[b % 3], (unsigned long)fv);
        } else if (op == 4) {
            /* committed buffers: heap type x size x state x layout/flags, CPU round trip when mappable */
            static const D3D12_HEAP_TYPE kHt[5] = { D3D12_HEAP_TYPE_UPLOAD, D3D12_HEAP_TYPE_READBACK, D3D12_HEAP_TYPE_DEFAULT,
                                                    D3D12_HEAP_TYPE_CUSTOM, (D3D12_HEAP_TYPE)9 };
            static const UINT64 kW[5] = { 256, 65536, 1, 0, 0x10001 };
            D3D12_HEAP_PROPERTIES hp;
            D3D12_RESOURCE_DESC rd;
            ID3D12Resource *res = NULL;
            D3D12_HEAP_TYPE ht = kHt[a % 5];
            D3D12_RESOURCE_STATES st = ht == D3D12_HEAP_TYPE_UPLOAD ? D3D12_RESOURCE_STATE_GENERIC_READ :
                                       ht == D3D12_HEAP_TYPE_READBACK ? D3D12_RESOURCE_STATE_COPY_DEST : D3D12_RESOURCE_STATE_COMMON;
            if (c == 7) st = D3D12_RESOURCE_STATE_UNORDERED_ACCESS;   /* wrong initial state for upload/readback */
            memset(&hp, 0, sizeof(hp));
            memset(&rd, 0, sizeof(rd));
            hp.Type = ht;
            rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
            rd.Alignment = c == 6 ? 3 : 0;
            rd.Width = kW[b % 5];
            rd.Height = 1;
            rd.DepthOrArraySize = 1;
            rd.MipLevels = 1;
            rd.Format = c == 5 ? DXGI_FORMAT_R8G8B8A8_UNORM : DXGI_FORMAT_UNKNOWN;
            rd.SampleDesc.Count = 1;
            rd.Layout = c == 4 ? D3D12_TEXTURE_LAYOUT_UNKNOWN : D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
            rd.Flags = c == 3 ? D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET : D3D12_RESOURCE_FLAG_NONE;
            hr = g_dev->lpVtbl->CreateCommittedResource(g_dev, &hp, D3D12_HEAP_FLAG_NONE, &rd, st, NULL, &kIID_Resource, (void **)&res);
            if (res) {
                void *p = NULL;
                D3D12_RANGE none = { 0, 0 };
                HRESULT m1 = res->lpVtbl->Map(res, 0, NULL, &p);
                uint32_t h = 0;
                int va = res->lpVtbl->GetGPUVirtualAddress(res) != 0;
                if (SUCCEEDED(m1) && p) {
                    size_t n = (size_t)(rd.Width < 4096 ? rd.Width : 4096);
                    for (size_t i = 0; i < n; i++) ((BYTE *)p)[i] = (BYTE)(i * 3 + seed);
                    res->lpVtbl->Unmap(res, 0, NULL);
                    p = NULL;
                    if (SUCCEEDED(res->lpVtbl->Map(res, 0, &none, &p)) && p) { h = fnv(p, n); res->lpVtbl->Unmap(res, 0, &none); }
                }
                snprintf(ex, sizeof(ex), "map=%08lX:h=%08X:va=%d", (unsigned long)m1, h, va);
            }
            r = res != NULL;
            REL(res);
            snprintf(val, sizeof(val), "buffer:%d:%lu:%X:%u", (int)ht, (unsigned long)rd.Width, (unsigned)st, c);
        } else if (op == 5) {
            /* root signature serialisation: random parameter mixes plus invalid shapes */
            D3D12_ROOT_PARAMETER rp[4];
            D3D12_DESCRIPTOR_RANGE rg[4];
            D3D12_STATIC_SAMPLER_DESC ss;
            D3D12_ROOT_SIGNATURE_DESC rsd;
            ID3DBlob *blob = NULL, *err = NULL;
            memset(rp, 0, sizeof(rp));
            memset(rg, 0, sizeof(rg));
            memset(&ss, 0, sizeof(ss));
            memset(&rsd, 0, sizeof(rsd));
            UINT np = a % 5;
            for (UINT i = 0; i < np; i++) {
                uint32_t kind = (seed >> (i * 3)) % 5;
                rp[i].ShaderVisibility = (D3D12_SHADER_VISIBILITY)((seed >> (i * 2 + 1)) % 6);
                if (kind == 0) {
                    rp[i].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
                    rp[i].Constants.ShaderRegister = i;
                    rp[i].Constants.Num32BitValues = 1 + i;
                } else if (kind <= 3) {
                    rp[i].ParameterType = kind == 1 ? D3D12_ROOT_PARAMETER_TYPE_CBV : kind == 2 ? D3D12_ROOT_PARAMETER_TYPE_SRV :
                                          D3D12_ROOT_PARAMETER_TYPE_UAV;
                    rp[i].Descriptor.ShaderRegister = 10 + i;
                } else {
                    rp[i].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
                    rg[i].RangeType = (D3D12_DESCRIPTOR_RANGE_TYPE)((seed >> i) % 3);   /* SRV/UAV/CBV */
                    rg[i].NumDescriptors = 1 + i * 2;
                    rg[i].BaseShaderRegister = 20 + i * 8;
                    rg[i].OffsetInDescriptorsFromTableStart = D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND;
                    rp[i].DescriptorTable.NumDescriptorRanges = 1;
                    rp[i].DescriptorTable.pDescriptorRanges = &rg[i];
                }
            }
            /* invalid shapes */
            if (b == 5 && np) rp[0].ParameterType = (D3D12_ROOT_PARAMETER_TYPE)99;
            if (b == 6 && np) {
                rp[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
                rg[0].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER;
                rg[0].NumDescriptors = 1;
                rg[1].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_CBV;   /* samplers cannot share a table */
                rg[1].NumDescriptors = 1;
                rg[1].OffsetInDescriptorsFromTableStart = D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND;
                rp[0].DescriptorTable.NumDescriptorRanges = 2;
                rp[0].DescriptorTable.pDescriptorRanges = rg;
            }
            if (b == 7 && np) rp[0].ShaderVisibility = (D3D12_SHADER_VISIBILITY)42;
            if (c & 1) {
                ss.Filter = D3D12_FILTER_MIN_MAG_MIP_LINEAR;
                ss.AddressU = ss.AddressV = ss.AddressW = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
                ss.ComparisonFunc = D3D12_COMPARISON_FUNC_NEVER;
                ss.MaxLOD = 1000.0f;
                ss.ShaderRegister = c == 7 ? 0xFFFFFFFFu : 1;
                ss.ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
            }
            rsd.NumParameters = np;
            rsd.pParameters = np ? rp : NULL;
            rsd.NumStaticSamplers = c & 1;
            rsd.pStaticSamplers = (c & 1) ? &ss : NULL;
            rsd.Flags = c & 2 ? D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT : D3D12_ROOT_SIGNATURE_FLAG_NONE;
            if (c == 4) rsd.Flags = (D3D12_ROOT_SIGNATURE_FLAGS)0x40000000;
            D3D_ROOT_SIGNATURE_VERSION ver = b == 4 ? (D3D_ROOT_SIGNATURE_VERSION)0x99 : D3D_ROOT_SIGNATURE_VERSION_1;
            hr = pSer(&rsd, ver, &blob, &err);
            uint32_t bh = 0;
            unsigned long bn = 0;
            HRESULT cr = E_NOTIMPL;
            if (blob) {
                bn = (unsigned long)blob->lpVtbl->GetBufferSize(blob);
                bh = fnv(blob->lpVtbl->GetBufferPointer(blob), bn);
                if (g_dev) {
                    ID3D12RootSignature *rs = NULL;
                    cr = g_dev->lpVtbl->CreateRootSignature(g_dev, 0, blob->lpVtbl->GetBufferPointer(blob), bn, &kIID_RootSig, (void **)&rs);
                    REL(rs);
                }
            }
            r = blob != NULL;
            snprintf(val, sizeof(val), "rootsig:%u:%08X:%u:%u", np, seed & 0x7FFF, b, c);
            snprintf(ex, sizeof(ex), "n=%lu:h=%08X:err=%d:create=%08lX", bn, bh, err != NULL, (unsigned long)cr);
            REL(blob);
            REL(err);
        } else if (op == 6) {
            static const INT kPr[3] = { D3D12_COMMAND_QUEUE_PRIORITY_NORMAL, D3D12_COMMAND_QUEUE_PRIORITY_HIGH, 7 };
            static const D3D12_COMMAND_QUEUE_FLAGS kQf[3] = { D3D12_COMMAND_QUEUE_FLAG_NONE, D3D12_COMMAND_QUEUE_FLAG_NONE,
                                                             (D3D12_COMMAND_QUEUE_FLAGS)4 };
            D3D12_COMMAND_QUEUE_DESC qd;
            ID3D12CommandQueue *q = NULL;
            memset(&qd, 0, sizeof(qd));
            qd.Type = a < 6 ? (D3D12_COMMAND_LIST_TYPE)(a % 4) : (D3D12_COMMAND_LIST_TYPE)99;
            if (qd.Type == D3D12_COMMAND_LIST_TYPE_BUNDLE && b & 1) qd.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
            qd.Priority = kPr[b % 3];
            qd.Flags = kQf[c % 3];
            hr = g_dev->lpVtbl->CreateCommandQueue(g_dev, &qd, &kIID_Queue, (void **)&q);
            r = q != NULL;
            REL(q);
            snprintf(val, sizeof(val), "queue:%d:%d:%X", (int)qd.Type, qd.Priority, (unsigned)qd.Flags);
        } else {
            /* identity: node count, QueryInterface success/failure */
            void *pi = NULL, *pu = NULL, *pb = NULL;
            HRESULT q1 = g_dev->lpVtbl->QueryInterface(g_dev, &kIID_Device, &pi);
            HRESULT q2 = g_dev->lpVtbl->QueryInterface(g_dev, &kIID_IUnknown, &pu);
            HRESULT q3 = g_dev->lpVtbl->QueryInterface(g_dev, &kIID_Bogus, &pb);
            int same = pi == (void *)g_dev;
            if (pi) ((IUnknown *)pi)->lpVtbl->Release((IUnknown *)pi);
            if (pu) ((IUnknown *)pu)->lpVtbl->Release((IUnknown *)pu);
            if (pb) ((IUnknown *)pb)->lpVtbl->Release((IUnknown *)pb);
            r = (long)g_dev->lpVtbl->GetNodeCount(g_dev);
            hr = q3;
            snprintf(val, sizeof(val), "ident");
            snprintf(ex, sizeof(ex), "qi=%08lX,%08lX:same=%d:bogus_null=%d", (unsigned long)q1, (unsigned long)q2, same, pb == NULL);
        }
        snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    queue_drain();
    REL(g_qf);
    REL(g_q);
    REL(g_dev);
    if (g_qev) CloseHandle(g_qev);
    g_qev = NULL;
}

/* =========================================================================
 * DOMAIN 2: HGLOBAL streams + monikers (200 steps)
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_CoInitEx)(LPVOID, DWORD);
typedef void (WINAPI *PFN_CoUninit)(void);
typedef void (WINAPI *PFN_CoTaskMemFree)(LPVOID);
typedef HRESULT (WINAPI *PFN_CSOHG)(HGLOBAL, BOOL, IStream **);
typedef HRESULT (WINAPI *PFN_GHFS)(IStream *, HGLOBAL *);
typedef HRESULT (WINAPI *PFN_CFM)(LPCOLESTR, IMoniker **);
typedef HRESULT (WINAPI *PFN_CIM)(LPCOLESTR, LPCOLESTR, IMoniker **);
typedef HRESULT (WINAPI *PFN_CGC)(IMoniker *, IMoniker *, IMoniker **);
typedef HRESULT (WINAPI *PFN_CBC)(DWORD, IBindCtx **);

static const WCHAR *const kPath[8] = {
    L"C:\\dir\\file.txt", L"C:\\dir\\sub\\a.doc", L"C:\\other\\x", L"relative\\path.txt",
    L"..\\up\\file", L"\\\\server\\share\\f.txt", L"C:\\dir\\", L"C:\\DIR\\FILE.TXT",
};
static const WCHAR *const kItem[4] = { L"item1", L"Sheet1", L"R1C1:R2C2", L"" };
static const WCHAR *const kDelim[3] = { L"!", L"\\", L"" };

static PFN_CoTaskMemFree g_tmfree;
static IBindCtx *g_bc;

static uint32_t mk_name(IMoniker *m, HRESULT *hr)
{
    LPOLESTR s = NULL;
    *hr = m ? m->lpVtbl->GetDisplayName(m, g_bc, NULL, &s) : E_POINTER;
    uint32_t h = s ? fnv_wz(s) : 0;
    if (s) g_tmfree(s);
    return h;
}

/* stream size via Stat, content hash via a clone (the original's seek pointer is untouched) */
static void stm_peek(IStream *s, unsigned long *size, uint32_t *h)
{
    STATSTG st;
    IStream *c = NULL;
    static BYTE buf[4096];
    *size = 0;
    *h = 0;
    memset(&st, 0, sizeof(st));
    if (SUCCEEDED(s->lpVtbl->Stat(s, &st, STATFLAG_NONAME))) *size = st.cbSize.LowPart;
    if (SUCCEEDED(s->lpVtbl->Clone(s, &c)) && c) {
        LARGE_INTEGER z;
        ULONG rd = 0;
        z.QuadPart = 0;
        c->lpVtbl->Seek(c, z, STREAM_SEEK_SET, NULL);
        c->lpVtbl->Read(c, buf, sizeof(buf), &rd);
        *h = fnv(buf, rd);
        c->lpVtbl->Release(c);
    }
}

/* SetSize growth and writes past EOF leave the gap undefined (MSDN): zero [from, to) through a clone */
static void stm_zero(IStream *s, unsigned long from, unsigned long to)
{
    static const BYTE zb[512];
    IStream *c = NULL;
    LARGE_INTEGER o;
    if (to <= from || FAILED(s->lpVtbl->Clone(s, &c)) || !c) return;
    o.QuadPart = from;
    c->lpVtbl->Seek(c, o, STREAM_SEEK_SET, NULL);
    while (from < to) {
        ULONG w = 0;
        if (FAILED(c->lpVtbl->Write(c, zb, to - from > 512 ? 512 : to - from, &w)) || !w) break;
        from += w;
    }
    c->lpVtbl->Release(c);
}

static unsigned long stm_pos(IStream *s)
{
    LARGE_INTEGER z;
    ULARGE_INTEGER p;
    z.QuadPart = 0;
    p.QuadPart = 0;
    s->lpVtbl->Seek(s, z, STREAM_SEEK_CUR, &p);
    return (unsigned long)p.QuadPart;
}

static void fuzz_ole_stream(void)
{
    HMODULE o = LoadLibraryA("ole32.dll");
    PFN_CoInitEx pInit = (PFN_CoInitEx)gp(o, "CoInitializeEx");
    PFN_CoUninit pUninit = (PFN_CoUninit)gp(o, "CoUninitialize");
    PFN_CSOHG pCsohg = (PFN_CSOHG)gp(o, "CreateStreamOnHGlobal");
    PFN_GHFS pGhfs = (PFN_GHFS)gp(o, "GetHGlobalFromStream");
    PFN_CFM pCfm = (PFN_CFM)gp(o, "CreateFileMoniker");
    PFN_CIM pCim = (PFN_CIM)gp(o, "CreateItemMoniker");
    PFN_CGC pCgc = (PFN_CGC)gp(o, "CreateGenericComposite");
    PFN_CBC pCbc = (PFN_CBC)gp(o, "CreateBindCtx");
    static IStream *stm, *stm2;
    static BYTE wb[512], rb[512];
    HRESULT ih = pInit ? pInit(NULL, COINIT_APARTMENTTHREADED) : E_NOTIMPL;
    g_tmfree = (PFN_CoTaskMemFree)gp(o, "CoTaskMemFree");
    if (pCsohg) { pCsohg(NULL, TRUE, &stm); pCsohg(NULL, TRUE, &stm2); }
    if (pCbc) pCbc(0, &g_bc);
    int okm = pCfm && pCim && pCgc && g_bc && g_tmfree;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.ole_stream.%03d", step);
        reseed(0x4F4C4553544D3732ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(16);
        uint32_t a = rng_u32(8);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t n = rng_u32(400);
        uint32_t seed = rng_u32(0x10000);
        HRESULT hr = S_OK;
        long r = 0;
        snprintf(ex, sizeof(ex), "-");
        if ((op < 10 && (!stm || !stm2 || !pGhfs)) || (op >= 10 && !okm)) {
            snprintf(val, sizeof(val), "noapi:%d", SUCCEEDED(ih));
            emit(k, val, "-", "-");
            continue;
        }
        for (int i = 0; i < 512; i++) wb[i] = (BYTE)(i * 5 + seed);
        if (op < 10) {
            unsigned long sz, sz2;
            uint32_t h, h2;
            stm_peek(stm, &sz, &h);
            if (sz > 65536) { ULARGE_INTEGER z; z.QuadPart = 0; stm->lpVtbl->SetSize(stm, z); stm_peek(stm, &sz, &h); }
            if (op == 0) {
                ULONG w = 0xFFFF;
                ULONG cb = n > 300 ? 0 : n;
                if (cb) stm_zero(stm, sz, stm_pos(stm));
                hr = stm->lpVtbl->Write(stm, wb, cb, b == 7 ? NULL : &w);
                r = b == 7 ? -1 : (long)w;
                snprintf(val, sizeof(val), "write:%lu", (unsigned long)cb);
            } else if (op == 1) {
                ULONG rd = 0xFFFF;
                memset(rb, 0, sizeof(rb));
                hr = stm->lpVtbl->Read(stm, rb, n, &rd);
                r = (long)rd;
                snprintf(val, sizeof(val), "read:%u", n);
                snprintf(ex, sizeof(ex), "h=%08X", rd <= 512 ? fnv(rb, rd) : 0);
            } else if (op == 2) {
                static const LONGLONG kOff[6] = { -10, 0, 5, 100, 1000, -1000 };
                LARGE_INTEGER mv;
                ULARGE_INTEGER np;
                DWORD org = a < 7 ? a % 3 : 3;   /* 3 = invalid origin */
                mv.QuadPart = kOff[b % 6];
                np.QuadPart = 0xABCDu;
                hr = stm->lpVtbl->Seek(stm, mv, org, c == 7 ? NULL : &np);
                r = c == 7 ? -1 : (long)np.QuadPart;
                snprintf(val, sizeof(val), "seek:%ld:%lu", (long)mv.QuadPart, (unsigned long)org);
            } else if (op == 3) {
                static const ULONGLONG kSs[5] = { 0, 10, 100, 5000, 0x100000000ULL };
                ULARGE_INTEGER ns;
                ns.QuadPart = kSs[a % 5];
                hr = stm->lpVtbl->SetSize(stm, ns);
                if (SUCCEEDED(hr) && !(ns.QuadPart >> 32)) stm_zero(stm, sz, (unsigned long)ns.QuadPart);
                r = (long)(ns.QuadPart >> 32 ? -1 : (long)ns.QuadPart);
                snprintf(val, sizeof(val), "setsize:%u", a % 5);
            } else if (op == 4) {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                hr = stm->lpVtbl->Stat(stm, &st, a < 6 ? STATFLAG_NONAME : (a == 6 ? STATFLAG_DEFAULT : 5));
                if (st.pwcsName) g_tmfree(st.pwcsName);
                r = (long)st.type;
                snprintf(val, sizeof(val), "stat:%u", a < 6 ? 1u : a);
                snprintf(ex, sizeof(ex), "size=%lu:named=%d", (unsigned long)st.cbSize.LowPart, st.pwcsName != NULL);
            } else if (op == 5) {
                static const ULONGLONG kCb[4] = { 0, 10, 1000, ~0ULL };
                ULARGE_INTEGER cb, rd, wr;
                cb.QuadPart = kCb[a % 4];
                rd.QuadPart = wr.QuadPart = 0xABCDu;
                if (b == 7) {
                    ULARGE_INTEGER z;
                    LARGE_INTEGER z0;
                    z.QuadPart = 0;
                    z0.QuadPart = 0;
                    stm2->lpVtbl->SetSize(stm2, z);
                    stm2->lpVtbl->Seek(stm2, z0, STREAM_SEEK_SET, NULL);   /* else CopyTo writes past EOF */
                }
                hr = stm->lpVtbl->CopyTo(stm, c == 7 ? NULL : stm2, cb, &rd, &wr);
                stm_peek(stm2, &sz2, &h2);
                r = (long)rd.QuadPart;
                snprintf(val, sizeof(val), "copyto:%u:%u", a % 4, c == 7);
                snprintf(ex, sizeof(ex), "wr=%lu:dst=%lu:%08X", (unsigned long)wr.QuadPart, sz2, h2);
            } else if (op == 6) {
                /* clone: own seek pointer, shared content */
                IStream *cl = NULL;
                unsigned long p0 = stm_pos(stm);
                hr = stm->lpVtbl->Clone(stm, &cl);
                if (cl) {
                    unsigned long cp = stm_pos(cl);
                    LARGE_INTEGER z;
                    ULONG w = 0;
                    z.QuadPart = 0;
                    cl->lpVtbl->Seek(cl, z, STREAM_SEEK_SET, NULL);
                    if (b & 1) cl->lpVtbl->Write(cl, wb, 4, &w);
                    snprintf(ex, sizeof(ex), "pos=%d:orig=%d:w=%lu", cp == p0, stm_pos(stm) == p0, (unsigned long)w);
                    cl->lpVtbl->Release(cl);
                }
                r = cl != NULL;
                snprintf(val, sizeof(val), "clone:%u", b & 1);
            } else if (op == 7) {
                HGLOBAL hg = NULL;
                hr = pGhfs(b == 7 ? NULL : stm, &hg);
                int cmp = -1;
                if (hg) {
                    SIZE_T gs = GlobalSize(hg);
                    BYTE *p = (BYTE *)GlobalLock(hg);
                    cmp = p && gs >= sz ? fnv(p, sz > 4096 ? 4096 : sz) == h : 0;
                    if (p) GlobalUnlock(hg);
                    r = gs >= sz;
                }
                snprintf(val, sizeof(val), "hglobal:%u", b == 7);
                snprintf(ex, sizeof(ex), "same=%d", cmp);
            } else if (op == 8) {
                /* misuse: NULL buffers and out pointers */
                ULONG x = 0;
                if (a == 0) hr = stm->lpVtbl->Read(stm, NULL, 4, &x);
                else if (a == 1) hr = stm->lpVtbl->Read(stm, NULL, 0, &x);
                else if (a == 2) hr = stm->lpVtbl->Write(stm, NULL, 4, &x);
                else if (a == 3) hr = stm->lpVtbl->Stat(stm, NULL, STATFLAG_NONAME);
                else if (a == 4) hr = stm->lpVtbl->Clone(stm, NULL);
                else if (a == 5) hr = pCsohg(NULL, TRUE, NULL);
                else if (a == 6) hr = pGhfs(stm, NULL);
                else {
                    ULARGE_INTEGER lo, ln;
                    lo.QuadPart = 0;
                    ln.QuadPart = 10;
                    hr = stm->lpVtbl->LockRegion(stm, lo, ln, LOCK_WRITE);
                }
                r = (long)x;
                snprintf(val, sizeof(val), "misuse:%u", a);
            } else {
                /* replace the stream with one over a pre-filled HGLOBAL */
                SIZE_T gsz = 1 + n;
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, gsz);
                IStream *ns = NULL;
                if (hg) {
                    BYTE *p = (BYTE *)GlobalLock(hg);
                    if (p) { memcpy(p, wb, gsz < 512 ? gsz : 512); GlobalUnlock(hg); }
                    hr = pCsohg(hg, TRUE, &ns);
                    if (!ns) GlobalFree(hg);
                }
                if (ns) { stm->lpVtbl->Release(stm); stm = ns; }
                r = ns != NULL;
                snprintf(val, sizeof(val), "fromhg:%lu", (unsigned long)gsz);
                snprintf(ex, sizeof(ex), "pos=%lu", ns ? stm_pos(stm) : 0UL);
            }
            stm_peek(stm, &sz2, &h2);
            ex_add(ex, sizeof(ex), ":sz=%lu:pos=%lu", sz2, stm_pos(stm));
            {
                size_t l = strlen(ex);
                snprintf(ex + l, sizeof(ex) - l, ":h=%08X", h2);
            }
        } else {
            IMoniker *m1 = NULL, *m2 = NULL, *m3 = NULL, *res = NULL;
            HRESULT h1, h2, h3;
            const WCHAR *p1 = kPath[a], *p2 = kPath[b];
            if (op == 10) {
                DWORD hv = 0, sys = 0;
                hr = pCfm(c == 7 ? L"" : p1, &m1);
                uint32_t nh = mk_name(m1, &h1);
                if (m1) { m1->lpVtbl->Hash(m1, &hv); m1->lpVtbl->IsSystemMoniker(m1, &sys); }
                r = m1 != NULL;
                snprintf(val, sizeof(val), "filemk:%u:%d", a, c == 7);
                snprintf(ex, sizeof(ex), "name=%08lX/%08X:hash=%08lX:sys=%lu", (unsigned long)h1, nh, (unsigned long)hv, (unsigned long)sys);
            } else if (op == 11) {
                DWORD hv = 0, sys = 0;
                hr = pCim(kDelim[b % 3], kItem[c % 4], &m1);
                uint32_t nh = mk_name(m1, &h1);
                if (m1) { m1->lpVtbl->Hash(m1, &hv); m1->lpVtbl->IsSystemMoniker(m1, &sys); }
                r = m1 != NULL;
                snprintf(val, sizeof(val), "itemmk:%u:%u", b % 3, c % 4);
                snprintf(ex, sizeof(ex), "name=%08lX/%08X:hash=%08lX:sys=%lu", (unsigned long)h1, nh, (unsigned long)hv, (unsigned long)sys);
            } else if (op == 12) {
                /* generic composite of file + item, then ComposeWith another file moniker */
                DWORD hv = 0, sys = 0;
                pCfm(p1, &m1);
                pCim(L"!", kItem[c % 4], &m2);
                hr = pCgc(m1, m2, &m3);
                uint32_t nh = mk_name(m3, &h1);
                if (m3) { m3->lpVtbl->Hash(m3, &hv); m3->lpVtbl->IsSystemMoniker(m3, &sys); }
                REL(m2);
                pCfm(p2, &m2);
                h2 = m1 && m2 ? m1->lpVtbl->ComposeWith(m1, m2, c & 1, &res) : E_POINTER;
                uint32_t rh = mk_name(res, &h3);
                r = m3 != NULL;
                snprintf(val, sizeof(val), "composite:%u:%u:%u:%u", a, c % 4, b, c & 1);
                snprintf(ex, sizeof(ex), "name=%08X:hash=%08lX:sys=%lu:cw=%08lX:%08X", nh, (unsigned long)hv, (unsigned long)sys,
                         (unsigned long)h2, rh);
            } else if (op == 13) {
                pCfm(p1, &m1);
                pCfm(p2, &m2);
                hr = m1 && m2 ? m1->lpVtbl->CommonPrefixWith(m1, m2, &res) : E_POINTER;
                uint32_t rh = mk_name(res, &h1);
                r = res != NULL;
                snprintf(val, sizeof(val), "prefix:%u:%u", a, b);
                snprintf(ex, sizeof(ex), "pfx=%08X", rh);
            } else if (op == 14) {
                pCfm(p1, &m1);
                pCfm(p2, &m2);
                hr = m1 && m2 ? m1->lpVtbl->RelativePathTo(m1, m2, &res) : E_POINTER;
                uint32_t rh = mk_name(res, &h1);
                r = res != NULL;
                snprintf(val, sizeof(val), "relpath:%u:%u", a, b);
                snprintf(ex, sizeof(ex), "rel=%08X", rh);
            } else {
                /* equality / hash / misuse */
                DWORD hv1 = 0, hv2 = 0;
                IBindCtx *bc = NULL;
                pCfm(p1, &m1);
                if (c & 1) pCim(L"!", kItem[b % 4], &m2); else pCfm(p2, &m2);
                hr = m1 && m2 ? m1->lpVtbl->IsEqual(m1, m2) : E_POINTER;
                if (m1) m1->lpVtbl->Hash(m1, &hv1);
                if (m2) m2->lpVtbl->Hash(m2, &hv2);
                LPOLESTR dn = NULL;
                h1 = m1 ? m1->lpVtbl->GetDisplayName(m1, NULL, NULL, &dn) : E_POINTER;   /* no bind context */
                if (dn) g_tmfree(dn);
                h2 = pCbc(1, &bc);   /* reserved must be 0 */
                REL(bc);
                h3 = m1 ? m1->lpVtbl->IsEqual(m1, NULL) : E_POINTER;
                r = hv1 == hv2;
                snprintf(val, sizeof(val), "equal:%u:%u:%u", a, b, c & 1);
                snprintf(ex, sizeof(ex), "nobc=%08lX:bc1=%08lX:eqnull=%08lX", (unsigned long)h1, (unsigned long)h2, (unsigned long)h3);
            }
            REL(res);
            REL(m3);
            REL(m2);
            REL(m1);
        }
        snprintf(e, sizeof(e), "%08lX", (unsigned long)hr);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    REL(stm);
    REL(stm2);
    REL(g_bc);
    if (SUCCEEDED(ih) && pUninit) pUninit();
}

/* =========================================================================
 * DOMAIN 3: enhanced metafiles (200 steps)
 * ========================================================================= */
typedef HDC (WINAPI *PFN_CrEmf)(HDC, LPCWSTR, const RECT *, LPCWSTR);
typedef HENHMETAFILE (WINAPI *PFN_CloseEmf)(HDC);
typedef UINT (WINAPI *PFN_GetBits)(HENHMETAFILE, UINT, LPBYTE);
typedef HENHMETAFILE (WINAPI *PFN_SetBits)(UINT, const BYTE *);
typedef BOOL (WINAPI *PFN_EnumEmf)(HDC, HENHMETAFILE, ENHMFENUMPROC, LPVOID, const RECT *);
typedef BOOL (WINAPI *PFN_Play)(HDC, HENHMETAFILE, const RECT *);
typedef BOOL (WINAPI *PFN_DelEmf)(HENHMETAFILE);
typedef BOOL (WINAPI *PFN_MoveTo)(HDC, int, int, LPPOINT);
typedef BOOL (WINAPI *PFN_LineTo)(HDC, int, int);
typedef BOOL (WINAPI *PFN_Box)(HDC, int, int, int, int);
typedef BOOL (WINAPI *PFN_PolyBez)(HDC, const POINT *, DWORD);
typedef int (WINAPI *PFN_SaveDC)(HDC);
typedef BOOL (WINAPI *PFN_RestoreDC)(HDC, int);
typedef int (WINAPI *PFN_SetMapMode)(HDC, int);
typedef BOOL (WINAPI *PFN_SetVpOrg)(HDC, int, int, LPPOINT);
typedef HDC (WINAPI *PFN_CrCompatDC)(HDC);
typedef HBITMAP (WINAPI *PFN_CrDib)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
typedef HGDIOBJ (WINAPI *PFN_Sel)(HDC, HGDIOBJ);
typedef BOOL (WINAPI *PFN_DelObj)(HGDIOBJ);
typedef BOOL (WINAPI *PFN_DelDC)(HDC);
typedef HPEN (WINAPI *PFN_CrPen)(int, int, COLORREF);
typedef HBRUSH (WINAPI *PFN_CrBrush)(COLORREF);
typedef int (WINAPI *PFN_Caps)(HDC, int);
typedef BOOL (WINAPI *PFN_Flush)(void);
typedef BOOL (WINAPI *PFN_PatBlt)(HDC, int, int, int, int, DWORD);

typedef struct { uint32_t h; int n; int stop_at; } ENUM_ST;

static int CALLBACK emf_enum(HDC dc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    ENUM_ST *s = (ENUM_ST *)lp;
    (void)dc; (void)ht; (void)nobj;
    s->h = fnv_acc(s->h, &rec->iType, sizeof(DWORD));
    if (rec->iType != EMR_HEADER) s->h = fnv_acc(s->h, &rec->nSize, sizeof(DWORD));
    s->n++;
    return s->n != s->stop_at;
}

#define EMF_W 1000   /* picture frame, .01 mm */
#define EMF_H 800

static void fuzz_gdi_emf(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    PFN_CrEmf pCr = (PFN_CrEmf)gp(g, "CreateEnhMetaFileW");
    PFN_CloseEmf pClose = (PFN_CloseEmf)gp(g, "CloseEnhMetaFile");
    PFN_GetBits pGet = (PFN_GetBits)gp(g, "GetEnhMetaFileBits");
    PFN_SetBits pSet = (PFN_SetBits)gp(g, "SetEnhMetaFileBits");
    PFN_EnumEmf pEnum = (PFN_EnumEmf)gp(g, "EnumEnhMetaFile");
    PFN_Play pPlay = (PFN_Play)gp(g, "PlayEnhMetaFile");
    PFN_DelEmf pDel = (PFN_DelEmf)gp(g, "DeleteEnhMetaFile");
    PFN_MoveTo pMove = (PFN_MoveTo)gp(g, "MoveToEx");
    PFN_LineTo pLine = (PFN_LineTo)gp(g, "LineTo");
    PFN_Box pRect = (PFN_Box)gp(g, "Rectangle");
    PFN_Box pEll = (PFN_Box)gp(g, "Ellipse");
    PFN_PolyBez pBez = (PFN_PolyBez)gp(g, "PolyBezier");
    PFN_SaveDC pSave = (PFN_SaveDC)gp(g, "SaveDC");
    PFN_RestoreDC pRestore = (PFN_RestoreDC)gp(g, "RestoreDC");
    PFN_SetMapMode pMap = (PFN_SetMapMode)gp(g, "SetMapMode");
    PFN_SetVpOrg pVp = (PFN_SetVpOrg)gp(g, "SetViewportOrgEx");
    PFN_CrCompatDC pCdc = (PFN_CrCompatDC)gp(g, "CreateCompatibleDC");
    PFN_CrDib pDib = (PFN_CrDib)gp(g, "CreateDIBSection");
    PFN_Sel pSel = (PFN_Sel)gp(g, "SelectObject");
    PFN_DelObj pDelObj = (PFN_DelObj)gp(g, "DeleteObject");
    PFN_DelDC pDelDC = (PFN_DelDC)gp(g, "DeleteDC");
    PFN_CrPen pPen = (PFN_CrPen)gp(g, "CreatePen");
    PFN_CrBrush pBrush = (PFN_CrBrush)gp(g, "CreateSolidBrush");
    PFN_Caps pCaps = (PFN_Caps)gp(g, "GetDeviceCaps");
    PFN_Flush pFlush = (PFN_Flush)gp(g, "GdiFlush");
    PFN_PatBlt pPat = (PFN_PatBlt)gp(g, "PatBlt");
    int ok = pCr && pClose && pGet && pSet && pEnum && pPlay && pDel && pMove && pLine && pRect && pEll && pBez && pSave &&
             pRestore && pMap && pVp && pCdc && pDib && pSel && pDelObj && pDelDC && pPen && pBrush && pCaps && pFlush && pPat;
    static const RECT kFrame = { 0, 0, EMF_W, EMF_H };
    /* recorder state; static so the MinGW longjmp guard cannot clobber it */
    static HDC rec, mem;
    static HENHMETAFILE emf;
    static HBITMAP dib, oldbm;
    static uint32_t *bits;
    static HPEN pen;
    static HBRUSH brush;
    static int curvy, mapped, depth, emf_pix;
    static double ux, uy;   /* one output pixel in reference-device units */
    static BYTE eb[65536], eb2[65536];

    if (ok) {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 32;
        bi.bmiHeader.biHeight = -32;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        mem = pCdc(NULL);
        dib = mem ? pDib(mem, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) : NULL;
        if (dib) oldbm = (HBITMAP)pSel(mem, dib);
        pen = pPen(PS_SOLID, 0, RGB(255, 0, 0));
        brush = pBrush(RGB(0, 0, 255));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[200];
        snprintf(k, sizeof(k), "fuzz.gdi_emf.%03d", step);
        reseed(0x474449454D463732ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t x1 = rng_u32(4), y1 = rng_u32(4), x2 = rng_u32(4), y2 = rng_u32(4);
        uint32_t a = rng_u32(8);
        uint32_t b = rng_u32(8);
        DWORD gle = 0;
        long r = 0;
        snprintf(ex, sizeof(ex), "-");
        if (!ok || !bits || !pen || !brush) { emit(k, "noapi", "-", "-"); continue; }
        if (!rec) {
            rec = pCr(NULL, NULL, &kFrame, b == 7 ? L"Titania\0Sweep72\0\0" : NULL);
            if (rec) {
                /* frame width in reference-device pixels, mapped onto 32 output pixels at play time */
                int hr_ = pCaps(rec, HORZRES), vr = pCaps(rec, VERTRES), hs = pCaps(rec, HORZSIZE), vs = pCaps(rec, VERTSIZE);
                ux = hs > 0 ? (double)EMF_W * hr_ / (hs * 100.0) / 32.0 : 1.0;
                uy = vs > 0 ? (double)EMF_H * vr / (vs * 100.0) / 32.0 : 1.0;
                pSel(rec, pen);
                pSel(rec, brush);
                curvy = mapped = depth = 0;
            }
        }
        if (!rec) { snprintf(e, sizeof(e), "%lu", (unsigned long)GetLastError()); emit(k, "norec", e, "-"); continue; }
        /* cell centres (output pixels 4 + 8i) in recording units */
        int cx1 = (int)((4 + 8 * x1) * ux + 0.5), cy1 = (int)((4 + 8 * y1) * uy + 0.5);
        int cx2 = (int)((4 + 8 * x2) * ux + 0.5), cy2 = (int)((4 + 8 * y2) * uy + 0.5);

        if (op == 0) {
            /* horizontal or vertical line only: diagonals would touch cell corners */
            if (a & 1) cy2 = cy1; else cx2 = cx1;
            BOOL m = pMove(rec, cx1, cy1, NULL);
            r = m && pLine(rec, cx2, cy2);
            snprintf(val, sizeof(val), "line:%u,%u-%u,%u:%c", x1, y1, (a & 1) ? x2 : x1, (a & 1) ? y1 : y2, (a & 1) ? 'h' : 'v');
        } else if (op == 1) {
            uint32_t l = x1 < x2 ? x1 : x2, t = y1 < y2 ? y1 : y2, rr = x1 < x2 ? x2 : x1, bb = y1 < y2 ? y2 : y1;
            if (rr == l) { if (l < 3) rr = l + 1; else l--; }   /* never an empty rectangle */
            if (bb == t) { if (t < 3) bb = t + 1; else t--; }
            r = pRect(rec, (int)((4 + 8 * l) * ux + 0.5), (int)((4 + 8 * t) * uy + 0.5), (int)((4 + 8 * rr) * ux + 0.5),
                      (int)((4 + 8 * bb) * uy + 0.5));
            snprintf(val, sizeof(val), "rect:%u,%u-%u,%u", l, t, rr, bb);
        } else if (op == 2) {
            r = pEll(rec, cx1, cy1, cx2 + 3, cy2 + 3);
            curvy = 1;
            snprintf(val, sizeof(val), "ellipse:%u,%u-%u,%u", x1, y1, x2, y2);
        } else if (op == 3) {
            POINT pt[7];
            DWORD np = a < 3 ? 4 : a < 6 ? 7 : (a == 6 ? 5 : 0);   /* 5 and 0 are invalid counts */
            for (int i = 0; i < 7; i++) { pt[i].x = (LONG)((4 + 4 * ((i * 3 + x1) % 7)) * ux); pt[i].y = (LONG)((4 + 4 * ((i + y1) % 7)) * uy); }
            SetLastError(0);
            r = pBez(rec, pt, np);
            gle = r ? 0 : GetLastError();
            if (r) curvy = 1;
            snprintf(val, sizeof(val), "bezier:%lu", (unsigned long)np);
        } else if (op == 4) {
            if (a < 4) { r = pSave(rec); if (r > 0) depth++; snprintf(val, sizeof(val), "savedc"); }
            else {
                int lvl = a < 6 ? -1 : (a == 6 ? depth + 3 : 0);
                r = pRestore(rec, lvl);
                if (r && depth > 0) depth = lvl < 0 ? depth - 1 : 0;
                snprintf(val, sizeof(val), "restoredc:%d", lvl == depth + 3 ? 99 : lvl);
            }
            snprintf(ex, sizeof(ex), "depth=%d", depth);
        } else if (op == 5) {
            if (a < 4) {
                static const int kMm[4] = { MM_TEXT, MM_LOMETRIC, MM_ANISOTROPIC, 0 };
                int mm = kMm[b & 3];
                r = pMap(rec, mm);
                if (mm != MM_TEXT) mapped = 1;
                snprintf(val, sizeof(val), "mapmode:%d", mm);
            } else {
                /* whole-cell viewport shifts keep the occupancy grid exact */
                int dx = (int)(8 * ((int)x1 - 1) * ux + (x1 >= 1 ? 0.5 : -0.5)), dy = (int)(8 * ((int)y1 - 1) * uy + (y1 >= 1 ? 0.5 : -0.5));
                r = pVp(rec, dx, dy, NULL);
                snprintf(val, sizeof(val), "vporg:%d,%d", (int)x1 - 1, (int)y1 - 1);
            }
        } else if (op == 6) {
            HENHMETAFILE h = pClose(rec);
            gle = h ? 0 : GetLastError();
            rec = NULL;
            if (h) { if (emf) pDel(emf); emf = h; emf_pix = !curvy && !mapped; }
            r = h != NULL;
            snprintf(val, sizeof(val), "close");
            snprintf(ex, sizeof(ex), "pixok=%d", h ? emf_pix : -1);
        } else if (op == 7) {
            if (!emf) { emit(k, "inspect:noemf", "-", "-"); continue; }
            UINT n = pGet(emf, 0, NULL);
            UINT n2 = n <= sizeof(eb) ? pGet(emf, n, eb) : 0;
            ENHMETAHEADER hd;
            ENUM_ST es;
            memset(&hd, 0, sizeof(hd));
            if (n2 >= sizeof(hd)) memcpy(&hd, eb, sizeof(hd));
            es.h = 2166136261u; es.n = 0; es.stop_at = a == 7 ? 2 : -1;
            BOOL en = pEnum(NULL, emf, emf_enum, &es, NULL);
            int rt = -1;
            if (n2) {
                HENHMETAFILE c = pSet(n2, eb);
                rt = c && pGet(c, sizeof(eb2), eb2) == n2 && !memcmp(eb, eb2, n2);
                if (c) pDel(c);
            }
            r = n2 == n && n > 0;
            snprintf(val, sizeof(val), "inspect:%u", a == 7);
            snprintf(ex, sizeof(ex), "type=%lu:sig=%d:ver=%lX:bytes=%d:recs=%lu/%d:hnd=%u:frame=%d:hsz=%lu:enum=%d:%08X:rt=%d",
                     (unsigned long)hd.iType, hd.dSignature == ENHMETA_SIGNATURE, (unsigned long)hd.nVersion, hd.nBytes == n,
                     (unsigned long)hd.nRecords, es.n, hd.nHandles,
                     hd.rclFrame.left == 0 && hd.rclFrame.top == 0 && hd.rclFrame.right == EMF_W && hd.rclFrame.bottom == EMF_H,
                     (unsigned long)hd.nSize, en, es.h, rt);
        } else if (op == 8) {
            if (!emf) { emit(k, "play:noemf", "-", "-"); continue; }
            static const RECT dst = { 0, 0, 32, 32 };
            pPat(mem, 0, 0, 32, 32, WHITENESS);
            pFlush();
            r = pPlay(mem, emf, &dst);
            gle = r ? 0 : GetLastError();
            pFlush();
            uint32_t red = 0, blue = 0;
            for (int y = 0; y < 32; y++)
                for (int x = 0; x < 32; x++) {
                    uint32_t p = bits[y * 32 + x] & 0xFFFFFFu, bit = 1u << ((y / 8) * 4 + x / 8);
                    if (p == 0xFF0000u) red |= bit;
                    else if (p == 0x0000FFu) blue |= bit;
                }
            snprintf(val, sizeof(val), "play:%d", emf_pix);
            /* curves and scaled map modes land on DPI-dependent pixels: only the return value for those */
            if (emf_pix) snprintf(ex, sizeof(ex), "red=%04X:blue=%04X", red, blue);
        } else {
            /* misuse */
            SetLastError(0);
            if (a == 0) r = (long)pGet((HENHMETAFILE)BOGUS_HANDLE, 0, NULL);
            else if (a == 1) r = pDel((HENHMETAFILE)BOGUS_HANDLE);
            else if (a == 2) r = pClose(mem) != NULL;
            else if (a == 3) r = pPlay(mem, NULL, NULL);
            else if (a == 4) { static const BYTE junk[16] = { 1, 0, 0, 0, 16, 0, 0, 0 }; HENHMETAFILE h = pSet(sizeof(junk), junk); r = h != NULL; if (h) pDel(h); }
            else if (a == 5) { HENHMETAFILE h = pSet(0, NULL); r = h != NULL; if (h) pDel(h); }
            else if (a == 6) r = pMap(rec, 99);
            else { ENUM_ST es; es.h = 0; es.n = 0; es.stop_at = -1; r = pEnum(NULL, (HENHMETAFILE)BOGUS_HANDLE, emf_enum, &es, NULL); }
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "misuse:%u", a);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (rec) { HENHMETAFILE h = pClose(rec); if (h) pDel(h); }
    if (emf) pDel(emf);
    rec = NULL;
    emf = NULL;
    if (mem) { if (oldbm) pSel(mem, oldbm); pDelDC(mem); }
    if (dib) pDelObj(dib);
    if (pen) pDelObj(pen);
    if (brush) pDelObj(brush);
    mem = NULL; dib = NULL; pen = NULL; brush = NULL; bits = NULL;
}

/* =========================================================================
 * DOMAIN 4: registry value types, RegGetValueW, copy/delete trees (200 steps)
 * ========================================================================= */
typedef LSTATUS (WINAPI *PFN_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, const SECURITY_ATTRIBUTES *, PHKEY, LPDWORD);
typedef LSTATUS (WINAPI *PFN_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *PFN_RegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LSTATUS (WINAPI *PFN_RegGetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
typedef LSTATUS (WINAPI *PFN_RegCopyTreeW)(HKEY, LPCWSTR, HKEY);
typedef LSTATUS (WINAPI *PFN_RegQueryInfoKeyW)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD,
                                                LPDWORD, PFILETIME);
typedef LSTATUS (WINAPI *PFN_RegEnumValueW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LSTATUS (WINAPI *PFN_RegDeleteValueW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *PFN_RegDeleteTreeW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *PFN_RegDeleteKeyW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *PFN_RegCloseKey)(HKEY);

static const WCHAR *const kVn[6] = { L"", L"v1", L"V1", L"multi", L"num", L"q" };
static const WCHAR *const kSub[3] = { L"A", L"B", L"A\\C" };

static void fuzz_nt_reg_adv(void)
{
    HMODULE a = LoadLibraryA("advapi32.dll");
    PFN_RegCreateKeyExW pCreate = (PFN_RegCreateKeyExW)gp(a, "RegCreateKeyExW");
    PFN_RegOpenKeyExW pOpen = (PFN_RegOpenKeyExW)gp(a, "RegOpenKeyExW");
    PFN_RegSetValueExW pSetV = (PFN_RegSetValueExW)gp(a, "RegSetValueExW");
    PFN_RegGetValueW pGetV = (PFN_RegGetValueW)gp(a, "RegGetValueW");
    PFN_RegCopyTreeW pCopy = (PFN_RegCopyTreeW)gp(a, "RegCopyTreeW");
    PFN_RegQueryInfoKeyW pInfo = (PFN_RegQueryInfoKeyW)gp(a, "RegQueryInfoKeyW");
    PFN_RegEnumValueW pEnumV = (PFN_RegEnumValueW)gp(a, "RegEnumValueW");
    PFN_RegDeleteValueW pDelV = (PFN_RegDeleteValueW)gp(a, "RegDeleteValueW");
    PFN_RegDeleteTreeW pDelT = (PFN_RegDeleteTreeW)gp(a, "RegDeleteTreeW");
    PFN_RegDeleteKeyW pDelK = (PFN_RegDeleteKeyW)gp(a, "RegDeleteKeyW");
    PFN_RegCloseKey pCloseK = (PFN_RegCloseKey)gp(a, "RegCloseKey");
    int ok = pCreate && pOpen && pSetV && pGetV && pCopy && pInfo && pEnumV && pDelV && pDelT && pDelK && pCloseK;
    static HKEY root;
    static BYTE buf[600];
    WCHAR rname[64];
    LSTATUS rc0 = ERROR_PROC_NOT_FOUND;
    reseed(0x5245474144563732ULL, -1);
    swprintf(rname, 64, L"Software\\TitaniaSweep72_%08X", (unsigned)rng_u32(0xFFFFFFFFu));
    /* expansion input that never depends on the host's environment */
    SetEnvironmentVariableW(L"TITANIA_SW72", L"C:\\sw72");
    SetEnvironmentVariableW(L"NO_SUCH_VAR_72", NULL);
    if (ok) {
        pDelT(HKEY_CURRENT_USER, rname);   /* a crashed earlier run may have left the tree */
        pDelK(HKEY_CURRENT_USER, rname);
        rc0 = pCreate(HKEY_CURRENT_USER, rname, 0, (LPWSTR)L"cls72", REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &root, NULL);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[220];
        snprintf(k, sizeof(k), "fuzz.nt_reg_adv.%03d", step);
        reseed(0x5245474144563732ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t vi = rng_u32(6);
        uint32_t ti = rng_u32(9);
        uint32_t fi = rng_u32(10);
        uint32_t bi = rng_u32(5);
        uint32_t si = rng_u32(3);
        uint32_t sub = rng_u32(8);
        uint32_t seed = rng_u32(0x10000);
        LSTATUS st = 0;
        long r = 0;
        HKEY sk = NULL;
        snprintf(ex, sizeof(ex), "-");
        if (!ok || !root) { snprintf(e, sizeof(e), "%ld", (long)rc0); emit(k, "noroot", e, "-"); continue; }
        /* the key the value ops target: root, or subkey A when it exists */
        int use_a = sub & 1;
        if (use_a && pOpen(root, L"A", 0, KEY_ALL_ACCESS, &sk) != ERROR_SUCCESS) sk = NULL;
        HKEY tk = use_a && sk ? sk : root;

        if (op == 0 || op == 9) {
            static const DWORD kTy[9] = { REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN,
                                          REG_MULTI_SZ, REG_QWORD, 0x99 };
            static const WCHAR kSz[] = L"plain text";
            static const WCHAR kEx[] = L"%TITANIA_SW72%\\x;%NO_SUCH_VAR_72%";
            static const WCHAR kMs[] = L"one\0two\0\0";
            DWORD ty = kTy[ti], cb = 0;
            const BYTE *p = buf;
            for (int i = 0; i < 64; i++) buf[i] = (BYTE)(i + seed);
            if (ty == REG_SZ) { p = (const BYTE *)kSz; cb = sizeof(kSz) - (bi == 4 ? 2 : 0); }   /* sometimes unterminated */
            else if (ty == REG_EXPAND_SZ) { p = (const BYTE *)kEx; cb = sizeof(kEx); }
            else if (ty == REG_MULTI_SZ) { p = (const BYTE *)kMs; cb = sizeof(kMs) - (bi == 4 ? 4 : 0); }
            else if (ty == REG_DWORD || ty == REG_DWORD_BIG_ENDIAN) cb = bi == 4 ? 3 : 4;
            else if (ty == REG_QWORD) cb = bi == 4 ? 4 : 8;
            else cb = bi * 7;
            st = pSetV(tk, kVn[vi], 0, ty, cb ? p : NULL, cb);
            snprintf(val, sizeof(val), "set:%d:%u:%lX:%lu", tk != root, vi, (unsigned long)ty, (unsigned long)cb);
            if (op == 9 && st == ERROR_SUCCESS) {
                /* read it back with the exact RRF type */
                static const DWORD kRt[9] = { RRF_RT_REG_NONE, RRF_RT_REG_SZ, RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, RRF_RT_REG_BINARY,
                                              RRF_RT_REG_DWORD, RRF_RT_ANY, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_QWORD, RRF_RT_ANY };
                DWORD gt = 0, gcb = sizeof(buf);
                static BYTE got[600];
                LSTATUS g2 = pGetV(tk, NULL, kVn[vi], kRt[ti], &gt, got, &gcb);
                snprintf(ex, sizeof(ex), "get=%ld:ty=%lu:cb=%lu:h=%08X", (long)g2, (unsigned long)gt, (unsigned long)gcb,
                         g2 == ERROR_SUCCESS ? fnv(got, gcb) : 0);
            }
        } else if (op == 1) {
            static const DWORD kFl[10] = { RRF_RT_ANY, RRF_RT_REG_SZ, RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ,
                                           RRF_RT_DWORD, RRF_RT_QWORD, RRF_RT_REG_BINARY, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_NONE,
                                           RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ };
            static const DWORD kCb[5] = { 0, 2, 4, 8, 256 };
            DWORD fl = kFl[fi] | (seed & 1 ? RRF_ZEROONFAILURE : 0), ty = 0xEE, cb = kCb[bi];
            memset(buf, 0xA5, 300);
            st = pGetV(root, use_a ? L"A" : NULL, kVn[vi], fl, (seed & 2) ? NULL : &ty, cb ? buf : NULL, &cb);
            int zeroed = -1;
            if (st != ERROR_SUCCESS && kCb[bi] && (fl & RRF_ZEROONFAILURE)) {
                zeroed = 1;
                for (DWORD i = 0; i < kCb[bi]; i++) if (buf[i]) zeroed = 0;
            }
            r = (long)cb;
            snprintf(val, sizeof(val), "get:%d:%u:%lX:%lu", use_a, vi, (unsigned long)fl, (unsigned long)kCb[bi]);
            snprintf(ex, sizeof(ex), "ty=%lX:h=%08X:zero=%d", (seed & 2) ? 0xFFUL : (unsigned long)ty,
                     st == ERROR_SUCCESS && kCb[bi] && cb <= 300 ? fnv(buf, cb) : 0, zeroed);
        } else if (op == 2) {
            WCHAR cls[16];
            DWORD ccls = bi == 0 ? 2 : 16, nsub = 0, msub = 0, mcls = 0, nval = 0, mvn = 0, mvl = 0;
            memset(cls, 0, sizeof(cls));
            st = pInfo(tk, cls, &ccls, NULL, &nsub, &msub, &mcls, &nval, &mvn, &mvl, NULL, NULL);
            snprintf(val, sizeof(val), "info:%d:%lu", tk != root, bi == 0 ? 2UL : 16UL);
            snprintf(ex, sizeof(ex), "cls=%lu:%08X:sub=%lu/%lu:mcls=%lu:val=%lu/%lu/%lu", (unsigned long)ccls,
                     st == ERROR_SUCCESS ? fnv_wz(cls) : 0, (unsigned long)nsub, (unsigned long)msub, (unsigned long)mcls,
                     (unsigned long)nval, (unsigned long)mvn, (unsigned long)mvl);
        } else if (op == 3) {
            /* enumerate all values (order + names + types + sizes); one short name buffer probe */
            uint32_t h = 2166136261u;
            DWORD i = 0;
            WCHAR nm[32];
            for (; i < 32; i++) {
                DWORD cn = 32, ty = 0, cb = 0;
                st = pEnumV(tk, i, nm, &cn, NULL, &ty, NULL, &cb);
                if (st != ERROR_SUCCESS) break;
                h = fnv_acc(h, nm, cn * sizeof(WCHAR));
                h = fnv_acc(h, &ty, sizeof(ty));
                h = fnv_acc(h, &cb, sizeof(cb));
            }
            DWORD cn1 = 1, ty1 = 0;
            LSTATUS s1 = pEnumV(tk, (DWORD)bi, nm, &cn1, NULL, &ty1, NULL, NULL);
            r = (long)i;
            snprintf(val, sizeof(val), "enum:%d", tk != root);
            snprintf(ex, sizeof(ex), "end=%ld:h=%08X:short%lu=%ld:%lu", (long)st, h, (unsigned long)bi, (long)s1, (unsigned long)cn1);
        } else if (op == 4) {
            st = pDelV(tk, kVn[vi]);
            snprintf(val, sizeof(val), "delval:%d:%u", tk != root, vi);
        } else if (op == 5) {
            /* subkeys: a non-volatile child of a volatile key is refused */
            static const DWORD kOpt[3] = { REG_OPTION_VOLATILE, REG_OPTION_NON_VOLATILE, 0x80 };
            HKEY nk = NULL;
            DWORD disp = 0;
            st = pCreate(root, kSub[si], 0, bi & 1 ? (LPWSTR)L"subcls" : NULL, kOpt[fi % 3], KEY_ALL_ACCESS, NULL, &nk, &disp);
            if (nk) pCloseK(nk);
            r = (long)disp;
            snprintf(val, sizeof(val), "mkkey:%u:%lX:%u", si, (unsigned long)kOpt[fi % 3], bi & 1);
        } else if (op == 6) {
            /* copy subtree A into B (created on demand) */
            HKEY dk = NULL;
            LSTATUS cs = pCreate(root, L"B", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &dk, NULL);
            st = dk ? pCopy(root, bi == 4 ? L"nosuch" : L"A", dk) : cs;
            DWORD nsub = 0, nval = 0;
            if (dk) { pInfo(dk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL); pCloseK(dk); }
            snprintf(val, sizeof(val), "copytree:%d", bi == 4);
            snprintf(ex, sizeof(ex), "dst_sub=%lu:dst_val=%lu", (unsigned long)nsub, (unsigned long)nval);
        } else if (op == 7) {
            if (bi < 3) { st = pDelT(root, kSub[bi]); snprintf(val, sizeof(val), "deltree:%u", bi); }
            else if (sk) { st = pDelT(sk, NULL); snprintf(val, sizeof(val), "deltree:A:null"); }
            else { st = pDelT(root, L"nosuch"); snprintf(val, sizeof(val), "deltree:nosuch"); }
        } else {
            /* misuse */
            DWORD cb = sizeof(buf), ty = 0, x = 0;
            if (bi == 0) st = pGetV(root, NULL, kVn[vi], 0, &ty, buf, &cb);
            else if (bi == 1) st = pGetV(root, NULL, kVn[vi], RRF_RT_ANY, &ty, buf, NULL);
            else if (bi == 2) st = pCopy(root, L"A", NULL);
            else if (bi == 3) st = pEnumV(root, 100000, (LPWSTR)buf, &cb, NULL, &ty, NULL, NULL);
            else st = pInfo((HKEY)BOGUS_HANDLE, NULL, NULL, NULL, &x, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
            snprintf(val, sizeof(val), "misuse:%u", bi);
        }
        if (sk) pCloseK(sk);
        snprintf(e, sizeof(e), "%ld", (long)st);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (root) { pDelT(root, NULL); pCloseK(root); root = NULL; }
    if (ok) { pDelT(HKEY_CURRENT_USER, rname); pDelK(HKEY_CURRENT_USER, rname); }
}

/* =========================================================================
 * DOMAIN 5: NT sections, events, mutants, semaphores, waits (200 steps)
 * ========================================================================= */
typedef LONG NTSTATUS_T;
typedef NTSTATUS_T (NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS_T (NTAPI *PFN_NtMapView)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS_T (NTAPI *PFN_NtUnmapView)(HANDLE, PVOID);
typedef NTSTATUS_T (NTAPI *PFN_NtExtendSection)(HANDLE, PLARGE_INTEGER);
typedef NTSTATUS_T (NTAPI *PFN_NtQuery)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_T (NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS_T (NTAPI *PFN_NtCreateEvent)(PHANDLE, ACCESS_MASK, PVOID, ULONG, BOOLEAN);
typedef NTSTATUS_T (NTAPI *PFN_NtEvOp)(HANDLE, PLONG);
typedef NTSTATUS_T (NTAPI *PFN_NtCreateMutant)(PHANDLE, ACCESS_MASK, PVOID, BOOLEAN);
typedef NTSTATUS_T (NTAPI *PFN_NtCreateSemaphore)(PHANDLE, ACCESS_MASK, PVOID, LONG, LONG);
typedef NTSTATUS_T (NTAPI *PFN_NtReleaseSemaphore)(HANDLE, LONG, PLONG);
typedef NTSTATUS_T (NTAPI *PFN_NtWaitMulti)(ULONG, const HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS_T (NTAPI *PFN_NtClose)(HANDLE);

typedef struct { PVOID BaseAddress; ULONG Attributes; LARGE_INTEGER Size; } SECTION_BASIC_T;

static struct {
    PFN_NtCreateSection csec; PFN_NtMapView map; PFN_NtUnmapView unmap; PFN_NtExtendSection ext; PFN_NtQuerySection qsec;
    PFN_NtCreateEvent cev; PFN_NtEvOp set, reset, pulse; PFN_NtQuery qev;
    PFN_NtCreateMutant cmut; PFN_NtEvOp relmut; PFN_NtQuery qmut;
    PFN_NtCreateSemaphore csem; PFN_NtReleaseSemaphore relsem; PFN_NtQuery qsem;
    PFN_NtWaitMulti wait; PFN_NtClose close;
} N;

#define OBJ_SLOTS 6
static HANDLE g_oh[OBJ_SLOTS];
static int g_ok[OBJ_SLOTS];   /* 0 empty, 1 event, 2 mutant, 3 semaphore */

/* kind-specific basic info as two longs (or status when the query fails) */
static NTSTATUS_T obj_query(int s, long *v1, long *v2)
{
    LONG buf[2] = { -77, -77 };
    ULONG rl = 0;
    NTSTATUS_T st = -1;
    if (g_ok[s] == 1) st = N.qev(g_oh[s], 0, buf, 8, &rl);
    else if (g_ok[s] == 2) st = N.qmut(g_oh[s], 0, buf, 8, &rl);
    else if (g_ok[s] == 3) st = N.qsem(g_oh[s], 0, buf, 8, &rl);
    *v1 = buf[0];
    *v2 = g_ok[s] == 2 ? (long)(buf[1] & 0xFFFF) : buf[1];   /* mutant: OwnedByCaller + AbandonedState bytes */
    return st;
}

static void fuzz_nt_alpc_sec(void)
{
    HMODULE n = GetModuleHandleA("ntdll.dll");
    N.csec = (PFN_NtCreateSection)gp(n, "NtCreateSection");
    N.map = (PFN_NtMapView)gp(n, "NtMapViewOfSection");
    N.unmap = (PFN_NtUnmapView)gp(n, "NtUnmapViewOfSection");
    N.ext = (PFN_NtExtendSection)gp(n, "NtExtendSection");
    N.qsec = (PFN_NtQuerySection)gp(n, "NtQuerySection");
    N.cev = (PFN_NtCreateEvent)gp(n, "NtCreateEvent");
    N.set = (PFN_NtEvOp)gp(n, "NtSetEvent");
    N.reset = (PFN_NtEvOp)gp(n, "NtResetEvent");
    N.pulse = (PFN_NtEvOp)gp(n, "NtPulseEvent");
    N.qev = (PFN_NtQuery)gp(n, "NtQueryEvent");
    N.cmut = (PFN_NtCreateMutant)gp(n, "NtCreateMutant");
    N.relmut = (PFN_NtEvOp)gp(n, "NtReleaseMutant");
    N.qmut = (PFN_NtQuery)gp(n, "NtQueryMutant");
    N.csem = (PFN_NtCreateSemaphore)gp(n, "NtCreateSemaphore");
    N.relsem = (PFN_NtReleaseSemaphore)gp(n, "NtReleaseSemaphore");
    N.qsem = (PFN_NtQuery)gp(n, "NtQuerySemaphore");
    N.wait = (PFN_NtWaitMulti)gp(n, "NtWaitForMultipleObjects");
    N.close = (PFN_NtClose)gp(n, "NtClose");
    int ok = N.csec && N.map && N.unmap && N.ext && N.qsec && N.cev && N.set && N.reset && N.pulse && N.qev && N.cmut &&
             N.relmut && N.qmut && N.csem && N.relsem && N.qsem && N.wait && N.close;
    static void *priv;
    priv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], e[16], ex[220];
        snprintf(k, sizeof(k), "fuzz.nt_alpc_sec.%03d", step);
        reseed(0x4E54414C50433732ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(11);
        uint32_t s = rng_u32(OBJ_SLOTS);
        uint32_t a = rng_u32(8);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t m = rng_u32(1u << OBJ_SLOTS);
        NTSTATUS_T st = 0;
        long r = 0, v1 = 0, v2 = 0;
        snprintf(ex, sizeof(ex), "-");
        if (!ok) { emit(k, "noapi", "-", "-"); continue; }

        if (op <= 2) {
            /* (re)create an object of kind op+1 in slot s */
            HANDLE h = NULL;
            if (g_ok[s]) { N.close(g_oh[s]); g_ok[s] = 0; g_oh[s] = NULL; }
            if (op == 0) {
                ULONG type = a < 7 ? a & 1 : 2;   /* Notification, Synchronization, invalid */
                st = N.cev(&h, EVENT_ALL_ACCESS, NULL, type, (BOOLEAN)(b & 1));
                snprintf(val, sizeof(val), "event:%u:%lu:%u", s, (unsigned long)type, b & 1);
            } else if (op == 1) {
                st = N.cmut(&h, MUTANT_ALL_ACCESS, NULL, (BOOLEAN)(b & 1));
                snprintf(val, sizeof(val), "mutant:%u:%u", s, b & 1);
            } else {
                static const LONG kIni[4] = { 0, 1, 3, 5 };
                static const LONG kMax[4] = { 1, 3, 0, -1 };
                LONG ini = kIni[a & 3], mx = kMax[b & 3];
                st = N.csem(&h, SEMAPHORE_ALL_ACCESS, NULL, ini, mx);
                snprintf(val, sizeof(val), "sem:%u:%ld:%ld", s, (long)ini, (long)mx);
            }
            if (st >= 0 && h) { g_oh[s] = h; g_ok[s] = (int)op + 1; }
            r = g_ok[s] != 0;
            if (g_ok[s]) { NTSTATUS_T q = obj_query((int)s, &v1, &v2); snprintf(ex, sizeof(ex), "q=%08lX:%ld:%ld", (unsigned long)q, v1, v2); }
        } else if (op == 3) {
            /* event ops on whatever is in the slot (type mismatch on mutants/semaphores) */
            LONG prev = -77;
            HANDLE h = g_ok[s] ? g_oh[s] : BOGUS_HANDLE;
            if (a < 3) st = N.set(h, c & 1 ? NULL : &prev);
            else if (a < 6) st = N.reset(h, c & 1 ? NULL : &prev);
            else st = N.pulse(h, c & 1 ? NULL : &prev);
            r = prev;
            snprintf(val, sizeof(val), "%s:%u:%d", a < 3 ? "setev" : a < 6 ? "resetev" : "pulseev", s, g_ok[s]);
        } else if (op == 4) {
            LONG prev = -77;
            HANDLE h = g_ok[s] ? g_oh[s] : BOGUS_HANDLE;
            st = N.relmut(h, c & 1 ? NULL : &prev);
            r = prev;
            snprintf(val, sizeof(val), "relmut:%u:%d", s, g_ok[s]);
        } else if (op == 5) {
            LONG prev = -77, cnt = (LONG)(a % 4);   /* 0 is invalid */
            HANDLE h = g_ok[s] ? g_oh[s] : BOGUS_HANDLE;
            st = N.relsem(h, cnt, c & 1 ? NULL : &prev);
            r = prev;
            snprintf(val, sizeof(val), "relsem:%u:%d:%ld", s, g_ok[s], (long)cnt);
        } else if (op == 6) {
            /* queries: matching class, wrong object type, short buffer, bad class */
            LONG buf[4] = { -77, -77, -77, -77 };
            ULONG rl = 0xEE;
            HANDLE h = g_ok[s] ? g_oh[s] : BOGUS_HANDLE;
            PFN_NtQuery q = a % 3 == 0 ? N.qev : a % 3 == 1 ? N.qmut : N.qsem;
            ULONG len = b == 7 ? 4 : b == 6 ? 16 : 8;
            ULONG cls = c == 7 ? 1 : 0;
            st = q(h, cls, buf, len, &rl);
            r = (long)rl;
            snprintf(val, sizeof(val), "query:%u:%d:%u:%lu:%lu", s, g_ok[s], a % 3, (unsigned long)len, (unsigned long)cls);
            if (st >= 0) snprintf(ex, sizeof(ex), "v=%ld:%ld", (long)buf[0], a % 3 == 1 ? (long)(buf[1] & 0xFFFF) : (long)buf[1]);
        } else if (op == 7) {
            /* wait (timeout 0) on the slots in mask m; empty slots become an invalid handle */
            HANDLE hs[65];
            ULONG cnt = 0;
            memset(hs, 0, sizeof(hs));
            LARGE_INTEGER to;
            to.QuadPart = 0;
            for (int i = 0; i < OBJ_SLOTS; i++) if (m & (1u << i)) hs[cnt++] = g_ok[i] ? g_oh[i] : BOGUS_HANDLE;
            if (b == 7 && cnt) hs[cnt++] = hs[0];   /* duplicate handle */
            ULONG wt = a & 1;                         /* 0 = WaitAll, 1 = WaitAny */
            ULONG pass = c == 7 ? 0 : c == 6 ? 65 : cnt;
            st = N.wait(pass, hs, wt, FALSE, &to);
            uint32_t sh = 2166136261u;
            for (int i = 0; i < OBJ_SLOTS; i++) {
                long q1 = 0, q2 = 0;
                if (g_ok[i]) obj_query(i, &q1, &q2);
                sh = fnv_acc(sh, &q1, sizeof(q1));
            }
            r = (long)pass;
            snprintf(val, sizeof(val), "wait:%02X:%lu:%u", m, (unsigned long)wt, b == 7);
            snprintf(ex, sizeof(ex), "states=%08X", sh);
        } else if (op == 8) {
            /* pagefile-backed section: create, two views, shared data, query, extend, unmap */
            static const LONGLONG kSz[4] = { 4096, 1, 65537, 0 };
            static const ULONG kProt[4] = { PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READWRITE, 0 };
            HANDLE sec = NULL;
            LARGE_INTEGER sz;
            ULONG prot = kProt[b & 3], attr = c & 1 ? SEC_RESERVE : SEC_COMMIT;
            sz.QuadPart = kSz[a & 3];
            st = N.csec(&sec, SECTION_ALL_ACCESS, NULL, &sz, prot, attr, NULL);
            if (st >= 0 && sec) {
                PVOID v1p = NULL, v2p = NULL;
                SIZE_T vs1 = 0, vs2 = 0;
                LARGE_INTEGER off;
                SECTION_BASIC_T sb;
                SIZE_T rl = 0;
                off.QuadPart = 0;
                ULONG mp = c & 2 ? PAGE_READONLY : PAGE_READWRITE;
                NTSTATUS_T m1 = N.map(sec, GetCurrentProcess(), &v1p, 0, 0, &off, &vs1, 2 /* ViewUnmap */, 0, mp);
                NTSTATUS_T m2 = N.map(sec, GetCurrentProcess(), &v2p, 0, 0, &off, &vs2, 2, 0, PAGE_READONLY);
                int shared = -1;
                if (m1 >= 0 && m2 >= 0 && mp == PAGE_READWRITE && attr == SEC_COMMIT) {
                    ((volatile BYTE *)v1p)[0] = (BYTE)(0x5A + a);
                    shared = ((volatile BYTE *)v2p)[0] == (BYTE)(0x5A + a);
                }
                memset(&sb, 0, sizeof(sb));
                NTSTATUS_T q = N.qsec(sec, 0 /* SectionBasicInformation */, &sb, sizeof(sb), &rl);
                LARGE_INTEGER nsz;
                nsz.QuadPart = sz.QuadPart + 8192;
                NTSTATUS_T x = N.ext(sec, &nsz);
                LARGE_INTEGER off2;
                PVOID v3p = NULL;
                SIZE_T vs3 = 4096;
                off2.QuadPart = 0x100000;   /* well beyond the section */
                NTSTATUS_T m3 = N.map(sec, GetCurrentProcess(), &v3p, 0, 0, &off2, &vs3, 2, 0, PAGE_READONLY);
                if (m3 >= 0) N.unmap(GetCurrentProcess(), v3p);
                NTSTATUS_T u1 = m1 >= 0 ? N.unmap(GetCurrentProcess(), v1p) : 0;
                NTSTATUS_T u2 = m2 >= 0 ? N.unmap(GetCurrentProcess(), v2p) : 0;
                N.close(sec);
                snprintf(ex, sizeof(ex), "map=%08lX:%lu,%08lX:%lu:sh=%d:q=%08lX:%lX:%lu:ext=%08lX:off=%08lX:un=%08lX,%08lX",
                         (unsigned long)m1, m1 >= 0 ? (unsigned long)vs1 : 0UL, (unsigned long)m2, m2 >= 0 ? (unsigned long)vs2 : 0UL,
                         shared, (unsigned long)q, q >= 0 ? (unsigned long)sb.Attributes : 0UL,
                         q >= 0 ? (unsigned long)sb.Size.QuadPart : 0UL, (unsigned long)x, (unsigned long)m3, (unsigned long)u1,
                         (unsigned long)u2);
            }
            r = sec != NULL && st >= 0;
            snprintf(val, sizeof(val), "section:%ld:%lX:%lX:%u", (long)sz.QuadPart, (unsigned long)prot, (unsigned long)attr, c & 2);
        } else if (op == 9) {
            /* section misuse: query classes/lengths, unmap of non-view memory, NULL size without file */
            HANDLE sec = NULL;
            LARGE_INTEGER sz;
            sz.QuadPart = 4096;
            if (a < 3) {
                st = N.csec(&sec, SECTION_ALL_ACCESS, NULL, a == 0 ? NULL : &sz, PAGE_READWRITE, a == 2 ? 0x12345 : SEC_COMMIT, NULL);
                snprintf(val, sizeof(val), "secbad:%u", a);
            } else if (a < 6) {
                SECTION_BASIC_T sb;
                SIZE_T rl = 0;
                N.csec(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
                st = sec ? N.qsec(sec, a == 3 ? 0 : (a == 4 ? 77 : 0), &sb, a == 5 ? 4 : sizeof(sb), &rl) : -1;
                r = (long)rl;
                snprintf(val, sizeof(val), "secquery:%u", a);
            } else {
                st = N.unmap(GetCurrentProcess(), a == 6 ? priv : NULL);
                snprintf(val, sizeof(val), "unmap_bad:%u", a);
            }
            if (sec) N.close(sec);
        } else {
            /* close a slot; closing it again (or a bogus handle) fails */
            HANDLE h = g_ok[s] ? g_oh[s] : BOGUS_HANDLE;
            st = N.close(h);
            g_ok[s] = 0;
            g_oh[s] = NULL;
            snprintf(val, sizeof(val), "close:%u", s);
        }
        snprintf(e, sizeof(e), "%08lX", (unsigned long)st);
        put_r(val, sizeof(val), r);
        emit(k, val, e, ex);
        STEP_END(k)
    }
    for (int i = 0; i < OBJ_SLOTS; i++) if (g_ok[i]) { N.close(g_oh[i]); g_ok[i] = 0; }
    if (priv) VirtualFree(priv, 0, MEM_RELEASE);
    priv = NULL;
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    {
        PFN_WerSetFlags pWer = (PFN_WerSetFlags)gp(GetModuleHandleA("kernel32.dll"), "WerSetFlags");
        if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep72_oracle: 5 stateful d3d12/ole/emf/registry/nt fuzzers x 200 steps = 1000 transitions\n");
    fuzz_d3d12_cpu();
    fuzz_ole_stream();
    fuzz_gdi_emf();
    fuzz_nt_reg_adv();
    fuzz_nt_alpc_sec();
    fflush(stdout);
    return 0;
}
