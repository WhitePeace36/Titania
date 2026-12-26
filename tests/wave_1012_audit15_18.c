/*
 * wave_1012_audit15_18: regression tests for Deep Audits #15-#18.
 *   1. D3DKMT: an NT-shared monitored fence signalled in a child process wakes the parent's
 *      D3DKMTWaitForSynchronizationObjectFromCpu (sync and hAsyncEvent) and vice versa (src/d3dkmt.cpp).
 *   2. D3D10 effects (mock ID3D10Device): Set* marks the cbuffer dirty and Apply uploads it with
 *      UpdateSubresource once per change (an app buffer of another size is left alone), ConstructGSWithSO
 *      creates the GS with CreateGeometryShaderWithStreamOutput and the parsed declaration (src/d3d10.cpp).
 *   3. webservices: &#x100000041; / &#4294967361; (32-bit wrap) and duplicate attributes are WS_E_INVALID_FORMAT.
 *   4. dmusic: 20000 same-key note-ons + note-offs load fast (no O(n^2) note-off match); huge ticks clamp;
 *      100000 tiny tracks load fast and open notes do not leak from one track into the next.
 *   5. WinRT: CompletedAsyncAction::get_Completed / CryptographicBuffer::CopyToByteArray zero their out-pointers.
 *   6. setupapi: UpdSpSetDynamicStringA overrides [Strings] and runs concurrently with readers.
 *   7. ole32 ReleaseStgMedium: TYMED_FILE frees the name with CoTaskMemFree (IMallocSpy header), MFPICT/ENHMF freed.
 * The two fx_4_0 blobs are Wine's (dlls/d3d10/tests/effect.c, LGPL), compiled by Microsoft's fxc.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <d3d10effect.h>
#include <webservices.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------------ 1. D3DKMT shared fence */

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *kmt_fn)(void *);
typedef NTSTATUS (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        struct { UINT64 Reserved[8]; } Reserved;
    };
    UINT SharedHandle;
} KMT_SYNCINFO2;
typedef struct { UINT hDevice; KMT_SYNCINFO2 Info; UINT hSyncObject; } KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct {
    HANDLE hNtHandle;
    UINT hDevice;
    UINT Flags;
    UINT hSyncObject;
    union {
        struct { void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MonitoredFence;
        UINT64 Reserved[8];
    };
} KMT_OPENSYNC_NT2;
typedef struct { UINT hDevice; UINT ObjectCount; const UINT *ObjectHandleArray; const UINT64 *FenceValueArray; UINT Flags; } KMT_SIGNAL_CPU;
typedef struct { UINT hDevice; UINT ObjectCount; const UINT *ObjectHandleArray; const UINT64 *FenceValueArray; HANDLE hAsyncEvent; UINT Flags; } KMT_WAIT_CPU;

static kmt_fn pEnum, pCreateDev, pDestroyDev, pCreateSync2, pDestroySync, pOpenSyncNt2, pSignalCpu, pWaitCpu;
static kmt_share_fn pShare;

static int load_kmt(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    pCreateSync2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    pDestroySync = (kmt_fn)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    pOpenSyncNt2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle2");
    pSignalCpu = (kmt_fn)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    pWaitCpu = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");
    pShare = (kmt_share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");
    return pEnum && pCreateDev && pDestroyDev && pCreateSync2 && pDestroySync && pOpenSyncNt2 && pSignalCpu && pWaitCpu && pShare;
}

static UINT kmt_device(void)
{
    KMT_ENUMADAPTERS ea = { 0 };
    if (pEnum(&ea) != 0 || !ea.NumAdapters) return 0;
    KMT_CREATEDEVICE cd = { { 0 } };
    cd.hAdapter = ea.Adapters[0].hAdapter;
    return pCreateDev(&cd) == 0 ? cd.hDevice : 0;
}

typedef struct { UINT dev, sync; UINT64 target; NTSTATUS st; } WaitArg;
static DWORD WINAPI wait_thread(void *p)
{
    WaitArg *a = (WaitArg *)p;
    KMT_WAIT_CPU w = { a->dev, 1, &a->sync, &a->target, NULL, 0 };
    a->st = pWaitCpu(&w);
    return 0;
}
/* a synchronous CPU wait that never returns would hang the test: run it on a thread with a deadline */
static int wait_fence(UINT dev, UINT sync, UINT64 target, DWORD ms)
{
    WaitArg a = { dev, sync, target, -1 };
    HANDLE th = CreateThread(NULL, 0, wait_thread, &a, 0, NULL);
    if (!th) return 0;
    DWORD r = WaitForSingleObject(th, ms);
    if (r != WAIT_OBJECT_0) {
        printf("FAIL: D3DKMT wait for %llu hangs (cross-process signal lost)\n", (unsigned long long)target);
        fflush(stdout);
        ExitProcess(3);   /* the wait cannot be cancelled */
    }
    CloseHandle(th);
    return a.st == 0;
}

static int kmt_child(HANDLE hNt)
{
    if (!load_kmt()) return 10;
    UINT dev = kmt_device();
    if (!dev) return 11;
    KMT_OPENSYNC_NT2 os = { 0 };
    os.hNtHandle = hNt;
    os.hDevice = dev;
    if (pOpenSyncNt2(&os) != 0 || !os.hSyncObject || !os.MonitoredFence.FenceValueCPUVirtualAddress) return 12;
    Sleep(300);   /* the parent is asleep in its wait by now */
    UINT64 v = 42;
    KMT_SIGNAL_CPU sig = { dev, 1, &os.hSyncObject, &v, 0 };
    if (pSignalCpu(&sig) != 0) return 13;
    Sleep(300);
    v = 43;
    if (pSignalCpu(&sig) != 0) return 14;
    if (!wait_fence(dev, os.hSyncObject, 100, 20000)) return 15;   /* the parent's signal wakes us */
    if (*(volatile UINT64 *)os.MonitoredFence.FenceValueCPUVirtualAddress != 100) return 16;
    KMT_DESTROYSYNC ds = { os.hSyncObject };
    pDestroySync(&ds);
    return 0;
}

static void test_kmt_shared_fence(void)
{
    CHECK(load_kmt());
    if (!pShare) return;
    UINT dev = kmt_device();
    CHECK(dev != 0);
    if (!dev) return;

    KMT_CREATESYNC2 cs = { 0 };
    cs.hDevice = dev;
    cs.Info.Type = 5;    /* D3DDDI_MONITORED_FENCE */
    cs.Info.Flags = 3;   /* Shared | NtSecuritySharing */
    cs.Info.MonitoredFence.InitialFenceValue = 1;
    CHECK(pCreateSync2(&cs) == 0 && cs.hSyncObject);
    volatile UINT64 *va = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
    CHECK(va && *va == 1);
    HANDLE hNt = NULL, hInh = NULL;
    CHECK(pShare(1, &cs.hSyncObject, NULL, GENERIC_ALL, &hNt) == 0 && hNt);
    CHECK(DuplicateHandle(GetCurrentProcess(), hNt, GetCurrentProcess(), &hInh, 0, TRUE, DUPLICATE_SAME_ACCESS));

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --kmt-child %llx", exe, (unsigned long long)(ULONG_PTR)hInh);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;

    /* async: the event fires when the child raises the fence to 43 */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    UINT64 t43 = 43;
    KMT_WAIT_CPU aw = { dev, 1, &cs.hSyncObject, &t43, ev, 0 };
    CHECK(pWaitCpu(&aw) == 0);
    /* sync: wakes when the child signals 42 */
    CHECK(wait_fence(dev, cs.hSyncObject, 42, 20000));
    CHECK(*va >= 42);
    CHECK(WaitForSingleObject(ev, 20000) == WAIT_OBJECT_0);
    CHECK(*va == 43);
    /* the other way: the child waits for 100 */
    UINT64 v100 = 100;
    KMT_SIGNAL_CPU sig = { dev, 1, &cs.hSyncObject, &v100, 0 };
    CHECK(pSignalCpu(&sig) == 0 && *va == 100);
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    if (code) printf("kmt child exit code %lu\n", (unsigned long)code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(ev);
    CloseHandle(hInh);
    CloseHandle(hNt);
    KMT_DESTROYSYNC ds = { cs.hSyncObject };
    CHECK(pDestroySync(&ds) == 0);
}

/* ------------------------------------------------------------------ 2. D3D10 effects on a mock device */

#include "wave_1012_fx_blobs.h"

typedef struct { ID3D10BufferVtbl *lpVtbl; LONG refs; D3D10_BUFFER_DESC desc; } MockObj;
static ULONG WINAPI mo_addref(ID3D10Buffer *b) { return InterlockedIncrement(&((MockObj *)b)->refs); }
static ULONG WINAPI mo_release(ID3D10Buffer *b)
{
    LONG r = InterlockedDecrement(&((MockObj *)b)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, b);
    return r;
}
static HRESULT WINAPI mo_qi(ID3D10Buffer *b, REFIID iid, void **out) { *out = b; mo_addref(b); return S_OK; }
static void WINAPI mo_getdesc(ID3D10Buffer *b, D3D10_BUFFER_DESC *d) { *d = ((MockObj *)b)->desc; }
static ID3D10BufferVtbl mo_vtbl;
static MockObj *mock_obj(UINT width, D3D10_USAGE usage)
{
    MockObj *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    o->lpVtbl = &mo_vtbl;
    o->refs = 1;
    o->desc.ByteWidth = width;
    o->desc.Usage = usage;
    o->desc.BindFlags = D3D10_BIND_CONSTANT_BUFFER;
    return o;
}

static struct {
    int updates, bad_calls, so_calls, gs_calls;
    void *upd_res, *vs_cb;
    BYTE upd_data[256];
    UINT so_n, so_stride;
    D3D10_SO_DECLARATION_ENTRY so[8];
    char so_names[8][32];
} mk;

static HRESULT WINAPI md_qi(ID3D10Device *d, REFIID iid, void **out) { *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI md_ref(ID3D10Device *d) { return 2; }
static void WINAPI md_bad(ID3D10Device *d) { mk.bad_calls++; }
static void WINAPI md_set_cb(ID3D10Device *d, UINT start, UINT n, ID3D10Buffer *const *b) { if (n) mk.vs_cb = b[0]; }
static void WINAPI md_set_cb_other(ID3D10Device *d, UINT start, UINT n, ID3D10Buffer *const *b) {}
static void WINAPI md_set_srv(ID3D10Device *d, UINT start, UINT n, ID3D10ShaderResourceView *const *v) {}
static void WINAPI md_set_smp(ID3D10Device *d, UINT start, UINT n, ID3D10SamplerState *const *s) {}
static void WINAPI md_set_vs(ID3D10Device *d, ID3D10VertexShader *s) {}
static void WINAPI md_set_gs(ID3D10Device *d, ID3D10GeometryShader *s) {}
static void WINAPI md_set_ps(ID3D10Device *d, ID3D10PixelShader *s) {}
static void WINAPI md_update(ID3D10Device *d, ID3D10Resource *res, UINT sub, const D3D10_BOX *box, const void *data, UINT pitch, UINT dpitch)
{
    mk.updates++;
    mk.upd_res = res;
    UINT n = ((MockObj *)res)->desc.ByteWidth;
    memcpy(mk.upd_data, data, n < sizeof mk.upd_data ? n : sizeof mk.upd_data);
}
static HRESULT WINAPI md_create_buf(ID3D10Device *d, const D3D10_BUFFER_DESC *desc, const D3D10_SUBRESOURCE_DATA *init, ID3D10Buffer **out)
{
    MockObj *o = mock_obj(desc->ByteWidth, desc->Usage);
    *out = (ID3D10Buffer *)o;
    return S_OK;
}
static HRESULT WINAPI md_create_vs(ID3D10Device *d, const void *code, SIZE_T n, ID3D10VertexShader **out) { *out = (ID3D10VertexShader *)mock_obj(0, 0); return S_OK; }
static HRESULT WINAPI md_create_gs(ID3D10Device *d, const void *code, SIZE_T n, ID3D10GeometryShader **out) { mk.gs_calls++; *out = (ID3D10GeometryShader *)mock_obj(0, 0); return S_OK; }
static HRESULT WINAPI md_create_ps(ID3D10Device *d, const void *code, SIZE_T n, ID3D10PixelShader **out) { *out = (ID3D10PixelShader *)mock_obj(0, 0); return S_OK; }
static HRESULT WINAPI md_create_gs_so(ID3D10Device *d, const void *code, SIZE_T n, const D3D10_SO_DECLARATION_ENTRY *decl, UINT cnt, UINT stride, ID3D10GeometryShader **out)
{
    mk.so_calls++;
    mk.so_n = cnt;
    mk.so_stride = stride;
    for (UINT i = 0; i < cnt && i < 8; i++) {
        mk.so[i] = decl[i];
        snprintf(mk.so_names[i], sizeof mk.so_names[i], "%s", decl[i].SemanticName ? decl[i].SemanticName : "(null)");
    }
    *out = (ID3D10GeometryShader *)mock_obj(0, 0);
    return S_OK;
}
static ID3D10DeviceVtbl md_vtbl;
static struct { ID3D10DeviceVtbl *lpVtbl; } mock_dev = { &md_vtbl };

static void init_mocks(void)
{
    void **slots = (void **)&mo_vtbl;
    for (size_t i = 0; i < sizeof mo_vtbl / sizeof(void *); i++) slots[i] = (void *)md_bad;
    mo_vtbl.QueryInterface = mo_qi;
    mo_vtbl.AddRef = mo_addref;
    mo_vtbl.Release = mo_release;
    mo_vtbl.GetDesc = mo_getdesc;
    slots = (void **)&md_vtbl;
    for (size_t i = 0; i < sizeof md_vtbl / sizeof(void *); i++) slots[i] = (void *)md_bad;
    md_vtbl.QueryInterface = md_qi;
    md_vtbl.AddRef = md_ref;
    md_vtbl.Release = md_ref;
    md_vtbl.VSSetConstantBuffers = md_set_cb;
    md_vtbl.GSSetConstantBuffers = md_set_cb_other;
    md_vtbl.PSSetConstantBuffers = md_set_cb_other;
    md_vtbl.VSSetShaderResources = md_set_srv;
    md_vtbl.GSSetShaderResources = md_set_srv;
    md_vtbl.PSSetShaderResources = md_set_srv;
    md_vtbl.VSSetSamplers = md_set_smp;
    md_vtbl.GSSetSamplers = md_set_smp;
    md_vtbl.PSSetSamplers = md_set_smp;
    md_vtbl.VSSetShader = md_set_vs;
    md_vtbl.GSSetShader = md_set_gs;
    md_vtbl.PSSetShader = md_set_ps;
    md_vtbl.UpdateSubresource = md_update;
    md_vtbl.CreateBuffer = md_create_buf;
    md_vtbl.CreateVertexShader = md_create_vs;
    md_vtbl.CreateGeometryShader = md_create_gs;
    md_vtbl.CreateGeometryShaderWithStreamOutput = md_create_gs_so;
    md_vtbl.CreatePixelShader = md_create_ps;
}

typedef HRESULT (WINAPI *create_fx_t)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
typedef HRESULT (WINAPI *compile_fx_t)(void *, SIZE_T, const char *, const D3D10_SHADER_MACRO *, ID3D10Include *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);

static float upd_float(int i) { float f; memcpy(&f, mk.upd_data + i * 4, 4); return f; }

static void test_d3d10_effects(void)
{
    init_mocks();
    HMODULE m = LoadLibraryA("d3d10.dll");
    create_fx_t create = (create_fx_t)GetProcAddress(m, "D3D10CreateEffectFromMemory");
    CHECK(create != NULL);
    if (!create) return;
    ID3D10Device *dev = (ID3D10Device *)&mock_dev;

    /* cbuffer s_cb { float f1; float f2; }, pass P1: a VS that reads s_cb */
    ID3D10Effect *fx = NULL;
    CHECK(create((void *)fx_test_pool, sizeof fx_test_pool, 0, dev, NULL, &fx) == S_OK && fx);
    if (fx) {
        ID3D10EffectScalarVariable *f1 = fx->lpVtbl->GetVariableByName(fx, "f1")->lpVtbl->AsScalar(fx->lpVtbl->GetVariableByName(fx, "f1"));
        ID3D10EffectScalarVariable *f2 = fx->lpVtbl->GetVariableByName(fx, "f2")->lpVtbl->AsScalar(fx->lpVtbl->GetVariableByName(fx, "f2"));
        ID3D10EffectTechnique *t = fx->lpVtbl->GetTechniqueByName(fx, "tech");
        ID3D10EffectPass *p1 = t->lpVtbl->GetPassByName(t, "P1");
        CHECK(f1->lpVtbl->IsValid(f1) && f2->lpVtbl->IsValid(f2) && p1->lpVtbl->IsValid(p1));
        CHECK(f1->lpVtbl->SetFloat(f1, 1.5f) == S_OK && f2->lpVtbl->SetFloat(f2, 2.5f) == S_OK);
        CHECK(p1->lpVtbl->Apply(p1, 0) == S_OK);
        CHECK(mk.updates == 1 && upd_float(0) == 1.5f && upd_float(1) == 2.5f);
        CHECK(mk.vs_cb != NULL && mk.upd_res == mk.vs_cb);   /* uploaded into the buffer it binds */
        CHECK(p1->lpVtbl->Apply(p1, 0) == S_OK && mk.updates == 1);   /* nothing changed: no upload */
        CHECK(f1->lpVtbl->SetFloat(f1, 3.0f) == S_OK);
        CHECK(p1->lpVtbl->Apply(p1, 0) == S_OK && mk.updates == 2 && upd_float(0) == 3.0f && upd_float(1) == 2.5f);
        float raw = 7.0f;
        ID3D10EffectVariable *v2 = fx->lpVtbl->GetVariableByName(fx, "f2");
        CHECK(v2->lpVtbl->SetRawValue(v2, &raw, 0, 4) == S_OK);
        CHECK(p1->lpVtbl->Apply(p1, 0) == S_OK && mk.updates == 3 && upd_float(1) == 7.0f);
        CHECK(v2->lpVtbl->SetRawValue(v2, &raw, 0, 64) == E_INVALIDARG);   /* past the cbuffer: refused */
        /* an app buffer larger than the cbuffer: bound, never updated (a cbuffer updates only whole) */
        ID3D10EffectConstantBuffer *cb = fx->lpVtbl->GetConstantBufferByName(fx, "s_cb");
        MockObj *big = mock_obj(256, D3D10_USAGE_DEFAULT), *fit = mock_obj(16, D3D10_USAGE_DEFAULT), *dyn = mock_obj(16, D3D10_USAGE_DYNAMIC);
        CHECK(cb->lpVtbl->SetConstantBuffer(cb, (ID3D10Buffer *)big) == S_OK);
        CHECK(f1->lpVtbl->SetFloat(f1, 4.0f) == S_OK && p1->lpVtbl->Apply(p1, 0) == S_OK);
        CHECK(mk.updates == 3 && mk.vs_cb == (void *)big);
        CHECK(cb->lpVtbl->SetConstantBuffer(cb, (ID3D10Buffer *)dyn) == S_OK && p1->lpVtbl->Apply(p1, 0) == S_OK);
        CHECK(mk.updates == 3 && mk.vs_cb == (void *)dyn);   /* not USAGE_DEFAULT: UpdateSubresource would fail */
        CHECK(cb->lpVtbl->SetConstantBuffer(cb, (ID3D10Buffer *)fit) == S_OK && p1->lpVtbl->Apply(p1, 0) == S_OK);
        CHECK(mk.updates == 3 && mk.vs_cb == (void *)fit);   /* FX10: SetConstantBuffer(non-null) is user-managed, never overwritten */
        CHECK(cb->lpVtbl->SetConstantBuffer(cb, NULL) == S_OK && p1->lpVtbl->Apply(p1, 0) == S_OK);
        CHECK(mk.updates == 4 && mk.upd_res != NULL && mk.upd_res == mk.vs_cb && mk.upd_res != (void *)fit && upd_float(0) == 4.0f && upd_float(1) == 7.0f);
        mo_release((ID3D10Buffer *)big);
        mo_release((ID3D10Buffer *)fit);
        mo_release((ID3D10Buffer *)dyn);
        fx->lpVtbl->Release(fx);
    }

    /* ConstructGSWithSO: g_so "SV_POSITION.x; $Skip.x; SV_POSITION.gb", pass P8 inline "SV_POSITION.y" */
    fx = NULL;
    CHECK(create((void *)fx_local_shader, sizeof fx_local_shader, 0, dev, NULL, &fx) == S_OK && fx);
    if (fx) {
        ID3D10EffectVariable *v = fx->lpVtbl->GetVariableByName(fx, "g_so");
        ID3D10EffectShaderVariable *sv = v->lpVtbl->AsShader(v);
        ID3D10GeometryShader *gs = NULL;
        CHECK(sv->lpVtbl->GetGeometryShader(sv, 0, &gs) == S_OK && gs);
        if (gs) gs->lpVtbl->Release(gs);
        CHECK(mk.so_calls == 1 && mk.so_n == 3 && mk.so_stride == 16);
        CHECK(!strcmp(mk.so_names[0], "SV_POSITION") && mk.so[0].StartComponent == 0 && mk.so[0].ComponentCount == 1);
        CHECK(!strcmp(mk.so_names[1], "(null)") && mk.so[1].ComponentCount == 1);
        CHECK(!strcmp(mk.so_names[2], "SV_POSITION") && mk.so[2].StartComponent == 1 && mk.so[2].ComponentCount == 2);
        ID3D10EffectTechnique *t = fx->lpVtbl->GetTechniqueByName(fx, "Render");
        ID3D10EffectPass *p6 = t->lpVtbl->GetPassByName(t, "P6"), *p8 = t->lpVtbl->GetPassByName(t, "P8");
        int gs_before = mk.gs_calls;
        CHECK(p6->lpVtbl->Apply(p6, 0) == S_OK && mk.gs_calls == gs_before + 1 && mk.so_calls == 1);   /* plain GS */
        CHECK(p8->lpVtbl->Apply(p8, 0) == S_OK && mk.so_calls == 2 && mk.so_n == 1 && mk.so_stride == 4);
        CHECK(!strcmp(mk.so_names[0], "SV_POSITION") && mk.so[0].StartComponent == 1 && mk.so[0].ComponentCount == 1);
        fx->lpVtbl->Release(fx);
    }

    /* SetMatrix through a compiled effect (needs vkd3d) */
    compile_fx_t compile = (compile_fx_t)GetProcAddress(m, "D3D10CompileEffectFromMemory");
    static const char src[] =
        "cbuffer cbm { float4x4 mat; float4 off; };\n"
        "float4 VS(float4 p : POSITION) : SV_POSITION { return mul(p, mat) + off; }\n"
        "technique10 t { pass p0 { SetVertexShader(CompileShader(vs_4_0, VS())); SetGeometryShader(NULL); SetPixelShader(NULL); } }\n";
    ID3D10Blob *blob = NULL, *err = NULL;
    if (compile && compile((void *)src, sizeof src - 1, "m.fx", NULL, NULL, 0, 0, &blob, &err) == S_OK && blob) {
        fx = NULL;
        CHECK(create(blob->lpVtbl->GetBufferPointer(blob), blob->lpVtbl->GetBufferSize(blob), 0, dev, NULL, &fx) == S_OK && fx);
        if (fx) {
            ID3D10EffectVariable *v = fx->lpVtbl->GetVariableByName(fx, "mat");
            ID3D10EffectMatrixVariable *mv = v->lpVtbl->AsMatrix(v);
            ID3D10EffectTechnique *t = fx->lpVtbl->GetTechniqueByIndex(fx, 0);
            ID3D10EffectPass *p0 = t->lpVtbl->GetPassByIndex(t, 0);
            float mat[16];
            for (int i = 0; i < 16; i++) mat[i] = (float)(i + 1);
            CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK);
            int before = mk.updates;
            CHECK(mv->lpVtbl->SetMatrix(mv, mat) == S_OK && p0->lpVtbl->Apply(p0, 0) == S_OK);
            CHECK(mk.updates == before + 1 && upd_float(0) == 1.0f && upd_float(5) == 6.0f && upd_float(15) == 16.0f);
            CHECK(p0->lpVtbl->Apply(p0, 0) == S_OK && mk.updates == before + 1);
            fx->lpVtbl->Release(fx);
        }
        blob->lpVtbl->Release(blob);
    } else {
        printf("[skip] SetMatrix effect: D3D10CompileEffectFromMemory unavailable (no vkd3d)\n");
    }
    if (err) err->lpVtbl->Release(err);
    CHECK(mk.bad_calls == 0);
}

/* ------------------------------------------------------------------ 3. webservices XML reader */

typedef HRESULT (WINAPI *ws_create_reader_t)(const WS_XML_READER_PROPERTY *, ULONG, WS_XML_READER **, WS_ERROR *);
typedef HRESULT (WINAPI *ws_set_input_t)(WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_INPUT *, const WS_XML_READER_PROPERTY *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *ws_read_node_t)(WS_XML_READER *, WS_ERROR *);
typedef void (WINAPI *ws_free_reader_t)(WS_XML_READER *);
static ws_create_reader_t pWsCreateReader;
static ws_set_input_t pWsSetInput;
static ws_read_node_t pWsReadNode;
static ws_free_reader_t pWsFreeReader;

/* the first failure while reading every node, or S_OK */
static HRESULT ws_parse(const char *xml)
{
    WS_XML_READER *r = NULL;
    HRESULT hr = pWsCreateReader(NULL, 0, &r, NULL);
    if (hr != S_OK) return hr;
    WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)xml, (ULONG)strlen(xml) };
    hr = pWsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL);
    for (int i = 0; hr == S_OK && i < 16; i++) hr = pWsReadNode(r, NULL);
    pWsFreeReader(r);
    return hr;
}

static void test_ws_xml(void)
{
    HMODULE m = LoadLibraryA("webservices.dll");
    pWsCreateReader = (ws_create_reader_t)GetProcAddress(m, "WsCreateReader");
    pWsSetInput = (ws_set_input_t)GetProcAddress(m, "WsSetInput");
    pWsReadNode = (ws_read_node_t)GetProcAddress(m, "WsReadNode");
    pWsFreeReader = (ws_free_reader_t)GetProcAddress(m, "WsFreeReader");
    CHECK(pWsCreateReader && pWsSetInput && pWsReadNode && pWsFreeReader);
    if (!pWsCreateReader || !pWsSetInput || !pWsReadNode || !pWsFreeReader) return;
    const HRESULT bad = (HRESULT)0x803D0000;   /* WS_E_INVALID_FORMAT */
    CHECK(ws_parse("<a>&#x41;&#65;&#x10FFFF;</a>") == S_OK);
    CHECK(ws_parse("<a>&#x100000041;</a>") == bad);   /* wrapped to 0x41 before */
    CHECK(ws_parse("<a>&#4294967361;</a>") == bad);
    CHECK(ws_parse("<a b=\"&#4294967361;\"/>") == bad);
    CHECK(ws_parse("<a>&#x110000;</a>") == bad);
    CHECK(ws_parse("<a x=\"1\" y=\"2\"/>") == S_OK);
    CHECK(ws_parse("<a x=\"1\" x=\"2\"/>") == bad);
    CHECK(ws_parse("<a xmlns:p=\"urn:a\" p:x=\"1\" x=\"2\"/>") == S_OK);   /* other namespace: no duplicate */
    CHECK(ws_parse("<a xmlns:p=\"urn:a\" xmlns:p=\"urn:b\"/>") == bad);
    CHECK(ws_parse("<a xmlns:p=\"urn:a\" p:x=\"1\" p:x=\"2\"/>") == bad);
}

/* ------------------------------------------------------------------ 4. dmusic SMF loader */

static const GUID CLSID_DMSeg_1012 = { 0xD2AC2882, 0xB39B, 0x11D1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
static const GUID IID_IDMSeg_1012  = { 0xF96029A2, 0x4282, 0x11D2, { 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xB1, 0xBD } };
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLength)(void *, LONG *);
} IDMSegVtbl1012;

/* loads the SMF into a new segment; returns its length (or -1) */
static LONG load_smf(const BYTE *smf, ULONG n, double *ms)
{
    void *seg = NULL;
    if (CoCreateInstance(&CLSID_DMSeg_1012, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSeg_1012, &seg) != S_OK || !seg) return -1;
    IPersistStream *ps = NULL;
    IStream *stm = NULL;
    LONG len = -1;
    if (IUnknown_QueryInterface((IUnknown *)seg, &IID_IPersistStream, (void **)&ps) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK) {
        ULONG wr = 0;
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Write(stm, smf, n, &wr);
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        LARGE_INTEGER f, a, b;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&a);
        HRESULT hr = IPersistStream_Load(ps, stm);
        QueryPerformanceCounter(&b);
        if (ms) *ms = (double)(b.QuadPart - a.QuadPart) * 1000.0 / (double)f.QuadPart;
        if (hr == S_OK) (*(IDMSegVtbl1012 **)seg)->GetLength(seg, &len);
    }
    if (stm) IStream_Release(stm);
    if (ps) IPersistStream_Release(ps);
    IUnknown_Release((IUnknown *)seg);
    return len;
}

static void test_dmusic_smf(void)
{
#ifdef _WIN64
    /* Win11 26100 (sweep101 d4_dll:3 / dm_seg): dmime.dll is 32-bit WOW64-only */
    void *seg = NULL;
    CHECK(CoCreateInstance(&CLSID_DMSeg_1012, NULL, CLSCTX_INPROC_SERVER, &IID_IDMSeg_1012, &seg) == REGDB_E_CLASSNOTREG && !seg);
    return;
#endif
    enum { NOTES = 20000 };
    ULONG cap = 32 + NOTES * 6 + 16, n = 0;
    BYTE *smf = HeapAlloc(GetProcessHeap(), 0, cap);
    static const BYTE hdr[] = { 'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0,96, 'M','T','r','k', 0,0,0,0 };
    memcpy(smf, hdr, sizeof hdr);
    n = sizeof hdr;
    smf[n++] = 0x00; smf[n++] = 0x90; smf[n++] = 0x3C; smf[n++] = 0x40;   /* note-on, then running status */
    for (int i = 1; i < NOTES; i++) { smf[n++] = 0x00; smf[n++] = 0x3C; smf[n++] = 0x40; }
    for (int i = 0; i < NOTES; i++) { smf[n++] = 0x01; smf[n++] = 0x3C; smf[n++] = 0x00; }   /* velocity 0: note-off */
    smf[n++] = 0x00; smf[n++] = 0xFF; smf[n++] = 0x2F; smf[n++] = 0x00;
    ULONG tl = n - sizeof hdr;
    smf[18] = (BYTE)(tl >> 24); smf[19] = (BYTE)(tl >> 16); smf[20] = (BYTE)(tl >> 8); smf[21] = (BYTE)tl;
    double ms = 0;
    LONG len = load_smf(smf, n, &ms);
    CHECK(len > 0);
    CHECK(ms < 100.0);
    if (ms >= 100.0) printf("SMF with %d same-key notes loaded in %.1f ms\n", NOTES, ms);
    HeapFree(GetProcessHeap(), 0, smf);

    /* ppqn 1 and a delta of 2^28-1 ticks: 768 * tick no longer wraps the MUSIC_TIME negative */
    static const BYTE huge[] = {
        'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0,1,
        'M','T','r','k', 0,0,0,16,
        0xFF, 0xFF, 0xFF, 0x7F, 0x90, 0x3C, 0x40,   /* note-on at tick 0x0FFFFFFF */
        0x01, 0x80, 0x3C, 0x00,                     /* note-off a tick later */
        0x00, 0xFF, 0x2F, 0x00, 0x00
    };
    len = load_smf(huge, sizeof huge, NULL);
    CHECK(len == 0x7FFFFFFF);

    /* review follow-up: the open-note table is shared by all tracks and reset by its used keys. A note-off
     * in track 2 does not end track 1's open note (length 2, not 10 quarters), and 100000 tiny MTrk chunks
     * load fast (64 KiB were allocated and zeroed per chunk) */
    static const BYTE two[] = {
        'M','T','h','d', 0,0,0,6, 0,1, 0,2, 0,96,
        'M','T','r','k', 0,0,0,8,  0x00, 0x90, 0x3C, 0x40,  0x00, 0xFF, 0x2F, 0x00,
        'M','T','r','k', 0,0,0,9,  0x87, 0x40, 0x80, 0x3C, 0x00,  0x00, 0xFF, 0x2F, 0x00
    };
    CHECK(load_smf(two, sizeof two, NULL) == 2);
    enum { CHUNKS = 100000 };
    smf = HeapAlloc(GetProcessHeap(), 0, 14 + CHUNKS * 12);
    memcpy(smf, two, 14);
    n = 14;
    for (int i = 0; i < CHUNKS; i++) {
        static const BYTE eot[] = { 'M','T','r','k', 0,0,0,4, 0x00, 0xFF, 0x2F, 0x00 };
        memcpy(smf + n, eot, sizeof eot);
        n += sizeof eot;
    }
    len = load_smf(smf, n, &ms);
    CHECK(len >= 0);
    CHECK(ms < 250.0);
    if (ms >= 250.0) printf("SMF with %d tracks loaded in %.1f ms\n", CHUNKS, ms);
    HeapFree(GetProcessHeap(), 0, smf);
}

/* ------------------------------------------------------------------ 5. WinRT out-pointers */

typedef void *HSTRING_;   /* HSTRING_ */
typedef HRESULT (WINAPI *ro_init_t)(int);
typedef HRESULT (WINAPI *ro_factory_t)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *ws_create_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *ws_delete_t)(HSTRING_);
static const GUID IID_IThreadPoolStatics_ = { 0xB6BF67DD, 0x84BD, 0x44F8, { 0xAC,0x1C,0x93,0xEB,0xCB,0x9D,0xBA,0x91 } };
static const GUID IID_ICryptoBufStatics_  = { 0x320B7E22, 0x3CB0, 0x4CDF, { 0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB } };
static const GUID IID_IWorkItemHandler_   = { 0x1D1A8B8B, 0xFA66, 0x414F, { 0x9C,0xBD,0xB6,0x5F,0xC9,0x9D,0x17,0xFA } };
static const GUID IID_IAgileObject_       = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} InspVtbl;
typedef struct { InspVtbl b; HRESULT (WINAPI *RunAsync)(void *, void *, void **); } ThreadPoolVtbl;
typedef struct { InspVtbl b; HRESULT (WINAPI *put_Completed)(void *, void *); HRESULT (WINAPI *get_Completed)(void *, void **); HRESULT (WINAPI *GetResults)(void *); } AsyncActionVtbl;
typedef struct {
    InspVtbl b;
    HRESULT (WINAPI *Compare)(void *, void *, void *, BYTE *);
    HRESULT (WINAPI *GenerateRandom)(void *, UINT32, void **);
    HRESULT (WINAPI *GenerateRandomNumber)(void *, UINT32 *);
    HRESULT (WINAPI *CreateFromByteArray)(void *, UINT32, const BYTE *, void **);
    HRESULT (WINAPI *CopyToByteArray)(void *, void *, UINT32 *, BYTE **);
} CryptoBufVtbl;

typedef struct WorkItem WorkItem;
typedef struct {
    HRESULT (WINAPI *QI)(WorkItem *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(WorkItem *);
    ULONG (WINAPI *Release)(WorkItem *);
    HRESULT (WINAPI *Invoke)(WorkItem *, void *);
} WorkItemVtbl;
struct WorkItem { const WorkItemVtbl *v; LONG refs; HANDLE release_ev; };
static HRESULT WINAPI wi_qi(WorkItem *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWorkItemHandler_) || IsEqualGUID(iid, &IID_IAgileObject_)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wi_addref(WorkItem *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI wi_release(WorkItem *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wi_invoke(WorkItem *s, void *act) { WaitForSingleObject(s->release_ev, 5000); return S_OK; }
static const WorkItemVtbl wi_vtbl = { wi_qi, wi_addref, wi_release, wi_invoke };

static void test_winrt_out_ptrs(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    ro_init_t ro_init = (ro_init_t)GetProcAddress(cb, "RoInitialize");
    ro_factory_t ro_fac = (ro_factory_t)GetProcAddress(cb, "RoGetActivationFactory");
    ws_create_t mk_str = (ws_create_t)GetProcAddress(cb, "WindowsCreateString");
    ws_delete_t del_str = (ws_delete_t)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(ro_init && ro_fac && mk_str && del_str);
    if (!ro_init || !ro_fac || !mk_str || !del_str) return;
    ro_init(1);

    HSTRING_ cls = NULL;
    mk_str(L"Windows.System.Threading.ThreadPool", 35, &cls);
    void *tp = NULL;
    CHECK(ro_fac(cls, &IID_IThreadPoolStatics_, &tp) == S_OK && tp);
    del_str(cls);
    if (tp) {
        WorkItem wi = { &wi_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
        void *act = NULL;
        CHECK((*(ThreadPoolVtbl **)tp)->RunAsync(tp, &wi, &act) == S_OK && act);
        if (act) {
            void *h = (void *)(ULONG_PTR)0xDEADBEEF;   /* an uninitialised out-slot */
            CHECK((*(AsyncActionVtbl **)act)->get_Completed(act, &h) == S_OK && h == NULL);
            CHECK((*(AsyncActionVtbl **)act)->get_Completed(act, NULL) == E_POINTER);
            SetEvent(wi.release_ev);
            (*(AsyncActionVtbl **)act)->b.Release(act);
        }
        SetEvent(wi.release_ev);
        Sleep(50);
        CloseHandle(wi.release_ev);
        (*(InspVtbl **)tp)->Release(tp);
    }

    mk_str(L"Windows.Security.Cryptography.CryptographicBuffer", 49, &cls);
    void *cbs = NULL;
    CHECK(ro_fac(cls, &IID_ICryptoBufStatics_, &cbs) == S_OK && cbs);
    del_str(cls);
    if (cbs) {
        CryptoBufVtbl *v = *(CryptoBufVtbl **)cbs;
        void *empty = NULL;
        CHECK(v->CreateFromByteArray(cbs, 0, NULL, &empty) == S_OK && empty);
        UINT32 sz = 77;
        BYTE *out = (BYTE *)(ULONG_PTR)0xDEADBEEF;
        CHECK(v->CopyToByteArray(cbs, empty, &sz, &out) == S_OK && sz == 0 && out == NULL);   /* empty: NULL array */
        out = (BYTE *)(ULONG_PTR)0xDEADBEEF;
        sz = 77;
        CHECK(FAILED(v->CopyToByteArray(cbs, NULL, &sz, &out)) && sz == 0 && out == NULL);    /* failure: NULL array */
        if (empty) (*(InspVtbl **)empty)->Release(empty);
        (*(InspVtbl **)cbs)->Release(cbs);
    }
}

/* ------------------------------------------------------------------ 6. setupapi dynamic strings */

typedef HINF (WINAPI *open_inf_t)(PCSTR, PCSTR, DWORD, PUINT);
typedef void (WINAPI *close_inf_t)(HINF);
typedef BOOL (WINAPI *find_line_t)(HINF, PCSTR, PCSTR, INFCONTEXT *);
typedef BOOL (WINAPI *get_str_t)(INFCONTEXT *, DWORD, PSTR, DWORD, PDWORD);
typedef DWORD (WINAPI *set_dyn_t)(HINF, LPCSTR, LPCSTR);
static open_inf_t pOpenInf;
static close_inf_t pCloseInf;
static find_line_t pFindLine;
static get_str_t pGetStr;
static set_dyn_t pSetDyn;

typedef struct { HINF hi; volatile LONG stop; int bad; } InfReader;
static DWORD WINAPI inf_reader(void *p)
{
    InfReader *r = (InfReader *)p;
    while (!r->stop) {
        INFCONTEXT ic;
        char v[64] = "";
        if (!pFindLine(r->hi, "Data", "Item", &ic) || !pGetStr(&ic, 1, v, sizeof v, NULL) || (strcmp(v, "Base") && strncmp(v, "Dyn", 3)))
            r->bad++;
    }
    return 0;
}

static void test_setupapi_dynamic(void)
{
    HMODULE s = LoadLibraryA("setupapi.dll"), u = LoadLibraryA("updspapi.dll");
    pOpenInf = (open_inf_t)GetProcAddress(s, "SetupOpenInfFileA");
    pCloseInf = (close_inf_t)GetProcAddress(s, "SetupCloseInfFile");
    pFindLine = (find_line_t)GetProcAddress(s, "SetupFindFirstLineA");
    pGetStr = (get_str_t)GetProcAddress(s, "SetupGetStringFieldA");
    pSetDyn = u ? (set_dyn_t)GetProcAddress(u, "UpdSpSetDynamicStringA") : NULL;
    CHECK(pOpenInf && pCloseInf && pFindLine && pGetStr && pSetDyn);
    if (!pOpenInf || !pCloseInf || !pFindLine || !pGetStr || !pSetDyn) return;

    char dir[MAX_PATH - 16], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%swave1012.inf", dir);
    static const char inf[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[Data]\r\nItem=%DynKey%\r\n[Strings]\r\nDynKey=Base\r\n";
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    WriteFile(f, inf, sizeof inf - 1, &wr, NULL);
    CloseHandle(f);
    HINF hi = pOpenInf(path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE);
    if (hi == INVALID_HANDLE_VALUE) return;

    CHECK(pSetDyn(NULL, "K", "V") == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(pSetDyn(hi, NULL, "V") == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* readers on one thread while another adds 4000 dynamic strings (the parsed [Strings] grew before: a UAF) */
    InfReader rd = { hi, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, inf_reader, &rd, 0, NULL);
    char k[32];
    for (int i = 0; i < 4000; i++) {
        snprintf(k, sizeof k, "Extra%d", i);
        CHECK(pSetDyn(hi, k, "x") == 1);
        if (i % 500 == 0) CHECK(pSetDyn(hi, "DynKey", "DynMid") == 1);
    }
    rd.stop = 1;
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    CHECK(rd.bad == 0);
    CHECK(pSetDyn(hi, "dynkey", "DynFinal") == 1);   /* keys fold case, as [Strings] */
    INFCONTEXT ic;
    char v[64] = "";
    CHECK(pFindLine(hi, "Data", "Item", &ic) && pGetStr(&ic, 1, v, sizeof v, NULL) && !strcmp(v, "DynFinal"));
    pCloseInf(hi);
    DeleteFileA(path);
}

/* ------------------------------------------------------------------ 7. ReleaseStgMedium */

typedef struct { IMallocSpyVtbl *lpVtbl; LONG spied_frees; } Spy;
static HRESULT STDMETHODCALLTYPE spy_qi(IMallocSpy *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMallocSpy)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE spy_ref(IMallocSpy *s) { return 2; }
/* a 16-byte header in front of every block: the pointer handed out is not the heap block */
static SIZE_T STDMETHODCALLTYPE spy_prealloc(IMallocSpy *s, SIZE_T n) { return n + 16; }
static void *STDMETHODCALLTYPE spy_postalloc(IMallocSpy *s, void *p) { return p ? (BYTE *)p + 16 : NULL; }
static void *STDMETHODCALLTYPE spy_prefree(IMallocSpy *s, void *p, BOOL spied)
{
    if (spied) ((Spy *)s)->spied_frees++;
    return spied && p ? (BYTE *)p - 16 : p;
}
static void STDMETHODCALLTYPE spy_postfree(IMallocSpy *s, BOOL spied) {}
static SIZE_T STDMETHODCALLTYPE spy_prerealloc(IMallocSpy *s, void *p, SIZE_T n, void **np, BOOL spied) { *np = spied && p ? (BYTE *)p - 16 : p; return n + 16; }
static void *STDMETHODCALLTYPE spy_postrealloc(IMallocSpy *s, void *p, BOOL spied) { return p ? (BYTE *)p + 16 : NULL; }
static void *STDMETHODCALLTYPE spy_pregetsize(IMallocSpy *s, void *p, BOOL spied) { return spied && p ? (BYTE *)p - 16 : p; }
static SIZE_T STDMETHODCALLTYPE spy_postgetsize(IMallocSpy *s, SIZE_T n, BOOL spied) { return spied ? n - 16 : n; }
static void *STDMETHODCALLTYPE spy_predidalloc(IMallocSpy *s, void *p, BOOL spied) { return spied && p ? (BYTE *)p - 16 : p; }
static int STDMETHODCALLTYPE spy_postdidalloc(IMallocSpy *s, void *p, BOOL spied, int actual) { return actual; }
static void STDMETHODCALLTYPE spy_heapmin(IMallocSpy *s) {}
static IMallocSpyVtbl spy_vtbl = {
    spy_qi, spy_ref, spy_ref, spy_prealloc, spy_postalloc, spy_prefree, spy_postfree, spy_prerealloc, spy_postrealloc,
    spy_pregetsize, spy_postgetsize, spy_predidalloc, spy_postdidalloc, spy_heapmin, spy_heapmin
};

static void test_release_stgmedium(void)
{
    Spy spy = { &spy_vtbl, 0 };
    CHECK(CoRegisterMallocSpy((IMallocSpy *)&spy) == S_OK);
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    WCHAR *name = (WCHAR *)CoTaskMemAlloc(MAX_PATH * sizeof(WCHAR));
    CHECK(name != NULL);
    if (name) {
        swprintf(name, MAX_PATH, L"%lswave1012_stg.tmp", dir);
        HANDLE f = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        CloseHandle(f);
        WCHAR copy[MAX_PATH];
        wcscpy(copy, name);
        STGMEDIUM m = { 0 };
        m.tymed = TYMED_FILE;
        m.lpszFileName = name;
        ReleaseStgMedium(&m);   /* DeleteFile, then CoTaskMemFree (through the spy) */
        CHECK(spy.spied_frees == 1);
        CHECK(GetFileAttributesW(copy) == INVALID_FILE_ATTRIBUTES);
        CHECK(m.tymed == TYMED_NULL && m.lpszFileName == NULL);
    }
    CHECK(CoRevokeMallocSpy() == S_OK);

    /* TYMED_ENHMF / TYMED_MFPICT: the metafiles are deleted (they leaked before) */
    HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(dc, 0, 0, 10, 10);
    HENHMETAFILE emf = CloseEnhMetaFile(dc);
    CHECK(emf && GetEnhMetaFileBits(emf, 0, NULL) > 0);
    STGMEDIUM m2 = { 0 };
    m2.tymed = TYMED_ENHMF;
    m2.hEnhMetaFile = emf;
    ReleaseStgMedium(&m2);
    CHECK(GetEnhMetaFileBits(emf, 0, NULL) == 0);

    dc = CreateMetaFileW(NULL);
    Rectangle(dc, 0, 0, 10, 10);
    HMETAFILE wmf = CloseMetaFile(dc);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof(METAFILEPICT));
    METAFILEPICT *mp = (METAFILEPICT *)GlobalLock(g);
    mp->mm = MM_ANISOTROPIC; mp->xExt = 10; mp->yExt = 10; mp->hMF = wmf;
    GlobalUnlock(g);
    CHECK(wmf && GetMetaFileBitsEx(wmf, 0, NULL) > 0);
    STGMEDIUM m3 = { 0 };
    m3.tymed = TYMED_MFPICT;
    m3.hMetaFilePict = g;
    ReleaseStgMedium(&m3);
    CHECK(GetMetaFileBitsEx(wmf, 0, NULL) == 0);
    CHECK(m3.tymed == TYMED_NULL);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--kmt-child"))
        return kmt_child((HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 16));
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_kmt_shared_fence();
    test_d3d10_effects();
    test_ws_xml();
    test_dmusic_smf();
    test_winrt_out_ptrs();
    test_setupapi_dynamic();
    test_release_stgmedium();
    printf(fails ? "WAVE_1012 FAIL (%d)\n" : "WAVE_1012 OK\n", fails);
    return fails != 0;
}
