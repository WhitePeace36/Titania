/*
 * Hunt-16 Systemic Siblings regression tests:
 *   SIB-H16F-1  (src/gdi_internal.h):      dib_writable non-LAA i386 DirectDraw GetDC unclamped probe
 *   SIB-H16W-48 (src/threadpool.cpp):      TpSimpleTryPost returns STATUS_INVALID_PARAMETER on NX callback
 *   SIB-H16W-45 (src/p2_security_ext.cpp): AuthzInitializeResourceManager & AuthzFreeContext NX callback probes
 *   SIB-H16W-47 (src/p4_doc_satellites.cpp): msdrm DRMCreateClientSession / DRMGetSignedIssuanceLicense / drm_invoke_callback NX probes
 *   SIB-H16W-44 (src/netapi32.cpp):        Netbios async ncb_post NX callback probe
 *   SIB-H16W-40 (src/fusion.cpp):          com_slot_readable NX COM vtable slot probe
 *   SIB-H16W-43 (src/mfsession.cpp):       probe_com_slot NX IMFActivate vtable slot probe
 *   SIB-H16W-42 (src/mfengine.cpp):        to_texture NX ID3D11Texture2D::GetDesc vtable slot probe
 *   H16B-6      (src/d3dcompiler_link.cpp): D3DAssemble post-AppCall raw out-ptr writes -> tt_poke
 *   H16J-3      (src/version.cpp, src/cmd_exe.cpp): < 4 KiB stack frames on VerInstallFileW & cmd for /f
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ddraw.h>
#include <nb30.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <mferror.h>
#include <winver.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_nx_page(void)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0xC3, 4096);
    return p;
}

/* =========================================================================
 * 1. SIB-H16F-1 (src/gdi_internal.h): DirectDraw GetDC drawing on non-LAA i386
 * ========================================================================= */
typedef struct TestKmtCreateDc {
    void *pMemory;
    UINT Format;
    UINT Width;
    UINT Height;
    UINT Pitch;
    HDC hDeviceDc;
    void *pColorTable;
    HDC hDc;
    HBITMAP hBitmap;
} TestKmtCreateDc;

typedef struct TestKmtDestroyDc {
    HDC hDc;
    HBITMAP hBitmap;
} TestKmtDestroyDc;

static void test_sib_h16f1_ddraw_getdc(void)
{
    IDirectDraw *dd = NULL;
    HRESULT hr = DirectDrawCreate(NULL, &dd, NULL);
    CHECK(hr == DD_OK && dd != NULL, "SIB-H16F-1 DirectDrawCreate hr=0x%08lx", (unsigned long)hr);
    if (hr != DD_OK || !dd) return;

    hr = IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SIB-H16F-1 SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    DDSURFACEDESC d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    d.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    d.dwWidth = 256;
    d.dwHeight = 256;
    d.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    d.ddpfPixelFormat.dwFlags = DDPF_RGB;
    d.ddpfPixelFormat.dwRGBBitCount = 32;
    d.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    d.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    d.ddpfPixelFormat.dwBBitMask = 0x000000FF;

    IDirectDrawSurface *surf = NULL;
    hr = IDirectDraw_CreateSurface(dd, &d, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "SIB-H16F-1 CreateSurface hr=0x%08lx", (unsigned long)hr);
    if (hr == DD_OK && surf) {
        HDC hdc = NULL;
        hr = IDirectDrawSurface_GetDC(surf, &hdc);
        CHECK(hr == DD_OK && hdc != NULL, "SIB-H16F-1 GetDC hr=0x%08lx", (unsigned long)hr);
        if (hr == DD_OK && hdc) {
            HBRUSH br = CreateSolidBrush(RGB(0x12, 0x34, 0x56));
            RECT rc = { 0, 0, 16, 16 };
            FillRect(hdc, &rc, br);
            DeleteObject(br);
            IDirectDrawSurface_ReleaseDC(surf, hdc);

            DDSURFACEDESC ld;
            memset(&ld, 0, sizeof(ld));
            ld.dwSize = sizeof(ld);
            hr = IDirectDrawSurface_Lock(surf, NULL, &ld, DDLOCK_WAIT, NULL);
            CHECK(hr == DD_OK && ld.lpSurface != NULL, "SIB-H16F-1 Lock hr=0x%08lx", (unsigned long)hr);
            if (hr == DD_OK && ld.lpSurface) {
                uint32_t px = *(uint32_t *)((BYTE *)ld.lpSurface + 4 * ld.lPitch + 4 * 4);
                CHECK((px & 0x00FFFFFFu) == 0x00123456u,
                      "SIB-H16F-1 GetDC FillRect dropped! px=0x%08lx (lpSurface=%p)",
                      (unsigned long)px, ld.lpSurface);
                IDirectDrawSurface_Unlock(surf, NULL);
            }
        }
        IDirectDrawSurface_Release(surf);
    }
    IDirectDraw_Release(dd);

    /* Ensure PAGE_READONLY guest buffer wrapped by D3DKMTCreateDCFromMemory is still rejected safely. */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef NTSTATUS (WINAPI *kmt_create_t)(TestKmtCreateDc *);
    typedef NTSTATUS (WINAPI *kmt_destroy_t)(const TestKmtDestroyDc *);
    kmt_create_t pCreate = (kmt_create_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    kmt_destroy_t pDestroy = (kmt_destroy_t)(void *)GetProcAddress(gdi, "D3DKMTDestroyDCFromMemory");
    if (pCreate && pDestroy) {
        void *mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HDC ref = CreateCompatibleDC(NULL);
        if (mem && ref) {
            TestKmtCreateDc kd;
            memset(&kd, 0, sizeof(kd));
            kd.pMemory = mem;
            kd.Format = 21; /* D3DDDIFMT_A8R8G8B8 */
            kd.Width = 16;
            kd.Height = 16;
            kd.Pitch = 64;
            kd.hDeviceDc = ref;
            NTSTATUS st = pCreate(&kd);
            CHECK(st == 0 && kd.hDc && kd.hBitmap, "SIB-H16F-1 D3DKMTCreateDCFromMemory st=0x%08lx", (unsigned long)st);
            if (st == 0 && kd.hDc && kd.hBitmap) {
                DWORD old = 0;
                CHECK(VirtualProtect(mem, 4096, PAGE_READONLY, &old), "SIB-H16F-1 VirtualProtect RO");
                HBRUSH br = CreateSolidBrush(RGB(0xAA, 0xBB, 0xCC));
                RECT rc = { 0, 0, 16, 16 };
                FillRect(kd.hDc, &rc, br); /* must not crash */
                DeleteObject(br);
                CHECK(*(uint32_t *)mem == 0u, "SIB-H16F-1 RO buffer stayed zero");
                TestKmtDestroyDc dd2 = { kd.hDc, kd.hBitmap };
                pDestroy(&dd2);
            }
        }
        if (ref) DeleteDC(ref);
        if (mem) VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 2. SIB-H16W-48 (src/threadpool.cpp): TpSimpleTryPost NX -> STATUS_INVALID_PARAMETER
 * ========================================================================= */
static volatile LONG g_tp_ran = 0;
static void CALLBACK tp_good_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    InterlockedIncrement(&g_tp_ran);
    SetEvent((HANDLE)ctx);
}

static void test_h16w48_tp_simple_try_post(void *nx)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pfn_tp_post)(void *, void *, void *);
    pfn_tp_post pPost = (pfn_tp_post)(void *)GetProcAddress(nt, "TpSimpleTryPost");
    CHECK(pPost != NULL, "SIB-H16W-48 TpSimpleTryPost export missing");
    if (!pPost) return;

    NTSTATUS st = pPost(nx, NULL, NULL);
    CHECK(st == (NTSTATUS)0xC000000Du,
          "SIB-H16W-48 TpSimpleTryPost(NX) expected STATUS_INVALID_PARAMETER, got 0x%08lx",
          (unsigned long)st);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_ran = 0;
    st = pPost((void *)tp_good_cb, ev, NULL);
    CHECK(st == 0, "SIB-H16W-48 TpSimpleTryPost(valid) st=0x%08lx", (unsigned long)st);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && g_tp_ran == 1,
          "SIB-H16W-48 TpSimpleTryPost(valid) callback ran");
    CloseHandle(ev);
}

/* =========================================================================
 * 3. SIB-H16W-45 (src/p2_security_ext.cpp): Authz NX callback probes
 * ========================================================================= */
static SID_AND_ATTRIBUTES g_dummy_sa;

static BOOL CALLBACK authz_compute_cb(HANDLE ctx, PVOID arg, PSID_AND_ATTRIBUTES *pSidAttr,
                                      PDWORD pSidCnt, PSID_AND_ATTRIBUTES *pRestr, PDWORD pRestrCnt)
{
    (void)ctx; (void)arg;
    *pSidAttr = &g_dummy_sa;
    *pSidCnt = 0;
    *pRestr = NULL;
    *pRestrCnt = 0;
    return TRUE;
}

static void test_h16w45_authz_nx(void *nx)
{
    HMODULE m = LoadLibraryA("authz.dll");
    CHECK(m != NULL, "SIB-H16W-45 LoadLibrary(authz.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *init_rm_t)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
    typedef BOOL (WINAPI *free_rm_t)(HANDLE);
    typedef BOOL (WINAPI *init_sid_t)(DWORD, PSID, HANDLE, PLARGE_INTEGER, LUID, PVOID, HANDLE *);
    typedef BOOL (WINAPI *free_ctx_t)(HANDLE);
    init_rm_t pInitRm = (init_rm_t)(void *)GetProcAddress(m, "AuthzInitializeResourceManager");
    free_rm_t pFreeRm = (free_rm_t)(void *)GetProcAddress(m, "AuthzFreeResourceManager");
    init_sid_t pInitSid = (init_sid_t)(void *)GetProcAddress(m, "AuthzInitializeContextFromSid");
    free_ctx_t pFreeCtx = (free_ctx_t)(void *)GetProcAddress(m, "AuthzFreeContext");
    CHECK(pInitRm && pFreeRm && pInitSid && pFreeCtx, "SIB-H16W-45 authz exports");
    if (!pInitRm || !pFreeRm || !pInitSid || !pFreeCtx) { FreeLibrary(m); return; }

    HANDLE rm = NULL;
    SetLastError(0);
    CHECK(!pInitRm(1 /* NO_AUDIT */, nx, NULL, NULL, L"RM_NX1", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16W-45 AuthzInitializeResourceManager rejected NX access_checker (err=%lu)",
          (unsigned long)GetLastError());
    if (rm) { pFreeRm(rm); rm = NULL; }

    SetLastError(0);
    CHECK(!pInitRm(1, NULL, nx, NULL, L"RM_NX2", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16W-45 AuthzInitializeResourceManager rejected NX compute_dyn_groups (err=%lu)",
          (unsigned long)GetLastError());
    if (rm) { pFreeRm(rm); rm = NULL; }

    SetLastError(0);
    CHECK(!pInitRm(1, NULL, NULL, nx, L"RM_NX3", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16W-45 AuthzInitializeResourceManager rejected NX free_dyn_groups (err=%lu)",
          (unsigned long)GetLastError());
    if (rm) { pFreeRm(rm); rm = NULL; }

    /* AuthzFreeContext: free_cb made NX (PAGE_READONLY) after context creation must not crash */
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "SIB-H16W-45 VirtualAlloc stub");
    if (stub) {
#if defined(__x86_64__)
        stub[0] = 0xC3; /* ret */
#else
        stub[0] = 0xC2; stub[1] = 0x04; stub[2] = 0x00; /* ret 4 (1-arg stdcall) */
#endif
        FlushInstructionCache(GetCurrentProcess(), stub, 16);
        rm = NULL;
        CHECK(pInitRm(1, NULL, (void *)authz_compute_cb, (void *)stub, L"RM_FREE_NX", &rm) && rm != NULL,
              "SIB-H16W-45 AuthzInitializeResourceManager valid stub");
        if (rm) {
            BYTE everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            LUID zero_luid = { 0, 0 };
            HANDLE ctx = NULL;
            CHECK(pInitSid(0, everyone_sid, rm, NULL, zero_luid, NULL, &ctx) && ctx != NULL,
                  "SIB-H16W-45 AuthzInitializeContextFromSid");
            if (ctx) {
                DWORD old = 0;
                CHECK(VirtualProtect(stub, 4096, PAGE_READONLY, &old), "SIB-H16W-45 VirtualProtect stub RO");
                CHECK(pFreeCtx(ctx), "SIB-H16W-45 AuthzFreeContext skipped NX free_cb safely");
            }
            pFreeRm(rm);
        }
        VirtualFree(stub, 0, MEM_RELEASE);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 4. SIB-H16W-47 (src/p4_doc_satellites.cpp): msdrm NX callback probes
 * ========================================================================= */
static void test_h16w47_msdrm_nx(void *nx)
{
    HMODULE m = LoadLibraryA("msdrm.dll");
    CHECK(m != NULL, "SIB-H16W-47 LoadLibrary(msdrm.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *create_cli_t)(void *, UINT, WCHAR *, WCHAR *, ULONG *);
    typedef HRESULT (WINAPI *close_sess_t)(ULONG);
    typedef HRESULT (WINAPI *acq_adv_t)(ULONG, WCHAR *, WCHAR *, void *);
    typedef HRESULT (WINAPI *sign_lic_t)(ULONG, ULONG, UINT, BYTE *, UINT, WCHAR *, WCHAR *, void *, WCHAR *, void *);
    create_cli_t pCreateCli = (create_cli_t)(void *)GetProcAddress(m, "DRMCreateClientSession");
    close_sess_t pCloseSess = (close_sess_t)(void *)GetProcAddress(m, "DRMCloseSession");
    acq_adv_t pAcqAdv = (acq_adv_t)(void *)GetProcAddress(m, "DRMAcquireAdvisories");
    sign_lic_t pSignLic = (sign_lic_t)(void *)GetProcAddress(m, "DRMGetSignedIssuanceLicense");
    CHECK(pCreateCli && pCloseSess && pAcqAdv && pSignLic, "SIB-H16W-47 msdrm exports");
    if (!pCreateCli || !pCloseSess || !pAcqAdv || !pSignLic) { FreeLibrary(m); return; }

    ULONG hClient = 0;
    HRESULT hr = pCreateCli(nx, 0, (WCHAR *)L"WindowsAuthProvider", (WCHAR *)L"u@example.com", &hClient);
    CHECK(hr == E_INVALIDARG, "SIB-H16W-47 DRMCreateClientSession(NX) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && hClient) pCloseSess(hClient);

    hr = pSignLic(0, 0, 0, NULL, 0, NULL, NULL, nx, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "SIB-H16W-47 DRMGetSignedIssuanceLicense(NX) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

    /* drm_invoke_callback: callback made NX after session creation must not crash */
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "SIB-H16W-47 VirtualAlloc stub");
    if (stub) {
#if defined(__x86_64__)
        stub[0] = 0x31; stub[1] = 0xC0; stub[2] = 0xC3; /* xor eax, eax; ret */
#else
        stub[0] = 0x31; stub[1] = 0xC0; stub[2] = 0xC2; stub[3] = 0x10; stub[4] = 0x00; /* xor eax, eax; ret 16 */
#endif
        FlushInstructionCache(GetCurrentProcess(), stub, 16);
        hClient = 0;
        hr = pCreateCli(stub, 0, (WCHAR *)L"WindowsAuthProvider", (WCHAR *)L"u@example.com", &hClient);
        CHECK(hr == S_OK && hClient != 0, "SIB-H16W-47 DRMCreateClientSession(valid) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hClient) {
            DWORD old = 0;
            CHECK(VirtualProtect(stub, 4096, PAGE_READONLY, &old), "SIB-H16W-47 VirtualProtect stub RO");
            hr = pAcqAdv(hClient, (WCHAR *)L"<XrML/>", NULL, NULL);
            CHECK(hr == S_OK, "SIB-H16W-47 DRMAcquireAdvisories skipped NX cb safely hr=0x%08lx", (unsigned long)hr);
            pCloseSess(hClient);
        }
        VirtualFree(stub, 0, MEM_RELEASE);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 5. SIB-H16W-44 (src/netapi32.cpp): Netbios async ncb_post NX callback probe
 * ========================================================================= */
static void test_h16w44_netbios_nx(void *nx)
{
    HMODULE m = LoadLibraryA("netapi32.dll");
    CHECK(m != NULL, "SIB-H16W-44 LoadLibrary(netapi32.dll)");
    if (!m) return;

    typedef UCHAR (WINAPI *netbios_t)(PNCB);
    netbios_t pNetbios = (netbios_t)(void *)GetProcAddress(m, "Netbios");
    CHECK(pNetbios != NULL, "SIB-H16W-44 Netbios export");
    if (pNetbios) {
        LANA_ENUM le;
        memset(&le, 0, sizeof(le));
        NCB ncb;
        memset(&ncb, 0, sizeof(ncb));
        ncb.ncb_command = NCBENUM | ASYNCH;
        ncb.ncb_buffer = (PUCHAR)&le;
        ncb.ncb_length = (WORD)sizeof(le);
        ncb.ncb_event = NULL;
        ncb.ncb_post = (void (CALLBACK *)(PNCB))nx;
        UCHAR rc = pNetbios(&ncb);
        CHECK(rc == NRC_GOODRET, "SIB-H16W-44 Netbios(NX ncb_post) rc=0x%02x", (unsigned)rc);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 6. SIB-H16W-40 (src/fusion.cpp): com_slot_readable NX vtable slot probe
 * ========================================================================= */
static void test_h16w40_fusion_nx(void *nx)
{
    HMODULE m = LoadLibraryA("fusion.dll");
    CHECK(m != NULL, "SIB-H16W-40 LoadLibrary(fusion.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *create_app_ctx_t)(void *, void **);
    typedef HRESULT (WINAPI *prebind_t)(void *, void *, void *, const WCHAR *, void **, void *);
    create_app_ctx_t pCreateAppCtx = (create_app_ctx_t)(void *)GetProcAddress(m, "CreateApplicationContext");
    prebind_t pPreBind = (prebind_t)(void *)GetProcAddress(m, "PreBindAssemblyEx");
    CHECK(pCreateAppCtx && pPreBind, "SIB-H16W-40 fusion exports");

    void *nx_vtbl[16];
    for (int i = 0; i < 16; i++) nx_vtbl[i] = nx;
    struct { void **vtbl; } fake_obj = { nx_vtbl };

    if (pCreateAppCtx) {
        void *ctx = (void *)(uintptr_t)0x1;
        HRESULT hr = pCreateAppCtx(&fake_obj, &ctx);
        CHECK(hr == E_POINTER && ctx == NULL,
              "SIB-H16W-40 CreateApplicationContext(NX name) expected E_POINTER, got 0x%08lx", (unsigned long)hr);
    }
    if (pPreBind) {
        void *out = (void *)(uintptr_t)0x1;
        HRESULT hr = pPreBind(&fake_obj, &fake_obj, NULL, NULL, &out, NULL);
        CHECK(hr == E_INVALIDARG && out == NULL,
              "SIB-H16W-40 PreBindAssemblyEx(NX ctx/name) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 7. SIB-H16W-43 (src/mfsession.cpp): probe_com_slot NX IMFActivate slot 33
 * ========================================================================= */
typedef struct FakeMfActivate {
    void **vtbl;
    LONG refs;
} FakeMfActivate;

static HRESULT WINAPI fake_act_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFActivate)) {
        FakeMfActivate *a = (FakeMfActivate *)self;
        InterlockedIncrement(&a->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_act_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((FakeMfActivate *)self)->refs);
}
static ULONG WINAPI fake_act_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((FakeMfActivate *)self)->refs);
}

static void test_h16w43_mfsession_nx(void *nx)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(SUCCEEDED(hr), "SIB-H16W-43 MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IMFMediaSession *sess = NULL;
    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    hr = MFCreateMediaSession(NULL, &sess);
    CHECK(SUCCEEDED(hr) && sess, "SIB-H16W-43 MFCreateMediaSession hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sess) {
        hr = MFCreateTopology(&topo);
        HRESULT hr2 = MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &node);
        CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && topo && node, "SIB-H16W-43 topology create");
        if (SUCCEEDED(hr) && SUCCEEDED(hr2) && topo && node) {
            void *vtbl[40];
            vtbl[0] = (void *)fake_act_qi;
            vtbl[1] = (void *)fake_act_addref;
            vtbl[2] = (void *)fake_act_release;
            for (int i = 3; i < 40; i++) vtbl[i] = nx; /* slot 33 ActivateObject & 34 ShutdownObject are NX */
            FakeMfActivate act = { vtbl, 1 };

            hr = IMFTopologyNode_SetObject(node, (IUnknown *)&act);
            CHECK(SUCCEEDED(hr), "SIB-H16W-43 SetObject hr=0x%08lx", (unsigned long)hr);
            hr = IMFTopology_AddNode(topo, node);
            CHECK(SUCCEEDED(hr), "SIB-H16W-43 AddNode hr=0x%08lx", (unsigned long)hr);
            hr = IMFMediaSession_SetTopology(sess, 0, topo);
            CHECK(SUCCEEDED(hr), "SIB-H16W-43 SetTopology hr=0x%08lx", (unsigned long)hr);

            int got_status = 0;
            for (int i = 0; i < 16; i++) {
                IMFMediaEvent *ev = NULL;
                hr = IMFMediaSession_GetEvent(sess, 0, &ev);
                if (FAILED(hr) || !ev) break;
                MediaEventType met = MEUnknown;
                HRESULT ev_st = S_OK;
                IMFMediaEvent_GetType(ev, &met);
                IMFMediaEvent_GetStatus(ev, &ev_st);
                IMFMediaEvent_Release(ev);
                if (met == MESessionTopologySet) {
                    got_status = 1;
                    CHECK(ev_st == MF_E_TOPO_UNSUPPORTED,
                          "SIB-H16W-43 MESessionTopologySet expected MF_E_TOPO_UNSUPPORTED, got 0x%08lx",
                          (unsigned long)ev_st);
                    break;
                }
            }
            CHECK(got_status, "SIB-H16W-43 received MESessionTopologySet without crashing on NX slot 33");
        }
        if (node) IMFTopologyNode_Release(node);
        if (topo) IMFTopology_Release(topo);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }
    MFShutdown();
}

/* =========================================================================
 * 8. SIB-H16W-42 (src/mfengine.cpp): to_texture NX ID3D11Texture2D::GetDesc
 * ========================================================================= */
static const GUID TEST_IID_ID3D11Texture2D = {
    0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c }
};

typedef struct FakeEngineNotify {
    IMFMediaEngineNotifyVtbl *vtbl;
    LONG refs;
} FakeEngineNotify;

static HRESULT WINAPI fen_qi(IMFMediaEngineNotify *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((FakeEngineNotify *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fen_addref(IMFMediaEngineNotify *self)
{
    return (ULONG)InterlockedIncrement(&((FakeEngineNotify *)self)->refs);
}
static ULONG WINAPI fen_release(IMFMediaEngineNotify *self)
{
    return (ULONG)InterlockedDecrement(&((FakeEngineNotify *)self)->refs);
}
static HRESULT WINAPI fen_notify(IMFMediaEngineNotify *self, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)self; (void)ev; (void)p1; (void)p2;
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_fen_vtbl = { fen_qi, fen_addref, fen_release, fen_notify };

typedef struct FakeD3D11Tex {
    void **vtbl;
    LONG refs;
} FakeD3D11Tex;

static HRESULT WINAPI ftex_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &TEST_IID_ID3D11Texture2D)) {
        InterlockedIncrement(&((FakeD3D11Tex *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ftex_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((FakeD3D11Tex *)self)->refs);
}
static ULONG WINAPI ftex_release(void *self)
{
    return (ULONG)InterlockedDecrement(&((FakeD3D11Tex *)self)->refs);
}

static void test_h16w42_mfengine_nx(void *nx)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int did_co = SUCCEEDED(hr);
    IMFMediaEngineClassFactory *fac = NULL;
    hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "SIB-H16W-42 CoCreateInstance(MFMediaEngineClassFactory) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fac) {
        IMFAttributes *attrs = NULL;
        hr = MFCreateAttributes(&attrs, 1);
        CHECK(SUCCEEDED(hr) && attrs, "SIB-H16W-42 MFCreateAttributes hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && attrs) {
            FakeEngineNotify notify = { &g_fen_vtbl, 1 };
            IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify);
            IMFAttributes_SetUINT32(attrs, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */);
            IMFMediaEngine *eng = NULL;
            hr = IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng);
            CHECK(SUCCEEDED(hr) && eng, "SIB-H16W-42 CreateInstance hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && eng) {
                void *vtbl[16];
                vtbl[0] = (void *)ftex_qi;
                vtbl[1] = (void *)ftex_addref;
                vtbl[2] = (void *)ftex_release;
                for (int i = 3; i < 16; i++) vtbl[i] = nx; /* slot 10 GetDesc is NX */
                FakeD3D11Tex tex = { vtbl, 1 };
                RECT dst = { 0, 0, 16, 16 };
                hr = IMFMediaEngine_TransferVideoFrame(eng, (IUnknown *)&tex, NULL, &dst, NULL);
                CHECK(hr == E_INVALIDARG,
                      "SIB-H16W-42 TransferVideoFrame(NX GetDesc) expected E_INVALIDARG, got 0x%08lx",
                      (unsigned long)hr);
                IMFMediaEngine_Shutdown(eng);
                IMFMediaEngine_Release(eng);
            }
            IMFAttributes_Release(attrs);
        }
        IMFMediaEngineClassFactory_Release(fac);
    }
    if (did_co) CoUninitialize();
}

/* =========================================================================
 * 9. H16B-6 (src/d3dcompiler_link.cpp): D3DAssemble post-AppCall out-ptr tt_poke
 * ========================================================================= */
typedef struct ProtectInclude ProtectInclude;
typedef struct ProtectIncludeVtbl {
    HRESULT (WINAPI *Open)(ProtectInclude *self, int include_type, const char *filename,
                           const void *parent_data, const void **data, UINT *bytes);
    HRESULT (WINAPI *Close)(ProtectInclude *self, const void *data);
} ProtectIncludeVtbl;

struct ProtectInclude {
    ProtectIncludeVtbl *vtbl;
    void *target_page;
    HRESULT open_hr;
    int opened;
    int closed;
};

static const char g_inc_body[] = "// ok\n";

static HRESULT WINAPI pinc_open(ProtectInclude *self, int include_type, const char *filename,
                                const void *parent_data, const void **data, UINT *bytes)
{
    (void)include_type; (void)filename; (void)parent_data;
    self->opened++;
    DWORD old = 0;
    VirtualProtect(self->target_page, 4096, PAGE_READONLY, &old);
    if (FAILED(self->open_hr)) {
        *data = NULL;
        *bytes = 0;
        return self->open_hr;
    }
    *data = g_inc_body;
    *bytes = (UINT)(sizeof(g_inc_body) - 1);
    return S_OK;
}

static HRESULT WINAPI pinc_close(ProtectInclude *self, const void *data)
{
    (void)data;
    self->closed++;
    return S_OK;
}

static ProtectIncludeVtbl g_pinc_vtbl = { pinc_open, pinc_close };

static void test_h16b6_d3dassemble_poke(void)
{
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(m != NULL, "H16B-6 LoadLibrary(d3dcompiler_47.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *assemble_t)(const void *, SIZE_T, const char *, const void *,
                                         void *, UINT, void **, void **);
    assemble_t pAssemble = (assemble_t)(void *)GetProcAddress(m, "D3DAssemble");
    CHECK(pAssemble != NULL, "H16B-6 D3DAssemble export");
    if (!pAssemble) { FreeLibrary(m); return; }

    /* Subtest A: shader out-ptr protected PAGE_READONLY inside ID3DInclude::Open (success path) */
    void **sh_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void **err_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sh_page && err_page, "H16B-6 VirtualAlloc out pages");
    if (sh_page && err_page) {
        const char *good_src = "#include \"a.inc\"\nvs_2_0\nmov oPos, v0\n";
        ProtectInclude inc = { &g_pinc_vtbl, sh_page, S_OK, 0, 0 };
        void *err_b = NULL;
        HRESULT hr = pAssemble(good_src, strlen(good_src), "t.vsh", NULL, &inc, 0, sh_page, &err_b);
        CHECK(hr == (HRESULT)0x88760B59u && inc.opened == 1 && inc.closed == 1 && *sh_page == NULL,
              "H16B-6 D3DAssemble(RO shader_out) hr=0x%08lx opened=%d closed=%d",
              (unsigned long)hr, inc.opened, inc.closed);
        if (err_b) IUnknown_Release((IUnknown *)err_b);

        /* Subtest B: error_messages protected PAGE_READONLY inside ID3DInclude::Open (preprocess failure) */
        DWORD old = 0;
        VirtualProtect(err_page, 4096, PAGE_READWRITE, &old);
        ProtectInclude inc_b = { &g_pinc_vtbl, err_page, E_FAIL, 0, 0 };
        void *sh_b = NULL;
        hr = pAssemble(good_src, strlen(good_src), "t.vsh", NULL, &inc_b, 0, &sh_b, err_page);
        CHECK(hr == (HRESULT)0x88760B59u && inc_b.opened == 1 && sh_b == NULL && *err_page == NULL,
              "H16B-6 D3DAssemble(RO err_out preprocess fail) hr=0x%08lx", (unsigned long)hr);

        /* Subtest C: error_messages protected PAGE_READONLY inside ID3DInclude::Open (assemble failure) */
        VirtualProtect(err_page, 4096, PAGE_READWRITE, &old);
        const char *bad_src = "#include \"a.inc\"\nvs_2_0\ninvalid_op_xyz r0, r1\n";
        ProtectInclude inc_c = { &g_pinc_vtbl, err_page, S_OK, 0, 0 };
        sh_b = NULL;
        hr = pAssemble(bad_src, strlen(bad_src), "t.vsh", NULL, &inc_c, 0, &sh_b, err_page);
        CHECK(hr == (HRESULT)0x88760B59u && inc_c.opened == 1 && inc_c.closed == 1 && sh_b == NULL && *err_page == NULL,
              "H16B-6 D3DAssemble(RO err_out assemble fail) hr=0x%08lx", (unsigned long)hr);
    }
    if (sh_page) VirtualFree(sh_page, 0, MEM_RELEASE);
    if (err_page) VirtualFree(err_page, 0, MEM_RELEASE);
    FreeLibrary(m);
}

/* =========================================================================
 * 10. H16J-3 (src/version.cpp, src/cmd_exe.cpp): < 4 KiB frames functional check
 * ========================================================================= */
typedef struct VerThreadArgs {
    WCHAR src_dir[MAX_PATH];
    WCHAR dst_dir[MAX_PATH];
    DWORD ret;
} VerThreadArgs;

static DWORD WINAPI ver_install_thread(void *arg)
{
    VerThreadArgs *a = (VerThreadArgs *)arg;
    WCHAR tmp_file[MAX_PATH];
    UINT tmp_len = MAX_PATH;
    a->ret = VerInstallFileW(VIFF_FORCEINSTALL, L"h16_src.bin", L"h16_dst.bin",
                             a->src_dir, a->dst_dir, a->dst_dir, tmp_file, &tmp_len);
    return 0;
}

static void test_h16j3_version_cmd(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "H16J-3 GetTempPathW");
    if (!n) return;

    WCHAR sdir[MAX_PATH], ddir[MAX_PATH], spath[MAX_PATH], dpath[MAX_PATH];
    wsprintfW(sdir, L"%ls\\h16j3_s_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(ddir, L"%ls\\h16j3_d_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sdir, NULL);
    CreateDirectoryW(ddir, NULL);
    wsprintfW(spath, L"%ls\\h16_src.bin", sdir);
    wsprintfW(dpath, L"%ls\\h16_dst.bin", ddir);

    /* 12 KiB pattern to exercise multi-chunk 2048 B copy loop in VerInstallFileW */
    BYTE pat[12288];
    for (size_t i = 0; i < sizeof(pat); i++) pat[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
    HANDLE hf = CreateFileW(spath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H16J-3 create src file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, pat, (DWORD)sizeof(pat), &wr, NULL);
        CloseHandle(hf);
    }

    VerThreadArgs args;
    lstrcpyW(args.src_dir, sdir);
    lstrcpyW(args.dst_dir, ddir);
    args.ret = 0xFFFFFFFFu;
    HANDLE th = CreateThread(NULL, 64 * 1024, ver_install_thread, &args, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "H16J-3 CreateThread(64 KiB reserve)");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(args.ret == 0, "H16J-3 VerInstallFileW ret=0x%08lx", (unsigned long)args.ret);

    BYTE got[12288];
    memset(got, 0, sizeof(got));
    hf = CreateFileW(dpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H16J-3 open dst file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD rd = 0;
        ReadFile(hf, got, (DWORD)sizeof(got), &rd, NULL);
        CloseHandle(hf);
        CHECK(rd == sizeof(pat) && memcmp(pat, got, sizeof(pat)) == 0,
              "H16J-3 VerInstallFileW content match rd=%lu", (unsigned long)rd);
    }

    /* cmd.exe read_all + for /f (nested backtick and multi-chunk file > 8 KiB) */
    WCHAR txt_path[MAX_PATH];
    wsprintfW(txt_path, L"%ls\\lines.txt", sdir);
    hf = CreateFileW(txt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char line[64];
        for (int i = 0; i < 200; i++) {
            int len = sprintf(line, "ROW_%03d_PADDING_0123456789ABCDEF0123456789\r\n", i);
            DWORD wr = 0;
            WriteFile(hf, line, (DWORD)len, &wr, NULL);
        }
        CloseHandle(hf);
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rpipe = NULL, wpipe = NULL;
    if (CreatePipe(&rpipe, &wpipe, &sa, 0)) {
        SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);
        WCHAR cmdline[MAX_PATH * 2];
        wsprintfW(cmdline,
                  L"cmd.exe /c for /f \"delims=\" %%i in ('cmd.exe /c echo H16J3_TICK_OK') do @echo %%i & for /f \"skip=199 usebackq delims=\" %%j in (\"%ls\") do @echo %%j",
                  txt_path);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wpipe;
        si.hStdError = wpipe;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wpipe);
        CHECK(ok, "H16J-3 CreateProcessW(cmd.exe for /f)");
        char out[512];
        size_t total = 0;
        DWORD rd = 0;
        while (total + 1 < sizeof(out) && ReadFile(rpipe, out + total, (DWORD)(sizeof(out) - 1 - total), &rd, NULL) && rd)
            total += rd;
        out[total] = '\0';
        CloseHandle(rpipe);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD ec = 1;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(ec == 0 && strstr(out, "H16J3_TICK_OK") != NULL && strstr(out, "ROW_199_PADDING_") != NULL,
                  "H16J-3 cmd.exe for /f ec=%lu out=[%s]", (unsigned long)ec, out);
        }
    }

    DeleteFileW(txt_path);
    DeleteFileW(spath);
    DeleteFileW(dpath);
    RemoveDirectoryW(sdir);
    RemoveDirectoryW(ddir);
}

int main(void)
{
    void *nx = alloc_nx_page();
    CHECK(nx != NULL, "alloc_nx_page");
    if (!nx) return 1;

    test_sib_h16f1_ddraw_getdc();
    test_h16w48_tp_simple_try_post(nx);
    test_h16w45_authz_nx(nx);
    test_h16w47_msdrm_nx(nx);
    test_h16w44_netbios_nx(nx);
    test_h16w40_fusion_nx(nx);
    test_h16w43_mfsession_nx(nx);
    test_h16w42_mfengine_nx(nx);
    test_h16b6_d3dassemble_poke();
    test_h16j3_version_cmd();

    VirtualFree(nx, 0, MEM_RELEASE);
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H16_SIB_NX_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SIB_NX_1440 OK\n");
    return 0;
}
