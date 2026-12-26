/*
 * Hunt-17 Gaming P1 regression test (w1440-h17-hid-dcomp):
 *   - H17D-1: HID per-Report-ID wire length on WriteFile (sync/overlapped) & HidD_SetOutputReport
 *   - H17D-6: DirectInput Effect::Initialize, Effect::GetEffectGuid, Device::SendDeviceData pointer probes
 *   - H17B-4: user32 SendInput upfront INPUT[] snapshot across WH_KEYBOARD_LL hooks (SBO + heap + unwind)
 *   - H17B-7: dcomp SwapChain::SetPrivateDataInterface & Surface::{Resize,Scroll,BeginDraw} SelfPin,
 *             SwapChain::GetBuffer D3D11 SEH back-buffer ref leak, core_surface & BeginDraw post-AppCall *out
 *   - H17B-3: dcomp DCompositionCreateSurfaceHandle SA probe/snapshot sanity
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <dinput.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setupapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); g_fail++; \
    printf("FAIL line %d (gle=%lu): ", __LINE__, (unsigned long)e_); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define VT(o) (*(void ***)(o))

static void *g_noacc = NULL;
static void *g_ro = NULL;

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if ((code == 0xE0001701u || code == 0xE0001702u || code == STATUS_ACCESS_VIOLATION) &&
        InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = code;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * 1. H17D-1: HID per-Report-ID wire length (DualSense 0x31=78B vs 0x32=547B)
 * ============================================================================ */
static const GUID kHidGuid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

static int read_echo(HANDLE h, BOOL overlapped, BYTE *out_rid, USHORT *out_len)
{
    BYTE rep[4] = { 0 };
    DWORD nr = 0;
    if (overlapped) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL ok = ReadFile(h, rep, sizeof rep, &nr, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0)
                ok = GetOverlappedResult(h, &ov, &nr, FALSE);
        }
        CloseHandle(ov.hEvent);
        if (!ok || nr != 4 || rep[0] != 1) return 0;
    } else {
        if (!ReadFile(h, rep, sizeof rep, &nr, NULL) || nr != 4 || rep[0] != 1) return 0;
    }
    *out_rid = rep[1];
    *out_len = (USHORT)(rep[2] | ((USHORT)rep[3] << 8));
    return 1;
}

static void check_hid_dev(const WCHAR *path, const char *label)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "H17D-1(%s) CreateFileW sync", label);
    if (h == INVALID_HANDLE_VALUE) return;

    PHIDP_PREPARSED_DATA pp = NULL;
    HIDP_CAPS caps;
    memset(&caps, 0, sizeof caps);
    CHECK(HidD_GetPreparsedData(h, &pp) && pp != NULL, "H17D-1(%s) GetPreparsedData", label);
    if (pp) {
        CHECK(HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS, "H17D-1(%s) HidP_GetCaps", label);
        CHECK(caps.InputReportByteLength == 4, "H17D-1(%s) in=%u want 4", label, caps.InputReportByteLength);
        CHECK(caps.OutputReportByteLength == 547, "H17D-1(%s) out=%u want 547", label, caps.OutputReportByteLength);
        CHECK(caps.FeatureReportByteLength == 64, "H17D-1(%s) feat=%u want 64", label, caps.FeatureReportByteLength);
        HidD_FreePreparsedData(pp);
    }

    BYTE buf[547];
    memset(buf, 0x5A, sizeof buf);
    DWORD wr = 0;
    BYTE erid = 0;
    USHORT elen = 0;

    /* (a) Short caller buffer (< OutputReportByteLength) must still be refused */
    buf[0] = 0x31;
    SetLastError(0);
    CHECK(!WriteFile(h, buf, 78, &wr, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "H17D-1(%s) short caller buffer refused", label);

    /* (b) Sync WriteFile with Report ID 0x31 -> wire length MUST be 78, written == 547 */
    buf[0] = 0x31;
    wr = 0;
    CHECK(WriteFile(h, buf, 547, &wr, NULL) && wr == 547, "H17D-1(%s) sync WriteFile 0x31 wr=%lu", label, (unsigned long)wr);
    CHECK(read_echo(h, FALSE, &erid, &elen) && erid == 0x31 && elen == 78,
          "H17D-1(%s) sync 0x31 wire echo rid=0x%02x len=%u (want 0x31, 78)", label, erid, elen);

    /* (c) Sync WriteFile with Report ID 0x32 -> wire length MUST be 547 */
    buf[0] = 0x32;
    wr = 0;
    CHECK(WriteFile(h, buf, 547, &wr, NULL) && wr == 547, "H17D-1(%s) sync WriteFile 0x32 wr=%lu", label, (unsigned long)wr);
    CHECK(read_echo(h, FALSE, &erid, &elen) && erid == 0x32 && elen == 547,
          "H17D-1(%s) sync 0x32 wire echo rid=0x%02x len=%u (want 0x32, 547)", label, erid, elen);

    /* (d) HidD_SetOutputReport (IOCTL_HID_SET_OUTPUT_REPORT fallback write) for 0x31 -> wire 78 */
    buf[0] = 0x31;
    CHECK(HidD_SetOutputReport(h, buf, 547), "H17D-1(%s) HidD_SetOutputReport 0x31", label);
    CHECK(read_echo(h, FALSE, &erid, &elen) && erid == 0x31 && elen == 78,
          "H17D-1(%s) SetOutputReport 0x31 wire echo rid=0x%02x len=%u (want 0x31, 78)", label, erid, elen);

    CloseHandle(h);

    /* (e) Overlapped WriteFile with Report ID 0x31 -> wire length MUST be 78, written == 547 */
    HANDLE ho = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE, "H17D-1(%s) CreateFileW overlapped", label);
    if (ho != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        buf[0] = 0x31;
        wr = 0;
        BOOL ok = WriteFile(ho, buf, 547, &wr, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "H17D-1(%s) ov write wait", label);
            ok = GetOverlappedResult(ho, &ov, &wr, FALSE);
        }
        CHECK(ok && wr == 547, "H17D-1(%s) ov WriteFile 0x31 ok=%d wr=%lu", label, ok, (unsigned long)wr);
        CHECK(read_echo(ho, TRUE, &erid, &elen) && erid == 0x31 && elen == 78,
              "H17D-1(%s) ov 0x31 wire echo rid=0x%02x len=%u (want 0x31, 78)", label, erid, elen);
        CloseHandle(ov.hEvent);
        CloseHandle(ho);
    }
}

static void test_h17d1_hid_wire_len(void)
{
    HDEVINFO info = SetupDiGetClassDevsW(&kHidGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(info != INVALID_HANDLE_VALUE, "H17D-1 SetupDiGetClassDevsW");
    if (info == INVALID_HANDLE_VALUE) return;

    WCHAR usb_path[512] = { 0 }, bt_path[512] = { 0 };
    SP_DEVICE_INTERFACE_DATA did;
    did.cbSize = sizeof did;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(info, NULL, &kHidGuid, i, &did); i++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof(*det);
        if (!SetupDiGetDeviceInterfaceDetailW(info, &did, det, sizeof buf, NULL, NULL)) continue;
        if (wcsstr(det->DevicePath, L"vid_054c&pid_0ce6")) wcscpy(usb_path, det->DevicePath);
        else if (wcsstr(det->DevicePath, L"0002054c_pid&0ce6")) wcscpy(bt_path, det->DevicePath);
    }
    SetupDiDestroyDeviceInfoList(info);
    CHECK(usb_path[0] != 0, "H17D-1 found USB fake DualSense");
    CHECK(bt_path[0] != 0, "H17D-1 found BT fake DualSense");
    if (usb_path[0]) check_hid_dev(usb_path, "USB");
    if (bt_path[0]) check_hid_dev(bt_path, "BT");
}

/* ============================================================================
 * 2. H17D-6: DirectInput Effect::Initialize/GetEffectGuid & Device::SendDeviceData
 * ============================================================================ */
static GUID g_ff_guid;
static int g_ff_found = 0;

static BOOL CALLBACK enum_ff_cb(LPCDIDEVICEINSTANCEW inst, LPVOID ctx)
{
    (void)ctx;
    g_ff_guid = inst->guidInstance;
    g_ff_found = 1;
    return DIENUM_STOP;
}

static void test_h17d6_dinput_probes(void)
{
    IDirectInput8W *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "H17D-6 DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    g_ff_found = 0;
    hr = IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, enum_ff_cb, NULL, DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK);
    CHECK(hr == DI_OK && g_ff_found, "H17D-6 EnumDevices FF hr=0x%08lx found=%d", (unsigned long)hr, g_ff_found);
    if (!g_ff_found) { IDirectInput8_Release(di); return; }

    IDirectInputDevice8W *dev = NULL;
    hr = IDirectInput8_CreateDevice(di, &g_ff_guid, &dev, NULL);
    CHECK(hr == DI_OK && dev != NULL, "H17D-6 CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IDirectInput8_Release(di); return; }

    CHECK(IDirectInputDevice8_SetDataFormat(dev, &c_dfDIJoystick) == DI_OK, "H17D-6 SetDataFormat");
    CHECK(IDirectInputDevice8_SetCooperativeLevel(dev, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK, "H17D-6 SetCoop");
    CHECK(IDirectInputDevice8_Acquire(dev) == DI_OK, "H17D-6 Acquire");

    /* SendDeviceData with invalid/read-only inout pointer -> E_POINTER (no host crash) */
    hr = IDirectInputDevice8_SendDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), NULL, (DWORD *)g_noacc, 0);
    CHECK(hr == E_POINTER, "H17D-6 SendDeviceData(noacc) hr=0x%08lx want E_POINTER", (unsigned long)hr);
    hr = IDirectInputDevice8_SendDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), NULL, (DWORD *)g_ro, 0);
    CHECK(hr == E_POINTER, "H17D-6 SendDeviceData(ro) hr=0x%08lx want E_POINTER", (unsigned long)hr);
    hr = IDirectInputDevice8_SendDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), NULL, NULL, 0);
    CHECK(hr == DIERR_INVALIDPARAM, "H17D-6 SendDeviceData(NULL) hr=0x%08lx", (unsigned long)hr);
    DWORD cnt = 1;
    hr = IDirectInputDevice8_SendDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), NULL, &cnt, 0);
    CHECK(hr == DIERR_UNSUPPORTED && cnt == 0, "H17D-6 SendDeviceData(valid) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);

    /* Effect::Initialize & Effect::GetEffectGuid probes */
    IDirectInputEffect *ef = NULL;
    hr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, NULL, &ef, NULL);
    CHECK(hr == DI_OK && ef != NULL, "H17D-6 CreateEffect hr=0x%08lx", (unsigned long)hr);
    if (ef) {
        hr = IDirectInputEffect_Initialize(ef, GetModuleHandleW(NULL), DIRECTINPUT_VERSION, (const GUID *)g_noacc);
        CHECK(hr == E_POINTER, "H17D-6 Effect::Initialize(noacc) hr=0x%08lx want E_POINTER", (unsigned long)hr);
        hr = IDirectInputEffect_Initialize(ef, GetModuleHandleW(NULL), DIRECTINPUT_VERSION, NULL);
        CHECK(hr == DIERR_DEVICENOTREG, "H17D-6 Effect::Initialize(NULL) hr=0x%08lx", (unsigned long)hr);
        hr = IDirectInputEffect_Initialize(ef, GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &GUID_ConstantForce);
        CHECK(hr == DI_OK, "H17D-6 Effect::Initialize(valid) hr=0x%08lx", (unsigned long)hr);

        hr = IDirectInputEffect_GetEffectGuid(ef, (GUID *)g_noacc);
        CHECK(hr == E_POINTER, "H17D-6 Effect::GetEffectGuid(noacc) hr=0x%08lx want E_POINTER", (unsigned long)hr);
        hr = IDirectInputEffect_GetEffectGuid(ef, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "H17D-6 Effect::GetEffectGuid(ro) hr=0x%08lx want E_POINTER", (unsigned long)hr);
        hr = IDirectInputEffect_GetEffectGuid(ef, NULL);
        CHECK(hr == E_POINTER, "H17D-6 Effect::GetEffectGuid(NULL) hr=0x%08lx", (unsigned long)hr);
        GUID got;
        memset(&got, 0, sizeof got);
        hr = IDirectInputEffect_GetEffectGuid(ef, &got);
        CHECK(hr == DI_OK && IsEqualGUID(&got, &GUID_ConstantForce), "H17D-6 Effect::GetEffectGuid(valid) hr=0x%08lx", (unsigned long)hr);
        IDirectInputEffect_Release(ef);
    }

    IDirectInputDevice8_Unacquire(dev);
    IDirectInputDevice8_Release(dev);
    IDirectInput8_Release(di);
}

/* ============================================================================
 * 3. H17B-4: SendInput snapshot across WH_KEYBOARD_LL guest hooks
 * ============================================================================ */
static INPUT *g_si_page = NULL;
static int g_si_mode = 0; /* 1=protect NOACCESS, 2=mutate to HARDWARE/VK_F14, 3=longjmp */
static int g_si_seen = 0;
static int g_si_bad_vk = 0;
static jmp_buf g_si_jb;

static LRESULT CALLBACK ll_kbd_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        KBDLLHOOKSTRUCT *ks = (KBDLLHOOKSTRUCT *)lp;
        if (ks->vkCode == VK_F13 || ks->vkCode == VK_F14) {
            g_si_seen++;
            if (ks->vkCode != VK_F13) g_si_bad_vk++;
            if (g_si_seen == 1 && g_si_page) {
                if (g_si_mode == 1) {
                    DWORD oldp = 0;
                    VirtualProtect(g_si_page, 4096, PAGE_NOACCESS, &oldp);
                } else if (g_si_mode == 2) {
                    g_si_page[1].type = INPUT_HARDWARE;
                    g_si_page[2].ki.wVk = VK_F14;
                } else if (g_si_mode == 3) {
                    longjmp(g_si_jb, 1);
                }
            }
            return 1; /* swallow synthetic test keys */
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void fill_keys(INPUT *a, UINT n)
{
    memset(a, 0, n * sizeof(INPUT));
    for (UINT i = 0; i < n; i++) {
        a[i].type = INPUT_KEYBOARD;
        a[i].ki.wVk = VK_F13;
        a[i].ki.dwFlags = (i & 1u) ? KEYEVENTF_KEYUP : 0;
    }
}

static void test_h17b4_sendinput_snapshot(void)
{
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, GetModuleHandleW(NULL), 0);
    CHECK(hk != NULL, "H17B-4 SetWindowsHookExW");
    if (!hk) return;

    INPUT *pg = (INPUT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "H17B-4 VirtualAlloc");
    if (pg) {
        DWORD oldp = 0;
        g_si_page = pg;

        /* (a) SBO path (n=4): hook marks INPUT[] PAGE_NOACCESS on first event */
        fill_keys(pg, 4);
        g_si_mode = 1; g_si_seen = 0; g_si_bad_vk = 0;
        UINT sent = SendInput(4, pg, sizeof(INPUT));
        CHECK(sent == 4 && g_si_seen == 4 && g_si_bad_vk == 0,
              "H17B-4 SBO NOACCESS sent=%u seen=%d bad=%d", sent, g_si_seen, g_si_bad_vk);
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);

        /* (b) Heap snapshot path (n=20 > 16): hook marks INPUT[] PAGE_NOACCESS on first event */
        fill_keys(pg, 20);
        g_si_mode = 1; g_si_seen = 0; g_si_bad_vk = 0;
        sent = SendInput(20, pg, sizeof(INPUT));
        CHECK(sent == 20 && g_si_seen == 20 && g_si_bad_vk == 0,
              "H17B-4 heap NOACCESS sent=%u seen=%d bad=%d", sent, g_si_seen, g_si_bad_vk);
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);

        /* (c) TOCTOU mutation inside hook: snapshot must be immune */
        fill_keys(pg, 4);
        g_si_mode = 2; g_si_seen = 0; g_si_bad_vk = 0;
        sent = SendInput(4, pg, sizeof(INPUT));
        CHECK(sent == 4 && g_si_seen == 4 && g_si_bad_vk == 0,
              "H17B-4 TOCTOU mutate sent=%u seen=%d bad=%d", sent, g_si_seen, g_si_bad_vk);

        /* (d) longjmp unwind out of hook on heap path (n=20) -> UnwindUndo frees & cleans up */
        fill_keys(pg, 20);
        g_si_mode = 3; g_si_seen = 0;
        int jumped = 0;
        if (setjmp(g_si_jb) == 0) SendInput(20, pg, sizeof(INPUT));
        else jumped = 1;
        CHECK(jumped == 1 && g_si_seen == 1, "H17B-4 longjmp unwind jumped=%d seen=%d", jumped, g_si_seen);

        /* Post-unwind SendInput still works cleanly */
        fill_keys(pg, 2);
        g_si_mode = 0; g_si_seen = 0; g_si_bad_vk = 0;
        sent = SendInput(2, pg, sizeof(INPUT));
        CHECK(sent == 2 && g_si_seen == 2, "H17B-4 post-unwind sent=%u seen=%d", sent, g_si_seen);

        g_si_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    UnhookWindowsHookEx(hk);
}

/* ============================================================================
 * 4. H17B-7 & H17B-3: dcomp SelfPin, GetBuffer SEH ref leak, post-AppCall *out
 * ============================================================================ */
static const GUID kIID_ID3D11Device         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_IDXGIFactory2        = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID kIID_IDCompDev1           = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID kIID_IDCompDesktop        = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };
static const GUID kPrivGuid                 = { 0x17171717, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };

typedef struct { UINT w, h, mips, arr, fmt, sc, sq, usage, bind, cpu, misc; } MockTexDesc;
typedef struct {
    UINT w, h, fmt; BOOL stereo; UINT sc, sq, usage, buffers, scaling, effect, alpha, flags;
} MockSwapDesc1;

typedef struct MockTex {
    void **vt;
    LONG refs;
    MockTexDesc desc;
    int qi_raise;
    void *qi_protect_page;
} MockTex;

typedef struct MockCtx {
    void **vt;
    LONG refs;
} MockCtx;

typedef struct MockDev {
    void **vt;
    LONG refs;
    MockCtx *ctx;
    void *on_ctex_release;
    LONG on_ctex_rel_ret;
    void *on_ctex_protect_page;
    LONG live_tex;
    MockTex *last_tex;
} MockDev;

static void *g_mtex_vt[16];
static void *g_mctx_vt[64];
static void *g_mdev_vt[64];

static HRESULT WINAPI mt_qi(void *self, const GUID *iid, void **out)
{
    MockTex *t = (MockTex *)self;
    if (t->qi_raise) {
        t->qi_raise = 0;
        RaiseException(0xE0001701u, 0, 0, NULL);
    }
    if (t->qi_protect_page) {
        DWORD oldp = 0;
        void *pg = t->qi_protect_page;
        t->qi_protect_page = NULL;
        VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
    }
    if (!out) return E_POINTER;
    (void)iid;
    InterlockedIncrement(&t->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI mt_ar(void *self) { return (ULONG)InterlockedIncrement(&((MockTex *)self)->refs); }
static ULONG WINAPI mt_rl(void *self)
{
    MockTex *t = (MockTex *)self;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) free(t);
    return (ULONG)r;
}
static void WINAPI mt_gd(void *self, MockTexDesc *d) { *d = ((MockTex *)self)->desc; }

static HRESULT WINAPI mc_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mc_ar(void *self) { return (ULONG)InterlockedIncrement(&((MockCtx *)self)->refs); }
static ULONG WINAPI mc_rl(void *self) { return (ULONG)InterlockedDecrement(&((MockCtx *)self)->refs); }
static void WINAPI mc_copy_sub(void *c, void *d, UINT ds, UINT x, UINT y, UINT z, void *s, UINT ss, const void *b)
{ (void)c; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)s; (void)ss; (void)b; }
static void WINAPI mc_copy_res(void *c, void *d, void *s) { (void)c; (void)d; (void)s; }
static void WINAPI mc_clear_rtv(void *c, void *rtv, const float *col) { (void)c; (void)rtv; (void)col; }

static HRESULT WINAPI md_qi(void *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID3D11Device)) {
        InterlockedIncrement(&((MockDev *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(void *self) { return (ULONG)InterlockedIncrement(&((MockDev *)self)->refs); }
static ULONG WINAPI md_rl(void *self) { return (ULONG)InterlockedDecrement(&((MockDev *)self)->refs); }
static HRESULT WINAPI md_ctex(void *self, const MockTexDesc *desc, const void *init, void **out)
{
    (void)init;
    MockDev *d = (MockDev *)self;
    if (d->on_ctex_release) {
        void *target = d->on_ctex_release;
        d->on_ctex_release = NULL;
        d->on_ctex_rel_ret = (LONG)((ULONG (WINAPI *)(void *))VT(target)[2])(target);
    }
    if (d->on_ctex_protect_page) {
        DWORD oldp = 0;
        void *pg = d->on_ctex_protect_page;
        d->on_ctex_protect_page = NULL;
        VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
    }
    MockTex *t = (MockTex *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vt = g_mtex_vt;
    t->refs = 1;
    t->desc = *desc;
    d->last_tex = t;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI md_crtv(void *self, void *res, const void *desc, void **out)
{ (void)self; (void)res; (void)desc; if (out) *out = NULL; return E_NOINTERFACE; }
static void WINAPI md_gctx(void *self, void **out)
{
    MockDev *d = (MockDev *)self;
    InterlockedIncrement(&d->ctx->refs);
    *out = d->ctx;
}

/* Evil guest IUnknown whose AddRef drops the caller's last ref on SwapChain */
typedef struct EvilPrivUnk {
    void **vt;
    LONG refs;
    void *sc_to_release;
    LONG sc_rel_ret;
} EvilPrivUnk;

static HRESULT WINAPI evil_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI evil_ar(void *s)
{
    EvilPrivUnk *e = (EvilPrivUnk *)s;
    ULONG r = (ULONG)InterlockedIncrement(&e->refs);
    if (e->sc_to_release) {
        void *sc = e->sc_to_release;
        e->sc_to_release = NULL;
        e->sc_rel_ret = (LONG)((ULONG (WINAPI *)(void *))VT(sc)[2])(sc);
    }
    return r;
}
static ULONG WINAPI evil_rl(void *s) { return (ULONG)InterlockedDecrement(&((EvilPrivUnk *)s)->refs); }
static void *g_evil_vt[3] = { (void *)evil_qi, (void *)evil_ar, (void *)evil_rl };

static void test_h17b7_and_b3_dcomp(void)
{
    HMODULE hDcomp = LoadLibraryA("dcomp.dll");
    HMODULE hDxgi = LoadLibraryA("dxgi.dll");
    CHECK(hDcomp && hDxgi, "H17B-7 load dcomp/dxgi");
    if (!hDcomp || !hDxgi) return;

    typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_DCompCreate2)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_DCompSH)(DWORD, void *, HANDLE *);
    typedef HRESULT (WINAPI *pfn_CreateFac1)(const GUID *, void **);
    pfn_DCompCreate  pDComp1 = (pfn_DCompCreate)(void *)GetProcAddress(hDcomp, "DCompositionCreateDevice");
    pfn_DCompCreate2 pDComp2 = (pfn_DCompCreate2)(void *)GetProcAddress(hDcomp, "DCompositionCreateDevice2");
    pfn_DCompSH      pDCompSH = (pfn_DCompSH)(void *)GetProcAddress(hDcomp, "DCompositionCreateSurfaceHandle");
    pfn_CreateFac1   pFac1 = (pfn_CreateFac1)(void *)GetProcAddress(hDxgi, "CreateDXGIFactory1");
    CHECK(pDComp1 && pDComp2 && pDCompSH && pFac1, "H17B-7 entrypoints");
    if (!pDComp1 || !pDComp2 || !pDCompSH || !pFac1) return;

    g_mtex_vt[0] = (void *)mt_qi; g_mtex_vt[1] = (void *)mt_ar; g_mtex_vt[2] = (void *)mt_rl; g_mtex_vt[10] = (void *)mt_gd;
    g_mctx_vt[0] = (void *)mc_qi; g_mctx_vt[1] = (void *)mc_ar; g_mctx_vt[2] = (void *)mc_rl;
    g_mctx_vt[46] = (void *)mc_copy_sub; g_mctx_vt[47] = (void *)mc_copy_res; g_mctx_vt[50] = (void *)mc_clear_rtv;
    g_mdev_vt[0] = (void *)md_qi; g_mdev_vt[1] = (void *)md_ar; g_mdev_vt[2] = (void *)md_rl;
    g_mdev_vt[5] = (void *)md_ctex; g_mdev_vt[9] = (void *)md_crtv; g_mdev_vt[40] = (void *)md_gctx;

    MockCtx mctx = { g_mctx_vt, 1 };
    MockDev mdev = { g_mdev_vt, 1, &mctx, NULL, -1, NULL, 0, NULL };

    /* H17B-3: DCompositionCreateSurfaceHandle bad SA pointer -> E_INVALIDARG */
    HANDLE sh = NULL;
    CHECK(pDCompSH(3, g_noacc, &sh) == E_INVALIDARG && sh == NULL, "H17B-3 CreateSurfaceHandle(noacc SA)");
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    CHECK(pDCompSH(3, &sa, &sh) == S_OK && sh != NULL, "H17B-3 CreateSurfaceHandle(valid SA)");
    if (sh) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(sh, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17B-3 inherit flag");
        CloseHandle(sh);
    }

    /* Install DXGI hook via DCompositionCreateDevice */
    void *ddev1 = NULL;
    CHECK(pDComp1(NULL, &kIID_IDCompDev1, &ddev1) == S_OK && ddev1 != NULL, "H17B-7 DCompositionCreateDevice");

    void *fac = NULL;
    CHECK(pFac1(&kIID_IDXGIFactory2, &fac) == S_OK && fac != NULL, "H17B-7 CreateDXGIFactory1");
    if (fac) {
        typedef HRESULT (WINAPI *pfn_CreateComp)(void *, void *, const MockSwapDesc1 *, void *, void **);
        pfn_CreateComp pComp = (pfn_CreateComp)VT(fac)[24];
        MockSwapDesc1 sd = { 32, 32, 87, FALSE, 1, 0, 0x20, 2, 0, 4 /* FLIP_DISCARD */, 1, 0 };

        /* (a) SwapChain::SetPrivateDataInterface SelfPin UAF */
        void *sc1 = NULL;
        HRESULT hr = pComp(fac, &mdev, &sd, NULL, &sc1);
        CHECK(hr == S_OK && sc1 != NULL, "H17B-7a CreateSwapChainForComposition hr=0x%08lx", (unsigned long)hr);
        if (sc1) {
            EvilPrivUnk evil = { g_evil_vt, 1, sc1, -1 };
            typedef HRESULT (WINAPI *pfn_SetPrivIf)(void *, const GUID *, void *);
            hr = ((pfn_SetPrivIf)VT(sc1)[4])(sc1, &kPrivGuid, &evil);
            CHECK(hr == S_OK, "H17B-7a SetPrivateDataInterface hr=0x%08lx", (unsigned long)hr);
            CHECK(evil.sc_rel_ret >= 1, "H17B-7a SetPrivateDataInterface missing SelfPin (sc->Release returned %ld, want >= 1)", (long)evil.sc_rel_ret);
            CHECK(evil.refs == 1, "H17B-7a evil refs balanced (%ld)", (long)evil.refs);
        }

        /* (b) SwapChain::GetBuffer D3D11 SEH unwind back-buffer ref leak -> ResizeBuffers */
        void *sc2 = NULL;
        hr = pComp(fac, &mdev, &sd, NULL, &sc2);
        CHECK(hr == S_OK && sc2 != NULL, "H17B-7b CreateSwapChainForComposition hr=0x%08lx", (unsigned long)hr);
        if (sc2) {
            typedef HRESULT (WINAPI *pfn_GetBuf)(void *, UINT, const GUID *, void **);
            typedef HRESULT (WINAPI *pfn_Resize)(void *, UINT, UINT, UINT, UINT, UINT);
            pfn_GetBuf pGetBuf = (pfn_GetBuf)VT(sc2)[9];
            pfn_Resize pResize = (pfn_Resize)VT(sc2)[13];

            /* First grab back buffer pointer cleanly, release it, then arm QI SEH exception */
            MockTex *back = NULL;
            CHECK(pGetBuf(sc2, 0, &IID_IUnknown, (void **)&back) == S_OK && back != NULL, "H17B-7b initial GetBuffer");
            if (back) {
                mt_rl(back);
                LONG refs_before = back->refs;
                back->qi_raise = 1;
                void *tmp = NULL;
                int unwound = 0;
                InterlockedExchange(&g_veh_armed, 1);
                if (setjmp(g_veh_jb) == 0) {
                    pGetBuf(sc2, 0, &IID_IUnknown, &tmp);
                    InterlockedExchange(&g_veh_armed, 0);
                } else {
                    unwound = 1;
                }
                CHECK(unwound == 1 && g_veh_code == 0xE0001701u, "H17B-7b GetBuffer SEH unwound=%d code=0x%08lx", unwound, (unsigned long)g_veh_code);
                CHECK(back->refs == refs_before, "H17B-7b GetBuffer leaked back ref: before=%ld after=%ld", (long)refs_before, (long)back->refs);
                hr = pResize(sc2, 2, 64, 64, 87, 0);
                CHECK(hr == S_OK, "H17B-7b ResizeBuffers after GetBuffer SEH unwind hr=0x%08lx (want S_OK)", (unsigned long)hr);
            }
            ((ULONG (WINAPI *)(void *))VT(sc2)[2])(sc2);
        }
        ((ULONG (WINAPI *)(void *))VT(fac)[2])(fac);
    }

    /* (c) Surface::Resize & Surface::Scroll SelfPin UAF + core_surface & BeginDraw post-AppCall *out */
    void *ddev2 = NULL;
    CHECK(pDComp2(&mdev, &kIID_IDCompDesktop, &ddev2) == S_OK && ddev2 != NULL, "H17B-7c DCompositionCreateDevice2");
    if (ddev2) {
        typedef HRESULT (WINAPI *pfn_CreateSurf)(void *, UINT, UINT, UINT, UINT, void **);
        typedef HRESULT (WINAPI *pfn_CreateVSurf)(void *, UINT, UINT, UINT, UINT, void **);
        pfn_CreateSurf  pCreateSurf  = (pfn_CreateSurf)VT(ddev2)[8];
        pfn_CreateVSurf pCreateVSurf = (pfn_CreateVSurf)VT(ddev2)[9];

        /* (c1) Surface::Resize SelfPin */
        void *vs1 = NULL;
        CHECK(pCreateVSurf(ddev2, 32, 32, 87, 1, &vs1) == S_OK && vs1 != NULL, "H17B-7c1 CreateVirtualSurface");
        if (vs1) {
            mdev.on_ctex_release = vs1;
            mdev.on_ctex_rel_ret = -1;
            typedef HRESULT (WINAPI *pfn_SurfResize)(void *, UINT, UINT);
            HRESULT hr = ((pfn_SurfResize)VT(vs1)[8])(vs1, 64, 64);
            CHECK(hr == S_OK, "H17B-7c1 Surface::Resize hr=0x%08lx", (unsigned long)hr);
            CHECK(mdev.on_ctex_rel_ret >= 1, "H17B-7c1 Surface::Resize missing SelfPin (Release returned %ld, want >= 1)", (long)mdev.on_ctex_rel_ret);
        }

        /* (c2) Surface::Scroll SelfPin */
        void *vs2 = NULL;
        CHECK(pCreateVSurf(ddev2, 32, 32, 87, 1, &vs2) == S_OK && vs2 != NULL, "H17B-7c2 CreateVirtualSurface");
        if (vs2) {
            mdev.on_ctex_release = vs2;
            mdev.on_ctex_rel_ret = -1;
            typedef HRESULT (WINAPI *pfn_SurfScroll)(void *, const RECT *, const RECT *, int, int);
            HRESULT hr = ((pfn_SurfScroll)VT(vs2)[7])(vs2, NULL, NULL, 4, 4);
            CHECK(hr == S_OK, "H17B-7c2 Surface::Scroll hr=0x%08lx", (unsigned long)hr);
            CHECK(mdev.on_ctex_rel_ret >= 1, "H17B-7c2 Surface::Scroll missing SelfPin (Release returned %ld, want >= 1)", (long)mdev.on_ctex_rel_ret);
        }

        /* (c3) core_surface post-AppCall PAGE_NOACCESS *out */
        void *out_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_pg != NULL, "H17B-7c3 VirtualAlloc");
        if (out_pg) {
            LONG dev_refs_before = mdev.refs;
            mdev.on_ctex_protect_page = out_pg;
            HRESULT hr = pCreateSurf(ddev2, 32, 32, 87, 1, (void **)out_pg);
            CHECK(hr == E_INVALIDARG, "H17B-7c3 core_surface post-AppCall NOACCESS *out hr=0x%08lx want E_INVALIDARG", (unsigned long)hr);
            CHECK(mdev.refs == dev_refs_before, "H17B-7c3 core_surface leaked dev ref: before=%ld after=%ld", (long)dev_refs_before, (long)mdev.refs);
            VirtualFree(out_pg, 0, MEM_RELEASE);
        }

        /* (c4) Surface::BeginDraw SEH unwind + post-AppCall PAGE_NOACCESS *out */
        void *surf = NULL;
        CHECK(pCreateSurf(ddev2, 32, 32, 87, 1, &surf) == S_OK && surf != NULL, "H17B-7c4 CreateSurface");
        if (surf && mdev.last_tex) {
            typedef HRESULT (WINAPI *pfn_BeginDraw)(void *, const RECT *, const GUID *, void **, POINT *);
            typedef HRESULT (WINAPI *pfn_EndDraw)(void *);
            pfn_BeginDraw pBegin = (pfn_BeginDraw)VT(surf)[3];
            pfn_EndDraw   pEnd   = (pfn_EndDraw)VT(surf)[4];
            MockTex *tex = mdev.last_tex;
            LONG tex_refs_before = tex->refs;

            /* SEH unwind out of BeginDraw texture QI */
            tex->qi_raise = 1;
            void *res = NULL;
            POINT ofs = { 0, 0 };
            int unwound = 0;
            InterlockedExchange(&g_veh_armed, 1);
            if (setjmp(g_veh_jb) == 0) {
                pBegin(surf, NULL, &IID_IUnknown, &res, &ofs);
                InterlockedExchange(&g_veh_armed, 0);
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1 && g_veh_code == 0xE0001701u, "H17B-7c4 BeginDraw SEH unwound=%d", unwound);
            CHECK(tex->refs == tex_refs_before, "H17B-7c4 BeginDraw leaked tex ref: before=%ld after=%ld", (long)tex_refs_before, (long)tex->refs);

            /* Post-AppCall PAGE_NOACCESS *out in BeginDraw */
            void *bd_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (bd_pg) {
                tex->qi_protect_page = bd_pg;
                HRESULT hr = pBegin(surf, NULL, &IID_IUnknown, (void **)bd_pg, &ofs);
                CHECK(hr == E_INVALIDARG, "H17B-7c4 BeginDraw post-AppCall NOACCESS *out hr=0x%08lx", (unsigned long)hr);
                CHECK(tex->refs == tex_refs_before, "H17B-7c4 BeginDraw poke fail leaked tex ref: %ld vs %ld", (long)tex->refs, (long)tex_refs_before);
                VirtualFree(bd_pg, 0, MEM_RELEASE);
            }

            /* Surface must NOT be stuck in drawing state! */
            res = NULL;
            CHECK(pBegin(surf, NULL, &IID_IUnknown, &res, &ofs) == S_OK && res != NULL, "H17B-7c4 BeginDraw works after unwind/fault");
            if (res) mt_rl(res);
            CHECK(pEnd(surf) == S_OK, "H17B-7c4 EndDraw");
            ((ULONG (WINAPI *)(void *))VT(surf)[2])(surf);
        }

        ((ULONG (WINAPI *)(void *))VT(ddev2)[2])(ddev2);
    }
    if (ddev1) ((ULONG (WINAPI *)(void *))VT(ddev1)[2])(ddev1);
    CHECK(mdev.refs == 1 && mctx.refs == 1, "H17B-7 final mock refs dev=%ld ctx=%ld", (long)mdev.refs, (long)mctx.refs);
}

int main(void)
{
    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noacc && g_ro, "VirtualAlloc sentinel pages");
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    test_h17d1_hid_wire_len();
    test_h17d6_dinput_probes();
    test_h17b4_sendinput_snapshot();
    test_h17b7_and_b3_dcomp();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_noacc) VirtualFree(g_noacc, 0, MEM_RELEASE);
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H17_HIDDC_1440 OK\n");
        return 0;
    }
    printf("TEST_H17_HIDDC_1440 FAILED (%d)\n", g_fail);
    return 1;
}
