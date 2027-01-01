/*
 * Bug Hunt 75 Domain-1 regression test:
 *   H75-DLK-01 + H75-WSI-P3-01: nested suspend promotion (susp_in 2->4) under contended
 *     registry write/read, GDI region/surface, heap, global atom, file byte-lock, and
 *     SO_LINGER socket close paths with concurrent SuspendThread/ResumeThread.
 *   H75-DLK-02 + H75-DLK-05: ServiceDomain (combase/comsvcs) retire-drain + !tt_thread_has_teb().
 *   H75-DLK-03 + H75-DLK-07: Host-only global retire hooks + local respawn/drain for
 *     ws2_32_dns (GetAddrInfoExW + Cancel), WinHTTP/http, COM class/ROT revoke, and
 *     user32 rawinput/msgq retirement.
 *   H75-DLK-06 + H75-PRF-06: Host-only dtors for WASAPI AudioClient, SAPI SpMMAudioOut,
 *     DWrite FontFallbackBuilder/CollPtr (guest IDWriteFontCollection::Release outside dtor),
 *     DWrite FaceTable::release, and gdeflate lock-free hw_threads + immortal DecompPool.
 *   H75-DLK-08 + H75-DLK-09 + H75-DLK-P3-1..4: mailslot retire drain, winmm MCI/MIDI
 *     unlocked thread spawn & handle-slot ABA close_if.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ==================================================================
 * 1. H75-DLK-01 + H75-WSI-P3-01: Nested suspend promotion under contention
 * ================================================================== */
static volatile LONG g_susp_stop = 0;
static volatile LONG g_susp_iters = 0;
static WCHAR g_lock_file_path[MAX_PATH];

static DWORD WINAPI suspend_worker_proc(void *arg)
{
    int id = (int)(INT_PTR)arg;
    HANDLE hf = INVALID_HANDLE_VALUE;
    if ((id & 3) == 3 && g_lock_file_path[0]) {
        hf = CreateFileW(g_lock_file_path, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        int kind = id & 3;
        if (kind == 0) {
            /* Registry wrlock/rdlock + late_readers + futex_wait_ns (registry.cpp) */
            HKEY hk = NULL;
            if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH75DlkTest", 0, NULL, 0,
                                KEY_READ | KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                DWORD v = (DWORD)InterlockedIncrement(&g_susp_iters);
                RegSetValueExA(hk, "Val", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
                DWORD sz = sizeof(v);
                RegQueryValueExA(hk, "Val", NULL, NULL, (BYTE *)&v, &sz);
                RegCloseKey(hk);
            }
        } else if (kind == 1) {
            /* GDI surface / region + Heap commit churn (gdi_region.cpp, kernel32_heap.cpp) */
            HDC dc = CreateCompatibleDC(NULL);
            if (dc) {
                HBITMAP bmp = CreateCompatibleBitmap(dc, 8, 8);
                if (bmp) {
                    HGDIOBJ old = SelectObject(dc, bmp);
                    HRGN r1 = CreateRectRgn(0, 0, 8, 8);
                    HRGN r2 = CreateRectRgn(2, 2, 6, 6);
                    if (r1 && r2) { CombineRgn(r1, r1, r2, RGN_DIFF); SelectClipRgn(dc, r1); }
                    if (r1) DeleteObject(r1);
                    if (r2) DeleteObject(r2);
                    SelectObject(dc, old);
                    DeleteObject(bmp);
                }
                DeleteDC(dc);
            }
            void *p = HeapAlloc(GetProcessHeap(), 0, 65536);
            if (p) HeapFree(GetProcessHeap(), 0, p);
            InterlockedIncrement(&g_susp_iters);
        } else if (kind == 2) {
            /* Global atom shared_lock + SO_LINGER close_sock_fd (atom.cpp, ws2_32_sock.cpp) */
            ATOM a = GlobalAddAtomA("TitaniaH75AtomTest");
            if (a) GlobalDeleteAtom(a);
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s != INVALID_SOCKET) {
                struct linger lg = { 1, 0 };
                setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
                closesocket(s);
            }
            InterlockedIncrement(&g_susp_iters);
        } else {
            /* File byte locks (file_lock.cpp / util/byte_lock.h) + user32 msgq */
            if (hf != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                if (LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov))
                    UnlockFileEx(hf, 0, 1, 0, &ov);
            }
            MSG msg;
            PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
            InterlockedIncrement(&g_susp_iters);
        }
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    return 0;
}

static void test_nested_suspend_promotion(void)
{
    WCHAR tmpdir[MAX_PATH];
    g_lock_file_path[0] = 0;
    if (GetTempPathW(MAX_PATH, tmpdir) && GetTempFileNameW(tmpdir, L"h75", 0, g_lock_file_path)) {
        HANDLE f = CreateFileW(g_lock_file_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, "01234567", 8, &w, NULL);
            CloseHandle(f);
        }
    }

    HANDLE th[4];
    g_susp_stop = 0;
    g_susp_iters = 0;
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, suspend_worker_proc, (void *)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d) failed", i);
    }
    Sleep(15);
    ULONGLONG t0 = GetTickCount64();
    int slow_suspends = 0;
    for (int round = 0; round < 36; round++) {
        HANDLE h = th[round & 3];
        if (!h) continue;
        ULONGLONG s0 = GetTickCount64();
        DWORD prev = SuspendThread(h);
        ULONGLONG dt = GetTickCount64() - s0;
        CHECK(prev != (DWORD)-1, "SuspendThread round %d failed (%lu)", round, GetLastError());
        if (dt >= 200) slow_suspends++;
        if (prev != (DWORD)-1) {
            DWORD r = ResumeThread(h);
            CHECK(r != (DWORD)-1, "ResumeThread round %d failed (%lu)", round, GetLastError());
        }
    }
    ULONGLONG total_ms = GetTickCount64() - t0;
    InterlockedExchange(&g_susp_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "worker %d exit timeout (%lu)", i, w);
            CloseHandle(th[i]);
        }
    }
    if (g_lock_file_path[0]) DeleteFileW(g_lock_file_path);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaH75DlkTest");
    CHECK(slow_suspends <= 2, "too many >=200ms SuspendThread stalls: %d (total=%llums)",
          slow_suspends, (unsigned long long)total_ms);
    CHECK(g_susp_iters > 0, "workers made no progress");
}

/* ==================================================================
 * 2. H75-DLK-02 + H75-DLK-05: ServiceDomain retire drain across threads
 * ================================================================== */
typedef HRESULT (WINAPI *pfn_CoEnterServiceDomain)(IUnknown *);
typedef void (WINAPI *pfn_CoLeaveServiceDomain)(IUnknown *);

static DWORD WINAPI sd_thread_proc(void *arg)
{
    (void)arg;
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    pfn_CoEnterServiceDomain enter_fn = ole ? (pfn_CoEnterServiceDomain)GetProcAddress(ole, "CoEnterServiceDomain") : NULL;
    pfn_CoLeaveServiceDomain leave_fn = ole ? (pfn_CoLeaveServiceDomain)GetProcAddress(ole, "CoLeaveServiceDomain") : NULL;
    if (enter_fn && leave_fn) {
        if (SUCCEEDED(enter_fn(NULL))) {
            leave_fn(NULL);
        }
    }
    return 0;
}

static void test_service_domain_retire(void)
{
    for (int i = 0; i < 6; i++) {
        HANDLE h = CreateThread(NULL, 0, sd_thread_proc, NULL, 0, NULL);
        CHECK(h != NULL, "sd CreateThread %d failed", i);
        if (h) {
            CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "sd thread %d hung", i);
            CloseHandle(h);
        }
    }
}

/* ==================================================================
 * 3. H75-DLK-03 + H75-DLK-07: DNS async, WinHTTP, COM class/ROT revoke, msgq
 * ================================================================== */
typedef int (WINAPI *pfn_GetAddrInfoExW)(
    PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **, void *, LPOVERLAPPED, void *, LPHANDLE);
typedef void (WINAPI *pfn_FreeAddrInfoExW)(void *);
typedef int (WINAPI *pfn_GetAddrInfoExCancel)(LPHANDLE);

static void test_dns_async_and_http(void)
{
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    if (!ws2) ws2 = LoadLibraryA("ws2_32.dll");
    pfn_GetAddrInfoExW gai_w = ws2 ? (pfn_GetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW") : NULL;
    pfn_FreeAddrInfoExW free_w = ws2 ? (pfn_FreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW") : NULL;
    pfn_GetAddrInfoExCancel cancel_w = ws2 ? (pfn_GetAddrInfoExCancel)GetProcAddress(ws2, "GetAddrInfoExCancel") : NULL;
    if (gai_w && free_w) {
        for (int i = 0; i < 4; i++) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            void *res = NULL;
            HANDLE ch = NULL;
            int r = gai_w(L"localhost", L"80", 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &ch);
            if (r == WSA_IO_PENDING) {
                if (i == 3 && cancel_w && ch) (void)cancel_w(&ch);
                DWORD w = WaitForSingleObject(ov.hEvent, 5000);
                CHECK(w == WAIT_OBJECT_0, "GetAddrInfoExW async %d timed out (%lu)", i, w);
            }
            if (res) free_w(res);
            if (ov.hEvent) CloseHandle(ov.hEvent);
        }
    }

    HMODULE wh = LoadLibraryA("winhttp.dll");
    if (wh) {
        typedef void *(WINAPI *pfn_Open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *pfn_Close)(void *);
        pfn_Open fn_open = (pfn_Open)GetProcAddress(wh, "WinHttpOpen");
        pfn_Close fn_close = (pfn_Close)GetProcAddress(wh, "WinHttpCloseHandle");
        if (fn_open && fn_close) {
            for (int i = 0; i < 4; i++) {
                void *s = fn_open(L"TitaniaH75/1.0", 0, NULL, NULL, 0);
                CHECK(s != NULL, "WinHttpOpen %d failed", i);
                if (s) CHECK(fn_close(s), "WinHttpCloseHandle %d failed", i);
            }
        }
        FreeLibrary(wh);
    }
}

typedef struct DummyComObj {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG *release_hits;
} DummyComObj;

static HRESULT WINAPI dummy_qi(IUnknown *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *iface)
{
    DummyComObj *o = (DummyComObj *)iface;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI dummy_release(IUnknown *iface)
{
    DummyComObj *o = (DummyComObj *)iface;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0 && o->release_hits) InterlockedIncrement(o->release_hits);
    return (ULONG)r;
}
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_com_class_and_rot_drain(void)
{
    static const GUID clsid_test = { 0x75d1c001, 0x1440, 0x4750, { 0x91, 0x01, 0x75, 0x75, 0x00, 0x01, 0x02, 0x03 } };
    LONG rel_hits = 0;
    DummyComObj obj = { &g_dummy_vtbl, 1, &rel_hits };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&clsid_test, (IUnknown *)&obj, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        hr = CoRevokeClassObject(cookie);
        CHECK(SUCCEEDED(hr), "CoRevokeClassObject failed: 0x%08lx", (unsigned long)hr);
    }
    CHECK(obj.refs == 1, "CoRegister/Revoke leaked ref (refs=%ld)", obj.refs);

    IRunningObjectTable *rot = NULL;
    hr = GetRunningObjectTable(0, &rot);
    if (SUCCEEDED(hr) && rot) {
        IMoniker *mk = NULL;
        if (SUCCEEDED(CreateItemMoniker(L"!", L"TitaniaH75RotTest", &mk)) && mk) {
            DWORD rcookie = 0;
            HRESULT hr2 = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, mk, &rcookie);
            CHECK(SUCCEEDED(hr2), "ROT Register failed: 0x%08lx", (unsigned long)hr2);
            if (SUCCEEDED(hr2)) {
                HRESULT hr3 = IRunningObjectTable_Revoke(rot, rcookie);
                CHECK(SUCCEEDED(hr3), "ROT Revoke failed: 0x%08lx", (unsigned long)hr3);
            }
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }
    CHECK(obj.refs == 1, "ROT Register/Revoke leaked ref (refs=%ld)", obj.refs);
}

/* ==================================================================
 * 4. H75-DLK-06: Host-only dtors (DWrite FontFallback CollPtr, SAPI, WASAPI)
 * ================================================================== */
typedef struct FakeFontCollVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    UINT32 (WINAPI *GetFontFamilyCount)(void *);
    HRESULT (WINAPI *GetFontFamily)(void *, UINT32, void **);
    HRESULT (WINAPI *FindFamilyName)(void *, const WCHAR *, UINT32 *, BOOL *);
    HRESULT (WINAPI *GetFontFromFontFace)(void *, void *, void **);
} FakeFontCollVtbl;

typedef struct FakeFontColl {
    const FakeFontCollVtbl *vt;
    LONG refs;
    LONG zero_hits;
} FakeFontColl;

static HRESULT WINAPI fc_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fc_ar(void *p) { return (ULONG)InterlockedIncrement(&((FakeFontColl *)p)->refs); }
static ULONG WINAPI fc_rel(void *p)
{
    FakeFontColl *f = (FakeFontColl *)p;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0) InterlockedIncrement(&f->zero_hits);
    return (ULONG)r;
}
static UINT32 WINAPI fc_cnt(void *p) { (void)p; return 0; }
static HRESULT WINAPI fc_fam(void *p, UINT32 i, void **o) { (void)p; (void)i; if (o) *o = NULL; return E_INVALIDARG; }
static HRESULT WINAPI fc_find(void *p, const WCHAR *n, UINT32 *idx, BOOL *ex) { (void)p; (void)n; if (idx) *idx = 0; if (ex) *ex = FALSE; return S_OK; }
static HRESULT WINAPI fc_from(void *p, void *ff, void **o) { (void)p; (void)ff; if (o) *o = NULL; return E_FAIL; }
static const FakeFontCollVtbl g_fc_vt = { fc_qi, fc_ar, fc_rel, fc_cnt, fc_fam, fc_find, fc_from };

typedef struct MiniVtbl { void *slots[32]; } MiniVtbl;
typedef struct MiniIface { const MiniVtbl *vt; } MiniIface;

static void test_dwrite_fallback_and_sapi_and_audio(void)
{
    /* DWrite FontFallbackBuilder + custom guest IDWriteFontCollection Release outside dtor */
    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWORD, REFIID, IUnknown **);
        pfn_DWriteCreateFactory create_fac = (pfn_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory");
        static const GUID iid_fac2 = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
        IUnknown *fac = NULL;
        if (create_fac && SUCCEEDED(create_fac(0 /* SHARED */, &iid_fac2, &fac)) && fac) {
            /* IDWriteFactory2::CreateFontFallbackBuilder is vtable slot 27 */
            MiniIface *mf = (MiniIface *)fac;
            typedef HRESULT (WINAPI *pfn_CreateFBB)(void *, void **);
            void *fbb = NULL;
            HRESULT hr = ((pfn_CreateFBB)mf->vt->slots[27])(fac, &fbb);
            CHECK(SUCCEEDED(hr) && fbb != NULL, "CreateFontFallbackBuilder failed: 0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fbb) {
                FakeFontColl fc = { &g_fc_vt, 1, 0 };
                struct { UINT32 first, last; } range = { 0x0041, 0x005A };
                const WCHAR *fams[1] = { L"Arial" };
                /* IDWriteFontFallbackBuilder: slot 3 AddMapping, slot 5 CreateFontFallback */
                MiniIface *mb = (MiniIface *)fbb;
                typedef HRESULT (WINAPI *pfn_AddMapping)(void *, const void *, UINT32, const WCHAR *const *, UINT32, void *, const WCHAR *, const WCHAR *, float);
                typedef HRESULT (WINAPI *pfn_CreateFF)(void *, void **);
                hr = ((pfn_AddMapping)mb->vt->slots[3])(fbb, &range, 1, fams, 1, &fc, L"en-US", NULL, 1.0f);
                CHECK(SUCCEEDED(hr), "AddMapping failed: 0x%08lx", (unsigned long)hr);
                CHECK(fc.refs == 2, "AddMapping should AddRef custom collection (refs=%ld)", fc.refs);
                void *ff = NULL;
                hr = ((pfn_CreateFF)mb->vt->slots[5])(fbb, &ff);
                CHECK(SUCCEEDED(hr) && ff != NULL, "CreateFontFallback failed: 0x%08lx", (unsigned long)hr);
                ((IUnknown *)fbb)->lpVtbl->Release((IUnknown *)fbb);
                if (ff) ((IUnknown *)ff)->lpVtbl->Release((IUnknown *)ff);
                CHECK(fc.refs == 1, "FontFallback/Builder Release leaked custom collection ref (refs=%ld)", fc.refs);
                fc_rel(&fc);
                CHECK(fc.zero_hits == 1, "custom collection final release mismatch");
            }
            fac->lpVtbl->Release(fac);
        }
        FreeLibrary(dw);
    }

    /* SAPI SpMMAudioOut create + release (p4_com_classes.cpp SpMMAudioObj::destroy) */
    static const GUID clsid_spmm_out = { 0xa8c680eb, 0x3d32, 0x11d2, { 0x9e, 0xe7, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96 } };
    IUnknown *sp = NULL;
    HRESULT hr = CoCreateInstance(&clsid_spmm_out, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sp);
    if (SUCCEEDED(hr) && sp) {
        ULONG r = sp->lpVtbl->Release(sp);
        CHECK(r == 0, "SpMMAudioOut Release returned %lu", (unsigned long)r);
    }

    /* WASAPI MMDeviceEnumerator -> DefaultAudioEndpoint -> IAudioClient Release (audio.cpp) */
    static const GUID clsid_mmde = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
    static const GUID iid_mmde = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
    static const GUID iid_ac = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
    IUnknown *en = NULL;
    if (SUCCEEDED(CoCreateInstance(&clsid_mmde, NULL, CLSCTX_INPROC_SERVER, &iid_mmde, (void **)&en)) && en) {
        MiniIface *me = (MiniIface *)en;
        typedef HRESULT (WINAPI *pfn_GetDef)(void *, int, int, void **);
        void *dev = NULL;
        if (SUCCEEDED(((pfn_GetDef)me->vt->slots[4])(en, 0, 0, &dev)) && dev) {
            MiniIface *md = (MiniIface *)dev;
            typedef HRESULT (WINAPI *pfn_Act)(void *, REFIID, DWORD, void *, void **);
            IUnknown *ac = NULL;
            if (SUCCEEDED(((pfn_Act)md->vt->slots[3])(dev, &iid_ac, CLSCTX_ALL, NULL, (void **)&ac)) && ac) {
                ULONG r = ac->lpVtbl->Release(ac);
                CHECK(r == 0, "AudioClient Release returned %lu", (unsigned long)r);
            }
            ((IUnknown *)dev)->lpVtbl->Release((IUnknown *)dev);
        }
        en->lpVtbl->Release(en);
    }
}

/* ==================================================================
 * 5. H75-DLK-08 + H75-DLK-09 + H75-DLK-P3: Mailslot + WinMM MIDI/MCI
 * ================================================================== */
static void test_mailslot_and_winmm(void)
{
    HANDLE ms = CreateMailslotA("\\\\.\\mailslot\\titania_h75_dlk_test", 0, 10, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotA failed (%lu)", GetLastError());
    if (ms != INVALID_HANDLE_VALUE) {
        BYTE buf[32];
        DWORD got = 0;
        BOOL ok = ReadFile(ms, buf, sizeof(buf), &got, NULL);
        CHECK(!ok && GetLastError() == ERROR_SEM_TIMEOUT, "mailslot timeout expected, got ok=%d err=%lu", (int)ok, GetLastError());
        CloseHandle(ms);
    }

    HMODULE wm = LoadLibraryA("winmm.dll");
    if (wm) {
        typedef UINT (WINAPI *pfn_midiOutOpen)(void **, UINT, DWORD_PTR, DWORD_PTR, DWORD);
        typedef UINT (WINAPI *pfn_midiOutClose)(void *);
        typedef DWORD (WINAPI *pfn_mciSendStringA)(LPCSTR, LPSTR, UINT, HWND);
        pfn_midiOutOpen mo_open = (pfn_midiOutOpen)GetProcAddress(wm, "midiOutOpen");
        pfn_midiOutClose mo_close = (pfn_midiOutClose)GetProcAddress(wm, "midiOutClose");
        if (mo_open && mo_close) {
            void *hmo = NULL;
            UINT mr = mo_open(&hmo, (UINT)-1 /* MIDI_MAPPER */, 0, 0, 0);
            if (mr == 0 && hmo) {
                CHECK(mo_close(hmo) == 0, "midiOutClose failed");
            }
        }
        pfn_mciSendStringA mci = (pfn_mciSendStringA)GetProcAddress(wm, "mciSendStringA");
        if (mci) {
            char ret[64] = { 0 };
            (void)mci("open new type waveaudio alias h75wav", ret, sizeof(ret), NULL);
            (void)mci("close h75wav", ret, sizeof(ret), NULL);
        }
        FreeLibrary(wm);
    }
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx failed: 0x%08lx", (unsigned long)co);

    test_nested_suspend_promotion();
    test_service_domain_retire();
    test_dns_async_and_http();
    test_com_class_and_rot_drain();
    test_dwrite_fallback_and_sapi_and_audio();
    test_mailslot_and_winmm();

    if (SUCCEEDED(co)) CoUninitialize();
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H75_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H75_P1_DLK_1440 OK\n");
    return 0;
}
