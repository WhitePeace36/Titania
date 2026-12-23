/*
 * sweep269_oracle.c - suite "q1440com6": questions of tests of COM, WinRT and media whose expectations no recording proves.
 *   discon   (333) proxies after CoDisconnectObject; the apartment of the object pumps
 *   streams  (334) RandomAccessStreamReference.CreateFromStream with a bad stream
 *   dxgibuf  (336) MFCreateDXGISurfaceBuffer for formats that are no video formats
 *   segment  (339) DirectMusicSegment as IPersistStream with a bad stream
 *   wsheap   (340) WsResetHeap and the actual size
 *   overlay  (CONST-68) IOverlay::Advise twice, nothing before it
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <initguid.h>
#include <objbase.h>
#include <d3d11.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "uuid.lib")

static char o_[4000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
#define VT(o, i, t) ((t)(*(void ***)(o))[i])
typedef HRESULT(WINAPI *m0_t)(void *); typedef HRESULT(WINAPI *m1_t)(void *, void *);
/* a call inside a row: its result or the exception */
#define ASK(n, expr) do { g_ret = 0; CALL((DWORD)(expr)); if (g_exc) SAY(" %s=EXC:%08lX", n, (unsigned long)g_exc); else SAY(" %s=%08lX", n, (unsigned long)g_ret); g_exc = 0; } while (0)

/* ==== discon (333) ==== */
static volatile LONG d_refs, d_calls; static DWORD d_tid; static HANDLE d_ready, d_done; static IStream *d_s1, *d_s2; static HRESULT d_hr, d_m;
static HRESULT WINAPI f_qi(IClassFactory *f, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = f; InterlockedIncrement(&d_refs); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI f_add(IClassFactory *f) { (void)f; return (ULONG)InterlockedIncrement(&d_refs); }
static ULONG WINAPI f_rel(IClassFactory *f) { (void)f; return (ULONG)InterlockedDecrement(&d_refs); }
static HRESULT WINAPI f_new(IClassFactory *f, IUnknown *u, REFIID r, void **o) { (void)f; (void)u; (void)r; InterlockedIncrement(&d_calls); *o = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI f_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; InterlockedIncrement(&d_calls); return S_OK; }
static IClassFactoryVtbl f_vt = { f_qi, f_add, f_rel, f_new, f_lock }; static IClassFactory f_o = { &f_vt };
static DWORD WINAPI d_host(void *mta)
{
    MSG m; HRESULT h = CoInitializeEx(NULL, mta ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); (void)h; d_tid = GetCurrentThreadId(); PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    d_m = CoMarshalInterface(d_s1, &IID_IClassFactory, (IUnknown *)&f_o, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL); SetEvent(d_ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) { if (m.message == WM_APP) { d_hr = CoDisconnectObject((IUnknown *)&f_o, 0); SetEvent(d_done); } else DispatchMessageW(&m); }
    CoUninitialize(); return 0;
}
static DWORD WINAPI d_other(void *p) { (void)p; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); d_hr = CoDisconnectObject((IUnknown *)&f_o, 0); SetEvent(d_done); CoUninitialize(); return 0; }
static void d_rewind(IStream *s) { LARGE_INTEGER z; z.QuadPart = 0; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); }
static void grp_discon(int arg)
{
    static const char *const who[] = { "nobody_disconnects", "the_objects_apartment_disconnects", "the_client_disconnects", "a_third_apartment_disconnects" }, *const what[] = { "second_stream_is_unmarshalled_afterwards", "calls_through_the_first_proxy", "IUnknown_proxy_is_asked_for_IClassFactory", "IClassFactory_was_asked_before", "the_proxy_is_marshalled_again_afterwards" };
    int c, w, k, hm; (void)arg;
    for (hm = 0; hm < 2; hm++) for (c = 0; c < 2; c++) for (w = 0; w < 4; w++) for (k = 0; k < 5; k++) {
        IClassFactory *p = NULL, *p2 = NULL; IUnknown *u = NULL; void *v = (void *)1; HANDLE t; HRESULT h;
        if (hm && (c || w > 2)) continue;
        if (!CASE("object_in_%s.client_in_%s.%s.%s", hm ? "MTA" : "STA", c ? "MTA" : "STA", who[w], what[k])) continue;
        o_[0] = 0; d_refs = 0; d_calls = 0; d_hr = 0; d_ready = CreateEventW(NULL, FALSE, FALSE, NULL); d_done = CreateEventW(NULL, FALSE, FALSE, NULL); h = CoInitializeEx(NULL, c ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); (void)h;
        CreateStreamOnHGlobal(NULL, TRUE, &d_s1); CreateStreamOnHGlobal(NULL, TRUE, &d_s2); t = CreateThread(NULL, 0, d_host, hm ? (void *)1 : NULL, 0, NULL); WaitForSingleObject(d_ready, 5000); d_rewind(d_s1);
        if (d_m) { SAY("marshal=%08lX", (unsigned long)d_m); ROWST("%s", o_); NEXT_PROCESS(); }
        if (k == 2 || k == 3) { h = CoUnmarshalInterface(d_s1, &IID_IUnknown, (void **)&u); SAY("unmarshal(IUnknown)=%08lX", (unsigned long)h); if (k == 3 && u) ASK("QueryInterface_before", IUnknown_QueryInterface(u, &IID_IClassFactory, (void **)&p)); }
        else { h = CoUnmarshalInterface(d_s1, &IID_IClassFactory, (void **)&p); SAY("unmarshal=%08lX", (unsigned long)h); if (k == 0 && p) ASK("marshal_the_proxy", CoMarshalInterface(d_s2, &IID_IClassFactory, (IUnknown *)p, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL)); }
        if (w == 1) { PostThreadMessageW(d_tid, WM_APP, 0, 0); WaitForSingleObject(d_done, 3000); SAY(" disconnect=%08lX", (unsigned long)d_hr); } else if (w == 2) ASK("disconnect", CoDisconnectObject((IUnknown *)&f_o, 0)); else if (w == 3) { HANDLE x = CreateThread(NULL, 0, d_other, NULL, 0, NULL); WaitForSingleObject(d_done, 3000); SAY(" disconnect=%08lX", (unsigned long)d_hr); WaitForSingleObject(x, 2000); }
        SAY(" refs=%ld |", d_refs);
        if (k == 0) { d_rewind(d_s2); ASK("unmarshal_the_second", CoUnmarshalInterface(d_s2, &IID_IClassFactory, (void **)&p2)); SAY("/%s", p2 ? "proxy" : "none"); if (p2) { ASK("LockServer_through_it", IClassFactory_LockServer(p2, FALSE)); IClassFactory_Release(p2); } }
        if (k == 1 && p) { ASK("CreateInstance", IClassFactory_CreateInstance(p, NULL, &IID_IUnknown, &v)); SAY("/%s", !v ? "NULL" : v == (void *)1 ? "kept" : "?"); ASK("LockServer(TRUE)", IClassFactory_LockServer(p, TRUE)); ASK("LockServer(FALSE)", IClassFactory_LockServer(p, FALSE)); }
        if (k == 2 && u) { ASK("QueryInterface", IUnknown_QueryInterface(u, &IID_IClassFactory, (void **)&p)); SAY("/%s", p ? "proxy" : "none"); if (p) ASK("LockServer(FALSE)", IClassFactory_LockServer(p, FALSE)); }
        if (k == 3 && p) { IClassFactory *q = NULL; ASK("LockServer(FALSE)", IClassFactory_LockServer(p, FALSE)); ASK("QueryInterface_again", IUnknown_QueryInterface(u, &IID_IClassFactory, (void **)&q)); if (q) IClassFactory_Release(q); q = NULL; ASK("QueryInterface(IStream)", IUnknown_QueryInterface(u, &IID_IStream, (void **)&q)); }
        if (k == 4 && p) { ASK("marshal_the_proxy", CoMarshalInterface(d_s2, &IID_IClassFactory, (IUnknown *)p, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL)); d_rewind(d_s2); ASK("unmarshal_it", CoUnmarshalInterface(d_s2, &IID_IClassFactory, (void **)&p2)); if (p2) IClassFactory_Release(p2); }
        SAY(" calls_that_came=%ld", d_calls); if (p) IClassFactory_Release(p); if (u) IUnknown_Release(u); PostThreadMessageW(d_tid, WM_QUIT, 0, 0); SAY(" thread_ended=%d refs_at_the_end=%ld", WaitForSingleObject(t, 3000) == 0, d_refs);
        g_ret = 0; g_exc = 0; ROWST("%s", o_); NEXT_PROCESS();
    }
}

/* ==== streams (334) ==== */
static HRESULT WINAPI ts_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ts_two(void *s) { (void)s; return 2; }
static void *const ts_vt[4] = { (void *)ts_qi, (void *)ts_two, (void *)ts_two, NULL };
typedef struct { void *const *vt; } Short;
static void grp_streams(int arg)
{
    static const GUID ist = { 0x857309DC, 0x3FBF, 0x4E7D, { 0x98, 0x6F, 0xEF, 0x3B, 0x1A, 0x07, 0xA9, 0x64 } }; static const char *const n[] = { "NULL", "0x10", "PAGE_NOACCESS", "object_with_three_methods", "a_stream", "a_stream_and_NULL_for_the_result" };
    static const WCHAR c1[] = L"Windows.Storage.Streams.RandomAccessStreamReference", c2[] = L"Windows.Storage.Streams.InMemoryRandomAccessStream"; HMODULE cb = LoadLibraryW(L"combase.dll"); int i; (void)arg;
    PF(HRESULT, (WINAPI *mk))(const WCHAR *, UINT32, void **) = GET(cb, "WindowsCreateString"); PF(HRESULT, (WINAPI *gf))(void *, const GUID *, void **) = GET(cb, "RoGetActivationFactory"); PF(HRESULT, (WINAPI *ai))(void *, void **) = GET(cb, "RoActivateInstance"); PF(HRESULT, (WINAPI *ri))(int) = GET(cb, "RoInitialize");
    if (!mk || !gf || !ai || !ri) { INFO("setup", "no WinRT"); return; } ri(1);
    for (i = 0; i < 6; i++) {
        void *h1 = NULL, *h2 = NULL, *st = NULL, *ras = NULL, *out = (void *)1; Short sh = { ts_vt }; HRESULT a, b; DWORD old; void *na = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), *in;
        if (!CASE("RandomAccessStreamReference.CreateFromStream.%s", n[i])) continue;
        VirtualProtect(na, 0x1000, PAGE_NOACCESS, &old); mk(c1, sizeof c1 / 2 - 1, &h1); mk(c2, sizeof c2 / 2 - 1, &h2); a = gf(h1, &ist, &st); b = ai(h2, &ras); if (!st) { SKIPROW("no_statics"); continue; }
        in = i == 0 ? NULL : i == 1 ? (void *)0x10 : i == 2 ? na : i == 3 ? (void *)&sh : ras;
        CALL((DWORD)VT(st, 8, HRESULT(WINAPI *)(void *, void *, void **))(st, in, i == 5 ? NULL : &out)); ROWST("statics=%08lX stream=%08lX out=%s", (unsigned long)a, (unsigned long)b, !out ? "NULL" : out == (void *)1 ? "kept" : "object"); NEXT_PROCESS();
    }
}

/* ==== dxgibuf (336) ==== */
static const GUID mfbuf = { 0x045FA593, 0x8799, 0x42b8, { 0xBC, 0x8D, 0x89, 0x68, 0xC6, 0x45, 0x35, 0x07 } }, mf2d = { 0x7DC9D5F9, 0x9ED9, 0x44ec, { 0x9B, 0xBF, 0x06, 0x00, 0xBB, 0x58, 0x9F, 0xBB } };
static void grp_dxgibuf(int arg)
{
    static const struct { const char *n; DXGI_FORMAT f; UINT bind; } fm[] = { { "R32_FLOAT", DXGI_FORMAT_R32_FLOAT, 8 }, { "R8_UNORM", DXGI_FORMAT_R8_UNORM, 8 }, { "R16_FLOAT", DXGI_FORMAT_R16_FLOAT, 8 }, { "BC1_UNORM", DXGI_FORMAT_BC1_UNORM, 8 }, { "D24_UNORM_S8_UINT", DXGI_FORMAT_D24_UNORM_S8_UINT, D3D11_BIND_DEPTH_STENCIL }, { "B8G8R8A8_UNORM", DXGI_FORMAT_B8G8R8A8_UNORM, 8 }, { "R8G8B8A8_UNORM", DXGI_FORMAT_R8G8B8A8_UNORM, 8 }, { "NV12", DXGI_FORMAT_NV12, 0 }, { "R16G16B16A16_FLOAT", DXGI_FORMAT_R16G16B16A16_FLOAT, 8 }, { "R10G10B10A2_UNORM", DXGI_FORMAT_R10G10B10A2_UNORM, 8 }, { "R8G8_UNORM", DXGI_FORMAT_R8G8_UNORM, 8 }, { "R16_UNORM", DXGI_FORMAT_R16_UNORM, 8 }, { "R32G32B32A32_FLOAT", DXGI_FORMAT_R32G32B32A32_FLOAT, 8 }, { "B8G8R8X8_UNORM", DXGI_FORMAT_B8G8R8X8_UNORM, 8 }, { "A8_UNORM", DXGI_FORMAT_A8_UNORM, 8 }, { "B5G6R5_UNORM", DXGI_FORMAT_B5G6R5_UNORM, 8 }, { "R8G8B8A8_UNORM_SRGB", DXGI_FORMAT_R8G8B8A8_UNORM_SRGB, 8 } };
    static const UINT sz[] = { 16, 6 }; HMODULE mf = LoadLibraryW(L"mfplat.dll"); int i, s; ID3D11Device *d = NULL; HRESULT h;
    PF(HRESULT, (WINAPI *mk))(const GUID *, IUnknown *, UINT, BOOL, void **) = mf ? GET(mf, "MFCreateDXGISurfaceBuffer") : NULL; PF(HRESULT, (WINAPI *up))(ULONG, DWORD) = mf ? GET(mf, "MFStartup") : NULL; (void)arg;
    if (!mk || !up) { INFO("setup", "no MFCreateDXGISurfaceBuffer"); return; } up(0x20070, 0);
    h = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d, NULL, NULL); if (!d) { INFO("setup", "no Direct3D device %08lX", (unsigned long)h); return; }
    for (s = 0; s < 2; s++) for (i = 0; i < (int)(sizeof fm / sizeof *fm); i++) {
        D3D11_TEXTURE2D_DESC td; ID3D11Texture2D *t = NULL; void *b = NULL, *b2 = NULL; DWORD n = 77, m = 77; BYTE *p = NULL; LONG pitch = 0; HRESULT r, r2;
        if (!CASE("MFCreateDXGISurfaceBuffer.%s.%ux%u", fm[i].n, sz[s], sz[s])) continue;
        memset(&td, 0, sizeof td); td.Width = td.Height = sz[s]; td.MipLevels = td.ArraySize = 1; td.Format = fm[i].f; td.SampleDesc.Count = 1; td.BindFlags = fm[i].bind; h = ID3D11Device_CreateTexture2D(d, &td, NULL, &t); o_[0] = 0; if (!t) { ROWST("texture=%08lX", (unsigned long)h); continue; }
        CALL((DWORD)mk(&IID_ID3D11Texture2D, (IUnknown *)t, 0, FALSE, &b)); r = (HRESULT)g_ret; r2 = (HRESULT)g_exc; if (r2) { ROWST("-"); continue; }
        if (!r && b) {
            ASK("GetMaxLength", VT(b, 7, m1_t)(b, &n)); SAY("/%lu", n); ASK("GetCurrentLength", VT(b, 5, m1_t)(b, &m)); SAY("/%lu", m); n = m = 77; ASK("Lock", VT(b, 3, HRESULT(WINAPI *)(void *, BYTE **, DWORD *, DWORD *))(b, &p, &n, &m)); SAY("/max=%lu,current=%lu,%s", n, m, p ? "memory" : "NULL"); if (p) ASK("Unlock", VT(b, 4, m0_t)(b));
            ASK("IMF2DBuffer", VT(b, 0, HRESULT(WINAPI *)(void *, const GUID *, void **))(b, &mf2d, &b2)); if (b2) { p = NULL; ASK("GetContiguousLength", VT(b2, 7, m1_t)(b2, &n)); SAY("/%lu", n); ASK("Lock2D", VT(b2, 3, HRESULT(WINAPI *)(void *, BYTE **, LONG *))(b2, &p, &pitch)); SAY("/pitch=%ld", pitch); if (p) ASK("Unlock2D", VT(b2, 4, m0_t)(b2)); }
        }
        g_ret = r; g_exc = 0; ROWST("texture=%08lX%s", (unsigned long)h, o_); ID3D11Texture2D_Release(t);
    }
    (void)mfbuf;
}

/* ==== segment (339) ==== */
static void grp_segment(int arg)
{
    static const CLSID seg = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } }; static const char *const st[] = { "NULL", "0x1000", "object_with_three_methods", "a_stream" }; int i, k; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (k = 0; k < 3; k++) for (i = 0; i < 4; i++) if (CASE("DirectMusicSegment.IPersistStream.%s.%s", k == 0 ? "Save_TRUE" : k == 1 ? "Save_FALSE" : "Load", st[i])) {
        IPersistStream *p = NULL; IStream *s = NULL; Short sh = { ts_vt }; ULARGE_INTEGER z; HRESULT h = CoCreateInstance(&seg, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&p); STATSTG g; if (!p) { ROWST("CoCreateInstance=%08lX", (unsigned long)h); continue; }
        CreateStreamOnHGlobal(NULL, TRUE, &s); { IStream *in = i == 0 ? NULL : i == 1 ? (IStream *)0x1000 : i == 2 ? (IStream *)&sh : s; CALL((DWORD)(k == 2 ? IPersistStream_Load(p, in) : IPersistStream_Save(p, in, k == 0))); } memset(&g, 0, sizeof g); IStream_Stat(s, &g, STATFLAG_NONAME); z = g.cbSize; ROWST("bytes_in_the_good_stream=%lu", z.LowPart); NEXT_PROCESS();
    }
}

/* ==== wsheap (340) ==== */
static void grp_wsheap(int arg)
{
    static const SIZE_T tr[] = { 0, 1, 64, 4096, 65536 }, al[] = { 0, 64, 4096, 40000 }; HMODULE w = LoadLibraryW(L"webservices.dll"); int i, k, r; (void)arg;
    PF(HRESULT, (WINAPI *mk))(SIZE_T, SIZE_T, const void *, ULONG, void **, void *) = w ? GET(w, "WsCreateHeap") : NULL; PF(HRESULT, (WINAPI *get))(void *, int, void *, ULONG, void *) = w ? GET(w, "WsGetHeapProperty") : NULL; PF(HRESULT, (WINAPI *all))(void *, SIZE_T, void **, void *) = w ? GET(w, "WsAlloc") : NULL; PF(HRESULT, (WINAPI *rs))(void *, void *) = w ? GET(w, "WsResetHeap") : NULL; PF(void, (WINAPI *fr))(void *) = w ? GET(w, "WsFreeHeap") : NULL;
    if (!mk || !get || !all || !rs || !fr) { INFO("setup", "no webservices.dll"); return; }
    for (i = 0; i < 5; i++) for (k = 0; k < 4; k++) if (CASE("trim_%lu.WsAlloc_%lu", (unsigned long)tr[i], (unsigned long)al[k])) {
        o_[0] = 0; for (r = 0; r < 5; r++) { void *h = NULL, *m; SIZE_T a = 77, q = 77; int s; HRESULT e = mk(65536, tr[i], NULL, 0, &h, NULL); if (e) { SAY(" create=%08lX", (unsigned long)e); break; }
            SAY(" [requested/actual"); for (s = 0; s < 5; s++) { if (s == 1 || s == 3) { e = all(h, al[k], &m, NULL); if (e) SAY(" (%08lX)", (unsigned long)e); } else if (s) { e = rs(h, NULL); if (e) SAY(" (%08lX)", (unsigned long)e); } a = q = 77; get(h, 3, &a, sizeof a, NULL); get(h, 2, &q, sizeof q, NULL); SAY(" %lu/%lu", (unsigned long)q, (unsigned long)a); } SAY("]"); fr(h); }
        g_ret = 0; g_exc = 0; ROWST("new, alloc, reset, alloc, reset:%s", o_);
    }
}

/* ==== overlay (CONST-68) ==== */
static HRESULT WINAPI n_qi(void *o, const GUID *g, void **p) { (void)g; *p = o; return 0; }
static HRESULT WINAPI n_two(void *o, DWORD a, void *b) { (void)o; (void)a; (void)b; return 0; }
static HRESULT WINAPI n_clip(void *o, void *a, void *b, void *c) { (void)o; (void)a; (void)b; (void)c; return 0; }
static HRESULT WINAPI n_ptr(void *o, void *a) { (void)o; (void)a; return 0; }
static HRESULT WINAPI n_pos(void *o, void *a, void *b) { (void)o; (void)a; (void)b; return 0; }
static void *const n_vt[] = { (void *)n_qi, (void *)ts_two, (void *)ts_two, (void *)n_two, (void *)n_clip, (void *)n_ptr, (void *)n_pos }; static Short n_o = { n_vt };
static void grp_overlay(int arg)
{
    static const GUID cl = { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } }, flt = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } }, ovl = { 0x56a868a1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const DWORD v[] = { 8, 1, 2, 4, 0 }; int i; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 5; i++) if (CASE("CLSID_VideoRenderer.Advise_%lu_twice", v[i])) {
        void *f = NULL, *pin = NULL, *en = NULL, *ov = NULL; ULONG got = 0; HRESULT(WINAPI *adv)(void *, void *, DWORD); m0_t un; o_[0] = 0; CoCreateInstance(&cl, NULL, CLSCTX_INPROC_SERVER, &flt, &f); if (f) VT(f, 10, m1_t)(f, &en); if (en) VT(en, 3, HRESULT(WINAPI *)(void *, ULONG, void **, ULONG *))(en, 1, &pin, &got); if (pin) VT(pin, 0, HRESULT(WINAPI *)(void *, const GUID *, void **))(pin, &ovl, &ov); if (!ov) { SKIPROW("no_IOverlay"); continue; }
        adv = VT(ov, 11, HRESULT(WINAPI *)(void *, void *, DWORD)); un = VT(ov, 12, m0_t); ASK("Advise", adv(ov, &n_o, v[i])); ASK("Advise_again", adv(ov, &n_o, v[i])); ASK("Unadvise", un(ov)); ASK("Unadvise_again", un(ov)); ASK("Advise_after_it", adv(ov, &n_o, v[i])); ASK("Unadvise", un(ov)); g_ret = 0; ROWST("%s", o_); NEXT_PROCESS();
    }
}

static const Group groups[] = { { "discon", grp_discon, 0, 0, 40000 }, { "streams", grp_streams, 0, 0, 8000 }, { "dxgibuf", grp_dxgibuf, 0, 0, 15000 }, { "segment", grp_segment, 0, 0, 10000 }, { "wsheap", grp_wsheap, 0, 0, 8000 }, { "overlay", grp_overlay, 0, 0, 8000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440com6"); }
