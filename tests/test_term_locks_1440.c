/* Wave 1440: a thread that ends inside a call of the runtime leaves no lock of the object behind.
 *
 * A thread uses an object; it is ended in the middle by TerminateThread, by ExitProcess or by ExitThread out of an
 * exception handler; then somebody else uses the object. No hang, the object answers. No code of the program runs on the
 * ended thread any more, and a cipher writes nothing into the program's buffer once TerminateThread has returned.
 *
 * Recorded on Windows 11 26100 (q1440.lockend, both arches): BCryptEncrypt and BCryptHashData: the next user works, in all
 * three cases. CryptHashData and CryptEncrypt: too, but CryptDestroyHash/Key then fail with ERROR_BUSY; Titania ends the
 * call first and they succeed (known difference, not checked). A CRT stream stays locked: its next user hangs, ExitProcess
 * ends the process at once in the use. Our own, stricter guarantee: dssenh called directly, GDI+, DirectWrite, storage and
 * MSXML; that nothing is written after TerminateThread has returned.
 *
 * Ours too: the many rounds (the object is whole for its next user, or a damaged ILockBytes document says STG_E_REVERTED),
 * that a thread which only waits for the object ends at once, the locks of 12 nested documents, the rounds with three more
 * threads at work ("busy": on the same object; "own layouts": on theirs, of the same font), the program's own font objects;
 * a layout that three threads use without a pause is had by a fourth in its turn ("turns").
 *
 * Threads ended in BitBlt and SetPixel next to a thread that paints ("gdi"): it paints on. (Bug: one ended in BitBlt gave the
 * reader's side of the GDI lock back twice, every later GDI call of the process waited for good.)
 *
 * The same twice given back use, elsewhere. "acm": a thread is ended in acmStreamSize or acmStreamConvert, then
 * acmStreamClose answers (it hung). "xaudio2": threads are ended in GetVolume, then an effect's SetParameters still runs
 * outside of the engine lock (another thread's GetVolume answers in it).
 *
 * And a handler that feeds the very MAC hash whose call faulted, then lets the call go on: no overrun of its block buffer.
 *
 * No argument: everything, in processes of its own, four at a time. "term|exit|exitthread|suspended|unmap|handler NAME", "user NAME"
 * (all of these but exit), "reenter", "waiter|rounds NAME", "deep", "inline", "region", "gdi", "acm", "xaudio2": one case. "bench": us
 * from ExitProcess to DLL_PROCESS_DETACH, and of TerminateThread. "x NAME": the child of "exit". */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <dwrite_2.h>
#include <msxml2.h>
#include <mmreg.h>
#include <msacm.h>
#include <xapo.h>
#include <xaudio2.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
static char g_why[200];   /* the first failure, for the last line: the host faults of a red run fill what the runner shows (PB-6) */
#define CHECK(c, ...) do { if (!(c)) { int e_ = (int)GetLastError(); if (!g_fail++) snprintf(g_why, sizeof g_why, __VA_ARGS__); printf("FAIL line %d: %s (err %#x): ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define N(a) ((int)(sizeof(a) / sizeof *(a)))
enum { BIG = 32 << 20 };
static BYTE *g_big;
static const BYTE g_key[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
static volatile LONG g_in, g_prog, g_block;   /* the thread is at work; calls of the program's code; it blocks in there */

/* ---- the objects: one long call, and a short one of another thread */
static BCRYPT_KEY_HANDLE g_ck; static BCRYPT_HASH_HANDLE g_ch;
static HCRYPTPROV g_prov, g_dp; static HCRYPTHASH g_h, g_dh; static HCRYPTKEY g_k, g_dk;
static void cng_open(void)
{
    BCRYPT_ALG_HANDLE a;
    CHECK(!BCryptOpenAlgorithmProvider(&a, L"AES", NULL, 0) && !BCryptGenerateSymmetricKey(a, &g_ck, NULL, 0, (BYTE *)g_key, 16, 0), "key");
    CHECK(!BCryptOpenAlgorithmProvider(&a, L"SHA256", NULL, 0) && !BCryptCreateHash(a, &g_ch, NULL, 0, NULL, 0, 0), "hash");
}
static BOOL cng_enc(BYTE *p, DWORD n) { ULONG r; BYTE iv[16] = { 0 }; return !BCryptEncrypt(g_ck, p, n, NULL, iv, 16, p, n, &r, 0); }
static BOOL cng_hash(BYTE *p, DWORD n) { return !BCryptHashData(g_ch, p, n, 0); }
static void capi_open(void)
{
    struct { BLOBHEADER h; DWORD n; BYTE k[16]; } b = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_AES_128 }, 16, { 1, 2, 3 } };
    CHECK(CryptAcquireContextW(&g_prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptCreateHash(g_prov, CALG_SHA1, 0, 0, &g_h) &&
          CryptImportKey(g_prov, (BYTE *)&b, sizeof b, 0, 0, &g_k), "CryptoAPI");
}
static BOOL capi_hash(BYTE *p, DWORD n) { return CryptHashData(g_h, p, n, 0); }
static BOOL capi_enc(BYTE *p, DWORD n) { return CryptEncrypt(g_k, 0, FALSE, 0, p, &n, n); }
static BOOL (WINAPI *p_dss_hash)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
static BOOL (WINAPI *p_dss_enc)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
static void dss_open(void)
{
    HMODULE m = LoadLibraryW(L"dssenh.dll");
    BOOL (WINAPI *open)(HCRYPTPROV *, const char *, DWORD, const void *) = (void *)GetProcAddress(m, "CPAcquireContext");
    BOOL (WINAPI *mk)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(m, "CPCreateHash");
    BOOL (WINAPI *gen)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(m, "CPGenKey");
    struct { DWORD v; void *a, *b; DWORD type; BYTE *c; DWORD n; const char *name; } vt = { 3, NULL, NULL, PROV_DSS_DH };
    p_dss_hash = (void *)GetProcAddress(m, "CPHashData"); p_dss_enc = (void *)GetProcAddress(m, "CPEncrypt");
    CHECK(open(&g_dp, NULL, CRYPT_VERIFYCONTEXT, &vt) && mk(g_dp, CALG_SHA1, 0, 0, &g_dh) && gen(g_dp, CALG_RC4, 0, &g_dk), "dssenh");
}
static BOOL dss_hash(BYTE *p, DWORD n) { return p_dss_hash(g_dp, g_dh, p, n, 0); }
static BOOL dss_enc(BYTE *p, DWORD n) { return p_dss_enc(g_dp, g_dk, g_dh, FALSE, 0, p, &n, n); }

static FILE *g_f;   /* a thread waits in fgetc for a pipe that stays empty */
static void file_open(void)
{
    static HANDLE wr; HANDLE rd;
    CHECK(CreatePipe(&rd, &wr, NULL, 0) && (g_f = _fdopen(_open_osfhandle((intptr_t)rd, _O_RDONLY), "rb")), "stream");
}
static BOOL file_use(BYTE *p, DWORD n) { (void)p; if (n == BIG) return fgetc(g_f) != EOF; clearerr(g_f); return !ferror(g_f); }

static void *g_img, *g_dst, *g_gfx;   /* GDI+: a slow stretch */
static int (WINAPI *p_draw)(void *, void *, INT, INT, INT, INT), (WINAPI *p_smooth)(void *, int);
static void gdip_open(void)
{
    HMODULE m = LoadLibraryW(L"gdiplus.dll"); ULONG_PTR tok;
    struct { UINT32 v; void *cb; BOOL a, b; } in = { 1, NULL, FALSE, FALSE };
    int (WINAPI *start)(ULONG_PTR *, void *, void *) = (void *)GetProcAddress(m, "GdiplusStartup");
    int (WINAPI *bmp)(INT, INT, INT, INT, BYTE *, void **) = (void *)GetProcAddress(m, "GdipCreateBitmapFromScan0");
    int (WINAPI *gfx)(void *, void **) = (void *)GetProcAddress(m, "GdipGetImageGraphicsContext");
    int (WINAPI *mode)(void *, int) = (void *)GetProcAddress(m, "GdipSetInterpolationMode");
    p_draw = (void *)GetProcAddress(m, "GdipDrawImageRectI"); p_smooth = (void *)GetProcAddress(m, "GdipSetSmoothingMode");
    CHECK(!start(&tok, &in, NULL) && !bmp(1000, 1000, 0, 0x26200A, NULL, &g_img) && !bmp(1500, 1500, 0, 0x26200A, NULL, &g_dst) && !gfx(g_dst, &g_gfx) && !mode(g_gfx, 7), "GDI+");
}
static BOOL gdip_use(BYTE *p, DWORD n) { (void)p; return n == BIG ? !p_draw(g_gfx, g_img, 0, 0, 1500, 1500) : !p_smooth(g_gfx, 4); }

/* DirectWrite: the layout asks the program's inline object for its size under the layout's lock */
static HRESULT STDMETHODCALLTYPE io_qi(IDWriteInlineObject *o, REFIID r, void **out) { (void)r; *out = o; return S_OK; }
static ULONG STDMETHODCALLTYPE io_ref(IDWriteInlineObject *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE io_draw(IDWriteInlineObject *o, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL s, BOOL t, IUnknown *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)t; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m)
{
    (void)o;
    InterlockedExchange(&g_in, 1);
    do { InterlockedIncrement(&g_prog); Sleep(1); } while (g_block);
    memset(m, 0, sizeof *m); m->width = m->height = 10;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE io_over(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m) { (void)o; memset(m, 0, sizeof *m); return S_OK; }
static HRESULT STDMETHODCALLTYPE io_brk(IDWriteInlineObject *o, DWRITE_BREAK_CONDITION *a, DWRITE_BREAK_CONDITION *b) { (void)o; *a = *b = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }
static IDWriteInlineObjectVtbl io_vtbl = { io_qi, io_ref, io_ref, io_draw, io_metrics, io_over, io_brk };
static IDWriteInlineObject g_io = { &io_vtbl };
static IDWriteTextLayout *g_lay;
static void dw_open(void)
{
    IDWriteFactory *f = NULL; IDWriteTextFormat *t = NULL; DWRITE_TEXT_RANGE r = { 1, 1 };
    CHECK(!DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&f) &&
          !IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12, L"", &t) &&
          !IDWriteFactory_CreateTextLayout(f, L"abc", 3, t, 100, 100, &g_lay) && !IDWriteTextLayout_SetInlineObject(g_lay, &g_io, r), "DirectWrite");
    g_block = 1;
}
static BOOL dw_use(BYTE *p, DWORD n) { DWRITE_TEXT_METRICS m; (void)p; return n == BIG ? !IDWriteTextLayout_GetMetrics(g_lay, &m) : !IDWriteTextLayout_SetTextAlignment(g_lay, DWRITE_TEXT_ALIGNMENT_CENTER); }

static IStream *g_stm;   /* a compound file's stream */
static void stg_open(void)
{
    IStorage *s = NULL;
    CHECK(!StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &s) &&
          !IStorage_CreateStream(s, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &g_stm), "storage");
}
static BOOL stg_use(BYTE *p, DWORD n)
{
    LARGE_INTEGER z = { 0 }; STATSTG st;
    return n == BIG ? !IStream_Write(g_stm, p, 4 << 20, NULL) && !IStream_Seek(g_stm, z, STREAM_SEEK_SET, NULL) : !IStream_Stat(g_stm, &st, STATFLAG_NONAME);
}

/* the same over the program's ILockBytes: a stopped call must not go on, it would call these */
static ILockBytes *g_lb;
static HRESULT STDMETHODCALLTYPE lb_qi(ILockBytes *o, REFIID r, void **out) { (void)r; *out = o; return S_OK; }
static ULONG STDMETHODCALLTYPE lb_ref(ILockBytes *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE lb_read(ILockBytes *o, ULARGE_INTEGER at, void *p, ULONG n, ULONG *r) { (void)o; InterlockedIncrement(&g_prog); return ILockBytes_ReadAt(g_lb, at, p, n, r); }
static HRESULT STDMETHODCALLTYPE lb_write(ILockBytes *o, ULARGE_INTEGER at, const void *p, ULONG n, ULONG *w) { (void)o; InterlockedIncrement(&g_prog); return ILockBytes_WriteAt(g_lb, at, p, n, w); }
static HRESULT STDMETHODCALLTYPE lb_flush(ILockBytes *o) { (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE lb_size(ILockBytes *o, ULARGE_INTEGER n) { (void)o; InterlockedIncrement(&g_prog); return ILockBytes_SetSize(g_lb, n); }
static HRESULT STDMETHODCALLTYPE lb_lock(ILockBytes *o, ULARGE_INTEGER a, ULARGE_INTEGER n, DWORD t) { (void)o; (void)a; (void)n; (void)t; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE lb_stat(ILockBytes *o, STATSTG *s, DWORD f) { (void)o; return ILockBytes_Stat(g_lb, s, f); }
static ILockBytesVtbl lb_vtbl = { lb_qi, lb_ref, lb_ref, lb_read, lb_write, lb_flush, lb_size, lb_lock, lb_lock, lb_stat };
static ILockBytes g_mylb = { &lb_vtbl };
static void ilb_open(void)
{
    IStorage *s = NULL;
    CHECK(!CreateILockBytesOnHGlobal(NULL, TRUE, &g_lb) && !StgCreateDocfileOnILockBytes(&g_mylb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s) &&
          !IStorage_CreateStream(s, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &g_stm), "ILockBytes");
}
static BOOL ilb_use(BYTE *p, DWORD n)
{
    LARGE_INTEGER z = { 0 }; STATSTG st;
    if (n != BIG) return !IStream_Stat(g_stm, &st, STATFLAG_NONAME);
    BOOL ok = !IStream_Seek(g_stm, z, STREAM_SEEK_SET, NULL);
    for (int i = 0; i < 1000 && ok; i++) ok = !IStream_Write(g_stm, p, 4096, NULL);
    return ok;
}

static IXMLDOMDocument *g_doc; static BSTR g_xml;   /* MSXML: its lock is a no-suspend region already */
static void xml_open(void)
{
    enum { M = 200000 };
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(!CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&g_doc), "MSXML");
    g_xml = SysAllocStringLen(NULL, M * 4 + 7);
    memcpy(g_xml, L"<r>", 6);
    for (int i = 0; i < M; i++) memcpy(g_xml + 3 + i * 4, L"<a/>", 8);
    memcpy(g_xml + 3 + M * 4, L"</r>", 10);
}
static BOOL xml_use(BYTE *p, DWORD n)
{
    VARIANT_BOOL ok = 0; IXMLDOMElement *e = NULL; (void)p;
    if (n == BIG) return !IXMLDOMDocument_loadXML(g_doc, g_xml, &ok);
    HRESULT hr = IXMLDOMDocument_get_documentElement(g_doc, &e);
    if (e) IXMLDOMElement_Release(e);
    return hr >= 0;
}
static const struct user { const char *name; void (*open)(void); BOOL (*use)(BYTE *, DWORD); int writes, waits, stays; } users[] = {
    { "BCryptEncrypt", cng_open, cng_enc, 1 }, { "BCryptHashData", cng_open, cng_hash }, { "CryptHashData", capi_open, capi_hash }, { "CryptEncrypt", capi_open, capi_enc, 1 },
    { "CPHashData", dss_open, dss_hash }, { "CPEncrypt", dss_open, dss_enc, 1 }, { "FILE", file_open, file_use, 0, 1, 1 }, { "GDI+", gdip_open, gdip_use },
    { "DirectWrite", dw_open, dw_use, 0, 1 }, { "storage", stg_open, stg_use }, { "ILockBytes", ilb_open, ilb_use }, { "MSXML", xml_open, xml_use } };

static DWORD WINAPI worker(void *p) { const struct user *u = p; for (;;) { if (!u->waits || u->use == file_use) InterlockedExchange(&g_in, 1); u->use(g_big, BIG); } }
/* a thread in the middle of u's long call */
static HANDLE at_work(const struct user *u, int ms)
{
    g_in = 0;
    HANDLE t = CreateThread(NULL, 0, worker, (void *)u, 0, NULL);
    while (!g_in) Sleep(0);
    Sleep(u->waits ? 30 : ms);
    return t;
}
static volatile LONG g_ok;
static DWORD WINAPI probe_thread(void *p) { BYTE b[64] = { 0 }; g_ok = ((const struct user *)p)->use(b, sizeof b); return 0; }
static void probe(const struct user *u, const char *what)
{
    g_ok = -1;
    HANDLE t = CreateThread(NULL, 0, probe_thread, (void *)u, 0, NULL);
    if (u->stays) { CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT, "%s: %s: not locked any more", what, u->name); CloseHandle(t); return; }   /* (hangs until the process ends) */
    DWORD w = WaitForSingleObject(t, 5000);
    if (w != WAIT_OBJECT_0) { printf("FAIL: %s: %s: HANG\n", what, u->name); TerminateProcess(GetCurrentProcess(), 3); }
    CHECK(g_ok == 1, "%s: %s: the object afterwards", what, u->name);
    CloseHandle(t);
}
static void end_it(HANDLE t, const struct user *u, const char *what)
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    CHECK(TerminateThread(t, 9), "%s", u->name);
    QueryPerformanceCounter(&b);
    CHECK((b.QuadPart - a.QuadPart) / f.QuadPart < 3, "%s: %s: TerminateThread took long", what, u->name);
    DWORD c = 0;
    CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0 && GetExitCodeThread(t, &c) && c == 9, "%s: %s: exit code %u", what, u->name, (unsigned)c);
    LONG n = g_prog;
    if (u->writes && what[0] == 't') memset(g_big, 0x77, BIG);
    Sleep(20);
    CHECK(g_prog == n, "%s: %s: the program's code runs on", what, u->name);
    if (u->writes && what[0] == 't') { size_t i = 0; while (i < BIG && g_big[i] == 0x77) i++; CHECK(i == BIG, "%s: %s: written after the end", what, u->name); }
    CloseHandle(t);
    g_block = 0;
    probe(u, what);
}
static void t_term(const struct user *u)
{
    for (int i = 0; i < (u->waits ? 1 : 5); i++) { HANDLE t = at_work(u, i); end_it(t, u, "term"); }
}
static void t_suspended(const struct user *u)   /* the program had stopped it already */
{
    for (int i = 0; i < (u->open == ilb_open ? 12 : 1); i++) {
        HANDLE t = at_work(u, 2);
        CHECK(SuspendThread(t) == 0, "suspend");
        LONG n = g_prog;
        end_it(t, u, "suspended");
        CHECK(u->waits || g_prog == n, "%s: TerminateThread let the program's code run", u->name);
    }
}

/* ---- the buffer goes away under the call */
static volatile LONG g_mode, g_faults;   /* 0: only counted */
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    ULONG_PTR at = e->ExceptionRecord->ExceptionInformation[1];
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || at < (ULONG_PTR)g_big || at >= (ULONG_PTR)g_big + BIG) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_faults);
    if (g_mode == 1) ExitThread(5);
    if (g_mode == 3) {   /* the hash whose call this is gets three bytes, and the call goes on */
        DWORD old;
        VirtualProtect(g_big, BIG, PAGE_READWRITE, &old);
        CHECK(CryptHashData(g_h, g_key, 3, 0), "MAC in the handler");
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    InterlockedExchange(&g_in, 1);
    for (;;) { InterlockedIncrement(&g_prog); Sleep(1); }
}
static void t_unmap(const struct user *u)   /* stopped in the call, the memory gone, then ended: no handler may see that */
{
    DWORD old; void *v = AddVectoredExceptionHandler(1, veh);
    HANDLE t = at_work(u, 2);
    g_faults = 0; g_mode = 0;
    CHECK(SuspendThread(t) == 0 && !g_faults && VirtualProtect(g_big, BIG, PAGE_NOACCESS, &old), "suspend");
    end_it(t, u, "unmap");
    CHECK(!g_faults, "a handler ran on the ended thread");
    VirtualProtect(g_big, BIG, PAGE_READWRITE, &old);
    RemoveVectoredExceptionHandler(v);
}
/* the call's fault reaches the handler (the call checks its buffer first: it goes away in the middle) */
static HANDLE at_fault(const struct user *u, int mode)
{
    HANDLE t = at_work(u, 1);
    DWORD old;
    g_faults = 0; g_mode = mode;
    for (int r = 0; r < 100 && !g_faults; r++) {
        CHECK(SuspendThread(t) == 0 && VirtualProtect(g_big, BIG, PAGE_NOACCESS, &old) && ResumeThread(t) == 1, "suspend");
        for (int i = 0; i < 100 && !g_faults; i++) Sleep(1);
        if (!g_faults) { VirtualProtect(g_big, BIG, PAGE_READWRITE, &old); Sleep(2); }
    }
    CHECK(g_faults == 1, "%s: %d faults", u->name, (int)g_faults);
    return t;
}
static void t_handler(const struct user *u)   /* ended while the program's handler works on the call's fault */
{
    DWORD old; void *v = AddVectoredExceptionHandler(1, veh);
    HANDLE t = at_fault(u, 2);
    Sleep(5);
    end_it(t, u, "handler");
    VirtualProtect(g_big, BIG, PAGE_READWRITE, &old);
    RemoveVectoredExceptionHandler(v);
}
static void t_exitthread(const struct user *u)
{
    DWORD old, c = 0; void *v = AddVectoredExceptionHandler(1, veh);
    HANDLE t = at_fault(u, 1);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &c) && c == 5, "%s: ExitThread in the handler, code %u", u->name, (unsigned)c);
    CloseHandle(t);
    VirtualProtect(g_big, BIG, PAGE_READWRITE, &old);
    RemoveVectoredExceptionHandler(v);
    probe(u, "exitthread");
}

static DWORD WINAPI mac_thread(void *p) { g_in = 1; for (int i = 0; i < 100 && !g_faults; i++) CHECK(CryptHashData(g_h, g_big, 1 << 20, 0), "MAC"); (void)p; return 0; }
static void t_reenter(void)
{
    DWORD old; BYTE m[16]; DWORD n = sizeof m; void *v = AddVectoredExceptionHandler(1, veh);
    CHECK(CryptDestroyHash(g_h) && CryptCreateHash(g_prov, CALG_MAC, g_k, 0, &g_h), "MAC");
    g_in = 0; g_faults = 0; g_mode = 3;
    HANDLE t = CreateThread(NULL, 0, mac_thread, NULL, 0, NULL);
    while (!g_in) Sleep(0);
    for (int r = 0; r < 100 && !g_faults; r++) {
        Sleep(2);
        CHECK(SuspendThread(t) == 0 && VirtualProtect(g_big, BIG, PAGE_NOACCESS, &old) && ResumeThread(t) == 1, "suspend");
        for (int i = 0; i < 20 && !g_faults; i++) Sleep(1);
        if (!g_faults) VirtualProtect(g_big, BIG, PAGE_READWRITE, &old);
    }
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && g_faults == 1, "%d faults", (int)g_faults);
    CHECK(CryptGetHashParam(g_h, HP_HASHVAL, m, &n, 0) && n == 16, "MAC value");
    CloseHandle(t);
    RemoveVectoredExceptionHandler(v);
}

/* ---- ExitProcess with the thread at work; DLL_PROCESS_DETACH uses the object. The child ends itself there with 42 */
static const struct user *g_child;
static LARGE_INTEGER g_t0;
static int g_bench;
static void NTAPI tls_cb(void *m, DWORD reason, void *r)
{
    LARGE_INTEGER f, b;
    (void)m; (void)r;
    if (reason != DLL_PROCESS_DETACH) return;
    QueryPerformanceCounter(&b); QueryPerformanceFrequency(&f);
    if (g_bench) { printf("%.1f us\n", (double)(b.QuadPart - g_t0.QuadPart) * 1e6 / (double)f.QuadPart); return; }
    if (!g_child) return;
    BYTE x[64] = { 0 };
    g_block = 0;
    TerminateProcess(GetCurrentProcess(), g_child->use(x, sizeof x) ? 42 : 43);
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK term_tls = tls_cb;
static HANDLE start(const char *args)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 80]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD finish(HANDLE p, DWORD ms)
{
    DWORD c = 0;
    if (!p) return 1;
    if (WaitForSingleObject(p, ms) != WAIT_OBJECT_0) TerminateProcess(p, 99);
    WaitForSingleObject(p, 5000);
    GetExitCodeProcess(p, &c);
    CloseHandle(p);
    return c;
}
static DWORD child(const char *args) { return finish(start(args), 20000); }
static void exited(const struct user *u, DWORD c, ULONGLONG ms)
{
    CHECK(c == (u->stays ? 7u : 42u), "exit: %s: child %u (7: the process ended in the use)", u->name, (unsigned)c);
    CHECK(ms < 4500, "exit: %s: took long", u->name);   /* (the runtime ends a hung DLL_PROCESS_DETACH after 5 s) */
}
static void t_exit(const struct user *u)
{
    char a[64];
    snprintf(a, sizeof a, "x %s", u->name);
    ULONGLONG t0 = GetTickCount64();
    DWORD c = child(a);
    exited(u, c, GetTickCount64() - t0);
}
static DWORD WINAPI idle(void *p) { (void)p; InterlockedIncrement(&g_in); Sleep(INFINITE); return 0; }
static void bench_child(int n, const struct user *u)
{
    if (u) { u->open(); at_work(u, 2); }
    g_in = 0;
    for (int i = 0; i < n; i++) CreateThread(NULL, 65536, idle, NULL, 0, NULL);
    while (g_in < n) Sleep(1);
    Sleep(20);
    printf("BENCH %2d idle threads%s%s: ", n, u ? " + " : "", u ? u->name : "");
    g_bench = 1;
    QueryPerformanceCounter(&g_t0);
    ExitProcess(0);
}


/* ---- a thread that only waits for the object ends at once, whatever the one that has it does */
static BYTE g_mine[65536];
static DWORD WINAPI waiter(void *p) { const struct user *u = p; InterlockedExchange(&g_in, 2); u->use(g_mine, sizeof g_mine); return 0; }
static void t_waiter(const struct user *u)
{
    u->open();
    for (int r = 0; r < 6; r++) {
        HANDLE c = at_work(u, 2), t;
        CHECK(SuspendThread(c) == 0, "suspend");
        t = CreateThread(NULL, 0, waiter, (void *)u, 0, NULL);
        while (g_in != 2) Sleep(0);
        if (r < 2) Sleep(10); else for (volatile int i = 0; i < r * r * 100; i++) { }   /* in the wait, and on the way into it */
        LARGE_INTEGER f, a, b;
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
        CHECK(TerminateThread(t, 9), "waiter");
        QueryPerformanceCounter(&b);
        CHECK((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart < 125, "waiter: %s: TerminateThread took %d ms", u->name, (int)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart));
        CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "waiter: %s: not ended", u->name);
        memset(g_mine, 0x55, sizeof g_mine);
        ResumeThread(c);
        Sleep(r ? 20 : 60);
        size_t i = 0;
        while (i < sizeof g_mine && g_mine[i] == 0x55) i++;
        CHECK(i == sizeof g_mine, "waiter: %s: written after the end", u->name);
        CloseHandle(t);
        end_it(c, u, "waiter");
    }
}

/* ---- many threads ended at any moment of short calls that change the object; its next user finds it whole, or gets
 * the error of a damaged one (over a program's ILockBytes only) */
static IStorage *g_stg; static IPropertyStorage *g_ps;
static void rs_open(ILockBytes *lb)
{
    CHECK(!CreateILockBytesOnHGlobal(NULL, TRUE, &g_lb) && !StgCreateDocfileOnILockBytes(lb ? lb : g_lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &g_stg), "rounds: storage");
}
static void rs_open_app(void) { rs_open(&g_mylb); }
static void rs_open_own(void) { rs_open(NULL); }
static HRESULT rs_work(int i)
{
    WCHAR n[8] = { L's', (WCHAR)(L'a' + i % 7), 0 }; IStream *s = NULL; BYTE b[600]; ULARGE_INTEGER z = { .QuadPart = 5000 };
    memset(b, i, sizeof b);
    HRESULT hr = IStorage_CreateStream(g_stg, n, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s);
    if (hr) return hr;
    for (int k = 0; k < 3 && !hr; k++) hr = IStream_Write(s, b, sizeof b, NULL);
    if (!hr && i % 3 == 0) hr = IStream_SetSize(s, z);
    IStream_Release(s);
    if (!hr && i % 5 == 0) hr = IStorage_DestroyElement(g_stg, n);
    return hr;
}
static void rs_close(void) { IStorage_Release(g_stg); ILockBytes_Release(g_lb); }
static void rp_open(void)
{
    IPropertySetStorage *pss = NULL; static const FMTID fmt = { 0x12345678, 1, 2, { 3 } };
    rs_open(NULL);
    CHECK(!IStorage_QueryInterface(g_stg, &IID_IPropertySetStorage, (void **)&pss) &&
          !IPropertySetStorage_Create(pss, &fmt, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &g_ps), "rounds: property set");
    if (pss) IPropertySetStorage_Release(pss);
}
static HRESULT rp_work(int i)
{
    PROPSPEC sp[8]; PROPVARIANT v[8]; WCHAR t[40]; PROPID id; LPOLESTR nm = t;
    i = i < 0 ? 0 : i; id = (PROPID)(2 + i % 9);
    for (int k = 0; k < 40; k++) t[k] = (WCHAR)(k < 39 ? L'a' + (i % 9 + k) % 26 : 0);   /* (a name of its own for each property) */
    for (int k = 0; k < 8; k++) { sp[k].ulKind = PRSPEC_PROPID; sp[k].propid = (PROPID)(2 + (i + k) % 9); v[k].vt = VT_LPWSTR; v[k].pwszVal = t; }
    HRESULT hr = IPropertyStorage_WriteMultiple(g_ps, 8, sp, v, 2);
    if (!hr) hr = IPropertyStorage_WritePropertyNames(g_ps, 1, &id, &nm);
    if (!hr) hr = IPropertyStorage_DeleteMultiple(g_ps, 4, sp + 1);
    return hr;
}
static void rp_close(void) { IPropertyStorage_Release(g_ps); rs_close(); }
static IDWriteFactory *g_dwf; static IDWriteTextFormat *g_fmt; static UINT32 g_n; static WCHAR g_text[600];
static void rd_open(void)
{
    static const WCHAR part[] = L"Office fjord \x05E9\x05DC\x05D5\x05DD 123 \x0645\x0631\x062D\x0628\x0627 \x4E2D\x6587, text.\n";
    if (!g_dwf) {
        CHECK(!DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&g_dwf) &&
              !IDWriteFactory_CreateTextFormat(g_dwf, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12, L"", &g_fmt), "rounds: DirectWrite");
        while (g_n + N(part) <= N(g_text)) { memcpy(g_text + g_n, part, sizeof part); g_n += N(part) - 1; }
    }
    CHECK(!IDWriteFactory_CreateTextLayout(g_dwf, g_text, g_n, g_fmt, 200, 1000, &g_lay), "rounds: layout");
}
static HRESULT rd_work(int i)
{
    DWRITE_TEXT_METRICS m, w; DWRITE_TEXT_RANGE all = { 0, g_n }, r = { (UINT32)(i * 7) % g_n, 9 }; IDWriteTextLayout *fresh = NULL;
    if (i < 0) {   /* the next user: the same formatting on a new layout measures the same */
        HRESULT hr = IDWriteTextLayout_SetFontSize(g_lay, 15, all);
        if (!hr) hr = IDWriteTextLayout_SetFontWeight(g_lay, DWRITE_FONT_WEIGHT_NORMAL, all);
        if (!hr) hr = IDWriteTextLayout_GetMetrics(g_lay, &m);
        if (hr) return hr;
        IDWriteFactory_CreateTextLayout(g_dwf, g_text, g_n, g_fmt, 200, 1000, &fresh);
        IDWriteTextLayout_SetFontSize(fresh, 15, all);
        IDWriteTextLayout_GetMetrics(fresh, &w);
        IDWriteTextLayout_Release(fresh);
        CHECK(!memcmp(&m, &w, sizeof m), "rounds: DirectWrite: %u lines, height %f; on a new layout %u, %f", m.lineCount, m.height, w.lineCount, w.height);
        return S_OK;
    }
    IDWriteTextLayout_SetFontSize(g_lay, (FLOAT)(9 + i % 9), r);
    IDWriteTextLayout_SetFontWeight(g_lay, i & 1 ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL, r);
    return IDWriteTextLayout_GetMetrics(g_lay, &m);
}
static void rd_close(void) { IDWriteTextLayout_Release(g_lay); }
static int (WINAPI *p_save)(void *, UINT *), (WINAPI *p_restore)(void *, UINT), (WINAPI *p_clip)(void *, INT, INT, INT, INT, int);
static void rg_open(void)
{
    HMODULE m = GetModuleHandleA("gdiplus.dll");
    if (!g_gfx) gdip_open();
    m = GetModuleHandleA("gdiplus.dll");
    *(FARPROC *)&p_save = GetProcAddress(m, "GdipSaveGraphics"); *(FARPROC *)&p_restore = GetProcAddress(m, "GdipRestoreGraphics"); *(FARPROC *)&p_clip = GetProcAddress(m, "GdipSetClipRectI");
}
static HRESULT rg_work(int i)
{
    UINT s[4]; int e = 0;
    for (int k = 0; k < 4; k++) { e |= p_save(g_gfx, &s[k]); e |= p_clip(g_gfx, i % 50 + k, k, 60, 60, k ? 2 : 0); }
    e |= p_restore(g_gfx, s[0]);
    return e ? E_FAIL : S_OK;
}
static void rg_close(void) { p_clip(g_gfx, 0, 0, 100, 100, 0); }
static volatile LONG g_quit;   /* the crowd goes home */
static HRESULT rd_own(int i)   /* what the other threads do: a layout of their own */
{
    DWRITE_TEXT_METRICS m; DWRITE_TEXT_RANGE all = { 0, g_n }; IDWriteTextLayout *l = NULL;
    HRESULT hr = IDWriteFactory_CreateTextLayout(g_dwf, g_text, g_n, g_fmt, 200, 1000, &l);
    if (hr) return hr;
    for (int k = 0; k < 4 && !hr && !g_quit; k++) { IDWriteTextLayout_SetFontSize(l, (FLOAT)(9 + (i + k) % 9), all); hr = IDWriteTextLayout_GetMetrics(l, &m); }
    IDWriteTextLayout_Release(l);
    return hr;
}
/* the program's own collection, family, font and face: DirectWrite's, with some methods of ours in front */
static void *v_coll[64], *v_fam[64], *v_font[64], *v_face[64], *o_coll[64], *o_fam[64], *o_font[64], *o_face[64];
static void hook(void *obj, void **v, void **o, int slot, void *f)
{
    if (!o[0]) { memcpy(o, *(void **)obj, sizeof v_coll); memcpy(v, o, sizeof v_coll); }
    v[slot] = f;
    *(void ***)obj = v;
}
static ULONG STDMETHODCALLTYPE fc_addref(IDWriteFontFace *f) { InterlockedIncrement(&g_prog); return ((ULONG (STDMETHODCALLTYPE *)(IDWriteFontFace *))o_face[1])(f); }
static ULONG STDMETHODCALLTYPE fc_release(IDWriteFontFace *f) { InterlockedIncrement(&g_prog); return ((ULONG (STDMETHODCALLTYPE *)(IDWriteFontFace *))o_face[2])(f); }
static void STDMETHODCALLTYPE fc_metrics(IDWriteFontFace *f, DWRITE_FONT_METRICS *m) { InterlockedIncrement(&g_prog); ((void (STDMETHODCALLTYPE *)(IDWriteFontFace *, DWRITE_FONT_METRICS *))o_face[8])(f, m); }
static HRESULT STDMETHODCALLTYPE fc_design(IDWriteFontFace *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{ InterlockedIncrement(&g_prog); return ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFontFace *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS *, BOOL))o_face[10])(f, g, n, m, side); }
static HRESULT STDMETHODCALLTYPE fc_glyphs(IDWriteFontFace *f, const UINT32 *c, UINT32 n, UINT16 *g)
{ InterlockedIncrement(&g_prog); return ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFontFace *, const UINT32 *, UINT32, UINT16 *))o_face[11])(f, c, n, g); }
static HRESULT STDMETHODCALLTYPE fn_has(IDWriteFont *f, UINT32 c, BOOL *b) { InterlockedIncrement(&g_prog); return ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFont *, UINT32, BOOL *))o_font[12])(f, c, b); }
static HRESULT STDMETHODCALLTYPE fn_face(IDWriteFont *f, IDWriteFontFace **out)
{
    InterlockedIncrement(&g_prog);
    HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFont *, IDWriteFontFace **))o_font[13])(f, out);
    if (!hr) { hook(*out, v_face, o_face, 1, fc_addref); hook(*out, v_face, o_face, 2, fc_release); hook(*out, v_face, o_face, 8, fc_metrics); hook(*out, v_face, o_face, 10, fc_design); hook(*out, v_face, o_face, 11, fc_glyphs); }
    return hr;
}
static HRESULT STDMETHODCALLTYPE fm_first(IDWriteFontFamily *f, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH t, DWRITE_FONT_STYLE y, IDWriteFont **out)
{
    InterlockedIncrement(&g_prog);
    HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFontFamily *, DWRITE_FONT_WEIGHT, DWRITE_FONT_STRETCH, DWRITE_FONT_STYLE, IDWriteFont **))o_fam[7])(f, w, t, y, out);
    if (!hr) { hook(*out, v_font, o_font, 12, fn_has); hook(*out, v_font, o_font, 13, fn_face); }
    return hr;
}
static HRESULT STDMETHODCALLTYPE cl_family(IDWriteFontCollection *c, UINT32 i, IDWriteFontFamily **out)
{
    InterlockedIncrement(&g_prog);
    HRESULT hr = ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFontCollection *, UINT32, IDWriteFontFamily **))o_coll[4])(c, i, out);
    if (!hr) hook(*out, v_fam, o_fam, 7, fm_first);
    return hr;
}
static HRESULT STDMETHODCALLTYPE cl_find(IDWriteFontCollection *c, const WCHAR *n, UINT32 *i, BOOL *b)
{ InterlockedIncrement(&g_prog); return ((HRESULT (STDMETHODCALLTYPE *)(IDWriteFontCollection *, const WCHAR *, UINT32 *, BOOL *))o_coll[5])(c, n, i, b); }
static void rf_open(void)
{
    static IDWriteFontCollection *c; IDWriteFontFamily *fam = NULL; DWRITE_TEXT_METRICS m; UINT32 at = 0; BOOL ex = FALSE;
    if (!c) {
        rd_open(); rd_close();
        IDWriteTextFormat_Release(g_fmt);
        CHECK(!IDWriteFactory_GetSystemFontCollection(g_dwf, &c, FALSE), "rounds: collection");
        hook(c, v_coll, o_coll, 4, cl_family); hook(c, v_coll, o_coll, 5, cl_find);
        CHECK(!IDWriteFontCollection_FindFamilyName(c, L"Arial", &at, &ex) && !IDWriteFontCollection_GetFontFamily(c, ex ? at : 0, &fam), "rounds: family");
        WCHAR name[80] = L"Arial"; IDWriteLocalizedStrings *ns = NULL;
        if (!ex && !IDWriteFontFamily_GetFamilyNames(fam, &ns)) { IDWriteLocalizedStrings_GetString(ns, 0, name, N(name)); IDWriteLocalizedStrings_Release(ns); }
        IDWriteFontFamily_Release(fam);
        CHECK(!IDWriteFactory_CreateTextFormat(g_dwf, name, c, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12, L"", &g_fmt), "rounds: format");
        LONG n = g_prog;
        rd_open(); IDWriteTextLayout_GetMetrics(g_lay, &m); rd_close();
        CHECK(g_prog > n + 100 && o_face[0], "rounds: the program's font is not used: %d calls", (int)(g_prog - n));
    }
    rd_open();
}
static HRESULT rf_work(int i) { DWRITE_OVERHANG_METRICS o; HRESULT hr = rd_work(i); return hr ? hr : IDWriteTextLayout_GetOverhangMetrics(g_lay, &o); }
/* the program's objects that a layout only keeps: nothing but their AddRef and Release is called */
static ULONG STDMETHODCALLTYPE kp_ref(IDWriteInlineObject *o) { (void)o; InterlockedIncrement(&g_prog); return 1; }
static IDWriteInlineObjectVtbl kp_vtbl = { io_qi, kp_ref, kp_ref, io_draw, io_metrics, io_over, io_brk };
static IDWriteInlineObject g_kept = { &kp_vtbl };
static IDWriteTextLayout2 *g_lay2;
static void rk_open(void)
{
    DWRITE_TEXT_RANGE all = { 0, 9 };
    rd_open();
    CHECK(!IDWriteTextLayout_QueryInterface(g_lay, &IID_IDWriteTextLayout2, (void **)&g_lay2) && !IDWriteTextLayout2_SetFontFallback(g_lay2, (IDWriteFontFallback *)&g_kept) &&
          !IDWriteTextLayout_SetFontCollection(g_lay, (IDWriteFontCollection *)&g_kept, all) && !IDWriteTextLayout_SetDrawingEffect(g_lay, (IUnknown *)&g_kept, all) &&
          !IDWriteTextLayout_SetInlineObject(g_lay, &g_kept, all) && !IDWriteTextLayout_SetTypography(g_lay, (IDWriteTypography *)&g_kept, all), "rounds: getters");
}
static HRESULT rk_work(int i)
{
    void *p[5] = { 0 };
    HRESULT hr = IDWriteTextLayout_GetFontCollection(g_lay, 1, (IDWriteFontCollection **)&p[0], NULL);
    if (!hr) hr = IDWriteTextLayout_GetDrawingEffect(g_lay, 1, (IUnknown **)&p[1], NULL);
    if (!hr) hr = IDWriteTextLayout_GetInlineObject(g_lay, 1, (IDWriteInlineObject **)&p[2], NULL);
    if (!hr) hr = IDWriteTextLayout_GetTypography(g_lay, 1, (IDWriteTypography **)&p[3], NULL);
    if (!hr) hr = IDWriteTextLayout2_GetFontFallback(g_lay2, (IDWriteFontFallback **)&p[4]);
    for (int k = 0; k < 5; k++) if (!hr && p[k] != &g_kept) hr = E_FAIL;
    (void)i;
    return hr;
}
static void rk_close(void) { IDWriteTextLayout2_Release(g_lay2); rd_close(); }
/* Windows 11 has no IFillLockBytes on a program's array (own test hunt6_wave_n:733, sweep206 fill.*): the array is changed through a storage */
static void rl_open(void)
{
    IFillLockBytes *f = (void *)1;
    HRESULT (WINAPI *fill)(ILockBytes *, IFillLockBytes **) = (void *)GetProcAddress(GetModuleHandleA("ole32.dll"), "StgGetIFillLockBytesOnILockBytes");
    rs_open_app();
    CHECK(fill && fill(&g_mylb, &f) == (HRESULT)0x800300FE && f == (void *)1, "rounds: IFillLockBytes");
}
static HRESULT rh_work(int i)
{
    BYTE b[600], d[32];
    memset(b, i, sizeof b);
    HRESULT hr = BCryptHashData(g_ch, b, i < 0 ? 64 : (ULONG)(1 + i * 37 % 600), 0);
    return hr || i >= 0 ? hr : BCryptFinishHash(g_ch, d, sizeof d, 0);
}
static void rh_close(void) { BCryptDestroyHash(g_ch); BCryptDestroyKey(g_ck); }
static HRESULT rc_work(int i)   /* the key's lock, then the hash's */
{
    BYTE b[608], d[20]; DWORD n = 592, m = sizeof d;
    memset(b, i, sizeof b);
    BOOL ok = i & 1 && i > 0 ? CryptEncrypt(g_k, g_h, FALSE, 0, b, &n, sizeof b) : CryptHashData(g_h, b, 1 + (DWORD)(i < 0 ? 63 : i * 37 % 600), 0);
    if (ok && i < 0) ok = CryptEncrypt(g_k, 0, FALSE, 0, b, &n, sizeof b) && CryptGetHashParam(g_h, HP_HASHVAL, d, &m, 0);
    return ok ? S_OK : HRESULT_FROM_WIN32(GetLastError());
}
static void rc_close(void) { CryptDestroyHash(g_h); CryptDestroyKey(g_k); CryptReleaseContext(g_prov, 0); }
/* app: 1 the program's array may be left damaged, 2 the thread is suspended before its end, 3 both. crowd: what three more threads do meanwhile */
static const struct rounds { const char *name; void (*open)(void); HRESULT (*work)(int); void (*close)(void); int n, app; HRESULT (*crowd)(int); } rounds[] = {
    { "ILockBytes", rs_open_app, rs_work, rs_close, 300, 1 }, { "storage", rs_open_own, rs_work, rs_close, 200 }, { "property set", rp_open, rp_work, rp_close, 200 },
    { "DirectWrite", rd_open, rd_work, rd_close, 120 }, { "GDI+", rg_open, rg_work, rg_close, 200 },
    { "own layouts", rd_open, rd_work, rd_close, 60, 0, rd_own }, { "program fonts", rf_open, rf_work, rd_close, 60, 2 }, { "getters", rk_open, rk_work, rk_close, 100, 2 }, { "ILockBytes, suspended", rl_open, rs_work, rs_close, 600, 3 }, { "busy DirectWrite", rd_open, rd_work, rd_close, 60, 0, rd_work },
    { "busy storage", rs_open_own, rs_work, rs_close, 100, 0, rs_work }, { "busy ILockBytes", rs_open_app, rs_work, rs_close, 100, 1, rs_work }, { "busy property set", rp_open, rp_work, rp_close, 100, 0, rp_work },
    { "busy GDI+", rg_open, rg_work, rg_close, 100, 0, rg_work }, { "busy BCrypt", cng_open, rh_work, rh_close, 150, 0, rh_work }, { "busy CryptoAPI", capi_open, rc_work, rc_close, 150, 0, rc_work } };
static volatile HRESULT g_hr;
static DWORD WINAPI rounds_thread(void *p) { const struct rounds *r = p; for (int i = 0;; i++) { r->work(i); InterlockedExchange(&g_in, 1); } }
static DWORD WINAPI crowd_thread(void *p) { const struct rounds *r = p; for (int i = 1; !g_quit; i++) r->crowd(i); return 0; }
static DWORD WINAPI rounds_probe(void *p) { const struct rounds *r = p; g_hr = r->work(-1); return 0; }
static void t_rounds(const struct rounds *r)
{
    int bad = 0, broken = 0; unsigned rnd = 1; LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < r->n; i++) {
        HANDLE c[3];
        r->open();
        g_in = 0; g_quit = 0;
        for (int k = 0; r->crowd && k < N(c); k++) CHECK(c[k] = CreateThread(NULL, 256 << 10, crowd_thread, (void *)r, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL), "rounds: %s: thread", r->name);
        HANDLE t = CreateThread(NULL, 256 << 10, rounds_thread, (void *)r, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!t) { CHECK(0, "rounds: %s: no thread in round %d", r->name, i); return; }
        while (!g_in) Sleep(0);
        rnd = rnd * 1103515245u + 12345u;
        QueryPerformanceCounter(&a);
        do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < (rnd >> 16) % 700);
        if (r->app >= 2) CHECK(SuspendThread(t) == 0, "rounds: suspend");   /* from here on none of the program's code runs */
        LONG n = g_prog;
        TerminateThread(t, 9);
        CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "rounds: %s: not ended", r->name);
        if (r->app < 2) n = g_prog;
        CloseHandle(t);
        if (!r->crowd && (i % 16 == 0 || r->app >= 2)) { Sleep(1); CHECK(g_prog == n, "rounds: %s: the program's code runs on", r->name); }
        g_quit = 1;
        if (r->crowd && WaitForMultipleObjects(N(c), c, TRUE, 5000) != WAIT_OBJECT_0) { printf("FAIL: rounds: %s: another thread HANGS in round %d\n", r->name, i); TerminateProcess(GetCurrentProcess(), 3); }
        for (int k = 0; r->crowd && k < N(c); k++) CloseHandle(c[k]);
        t = CreateThread(NULL, 0, rounds_probe, (void *)r, 0, NULL);
        if (!t) { CHECK(0, "rounds: %s: no thread in round %d", r->name, i); return; }
        if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0) { printf("FAIL: rounds: %s: HANG in round %d\n", r->name, i); TerminateProcess(GetCurrentProcess(), 3); }
        CloseHandle(t);
        if ((r->app == 1 || r->app == 3) && g_hr == STG_E_REVERTED) broken++;
        else if (g_hr) { bad++; if (bad == 1) printf("rounds: %s: %#lx in round %d\n", r->name, (unsigned long)g_hr, i); }
        r->close();
    }
    CHECK(!bad, "rounds: %s: the next user failed in %d of %d rounds", r->name, bad, r->n);
    CHECK(broken < r->n, "rounds: %s: always damaged", r->name);
}

/* ---- one layout, three threads that measure it without a pause: the fourth gets its turn (TERM-LOCKS-1: who gave the lock back had
 * it again before the thread it woke, so that one waited for hundreds of measurements). A measurement asks the program's inline object,
 * which sleeps for 1 ms under the lock: every wait is long enough that the lock is kept for the waiting, on a PC of any speed. Then
 * whoever waits is behind the one that has the lock and the others that came before it: 4 turns, and 1 for a late wake */
static volatile LONG g_turns, g_passed;   /* g_passed: the most turns of the others during one turn of any of the four */
static HRESULT turn(int i)
{
    DWRITE_TEXT_METRICS m; DWRITE_TEXT_RANGE r = { 0, 3 };
    HRESULT hr = IDWriteTextLayout_SetFontSize(g_lay, (FLOAT)(9 + i % 9), r);
    return hr ? hr : IDWriteTextLayout_GetMetrics(g_lay, &m);
}
static void passed(LONG n) { for (LONG m = g_passed; n > m; m = g_passed) InterlockedCompareExchange(&g_passed, n, m); }
static DWORD WINAPI turns_thread(void *p) { (void)p; for (int i = 1; !g_quit; i++) { LONG at = g_turns; turn(i); passed(InterlockedIncrement(&g_turns) - 1 - at); } return 0; }
static void t_turns(void)
{
    HANDLE c[3]; enum { MINE = 20, WAITS = 2, ALL = 600 };   /* the lock is taken twice in a turn */
    LONG held = g_prog;
    dw_open();
    g_block = 0; g_quit = 0;
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 4; i++) turn(i);
    t0 = GetTickCount64() - t0;
    CHECK(g_prog - held >= 4, "turns: %ld of 4 measurements asked the inline object", g_prog - held);
    for (int k = 0; k < N(c); k++) CHECK(c[k] = CreateThread(NULL, 0, turns_thread, NULL, 0, NULL), "turns: thread");
    while (g_turns < 3) Sleep(1);
    LONG at = g_turns;
    for (int i = 0; i < MINE; i++) CHECK(!turn(i), "turns: %d", i);
    LONG all = g_turns;
    at = all - at;
    /* TERM-LOCKS-1c: every second unlock was free for all, and the thread woken for it went to the end of the queue: within a few
     * hundred turns one of the four was passed over for all of them (golden: 640). 4 to 7 are usual now; the limit leaves room for late wakes */
    g_passed = 0;
    for (int i = MINE; g_turns - all < ALL; i++) { LONG a = g_turns; CHECK(!turn(i), "turns: %d", i); passed(g_turns - a); }
    g_quit = 1;
    CHECK(WaitForMultipleObjects(N(c), c, TRUE, 10000) == WAIT_OBJECT_0, "turns: a thread hangs");
    for (int k = 0; k < N(c); k++) CloseHandle(c[k]);
    printf("turns: %ld of three threads during %d of a fourth, at most %ld during one, a turn alone takes %.1f ms\n", at, MINE, g_passed, t0 / 4.0);
    CHECK(at <= (N(c) + 2) * WAITS * MINE, "turns: %ld of the others for %d: the lock goes to who had it last", at, MINE);
    CHECK(g_passed <= 40, "turns: one thread was passed over for %ld turns of the others", g_passed);
    IDWriteTextLayout_Release(g_lay);
}

/* ---- ended in the program's ILockBytes, under the locks of 12 documents, each in a stream of the one before: none stays
 * locked, and what the calls left half changed is not used */
enum { DEEP = 12 };
static struct deep { ILockBytes lb; IStream *s; } g_deep[DEEP];
static HRESULT STDMETHODCALLTYPE dp_read(ILockBytes *o, ULARGE_INTEGER at, void *p, ULONG n, ULONG *r)
{
    struct deep *d = (struct deep *)o; LARGE_INTEGER l = { .QuadPart = (LONGLONG)at.QuadPart };
    HRESULT hr = IStream_Seek(d->s, l, STREAM_SEEK_SET, NULL);
    return hr ? hr : IStream_Read(d->s, p, n, r);
}
static HRESULT STDMETHODCALLTYPE dp_write(ILockBytes *o, ULARGE_INTEGER at, const void *p, ULONG n, ULONG *w)
{
    struct deep *d = (struct deep *)o; LARGE_INTEGER l = { .QuadPart = (LONGLONG)at.QuadPart };
    HRESULT hr = IStream_Seek(d->s, l, STREAM_SEEK_SET, NULL);
    return hr ? hr : IStream_Write(d->s, p, n, w);
}
static HRESULT STDMETHODCALLTYPE dp_size(ILockBytes *o, ULARGE_INTEGER n) { return IStream_SetSize(((struct deep *)o)->s, n); }
static HRESULT STDMETHODCALLTYPE dp_stat(ILockBytes *o, STATSTG *s, DWORD f) { (void)f; return IStream_Stat(((struct deep *)o)->s, s, STATFLAG_NONAME); }
static HRESULT STDMETHODCALLTYPE wait_write(ILockBytes *o, ULARGE_INTEGER at, const void *p, ULONG n, ULONG *w)
{
    (void)o;
    if (g_block) { InterlockedExchange(&g_in, 1); for (;;) Sleep(1000); }
    return ILockBytes_WriteAt(g_lb, at, p, n, w);
}
static ILockBytesVtbl dp_vtbl = { lb_qi, lb_ref, lb_ref, dp_read, dp_write, lb_flush, dp_size, lb_lock, lb_lock, dp_stat };
static ILockBytesVtbl wait_vtbl = { lb_qi, lb_ref, lb_ref, lb_read, wait_write, lb_flush, lb_size, lb_lock, lb_lock, lb_stat };
static ILockBytes g_waitlb = { &wait_vtbl };
static HRESULT deep_write(void)
{
    LARGE_INTEGER z = { 0 };
    HRESULT hr = IStream_Seek(g_deep[DEEP - 1].s, z, STREAM_SEEK_END, NULL);
    for (int i = 0; i < 64 && !hr; i++) hr = IStream_Write(g_deep[DEEP - 1].s, g_big, 4096, NULL);
    return hr;
}
static DWORD WINAPI deep_thread(void *p) { (void)p; deep_write(); return 0; }
static DWORD WINAPI deep_probe(void *p) { STATSTG st; g_hr = IStream_Stat((IStream *)p, &st, STATFLAG_NONAME); return 0; }
static void t_deep(void)
{
    CHECK(!CreateILockBytesOnHGlobal(NULL, TRUE, &g_lb), "deep");
    g_block = 0;
    for (int i = 0; i < DEEP; i++) {
        IStorage *s = NULL;
        g_deep[i].lb.lpVtbl = &dp_vtbl;
        CHECK(!StgCreateDocfileOnILockBytes(i ? &g_deep[i - 1].lb : &g_waitlb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s) &&
              !IStorage_CreateStream(s, L"s", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &g_deep[i].s), "deep %d", i);
        if (!g_deep[i].s) return;
    }
    CHECK(!deep_write(), "deep: a write through all of them");
    g_in = 0; g_block = 1;
    HANDLE t = CreateThread(NULL, 0, deep_thread, NULL, 0, NULL);
    for (int i = 0; i < 2000 && !g_in; i++) Sleep(1);
    CHECK(g_in, "deep: not in the program's WriteAt");
    CHECK(TerminateThread(t, 9) && WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "deep");
    CloseHandle(t);
    g_block = 0;
    for (int i = 0; i < DEEP; i++) {
        t = CreateThread(NULL, 0, deep_probe, g_deep[i].s, 0, NULL);
        if (WaitForSingleObject(t, 3000) != WAIT_OBJECT_0) { printf("FAIL: deep: document %d stays locked\n", i); TerminateProcess(GetCurrentProcess(), 3); }
        CloseHandle(t);
        CHECK(!g_hr, "deep: Stat %d: %#lx", i, (unsigned long)g_hr);
        ULONG w = 0; HRESULT hr = IStream_Write(g_deep[i].s, g_big, 16, &w);
        CHECK(hr == STG_E_REVERTED && !w, "deep: document %d is damaged: %#lx", i, (unsigned long)hr);
    }
}
/* DirectWrite: ended in the inline object's GetMetrics, the layout is analysed again for its next user */
static DWORD WINAPI inline_probe(void *p) { DWRITE_TEXT_METRICS m; g_hr = IDWriteTextLayout_GetMetrics(g_lay, &m); *(FLOAT *)p = m.width; return 0; }
static void t_inline(void)
{
    FLOAT w = 0;
    dw_open();
    HANDLE t = at_work(&users[8], 0);
    CHECK(TerminateThread(t, 9), "inline");
    CloseHandle(t);
    g_block = 0;
    t = CreateThread(NULL, 0, inline_probe, &w, 0, NULL);
    if (WaitForSingleObject(t, 5000) != WAIT_OBJECT_0) { printf("FAIL: inline: HANG\n"); TerminateProcess(GetCurrentProcess(), 3); }
    CloseHandle(t);
    CHECK(!g_hr && w > 10, "inline: GetMetrics of the next user: %#lx, width %f", (unsigned long)g_hr, w);
}
/* the runtime's test hook: a program's callback under a lock that is a no-suspend region. A thread that waits for the lock
 * is stopped or ended there: its callback does not run */
static LONGLONG (WINAPI *p_region)(int, DWORD);
static void WINAPI region_first(void) { InterlockedExchange(&g_in, 1); while (g_block) Sleep(1); }
static void WINAPI region_second(void) { InterlockedIncrement(&g_prog); }
static DWORD WINAPI region_thread(void *f)
{
    uint64_t a = (uintptr_t)f;
    p_region(48, (DWORD)a);
    InterlockedIncrement(&g_ok);
    p_region(49, (DWORD)(a >> 32));
    return 0;
}
static DWORD WINAPI region_out(void *f)
{
    uint64_t a = (uintptr_t)f;
    p_region(48, (DWORD)a);
    InterlockedIncrement(&g_ok);
    p_region(54, (DWORD)(a >> 32));
    return 0;
}
static void t_region(void)
{
    p_region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(p_region && p_region(0, 0) == 0, "region: needs TITANIA_TEST_HOOKS=1");
    if (!p_region) return;
    for (int r = 0; r < 8; r++) {
        g_in = g_prog = g_ok = 0; g_block = 1;
        HANDLE a = CreateThread(NULL, 0, region_thread, region_first, 0, NULL), t;
        while (!g_in) Sleep(0);
        t = CreateThread(NULL, 0, region_thread, region_second, 0, NULL);
        while (g_ok < 2) Sleep(0);
        Sleep(r < 4 ? 10 : 0);
        if (r & 1) CHECK(SuspendThread(t) == 0, "region: suspend"); else CHECK(TerminateThread(t, 9), "region: end");
        g_block = 0;
        CHECK(WaitForSingleObject(a, 5000) == WAIT_OBJECT_0, "region: the owner");
        Sleep(20);
        CHECK(!g_prog, "region: a %s thread went on and called the program", r & 1 ? "suspended" : "ended");
        if (r & 1) {
            CHECK(ResumeThread(t) == 1, "region: resume");
            CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && g_prog == 1, "region: resumed: %d calls", (int)g_prog);
        }
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "region: the waiter");
        CHECK(p_region(51, 0) == 0, "region: still locked");
        CloseHandle(a); CloseHandle(t);
    }
    for (int r = 0; r < 4; r++) {   /* in a call that finishes, right before it calls the program */
        g_prog = g_ok = 0;
        p_region(53, 1000);
        HANDLE t = CreateThread(NULL, 0, region_out, region_second, 0, NULL);
        while (!g_ok) Sleep(0);
        Sleep(10);
        if (r & 1) CHECK(SuspendThread(t) == 0, "region: suspend");
        CHECK(TerminateThread(t, 9), "region: end");
        CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "region: not ended");
        CloseHandle(t);
        p_region(53, 0);
        t = CreateThread(NULL, 0, region_out, region_second, 0, NULL);   /* gets the lock when the ended one is out of the call */
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && g_prog == 1, "region: ended right before the program's function, which ran: %d calls", (int)g_prog);
        CloseHandle(t);
    }
}

/* every case in a process of its own (what an ended thread leaves behind fills 32-bit address space after some 800),
 * four at a time */
static struct job { char a[48]; const struct user *exits; ULONGLONG t0; } g_jobs[N(rounds) + 3 * N(users) + 8];
static int g_njobs;
static struct job *job(const char *part, const char *name)
{
    struct job *j = &g_jobs[g_njobs++];
    snprintf(j->a, sizeof j->a, name ? "%s \"%s\"" : "%s", part, name);
    return j;
}
/* ---- GDI: threads that draw are ended, one that paints goes on */
static HDC gdi_dc(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 200, -200, 1, 32, BI_RGB } };
    HDC d = CreateCompatibleDC(NULL);
    SelectObject(d, CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &(void *){ NULL }, NULL, 0));
    return d;
}
static volatile LONG g_fills;
static DWORD WINAPI gdi_painter(void *p)
{
    (void)p;
    HDC d = gdi_dc(); HBRUSH b = CreateSolidBrush(RGB(9, 8, 7));
    for (;;) { FillRect(d, &(RECT){ 0, 0, 200, 200 }, b); InterlockedIncrement(&g_fills); }
}
static DWORD WINAPI gdi_drawer(void *p)
{
    HDC d = gdi_dc(), e = gdi_dc();
    for (;;) if (p) SetPixel(d, 1, 1, RGB(1, 2, 3)); else BitBlt(d, 0, 0, 200, 200, e, 0, 0, SRCCOPY);
}
static void t_gdi(void)
{
    HANDLE pt = CreateThread(NULL, 0, gdi_painter, NULL, 0, NULL);
    for (int r = 0; r < 150 && !g_fail; r++) {
        HANDLE t[2];
        for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, gdi_drawer, (void *)(INT_PTR)i, 0, NULL);
        Sleep(1 + r % 3);
        for (int i = 0; i < 2; i++) {
            if (r % 4 == 3) SuspendThread(t[i]);
            CHECK(TerminateThread(t[i], 7), "round %d", r);
            LONG n = g_fills;
            for (ULONGLONG t0 = GetTickCount64(); g_fills - n < 3 && GetTickCount64() - t0 < 5000; ) Sleep(0);
            CHECK(g_fills - n >= 3, "round %d: a thread was ended in %s, %d fills in 5 s", r, i ? "SetPixel" : "BitBlt", (int)(g_fills - n));
            CHECK(WaitForSingleObject(t[i], 5000) == WAIT_OBJECT_0, "round %d", r);
            CloseHandle(t[i]);
        }
    }
    TerminateThread(pt, 0); CloseHandle(pt);
    if (g_fail) TerminateProcess(GetCurrentProcess(), 1);   /* (nothing here can use GDI any more) */
}
/* ---- a thread that uses an object in a loop: ended once it is well at work */
static void end_at_work(DWORD (WINAPI *f)(void *), void *arg, int r)
{
    LONG n = g_prog;
    HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL);
    for (ULONGLONG t0 = GetTickCount64(); g_prog - n < 50 && GetTickCount64() - t0 < 5000; ) Sleep(0);
    CHECK(g_prog - n >= 50, "round %d: %d calls in 5 s", r, (int)(g_prog - n));
    CHECK(TerminateThread(t, 1) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "round %d", r);
    CloseHandle(t);
}
/* ---- msacm32 */
static HACMSTREAM g_acm; static ACMSTREAMHEADER g_ahd;
static DWORD WINAPI acm_user(void *conv)
{
    for (DWORD o;; InterlockedIncrement(&g_prog)) if (conv) acmStreamConvert(g_acm, &g_ahd, 0); else acmStreamSize(g_acm, 4096, &o, ACM_STREAMSIZEF_SOURCE);
}
static DWORD WINAPI acm_closer(void *p) { (void)p; return acmStreamClose(g_acm, 0); }
static void t_acm(void)
{
    WAVEFORMATEX a = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 }, b = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
    static BYTE in[64], out[128];
    for (int r = 0; r < 120 && !g_fail; r++) {
        const char *what = r & 1 ? "acmStreamConvert" : "acmStreamSize";
        g_ahd = (ACMSTREAMHEADER){ .cbStruct = sizeof g_ahd, .pbSrc = in, .cbSrcLength = sizeof in, .pbDst = out, .cbDstLength = sizeof out };
        CHECK(!acmStreamOpen(&g_acm, NULL, &a, &b, NULL, 0, 0, 0) && !acmStreamPrepareHeader(g_acm, &g_ahd, 0), "round %d", r);
        end_at_work(acm_user, (void *)(INT_PTR)(r & 1), r);
        HANDLE q = CreateThread(NULL, 0, acm_closer, NULL, 0, NULL); DWORD c = 99;
        CHECK(WaitForSingleObject(q, 5000) == WAIT_OBJECT_0, "round %d: a thread was ended in %s, acmStreamClose hangs", r, what);
        GetExitCodeThread(q, &c);
        CHECK(!c, "round %d: a thread was ended in %s, acmStreamClose: %u", r, what, (unsigned)c);
        CloseHandle(q);
    }
    if (g_fail) TerminateProcess(GetCurrentProcess(), 1);
}
/* ---- XAudio2: an effect that asks in SetParameters whether the engine lock is free */
static IXAudio2SubmixVoice *g_sub; static volatile LONG g_held;
static IXAPO xa_fx; static IXAPOParameters xa_fp;
static DWORD WINAPI xa_once(void *p) { float f; (void)p; IXAudio2SubmixVoice_GetVolume(g_sub, &f); return 0; }
static DWORD WINAPI xa_user(void *p) { for (;; InterlockedIncrement(&g_prog)) xa_once(p); }
static HRESULT WINAPI xa_qi(IXAPO *t, REFIID i, void **o)
{
    (void)t;
    *o = IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IXAPO) ? (void *)&xa_fx : IsEqualIID(i, &IID_IXAPOParameters) ? (void *)&xa_fp : NULL;
    return *o ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI xa_ref(IXAPO *t) { (void)t; return 1; }
static HRESULT WINAPI xa_props(IXAPO *t, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)t;
    if (!(*p = CoTaskMemAlloc(sizeof **p))) return E_OUTOFMEMORY;
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI xa_fmt(IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c) { (void)t; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI xa_init(IXAPO *t, const void *d, UINT32 n) { (void)t; (void)d; (void)n; return S_OK; }
static void WINAPI xa_nop(IXAPO *t) { (void)t; }
static HRESULT WINAPI xa_lock(IXAPO *t, UINT32 a, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *b, UINT32 c, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *d) { (void)t; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI xa_process(IXAPO *t, UINT32 a, const XAPO_PROCESS_BUFFER_PARAMETERS *b, UINT32 c, XAPO_PROCESS_BUFFER_PARAMETERS *d, BOOL e) { (void)t; (void)a; (void)b; (void)c; (void)d; (void)e; }
static UINT32 WINAPI xa_calc(IXAPO *t, UINT32 n) { (void)t; return n; }
static IXAPOVtbl xa_vtbl = { xa_qi, xa_ref, xa_ref, xa_props, xa_fmt, xa_fmt, xa_init, xa_nop, xa_lock, xa_nop, xa_process, xa_calc, xa_calc };
static HRESULT WINAPI xa_pqi(IXAPOParameters *t, REFIID i, void **o) { (void)t; return xa_qi(&xa_fx, i, o); }
static ULONG WINAPI xa_pref(IXAPOParameters *t) { (void)t; return 1; }
static void WINAPI xa_set(IXAPOParameters *t, const void *d, UINT32 n)
{
    (void)t; (void)d; (void)n;
    HANDLE h = CreateThread(NULL, 0, xa_once, NULL, 0, NULL);
    g_held = WaitForSingleObject(h, 5000) != WAIT_OBJECT_0;
    CloseHandle(h);
}
static void WINAPI xa_get(IXAPOParameters *t, void *d, UINT32 n) { (void)t; (void)d; (void)n; }
static IXAPOParametersVtbl xa_pvtbl = { xa_pqi, xa_pref, xa_pref, xa_set, xa_get };
static IXAPO xa_fx = { &xa_vtbl }; static IXAPOParameters xa_fp = { &xa_pvtbl };
static void t_xaudio2(void)
{
    IXAudio2 *a; IXAudio2MasteringVoice *m; int v = 1;
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&xa_fx, TRUE, 2 }; XAUDIO2_EFFECT_CHAIN ch = { 1, &ed };
    HRESULT (WINAPI *create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR) = (void *)GetProcAddress(LoadLibraryA("xaudio2_9.dll"), "XAudio2Create");
    CoInitializeEx(NULL, 0);
    CHECK(create && !create(&a, 0, 1) && !IXAudio2_CreateMasteringVoice(a, &m, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects)
          && !IXAudio2_CreateSubmixVoice(a, &g_sub, 2, 48000, 0, 0, NULL, &ch), "no engine");
    for (int r = 0; r < 40 && !g_fail; r++) {
        if (r) end_at_work(xa_user, NULL, r);
        g_held = -1;
        CHECK(!IXAudio2SubmixVoice_SetEffectParameters(g_sub, 0, &v, sizeof v, 5) && !IXAudio2_CommitChanges(a, 5), "round %d", r);
        CHECK(!g_held, "after %d ended threads: %s", r, g_held < 0 ? "no SetParameters" : "SetParameters runs under the engine lock");
    }
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* (the engine is not taken down: not what is tested) */
}
static void all(int which)   /* 1: the users, 2: the rounds and the rest, 3: both */
{
    HANDLE h[4]; struct job *at[4]; int n = 0, next = 0;
    if (which & 2) for (int i = 0; i < N(rounds); i++) job("rounds", rounds[i].name);
    if (which & 1) for (int i = 0; i < N(users); i++) { job("user", users[i].name); job("x", users[i].name)->exits = &users[i]; if (i < 6) job("waiter", users[i].name); }
    if (which & 2) { job("turns", NULL); job("deep", NULL); job("inline", NULL); job("region", NULL); job("reenter", NULL); job("gdi", NULL); job("acm", NULL); job("xaudio2", NULL); }
    while (n || next < g_njobs) {
        while (n < N(h) && next < g_njobs) {
            struct job *j = &g_jobs[next++];
            j->t0 = GetTickCount64();
            if ((h[n] = start(j->a))) at[n++] = j; else CHECK(0, "%s: no process", j->a);
        }
        if (!n) break;
        DWORD k = WaitForMultipleObjects(n, h, FALSE, 1000);
        if (k >= (DWORD)n) for (k = 0; k < (DWORD)n && GetTickCount64() - at[k]->t0 < 20000; k++) { }
        if (k == (DWORD)n) continue;
        struct job *j = at[k];
        ULONGLONG ms = GetTickCount64() - j->t0;
        DWORD c = finish(h[k], 0);
        if (j->exits) exited(j->exits, c, ms); else CHECK(!c, "%s: %u after %u ms", j->a, (unsigned)c, (unsigned)ms);
        h[k] = h[--n]; at[k] = at[n];
    }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : NULL, *only = argc > 2 ? argv[2] : NULL;
    const int which = !part ? 3 : !strcmp(part, "all1") ? 1 : !strcmp(part, "all2") ? 2 : 0;   /* the whole test, or one of its two entries */
    setvbuf(stdout, NULL, _IONBF, 0);
    g_big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_big, "memory");
    if (!g_big) return 1;
    if (part && !strcmp(part, "b")) bench_child(atoi(only), argc > 3 ? &users[atoi(argv[3])] : NULL);
    if (part && !strcmp(part, "bench")) {
        for (int r = 0; r < 5; r++) { child("b 0"); child("b 32"); child("b 0 6"); child("b 0 0"); }
        for (int i = 0; i < 6; i++) for (int r = 0; r < 4; r++) {
            const struct user *u = &users[i]; LARGE_INTEGER f, a, b;
            u->open();
            HANDLE t = at_work(u, 2);
            QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a); TerminateThread(t, 9); QueryPerformanceCounter(&b);
            printf("BENCH TerminateThread in %s: %.1f us\n", u->name, (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart);
        }
        return 0;
    }
    memset(g_big, 1, BIG);
    if (which) { all(which); goto done; }
    if (!strcmp(part, "waiter")) for (int i = 0; i < 6; i++) if (!only || !strcmp(only, users[i].name)) t_waiter(&users[i]);
    if (!strcmp(part, "rounds")) for (int i = 0; i < N(rounds); i++) if (!only || !strcmp(only, rounds[i].name)) t_rounds(&rounds[i]);
    if (!strcmp(part, "turns")) t_turns();
    if (!strcmp(part, "deep")) t_deep();
    if (!strcmp(part, "inline")) t_inline();
    if (!strcmp(part, "region")) t_region();
    if (!strcmp(part, "gdi")) t_gdi();
    if (!strcmp(part, "acm")) t_acm();
    if (!strcmp(part, "xaudio2")) t_xaudio2();
    if (!strcmp(part, "reenter")) { capi_open(); t_reenter(); }
    if (strchr("wrdigat", part[0]) && strcmp(part, "term")) goto done;
    bool user = !strcmp(part, "user");
    for (int i = 0; i < N(users); i++) {
        const struct user *u = &users[i];
        if (only && strcmp(only, u->name)) continue;
        if (!strcmp(part, "x")) { u->open(); at_work(u, 3); g_child = u; ExitProcess(7); }
        if (!strcmp(part, "exit")) { t_exit(u); continue; }
        g_block = 0;
        u->open();
        if (user || !strcmp(part, "term")) t_term(u);
        if ((i < 6 || u->open == ilb_open) && (user || !strcmp(part, "suspended"))) t_suspended(u);
        if (i > 5) continue;
        if (!strcmp(u->name, "CPEncrypt")) continue;   /* (works on a copy) */
        if (user || !strcmp(part, "unmap")) t_unmap(u);
        if (user || !strcmp(part, "handler")) t_handler(u);
        if (user || !strcmp(part, "exitthread")) t_exitthread(u);
    }
done:
    if (g_fail) { printf("TEST_TERM_LOCKS_1440 FAILED (%d): %s: %s\n", g_fail, part ? part : "all", g_why); return 1; }
    if (which) printf("TEST_TERM_LOCKS_1440 OK\n");   /* (a child's word is not the whole test's) */
    return 0;
}
