/*
 * Wave 1401 regression tests:
 *  1. Hunt-3C P0-2 & Hunt-3B P0-3: local-exec TLS + striped tt_modlist_readers[2][16] +
 *     separated read-mostly tt_modlist_ro under 16-thread lookup + LoadLibrary/FreeLibrary churn
 *  2. Hunt-3D P1-4: pure tt_ntstatus_to_dos_error (no TEB.LastStatusValue clobber) across
 *     iocp.cpp, pipe.cpp, threadpool.cpp, uring.cpp, and ws2_32.cpp
 *  3. Post-Wave-1395 cleanups:
 *     - crypt32.cpp tt::ScopedRdLock / tt::ScopedWrLock concurrent cert store stress
 *     - clipboard.cpp util/dib.h odd-width DIB round-trip and truncated DIB rejection
 *     - dshow_classes.cpp + util/mpeg_audio.h padded MP3 (+ pad) & MPEG-2 Layer I bitrate/frame size
 *     - orpc.cpp CLSID_ShellWindows activation (!TT_64 SysWOW64\explorer.exe fallback)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <strmif.h>
#include <vfwmsgs.h>
#include <mmreg.h>
#include <uuids.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG (WINAPI *pfn_RtlGetLastNtStatus)(void);
typedef ULONG (WINAPI *pfn_RtlNtStatusToDosError)(LONG);
static pfn_RtlGetLastNtStatus pRtlGetLastNtStatus;
static pfn_RtlNtStatusToDosError pRtlNtStatusToDosError;

static void set_nt_sentinel(LONG st)
{
    pRtlNtStatusToDosError(st);
    CHECK(pRtlGetLastNtStatus() == st, "sentinel setup failed: got 0x%08lx want 0x%08lx",
          (unsigned long)pRtlGetLastNtStatus(), (unsigned long)st);
}

/* ================================================================== 1. Striped modlist + local-exec TLS */
static volatile LONG g_mod_stop = 0;

static DWORD WINAPI modlist_reader_worker(void *arg)
{
    (void)arg;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return 1;
    for (int i = 0; i < 1500 && !InterlockedCompareExchange(&g_mod_stop, 0, 0); i++) {
        HMODULE h1 = GetModuleHandleW(L"kernel32.dll");
        HMODULE h2 = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                     GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     (LPCWSTR)(void *)GetLastError, &h2);
        if (h1 != k32 || !ok || h2 != k32) return 2;
    }
    return 0;
}

static void test_striped_modlist(void)
{
    HANDLE th[16];
    InterlockedExchange(&g_mod_stop, 0);
    for (int i = 0; i < 16; i++) {
        th[i] = CreateThread(NULL, 0, modlist_reader_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d] failed", i);
    }
    /* Concurrent LoadLibrary/FreeLibrary exercises modlist_synchronize across all 16 stripes */
    for (int i = 0; i < 24; i++) {
        HMODULE m = LoadLibraryW((i & 1) ? L"version.dll" : L"lz32.dll");
        if (m) FreeLibrary(m);
    }
    for (int i = 0; i < 16; i++) {
        if (!th[i]) continue;
        DWORD w = WaitForSingleObject(th[i], 10000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "modlist worker %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
}

/* ================================================================== 2. Pure tt_ntstatus_to_dos_error */
static void make_pipe_pair(HANDLE *srv_out, HANDLE *cli_out, const wchar_t *suffix)
{
    wchar_t name[128];
    _snwprintf(name, 128, L"\\\\.\\pipe\\tt_w1401_%lu_%ls", GetCurrentProcessId(), suffix);
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW(%ls) failed err=%lu", suffix, GetLastError());
    OVERLAPPED cov = {0};
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL c = ConnectNamedPipe(srv, &cov);
    if (!c) {
        DWORD le = GetLastError();
        CHECK(le == ERROR_IO_PENDING || le == ERROR_PIPE_CONNECTED, "ConnectNamedPipe err=%lu", le);
    }
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe(%ls) failed err=%lu", suffix, GetLastError());
    if (!c && GetLastError() != ERROR_PIPE_CONNECTED)
        WaitForSingleObject(cov.hEvent, 5000);
    CloseHandle(cov.hEvent);
    *srv_out = srv;
    *cli_out = cli;
}

static void test_iocp_no_teb_clobber(void)
{
    HANDLE srv = INVALID_HANDLE_VALUE, cli = INVALID_HANDLE_VALUE;
    make_pipe_pair(&srv, &cli, L"iocp");
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return;

    HANDLE cp = CreateIoCompletionPort(srv, NULL, 0x1401, 0);
    CHECK(cp != NULL, "CreateIoCompletionPort failed err=%lu", GetLastError());

    char buf[16];
    OVERLAPPED ov = {0};
    BOOL r = ReadFile(srv, buf, sizeof(buf), NULL, &ov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING, "ReadFile pending expected r=%d err=%lu", r, GetLastError());

    CloseHandle(cli);

    const LONG sentinel = (LONG)0xC00000BB; /* STATUS_NOT_SUPPORTED */
    set_nt_sentinel(sentinel);
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED out_ov = NULL;
    BOOL ok = GetQueuedCompletionStatus(cp, &bytes, &key, &out_ov, 5000);
    DWORD le = GetLastError();
    LONG nt = pRtlGetLastNtStatus();
    CHECK(!ok && out_ov == &ov && le == ERROR_BROKEN_PIPE,
          "GQCS expected broken pipe: ok=%d out_ov=%p le=%lu", ok, (void *)out_ov, le);
    /* the status of the I/O that failed (Windows 11 26100: own-tests of this line, x64 and x86) */
    CHECK(nt == (LONG)0xC000014B, "GQCS LastStatusValue: got 0x%08lx want STATUS_PIPE_BROKEN", (unsigned long)nt);

    CloseHandle(cp);
    CloseHandle(srv);
}

static volatile DWORD g_apc_err = 0xFFFFFFFFu;
static volatile LONG g_apc_called = 0;
static void CALLBACK pipe_apc_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)bytes; (void)ov;
    g_apc_err = err;
    InterlockedIncrement(&g_apc_called);
}

static void test_pipe_apc_no_teb_clobber(void)
{
    HANDLE srv = INVALID_HANDLE_VALUE, cli = INVALID_HANDLE_VALUE;
    make_pipe_pair(&srv, &cli, L"pipeapc");
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return;

    g_apc_err = 0xFFFFFFFFu;
    InterlockedExchange(&g_apc_called, 0);
    char buf[16];
    OVERLAPPED ov = {0};
    BOOL r = ReadFileEx(srv, buf, sizeof(buf), &ov, pipe_apc_cb);
    CHECK(r, "ReadFileEx failed err=%lu", GetLastError());

    const LONG sentinel = (LONG)0xC00000BB;
    set_nt_sentinel(sentinel);
    /* Closing peer triggers pipe_complete_apc -> status_error() */
    CloseHandle(cli);
    LONG nt_after_close = pRtlGetLastNtStatus();
    CHECK(nt_after_close == sentinel, "pipe_complete_apc clobbered TEB.LastStatusValue: got 0x%08lx want 0x%08lx",
          (unsigned long)nt_after_close, (unsigned long)sentinel);

    for (int i = 0; i < 20 && !InterlockedCompareExchange(&g_apc_called, 0, 0); i++)
        SleepEx(50, TRUE);
    CHECK(InterlockedCompareExchange(&g_apc_called, 0, 0) == 1 && g_apc_err == ERROR_BROKEN_PIPE,
          "pipe APC expected ERROR_BROKEN_PIPE: called=%ld err=%lu", g_apc_called, g_apc_err);
    CHECK(pRtlGetLastNtStatus() == sentinel, "TEB.LastStatusValue changed across SleepEx: 0x%08lx",
          (unsigned long)pRtlGetLastNtStatus());

    CloseHandle(srv);
}

static HANDLE g_tp_ev;
static volatile ULONG g_tp_res = 0xFFFFFFFFu;
static volatile LONG g_tp_nt = 0;
static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov,
                              ULONG io_res, ULONG_PTR bytes, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)bytes; (void)io;
    g_tp_res = io_res;
    g_tp_nt = pRtlGetLastNtStatus();
    SetEvent(g_tp_ev);
}

static void test_threadpool_io_no_teb_clobber(void)
{
    HANDLE srv = INVALID_HANDLE_VALUE, cli = INVALID_HANDLE_VALUE;
    make_pipe_pair(&srv, &cli, L"tpio");
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return;

    g_tp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_res = 0xFFFFFFFFu;
    g_tp_nt = 0;
    PTP_IO io = CreateThreadpoolIo(srv, tp_io_cb, NULL, NULL);
    CHECK(io != NULL, "CreateThreadpoolIo failed err=%lu", GetLastError());
    if (io) {
        StartThreadpoolIo(io);
        char buf[16];
        OVERLAPPED ov = {0};
        BOOL r = ReadFile(srv, buf, sizeof(buf), NULL, &ov);
        if (r || GetLastError() != ERROR_IO_PENDING) CancelThreadpoolIo(io);
        CloseHandle(cli);
        DWORD w = WaitForSingleObject(g_tp_ev, 5000);
        CHECK(w == WAIT_OBJECT_0 && g_tp_res == ERROR_BROKEN_PIPE,
              "TP_IO callback w=%lu res=%lu", w, g_tp_res);
        CHECK(g_tp_nt != (LONG)0xC000014B /* STATUS_PIPE_BROKEN */,
              "threadpool io_error clobbered worker TEB.LastStatusValue to STATUS_PIPE_BROKEN");
        WaitForThreadpoolIoCallbacks(io, FALSE);
        CloseThreadpoolIo(io);
    } else {
        CloseHandle(cli);
    }
    CloseHandle(g_tp_ev);
    CloseHandle(srv);
}

static void test_file_eof_apc_no_teb_clobber(void)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%ls\\tt_w1401_eof_%lu.bin", dir, GetCurrentProcessId());
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW temp failed err=%lu", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    OVERLAPPED wov = {0};
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wr = 0;
    if (!WriteFile(f, "ABCD", 4, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
        GetOverlappedResult(f, &wov, &wr, TRUE);
    CloseHandle(wov.hEvent);

    g_apc_err = 0xFFFFFFFFu;
    InterlockedExchange(&g_apc_called, 0);
    OVERLAPPED rov = {0};
    rov.Offset = 4; /* at EOF */
    char buf[8];
    const LONG sentinel = (LONG)0xC00000BB;
    set_nt_sentinel(sentinel);
    BOOL r = ReadFileEx(f, buf, sizeof(buf), &rov, pipe_apc_cb);
    if (r) {
        for (int i = 0; i < 20 && !InterlockedCompareExchange(&g_apc_called, 0, 0); i++)
            SleepEx(50, TRUE);
        CHECK(InterlockedCompareExchange(&g_apc_called, 0, 0) == 1 && g_apc_err == ERROR_HANDLE_EOF,
              "file EOF APC called=%ld err=%lu", g_apc_called, g_apc_err);
        CHECK(pRtlGetLastNtStatus() == sentinel, "file EOF APC clobbered TEB.LastStatusValue: 0x%08lx",
              (unsigned long)pRtlGetLastNtStatus());
    } else {
        CHECK(GetLastError() == ERROR_HANDLE_EOF, "ReadFileEx at EOF err=%lu", GetLastError());
    }
    CloseHandle(f);
    DeleteFileW(path);
}

static void test_ws2_no_teb_clobber(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET, "WSASocketW failed err=%d", WSAGetLastError());
    if (s != INVALID_SOCKET) {
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        /* Positive NTSTATUS STATUS_TIMEOUT (0x00000102): hits tt_ntstatus_to_dos_error in ntstatus_to_wsa */
        ov.Internal = 0x00000102;
        ov.InternalHigh = 0;
        const LONG sentinel = (LONG)0xC00000BB;
        set_nt_sentinel(sentinel);
        DWORD tr = 0, flags = 0;
        BOOL ok = WSAGetOverlappedResult(s, &ov, &tr, FALSE, &flags);
        int werr = WSAGetLastError();
        LONG nt = pRtlGetLastNtStatus();
        CHECK(ok && werr == ERROR_TIMEOUT, "WSAGetOverlappedResult ok=%d werr=%d", ok, werr);
        CHECK(nt == sentinel, "ws2 ntstatus_to_wsa clobbered TEB.LastStatusValue: got 0x%08lx want 0x%08lx",
              (unsigned long)nt, (unsigned long)sentinel);
        closesocket(s);
    }
    WSACleanup();
}

/* ================================================================== 3. crypt32 ScopedRdLock/ScopedWrLock */
static DWORD WINAPI crypt_store_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 64; i++) {
        HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (!s) return 1;
        HCERTSTORE dup = CertDuplicateStore(s);
        if (!dup) { CertCloseStore(s, 0); return 2; }
        if (!CertCloseStore(dup, 0)) return 3;
        if (!CertCloseStore(s, CERT_CLOSE_STORE_CHECK_FLAG)) return 4;
    }
    return 0;
}

static void test_crypt32_rwlock(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, crypt_store_worker, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        DWORD w = WaitForSingleObject(th[i], 10000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "crypt32 worker %d w=%lu ec=%lu", i, w, ec);
        CloseHandle(th[i]);
    }
}

/* ================================================================== 4. clipboard util/dib.h */
static void test_clipboard_dib(void)
{
    /* Odd-width 5x3 24-bit DIB: row stride = ((5*24+31)/32)*4 = 16, image bytes = 48 */
    const size_t img_bytes = 16 * 3;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + img_bytes);
    CHECK(hg != NULL, "GlobalAlloc DIB failed");
    if (!hg) return;
    BYTE *p = (BYTE *)GlobalLock(hg);
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)p;
    memset(bih, 0, sizeof(*bih));
    bih->biSize = sizeof(*bih);
    bih->biWidth = 5;
    bih->biHeight = 3;
    bih->biPlanes = 1;
    bih->biBitCount = 24;
    bih->biCompression = BI_RGB;
    bih->biSizeImage = (DWORD)img_bytes;
    memset(p + sizeof(*bih), 0x5A, img_bytes);
    GlobalUnlock(hg);

    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HANDLE set = SetClipboardData(CF_DIB, hg);
        CHECK(set != NULL, "SetClipboardData(CF_DIB) failed err=%lu", GetLastError());
        if (!set) GlobalFree(hg);
        CloseClipboard();
    } else {
        GlobalFree(hg);
        return;
    }

    if (OpenClipboard(NULL)) {
        HBITMAP hbmp = (HBITMAP)GetClipboardData(CF_BITMAP);
        CHECK(hbmp != NULL, "CF_BITMAP synthesis from 5x3 24-bit DIB failed");
        if (hbmp) {
            BITMAP bm = {0};
            CHECK(GetObjectW(hbmp, sizeof(bm), &bm) == sizeof(bm) && bm.bmWidth == 5 && bm.bmHeight == 3,
                  "CF_BITMAP dims got %ldx%ld", bm.bmWidth, bm.bmHeight);
        }
        /* Truncated 5x3 24-bit DIB (only 32 bytes instead of 48) must fail synthesis safely */
        EmptyClipboard();
        HGLOBAL bad = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + 32);
        if (bad) {
            BYTE *bp = (BYTE *)GlobalLock(bad);
            memcpy(bp, bih, sizeof(*bih));
            memset(bp + sizeof(*bih), 0, 32);
            GlobalUnlock(bad);
            if (!SetClipboardData(CF_DIB, bad)) GlobalFree(bad);
            HBITMAP bad_bmp = (HBITMAP)GetClipboardData(CF_BITMAP);
            CHECK(bad_bmp == NULL, "truncated DIB should not synthesize CF_BITMAP");
        }
        EmptyClipboard();
        CloseClipboard();
    }
}

/* ================================================================== 5. dshow MPEG audio (+ pad & v2_l1) */
static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_MPEG1Splitter = { 0x336475d0, 0x942a, 0x11ce, { 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5 } };
static const GUID kCLSID_Colour = { 0x1643e180, 0x90f5, 0x11ce, { 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kIID_IFileSourceFilter = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} TEST_VIH;

typedef struct {
    IPinVtbl *lpVtbl;
    LONG refs;
} DummyPin;

static HRESULT STDMETHODCALLTYPE dp_qi(IPin *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) { *out = iface; IPin_AddRef(iface); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dp_addref(IPin *iface) { return (ULONG)InterlockedIncrement(&((DummyPin *)iface)->refs); }
static ULONG STDMETHODCALLTYPE dp_release(IPin *iface) { return (ULONG)InterlockedDecrement(&((DummyPin *)iface)->refs); }
static HRESULT STDMETHODCALLTYPE dp_stub_p1(IPin *i, IPin *a, const AM_MEDIA_TYPE *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dp_stub_p2(IPin *i, IPin *a, const AM_MEDIA_TYPE *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dp_stub_0(IPin *i) { (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE dp_stub_ct(IPin *i, IPin **p) { (void)i; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT STDMETHODCALLTYPE dp_stub_cmt(IPin *i, AM_MEDIA_TYPE *m) { (void)i;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT STDMETHODCALLTYPE dp_stub_pi(IPin *i, PIN_INFO *p) { (void)i; memset(p, 0, sizeof(*p)); p->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT STDMETHODCALLTYPE dp_stub_dir(IPin *i, PIN_DIRECTION *d) { (void)i; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT STDMETHODCALLTYPE dp_stub_id(IPin *i, LPWSTR *id) { (void)i; *id = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dp_stub_qa(IPin *i, const AM_MEDIA_TYPE *m) { (void)i;(void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE dp_stub_emt(IPin *i, IEnumMediaTypes **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dp_stub_qic(IPin *i, IPin **a, ULONG *n) { (void)i;(void)a;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dp_stub_ns(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double c) { (void)i;(void)a;(void)b;(void)c; return S_OK; }

static IPinVtbl g_dp_vtbl = {
    dp_qi, dp_addref, dp_release, dp_stub_p1, dp_stub_p2, dp_stub_0, dp_stub_ct, dp_stub_cmt,
    dp_stub_pi, dp_stub_dir, dp_stub_id, dp_stub_qa, dp_stub_emt, dp_stub_qic, dp_stub_0, dp_stub_0, dp_stub_0, dp_stub_ns
};

static void test_dshow_colorconv_dib(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt, "CLSID_Colour CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    IPin *in_pin = NULL, *out_pin = NULL;
    IEnumPins *ep = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(flt, &ep)) && ep) {
        IPin *p = NULL;
        while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
            PIN_DIRECTION d;
            if (SUCCEEDED(IPin_QueryDirection(p, &d))) {
                if (d == PINDIR_INPUT && !in_pin) { in_pin = p; continue; }
                if (d == PINDIR_OUTPUT && !out_pin) { out_pin = p; continue; }
            }
            IPin_Release(p);
        }
        IEnumPins_Release(ep);
    }
    CHECK(in_pin && out_pin, "CLSID_Colour missing pins");
    if (in_pin && out_pin) {
        DummyPin peer = { &g_dp_vtbl, 1 };
        TEST_VIH vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 13;
        vih.bmiHeader.biHeight = INT32_MIN;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 24;
        vih.bmiHeader.biCompression = BI_RGB;

        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB24;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        /* biHeight == INT32_MIN must be rejected cleanly */
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&peer, &mt);
        CHECK(FAILED(hr), "CLSID_Colour accepted biHeight==INT32_MIN hr=0x%08lx", (unsigned long)hr);

        /* Valid odd-width top-down 13x-7 RGB24 input -> verify DWORD-aligned biSizeImage across output formats */
        vih.bmiHeader.biHeight = -7;
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&peer, &mt);
        CHECK(SUCCEEDED(hr), "CLSID_Colour ReceiveConnection 13x-7 hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            IEnumMediaTypes *emt = NULL;
            if (SUCCEEDED(IPin_EnumMediaTypes(out_pin, &emt)) && emt) {
                AM_MEDIA_TYPE *pmt = NULL;
                int cnt = 0;
                while (IEnumMediaTypes_Next(emt, 1, &pmt, NULL) == S_OK) {
                    if (pmt->pbFormat && pmt->cbFormat >= sizeof(TEST_VIH)) {
                        const TEST_VIH *ov = (const TEST_VIH *)pmt->pbFormat;
                        DWORD expect_stride = ((13u * ov->bmiHeader.biBitCount + 31u) / 32u) * 4u;
                        DWORD expect_sz = expect_stride * 7u;
                        CHECK(ov->bmiHeader.biWidth == 13 && ov->bmiHeader.biHeight == -7 &&
                              ov->bmiHeader.biSizeImage == expect_sz,
                              "CLSID_Colour out[%d] bpp=%u w=%ld h=%ld sz=%lu want=%lu",
                              cnt, ov->bmiHeader.biBitCount, ov->bmiHeader.biWidth, ov->bmiHeader.biHeight,
                              ov->bmiHeader.biSizeImage, expect_sz);
                        cnt++;
                    }
                    if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                    if (pmt->pUnk) IUnknown_Release(pmt->pUnk);
                    CoTaskMemFree(pmt);
                }
                CHECK(cnt == 6, "CLSID_Colour expected 6 output types, got %d", cnt);
                IEnumMediaTypes_Release(emt);
            }
            IPin_Disconnect(in_pin);
        }
    }
    if (out_pin) IPin_Release(out_pin);
    if (in_pin) IPin_Release(in_pin);
    IBaseFilter_Release(flt);
}

static void check_mpeg_splitter_hdr(const wchar_t *tag, const BYTE hdr4[4], DWORD frame_bytes,
                                    DWORD expect_br, WORD expect_align, BOOL expect_l3)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%ls\\tt_w1401_%ls_%lu.mp3", dir, tag, GetCurrentProcessId());

    DWORD total = frame_bytes * 4;
    BYTE *data = (BYTE *)calloc(1, total);
    CHECK(data != NULL, "calloc failed");
    if (!data) return;
    for (DWORD f = 0; f < 4; f++) memcpy(data + f * frame_bytes, hdr4, 4);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create %ls failed", tag);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, data, total, &wr, NULL);
        CloseHandle(hf);
    }
    free(data);

    IBaseFilter *src = NULL, *spl = NULL;
    IFileSourceFilter *fs = NULL;
    IPin *src_out = NULL, *spl_in = NULL, *spl_out = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
    CHECK(SUCCEEDED(hr) && src, "%ls AsyncReader CoCreateInstance hr=0x%08lx", tag, (unsigned long)hr);
    if (SUCCEEDED(hr) && src) {
        hr = IBaseFilter_QueryInterface(src, &kIID_IFileSourceFilter, (void **)&fs);
        CHECK(SUCCEEDED(hr) && fs, "%ls QI IFileSourceFilter hr=0x%08lx", tag, (unsigned long)hr);
        if (SUCCEEDED(hr) && fs) {
            hr = IFileSourceFilter_Load(fs, path, NULL);
            CHECK(SUCCEEDED(hr), "%ls Load hr=0x%08lx", tag, (unsigned long)hr);
        }
        hr = CoCreateInstance(&kCLSID_MPEG1Splitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        CHECK(SUCCEEDED(hr) && spl, "%ls MPEG1Splitter CoCreateInstance hr=0x%08lx", tag, (unsigned long)hr);
    }
    if (src && spl) {
        IEnumPins *ep = NULL;
        if (SUCCEEDED(IBaseFilter_EnumPins(src, &ep)) && ep) {
            IPin *p = NULL;
            while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
                PIN_DIRECTION dirp;
                if (SUCCEEDED(IPin_QueryDirection(p, &dirp)) && dirp == PINDIR_OUTPUT) { src_out = p; break; }
                IPin_Release(p);
            }
            IEnumPins_Release(ep);
        }
        if (SUCCEEDED(IBaseFilter_EnumPins(spl, &ep)) && ep) {
            IPin *p = NULL;
            while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
                PIN_DIRECTION dirp;
                if (SUCCEEDED(IPin_QueryDirection(p, &dirp)) && dirp == PINDIR_INPUT) { spl_in = p; break; }
                IPin_Release(p);
            }
            IEnumPins_Release(ep);
        }
        CHECK(src_out && spl_in, "%ls missing pins", tag);
        if (src_out && spl_in) {
            hr = IPin_Connect(src_out, spl_in, NULL);
            CHECK(SUCCEEDED(hr), "%ls Connect hr=0x%08lx", tag, (unsigned long)hr);
            if (SUCCEEDED(hr) && SUCCEEDED(IBaseFilter_EnumPins(spl, &ep)) && ep) {
                IPin *p = NULL;
                while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
                    PIN_DIRECTION dirp;
                    if (SUCCEEDED(IPin_QueryDirection(p, &dirp)) && dirp == PINDIR_OUTPUT) { spl_out = p; break; }
                    IPin_Release(p);
                }
                IEnumPins_Release(ep);
            }
        }
        CHECK(spl_out != NULL, "%ls splitter created no output pin", tag);
        if (spl_out) {
            IEnumMediaTypes *emt = NULL;
            BOOL saw_mwf = FALSE, saw_mp3 = FALSE;
            if (SUCCEEDED(IPin_EnumMediaTypes(spl_out, &emt)) && emt) {
                AM_MEDIA_TYPE *pmt = NULL;
                while (IEnumMediaTypes_Next(emt, 1, &pmt, NULL) == S_OK) {
                    if (pmt->pbFormat && pmt->cbFormat >= sizeof(MPEG1WAVEFORMAT)) {
                        const MPEG1WAVEFORMAT *mwf = (const MPEG1WAVEFORMAT *)pmt->pbFormat;
                        if (mwf->wfx.wFormatTag == WAVE_FORMAT_MPEG) {
                            saw_mwf = TRUE;
                            CHECK(mwf->dwHeadBitrate == expect_br, "%ls mwf bitrate got %lu want %lu",
                                  tag, mwf->dwHeadBitrate, expect_br);
                            CHECK(mwf->wfx.nBlockAlign == expect_align, "%ls mwf nBlockAlign got %u want %u",
                                  tag, mwf->wfx.nBlockAlign, expect_align);
                        }
                    }
                    if (pmt->pbFormat && pmt->cbFormat >= sizeof(MPEGLAYER3WAVEFORMAT)) {
                        const MPEGLAYER3WAVEFORMAT *mp3 = (const MPEGLAYER3WAVEFORMAT *)pmt->pbFormat;
                        if (mp3->wfx.wFormatTag == WAVE_FORMAT_MPEGLAYER3) {
                            saw_mp3 = TRUE;
                            CHECK(mp3->nBlockSize == expect_align, "%ls mp3 nBlockSize got %u want %u",
                                  tag, mp3->nBlockSize, expect_align);
                        }
                    }
                    if (pmt->pbFormat) CoTaskMemFree(pmt->pbFormat);
                    if (pmt->pUnk) IUnknown_Release(pmt->pUnk);
                    CoTaskMemFree(pmt);
                }
                IEnumMediaTypes_Release(emt);
            }
            CHECK(saw_mwf, "%ls did not advertise MPEG1WAVEFORMAT", tag);
            if (expect_l3) CHECK(saw_mp3, "%ls did not advertise MPEGLAYER3WAVEFORMAT", tag);
        }
    }
    if (spl_out) IPin_Release(spl_out);
    if (spl_in) IPin_Release(spl_in);
    if (src_out) IPin_Release(src_out);
    if (spl) IBaseFilter_Release(spl);
    if (fs) IFileSourceFilter_Release(fs);
    if (src) IBaseFilter_Release(src);
    DeleteFileW(path);
}

static void test_dshow_mpeg_audio(void)
{
    /* MPEG-1 Layer III, 128 kbps, 44100 Hz, stereo, padding=1 -> 144*128000/44100 + 1 = 418 */
    const BYTE mp3_pad1[4] = { 0xFF, 0xFB, 0x92, 0x00 };
    check_mpeg_splitter_hdr(L"mp3_pad1", mp3_pad1, 418, 128000, 418, TRUE);

    /* MPEG-1 Layer III, 128 kbps, 44100 Hz, stereo, padding=0 -> 417 */
    const BYTE mp3_pad0[4] = { 0xFF, 0xFB, 0x90, 0x00 };
    check_mpeg_splitter_hdr(L"mp3_pad0", mp3_pad0, 417, 128000, 417, TRUE);

    /* MPEG-2 Layer I, br_idx=14 (256 kbps in v2_l1, NOT 448 kbps!), 24000 Hz, pad=1 -> (12*256000/24000 + 1)*4 = 516 */
    const BYTE mp2_l1_pad1[4] = { 0xFF, 0xF7, 0xE6, 0x00 };
    check_mpeg_splitter_hdr(L"mp2_l1_pad1", mp2_l1_pad1, 516, 256000, 516, FALSE);
}

/* ================================================================== 6. orpc CLSID_ShellWindows (!TT_64 fallback) */
static const GUID kCLSID_ShellWindows = { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39 } };

static void test_orpc_shellwindows(void)
{
    IUnknown *unk = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&unk);
    CHECK(SUCCEEDED(hr) && unk != NULL, "CoCreateInstance(CLSID_ShellWindows) hr=0x%08lx", (unsigned long)hr);
    if (unk) IUnknown_Release(unk);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pRtlGetLastNtStatus = (pfn_RtlGetLastNtStatus)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    pRtlNtStatusToDosError = (pfn_RtlNtStatusToDosError)GetProcAddress(ntdll, "RtlNtStatusToDosError");
    CHECK(pRtlGetLastNtStatus && pRtlNtStatusToDosError, "missing ntdll Rtl* exports");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");

    test_striped_modlist();
    test_iocp_no_teb_clobber();
    test_pipe_apc_no_teb_clobber();
    test_threadpool_io_no_teb_clobber();
    test_file_eof_apc_no_teb_clobber();
    test_ws2_no_teb_clobber();
    test_crypt32_rwlock();
    test_clipboard_dib();
    test_dshow_colorconv_dib();
    test_dshow_mpeg_audio();
    test_orpc_shellwindows();

    CoUninitialize();

    if (g_fail == 0) {
        printf("WAVE_1401_TITANIA_H_TLS OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WAVE_1401_TITANIA_H_TLS FAILED (%ld pass, %ld fail)\n", g_pass, g_fail);
    return 1;
}
