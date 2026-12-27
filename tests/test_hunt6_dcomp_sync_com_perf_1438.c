/*
 * Wave 1438 (Hunt-6 Wave F) regression test:
 *  1. sync.cpp: concurrent named-object RWLock, WCP Dekker futex wake, handle enum &
 *     DuplicateHandle protected rollback ABA, plus kernel32 zcache RWLock.
 *  2. fd_io.h non-blocking S_ISREG bounded reads: /dev/zero rejection without hanging/OOM
 *     in metafile, cursoricon, version (VerInstallFileW), wic, oleaut32_typelib.
 *  3. Guest COM probing + tt::AppCall + got clamp in oleaut32_ext, ole32_propset,
 *     dsound, dmusic, ndr_ext, rpcproxy, mf/xaudio2_fx destructor hygiene.
 *  4. DwmGetCompositionTimingInfo non-wrapped qpcVBlank/qpcCompose.
 *  5. QueryServiceLockStatusW monotonic dwLockDuration.
 *  6. dcomp target create/commit/destroy off-lock cleanup safety.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <wincodec.h>
#include <winver.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <rpc.h>
#include <rpcndr.h>

static volatile LONG g_rpc_exc_armed = 0;
static volatile DWORD g_rpc_exc_code = 0;
static DWORD g_rpc_exc_tid = 0;
static jmp_buf g_rpc_exc_jb;

static LONG CALLBACK rpc_exc_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_rpc_exc_armed || GetCurrentThreadId() != g_rpc_exc_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_rpc_exc_armed = 0;
    g_rpc_exc_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_rpc_exc_jb, 1);
}

static volatile LONG g_mes_alloc_calls = 0;
static void *WINAPI mes_counting_alloc(size_t sz)
{
    InterlockedIncrement(&g_mes_alloc_calls);
    return HeapAlloc(GetProcessHeap(), 0, sz);
}
static void WINAPI mes_counting_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }
static void WINAPI mes_inc_alloc(void *state, char **pbuf, unsigned int *psize)
{
    (void)state; (void)psize;
    InterlockedIncrement(&g_mes_alloc_calls);
    *pbuf = NULL;
}

typedef struct { const void *pInfo; const GUID *piid; void *Vtbl[5]; } MiniProxyVtbl;
typedef struct { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const void *pDispatchTable; } MiniStubHdr;
typedef struct { MiniStubHdr header; IRpcStubBufferVtbl Vtbl; } MiniStubVtbl;
typedef struct {
    void *const *pProxyVtblList;
    MiniStubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} MiniProxyFileInfo;
typedef struct { const void *lpVtbl; LONG RefCount; const MiniProxyFileInfo **pProxyFileList; LONG Filler1; } MiniPSFactory;

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

typedef struct { void **vtbl; } FakeCom;
static HRESULT WINAPI dummy_qi(void *t, const GUID *iid, void **out) { (void)t; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_ar(void *t) { (void)t; return 2; }
static ULONG WINAPI dummy_rl(void *t) { (void)t; return 1; }
static void *g_short3_vtbl[16] = { (void *)dummy_qi, (void *)dummy_ar, (void *)dummy_rl, NULL };
static void *g_null_vtbl[16] = { NULL };

static void *alloc_noaccess(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x1000;
}

/* ================================================================== 1. sync + zcache */

static HANDLE g_sync_start_ev;
static volatile LONG g_sync_errors = 0;

static DWORD WINAPI named_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    WaitForSingleObject(g_sync_start_ev, 5000);
    for (int i = 0; i < 400; i++) {
        HANDLE h = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Local\\Hunt6WaveF_SharedEvent");
        if (!h) {
            InterlockedIncrement(&g_sync_errors);
            break;
        }
        CloseHandle(h);
        if ((i & 31) == 0) {
            WCHAR tmp[64];
            wsprintfW(tmp, L"Local\\Hunt6WaveF_Tmp_%d_%d", id, i);
            HANDLE t = CreateEventW(NULL, TRUE, FALSE, tmp);
            if (!t) { InterlockedIncrement(&g_sync_errors); break; }
            HANDLE t2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, tmp);
            if (!t2) { InterlockedIncrement(&g_sync_errors); CloseHandle(t); break; }
            CloseHandle(t2);
            CloseHandle(t);
        }
    }
    return 0;
}

static DWORD WINAPI tz_worker(void *arg)
{
    typedef BOOL (WINAPI *pGetTZIYear)(USHORT, void *, TIME_ZONE_INFORMATION *);
    pGetTZIYear fn = (pGetTZIYear)arg;
    WaitForSingleObject(g_sync_start_ev, 5000);
    for (int i = 0; i < 200; i++) {
        TIME_ZONE_INFORMATION tzi;
        memset(&tzi, 0, sizeof tzi);
        if (!fn((USHORT)(2024 + (i & 1)), NULL, &tzi))
            InterlockedIncrement(&g_sync_errors);
    }
    return 0;
}

static void test_sync_and_zcache(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\Hunt6WaveF_SharedEvent");
    CHECK(ev != NULL, "CreateEventW shared");
    g_sync_start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sync_errors = 0;

    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, named_worker, (void *)(intptr_t)i, 0, NULL);
    SetEvent(g_sync_start_ev);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_sync_errors == 0, "concurrent OpenEvent/CreateEvent named_lock RWLock");
    CloseHandle(ev);

    /* GetProcessHandleCount (exercises tt_handle_enum capped at handle_high_water) */
    DWORD hc1 = 0, hc2 = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc1) && hc1 > 0, "GetProcessHandleCount #1");
    HANDLE extra = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc2) && hc2 == hc1 + 1, "GetProcessHandleCount tracks +1");

    /* DuplicateHandle(DUPLICATE_CLOSE_SOURCE) on protected handle (Win11 26100 parity, S123-NFP-39):
     * valid target succeeds keeping protected source open; close-only (NULL dst) also succeeds with
     * LastError==0, keeps the protected source open & protected, and leaks 0 handles. */
    CHECK(SetHandleInformation(extra, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "protect handle");
    HANDLE dup = NULL;
    SetLastError(0);
    BOOL dok = DuplicateHandle(GetCurrentProcess(), extra, GetCurrentProcess(), &dup,
                               0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    CHECK(dok && dup != NULL && dup != extra, "DuplicateHandle DUPLICATE_CLOSE_SOURCE with target succeeds on Win11");
    DWORD hc3 = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc3) && hc3 == hc2 + 1, "DuplicateHandle with target adds 1 handle");
    if (dup) CloseHandle(dup);
    SetLastError(0);
    BOOL dok_close = DuplicateHandle(GetCurrentProcess(), extra, GetCurrentProcess(), NULL,
                                     0, FALSE, DUPLICATE_CLOSE_SOURCE);
    CHECK(dok_close && GetLastError() == 0, "DuplicateHandle close-only succeeds on Win11 for protected handle");
    DWORD extra_fl = 0;
    CHECK(GetHandleInformation(extra, &extra_fl) && (extra_fl & HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "DuplicateHandle close-only keeps protected handle open and protected");
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc3) && hc3 == hc2, "DuplicateHandle close-only leaves no leaked handle");
    CHECK(SetHandleInformation(extra, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "unprotect handle");
    CloseHandle(extra);

    /* WCP (WaitCompletionPacket) associate -> signal -> dequeue -> cancel */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *pCreateWcp)(HANDLE *, ACCESS_MASK, void *);
    typedef LONG (WINAPI *pAssocWcp)(HANDLE, HANDLE, HANDLE, void *, void *, LONG, ULONG_PTR, BOOLEAN *);
    typedef LONG (WINAPI *pCancelWcp)(HANDLE, BOOLEAN);
    pCreateWcp fCreateWcp = (pCreateWcp)GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    pAssocWcp fAssocWcp = (pAssocWcp)GetProcAddress(ntdll, "NtAssociateWaitCompletionPacket");
    pCancelWcp fCancelWcp = (pCancelWcp)GetProcAddress(ntdll, "NtCancelWaitCompletionPacket");
    if (fCreateWcp && fAssocWcp && fCancelWcp) {
        HANDLE wcp = NULL;
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE wev = CreateEventW(NULL, FALSE, FALSE, NULL);
        LONG st = fCreateWcp(&wcp, MAXIMUM_ALLOWED, NULL);
        CHECK(st == 0 && wcp != NULL, "NtCreateWaitCompletionPacket");
        if (st == 0 && wcp && iocp && wev) {
            BOOLEAN already = TRUE;
            st = fAssocWcp(wcp, iocp, wev, (void *)(uintptr_t)0x55AA, (void *)(uintptr_t)0x1122, 0, 42, &already);
            CHECK(st == 0 && !already, "NtAssociateWaitCompletionPacket pending");
            SetEvent(wev);
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 3000), "WCP delivered to IOCP");
            CHECK(key == 0x55AA && (uintptr_t)ov == 0x1122 && bytes == 42, "WCP payload matches");

            /* Already-signaled fast-path (hits second Dekker wake site) */
            SetEvent(wev);
            already = FALSE;
            st = fAssocWcp(wcp, iocp, wev, (void *)(uintptr_t)0x77BB, (void *)(uintptr_t)0x3344, 0, 99, &already);
            CHECK(st == 0 && already, "NtAssociateWaitCompletionPacket already signaled");
            CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 3000), "WCP already-signaled delivered");
            CHECK(key == 0x77BB && bytes == 99, "WCP already-signaled payload");
            CloseHandle(wcp);
        }
        if (wev) CloseHandle(wev);
        if (iocp) CloseHandle(iocp);
    }

    /* kernel32 zcache RWLock concurrent readers */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void *fn_tzi = (void *)GetProcAddress(k32, "GetTimeZoneInformationForYear");
    if (fn_tzi) {
        ResetEvent(g_sync_start_ev);
        g_sync_errors = 0;
        for (int i = 0; i < 4; i++)
            th[i] = CreateThread(NULL, 0, tz_worker, fn_tzi, 0, NULL);
        SetEvent(g_sync_start_ev);
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(g_sync_errors == 0, "concurrent GetTimeZoneInformationForYear zcache RWLock");
    }
    CloseHandle(g_sync_start_ev);
}

/* ================================================================== 2. Non-regular /dev/zero rejection */

static void test_nonregular_reads(void)
{
    DWORD t0 = GetTickCount();

    /* metafile: GetEnhMetaFileW on /dev/zero must reject without hanging or OOM */
    HENHMETAFILE emf = GetEnhMetaFileW(L"Z:\\dev\\zero");
    CHECK(emf == NULL, "GetEnhMetaFileW(/dev/zero) rejected");

    /* cursoricon: LoadImageW(LR_LOADFROMFILE) on /dev/zero */
    HANDLE ico = LoadImageW(NULL, L"Z:\\dev\\zero", IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    CHECK(ico == NULL, "LoadImageW(/dev/zero) rejected");

    /* version: GetFileVersionInfoSizeW and VerInstallFileW on /dev/zero */
    DWORD dummy = 0;
    CHECK(GetFileVersionInfoSizeW(L"Z:\\dev\\zero", &dummy) == 0, "GetFileVersionInfoSizeW(/dev/zero) rejected");
    WCHAR tmpdir[MAX_PATH], tmpout[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    UINT outlen = MAX_PATH;
    DWORD vr = VerInstallFileW(0, L"zero", L"hunt6_zero_dst.tmp", L"Z:\\dev", tmpdir, tmpdir, tmpout, &outlen);
    CHECK((vr & VIF_CANNOTREADSRC) != 0, "VerInstallFileW(/dev/zero) returns VIF_CANNOTREADSRC");

    /* oleaut32_typelib: LoadTypeLib on /dev/zero */
    ITypeLib *tlb = NULL;
    HRESULT hr = LoadTypeLib(L"Z:\\dev\\zero", &tlb);
    CHECK(FAILED(hr) && tlb == NULL, "LoadTypeLib(/dev/zero) fails without hanging");

    /* wic: IWICStream::InitializeFromFilename on /dev/zero */
    HMODULE wic_mod = LoadLibraryA("windowscodecs.dll");
    if (wic_mod) {
        IWICImagingFactory *fac = NULL;
        hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
        if (SUCCEEDED(hr) && fac) {
            IWICStream *stm = NULL;
            hr = IWICImagingFactory_CreateStream(fac, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "WIC CreateStream");
            if (stm) {
                hr = IWICStream_InitializeFromFilename(stm, L"Z:\\dev\\zero", GENERIC_READ);
                CHECK(FAILED(hr), "IWICStream::InitializeFromFilename(/dev/zero) fails");
                IWICStream_Release(stm);
            }
            IWICImagingFactory_Release(fac);
        }
    }

    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed < 5000, "all /dev/zero rejections completed quickly without hanging");
}

/* ================================================================== 3. Guest COM probing + propset clamp + dtors */

/* Custom IStream whose Read returns got > cb to verify ole32_propset clamps got <= d.size() */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE data[64];
    ULONG size;
    ULONG pos;
} OverReadStream;

static HRESULT WINAPI ors_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ors_ar(IStream *s) { return InterlockedIncrement(&((OverReadStream *)s)->refs); }
static ULONG WINAPI ors_rl(IStream *s) { return InterlockedDecrement(&((OverReadStream *)s)->refs); }
static HRESULT WINAPI ors_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    OverReadStream *o = (OverReadStream *)s;
    ULONG avail = o->pos < o->size ? o->size - o->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, o->data + o->pos, n);
    o->pos += n;
    /* Intentionally over-report pcbRead > cb! */
    if (pcbRead) *pcbRead = cb + 4096;
    return S_OK;
}
static HRESULT WINAPI ors_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)s; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ors_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    OverReadStream *o = (OverReadStream *)s;
    (void)origin;
    o->pos = (ULONG)move.QuadPart;
    if (newpos) newpos->QuadPart = o->pos;
    return S_OK;
}
static HRESULT WINAPI ors_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI ors_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)d;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ors_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ors_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ors_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s;(void)o;(void)cb;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ors_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s;(void)o;(void)cb;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ors_stat(IStream *s, STATSTG *st, DWORD flags)
{
    OverReadStream *o = (OverReadStream *)s;
    (void)flags;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = o->size;
    return S_OK;
}
static HRESULT WINAPI ors_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ors_vtbl = {
    ors_qi, ors_ar, ors_rl, ors_read, ors_write, ors_seek, ors_setsize,
    ors_copyto, ors_commit, ors_revert, ors_lock, ors_unlock, ors_stat, ors_clone
};

static const GUID CLSID_DirectSoundBufferConfig_t = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
static const GUID CLSID_DirectMusicSegment_t      = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID CLSID_DirectMusicLoader_t       = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID CLSID_DirectMusicGraph_t        = { 0xd2ac2884, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID CLSID_DirectMusicStyle_t        = { 0xd2ac288a, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID CLSID_DirectMusicCollection_t   = { 0x480ff4b0, 0x28b2, 0x11d1, { 0xbe, 0xf7, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef } };
static const GUID CLSID_DirectMusicContainer_t    = { 0x9301e380, 0x1f22, 0x11d3, { 0x82, 0x26, 0xd2, 0xfa, 0x76, 0x25, 0x5d, 0x47 } };

static void test_com_probes_and_dtors(void *unmapped)
{
    FakeCom bad_null = { g_null_vtbl };
    FakeCom bad_short = { g_short3_vtbl };
    FakeCom bad_vptr = { (void **)unmapped };

    /* 3a. oleaut32_ext: OleLoadPicture, OleSavePictureFile, IPicture::SaveAsFile, IPersistStream */
    void *pic_out = NULL;
    CHECK(OleLoadPicture((IStream *)unmapped, 0, FALSE, &IID_IPicture, &pic_out) == E_POINTER,
          "OleLoadPicture(unmapped) -> E_POINTER");
    CHECK(OleLoadPicture((IStream *)&bad_null, 0, FALSE, &IID_IPicture, &pic_out) == E_POINTER,
          "OleLoadPicture(null vtbl) -> E_POINTER");
    CHECK(OleLoadPicture((IStream *)&bad_short, 0, FALSE, &IID_IPicture, &pic_out) == E_POINTER,
          "OleLoadPicture(short3 vtbl) -> E_POINTER");
    CHECK(OleLoadPicture((IStream *)&bad_vptr, 0, FALSE, &IID_IPicture, &pic_out) == E_POINTER,
          "OleLoadPicture(unmapped vtbl) -> E_POINTER");

    typedef HRESULT (WINAPI *pOleSavePictureFile)(IDispatch *, BSTR);
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    pOleSavePictureFile fSavePic = oa ? (pOleSavePictureFile)GetProcAddress(oa, "OleSavePictureFile") : NULL;
    if (fSavePic) {
        BSTR b = SysAllocString(L"C:\\hunt6_unused.bmp");
        CHECK(fSavePic((IDispatch *)unmapped, b) == E_INVALIDARG, "OleSavePictureFile(unmapped) -> E_INVALIDARG");
        CHECK(fSavePic((IDispatch *)&bad_null, b) == E_INVALIDARG, "OleSavePictureFile(null vtbl) -> E_INVALIDARG");
        SysFreeString(b);
    }

    IPicture *pic = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_StdPicture, NULL, CLSCTX_INPROC_SERVER, &IID_IPicture, (void **)&pic);
    CHECK(SUCCEEDED(hr) && pic != NULL, "CoCreateInstance(StdPicture)");
    if (pic) {
        LONG cb = 0;
        CHECK(IPicture_SaveAsFile(pic, (IStream *)unmapped, TRUE, &cb) == E_POINTER, "IPicture::SaveAsFile(unmapped) -> E_POINTER");
        CHECK(IPicture_SaveAsFile(pic, (IStream *)&bad_short, TRUE, &cb) == E_POINTER, "IPicture::SaveAsFile(short3) -> E_POINTER");
        IPersistStream *ps = NULL;
        if (SUCCEEDED(IPicture_QueryInterface(pic, &IID_IPersistStream, (void **)&ps)) && ps) {
            CHECK(IPersistStream_Load(ps, (IStream *)unmapped) == E_POINTER, "StdPicture IPersistStream::Load(unmapped)");
            CHECK(IPersistStream_Save(ps, (IStream *)unmapped, FALSE) == E_POINTER, "StdPicture IPersistStream::Save(unmapped)");
            CHECK(IPersistStream_Save(ps, (IStream *)&bad_short, FALSE) == E_POINTER, "StdPicture IPersistStream::Save(short3)");
            IPersistStream_Release(ps);
        }
        IPicture_Release(pic);
    }

    /* 3b. ole32_propset: over-reporting IStream::Read clamped cleanly */
    HMODULE o32 = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pStgOpenPropStg)(IUnknown *, REFFMTID, DWORD, DWORD, IPropertyStorage **);
    pStgOpenPropStg fOpenPropStg = o32 ? (pStgOpenPropStg)GetProcAddress(o32, "StgOpenPropStg") : NULL;
    if (fOpenPropStg) {
        OverReadStream ors;
        memset(&ors, 0, sizeof ors);
        ors.lpVtbl = &g_ors_vtbl;
        ors.refs = 1;
        ors.size = 32;
        IPropertyStorage *pstg = NULL;
        /* Should fail cleanly with STG_E_INVALIDHEADER (invalid bytes), never OOM or crash from got > d.size() */
        hr = fOpenPropStg((IUnknown *)&ors, &FMTID_SummaryInformation, PROPSETFLAG_DEFAULT, 0, &pstg);
        CHECK(FAILED(hr) && pstg == NULL, "StgOpenPropStg clamps over-reported IStream::Read cleanly");
    }

    /* 3c. dsound: DirectSoundBufferConfig IPersistStream probes */
    LoadLibraryA("dsound.dll");
    IPersistStream *ds_ps = NULL;
    hr = CoCreateInstance(&CLSID_DirectSoundBufferConfig_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ds_ps);
    CHECK(SUCCEEDED(hr) && ds_ps != NULL, "CoCreateInstance(DirectSoundBufferConfig)");
    if (ds_ps) {
        CHECK(IPersistStream_Load(ds_ps, (IStream *)unmapped) == E_POINTER, "dsound Persist::Load(unmapped)");
        CHECK(IPersistStream_Load(ds_ps, (IStream *)&bad_short) == E_POINTER, "dsound Persist::Load(short3)");
        CHECK(IPersistStream_Save(ds_ps, (IStream *)unmapped, FALSE) == E_POINTER, "dsound Persist::Save(unmapped)");
        CHECK(IPersistStream_Save(ds_ps, (IStream *)&bad_short, FALSE) == E_POINTER, "dsound Persist::Save(short3)");
        IPersistStream_Release(ds_ps);
    }

    /* 3d. dmusic: IPersistStream probes + heap-allocated class destructors (pthread_mutex_destroy) */
    LoadLibraryA("dmloader.dll");
    LoadLibraryA("dmusic.dll");
    IPersistStream *dm_ps = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicContainer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&dm_ps);
    CHECK(SUCCEEDED(hr) && dm_ps != NULL, "DirectMusicContainer IPersistStream");
    if (dm_ps) {
        CHECK(IPersistStream_Load(dm_ps, (IStream *)unmapped) == E_POINTER, "dmusic Container Persist::Load(unmapped)");
        CHECK(IPersistStream_Load(dm_ps, (IStream *)&bad_short) == E_POINTER, "dmusic Container Persist::Load(short3)");
        CHECK(IPersistStream_Save(dm_ps, (IStream *)unmapped, FALSE) == E_NOTIMPL, "dmusic Container Persist::Save -> E_NOTIMPL");
        IPersistStream_Release(dm_ps);
    }
#ifndef _WIN64
    /* dmime (32-bit only on Win11): DirectMusicSegment has no Save() and does not look at the stream (Win11 26100, sweep269 segment.*.Save_*) */
    LoadLibraryA("dmime.dll");
    IPersistStream *dm_seg_ps = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicSegment_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&dm_seg_ps);
    CHECK(SUCCEEDED(hr) && dm_seg_ps != NULL, "DirectMusicSegment IPersistStream (i386)");
    if (dm_seg_ps) {
        CHECK(IPersistStream_Load(dm_seg_ps, (IStream *)unmapped) == E_POINTER, "dmusic Segment Persist::Load(unmapped)");
        CHECK(IPersistStream_Load(dm_seg_ps, (IStream *)&bad_short) == E_POINTER, "dmusic Segment Persist::Load(short3)");
        CHECK(IPersistStream_Save(dm_seg_ps, (IStream *)unmapped, FALSE) == E_NOTIMPL, "dmusic Segment Persist::Save(unmapped)");
        CHECK(IPersistStream_Save(dm_seg_ps, (IStream *)&bad_short, FALSE) == E_NOTIMPL, "dmusic Segment Persist::Save(short3)");
        IPersistStream_Release(dm_seg_ps);
    }
#endif
    const GUID *dm_clsids[] = {
        &CLSID_DirectMusicLoader_t, &CLSID_DirectMusicGraph_t, &CLSID_DirectMusicStyle_t,
        &CLSID_DirectMusicCollection_t, &CLSID_DirectMusicContainer_t
    };
    for (size_t i = 0; i < sizeof(dm_clsids) / sizeof(dm_clsids[0]); i++) {
        IUnknown *u = NULL;
        if (SUCCEEDED(CoCreateInstance(dm_clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u)) && u)
            IUnknown_Release(u);
    }
    g_pass++;

    /* 3e. rpcproxy + ndr_ext: live CStdStubBuffer RefCount=1 release with unmapped factory (#8)
     *     and mes_encode_one bad *dyn_buf / bad write_fn without alloc leak or header_done corruption (#1) */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    if (rpc) {
        typedef ULONG (WINAPI *pNdrCStdRel)(void *, void *);
        typedef HRESULT (WINAPI *pNdrDllGco)(REFCLSID, REFIID, void **, const MiniProxyFileInfo **, const GUID *, MiniPSFactory *);
        pNdrCStdRel fRel = (pNdrCStdRel)GetProcAddress(rpc, "NdrCStdStubBuffer_Release");
        pNdrDllGco fGco = (pNdrDllGco)GetProcAddress(rpc, "NdrDllGetClassObject");
        if (fRel) {
            CHECK(fRel(NULL, unmapped) == 0, "NdrCStdStubBuffer_Release(NULL, unmapped) safe");
        }
        if (fRel && fGco) {
            static const GUID IID_Hunt6Stub = { 0x61a01438, 0x2233, 0x4455, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
            static MiniProxyVtbl pv = { NULL, &IID_Hunt6Stub, { NULL, NULL, NULL, (void *)(LONG_PTR)-1, NULL } };
            static MiniStubVtbl sv = { { &IID_Hunt6Stub, NULL, 5, NULL }, { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL } };
            static void *const pvl[1] = { &pv };
            static MiniStubVtbl *const svl[1] = { &sv };
            static const char *const names[1] = { "IHunt6Stub" };
            static const MiniProxyFileInfo pfi = { pvl, svl, names, NULL, NULL, 1, 2, NULL, 0, 0, 0 };
            static const MiniProxyFileInfo *pf_list[2] = { &pfi, NULL };
            static MiniPSFactory psf_obj;
            memset(&psf_obj, 0, sizeof psf_obj);
            IPSFactoryBuffer *psf = NULL;
            if (SUCCEEDED(fGco(&IID_Hunt6Stub, &IID_IPSFactoryBuffer, (void **)&psf, pf_list, &IID_Hunt6Stub, &psf_obj)) && psf) {
                IRpcStubBuffer *stub = NULL;
                HRESULT shr = IPSFactoryBuffer_CreateStub(psf, &IID_Hunt6Stub, NULL, &stub);
                CHECK(SUCCEEDED(shr) && stub != NULL, "CreateStub for NdrCStdStubBuffer_Release probe");
                if (stub) {
                    /* RefCount is 1 -> decrements to 0, exercises rpc_probe_slot(unmapped, 2) without crashing */
                    CHECK(fRel(stub, unmapped) == 0, "NdrCStdStubBuffer_Release(live RefCount=1, unmapped factory) == 0");
                }
                IPSFactoryBuffer_Release(psf);
            }
        }

        typedef RPC_STATUS (WINAPI *pMesDynCreate)(char **, ULONG *, void **);
        typedef RPC_STATUS (WINAPI *pMesIncCreate)(void *, void *, void *, void **);
        typedef RPC_STATUS (WINAPI *pMesFree)(void *);
        typedef void (WINAPI *pMesSimpleEnc)(void *, const MIDL_STUB_DESC *, const void *, short);
        typedef SIZE_T (WINAPI *pMesSimpleAlign)(void *);
        pMesDynCreate fDynCreate = (pMesDynCreate)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
        pMesIncCreate fIncCreate = (pMesIncCreate)GetProcAddress(rpc, "MesEncodeIncrementalHandleCreate");
        pMesFree fMesFree = (pMesFree)GetProcAddress(rpc, "MesHandleFree");
        pMesSimpleEnc fSimpleEnc = (pMesSimpleEnc)GetProcAddress(rpc, "NdrMesSimpleTypeEncode");
        pMesSimpleAlign fSimpleAlign = (pMesSimpleAlign)GetProcAddress(rpc, "NdrMesSimpleTypeAlignSize");
        if (fDynCreate && fIncCreate && fMesFree && fSimpleEnc && fSimpleAlign) {
            PVOID veh = AddVectoredExceptionHandler(1, rpc_exc_veh);
            MIDL_STUB_DESC desc;
            memset(&desc, 0, sizeof desc);
            desc.pfnAllocate = mes_counting_alloc;
            desc.pfnFree = mes_counting_free;
            DWORD sample_val = 0x12345678u;

            /* 1a. Dynamic buffer handle with used > 0 and unreadable *dyn_buf:
             *     must fail with RPC_S_INVALID_ARG BEFORE calling pfnAllocate (zero leak). */
            char *bad_dyn = NULL;
            ULONG enc_sz = 0;
            void *mh = NULL;
            CHECK(fDynCreate(&bad_dyn, &enc_sz, &mh) == RPC_S_OK && mh != NULL, "MesEncodeDynBufferHandleCreate");
            if (mh) {
                /* Mutate caller-owned buffer pointer & size after create (handle stores pointers to both) */
                bad_dyn = (char *)unmapped;
                enc_sz = 16;
                g_mes_alloc_calls = 0;
                g_rpc_exc_tid = GetCurrentThreadId();
                g_rpc_exc_code = 0;
                g_rpc_exc_armed = 1;
                if (setjmp(g_rpc_exc_jb) == 0) {
                    fSimpleEnc(mh, &desc, &sample_val, 4);
                    g_rpc_exc_armed = 0;
                }
                CHECK(g_rpc_exc_code == RPC_S_INVALID_ARG, "mes_encode_one(bad *dyn_buf) raises RPC_S_INVALID_ARG");
                CHECK(g_mes_alloc_calls == 0, "mes_encode_one(bad *dyn_buf) did not allocate/leak new_dyn");
                fMesFree(mh);
            }

            /* 1b. Incremental handle with valid alloc_fn and unreadable write_fn:
             *     must fail BEFORE calling alloc_fn and BEFORE flipping header_done (align size stays 24). */
            mh = NULL;
            CHECK(fIncCreate(NULL, (void *)mes_inc_alloc, unmapped, &mh) == RPC_S_OK && mh != NULL, "MesEncodeIncrementalHandleCreate");
            if (mh) {
                g_mes_alloc_calls = 0;
                g_rpc_exc_tid = GetCurrentThreadId();
                g_rpc_exc_code = 0;
                g_rpc_exc_armed = 1;
                if (setjmp(g_rpc_exc_jb) == 0) {
                    fSimpleEnc(mh, &desc, &sample_val, 4);
                    g_rpc_exc_armed = 0;
                }
                CHECK(g_rpc_exc_code == RPC_S_INVALID_ARG, "mes_encode_one(bad write_fn) raises RPC_S_INVALID_ARG");
                CHECK(g_mes_alloc_calls == 0, "mes_encode_one(bad write_fn) did not invoke alloc_fn");
                CHECK(fSimpleAlign(mh) == 24, "mes_encode_one(bad write_fn) preserved header_done == false");
                fMesFree(mh);
            }
            if (veh) RemoveVectoredExceptionHandler(veh);
        }
    }

    /* 3f. mfplat & xaudio2_fx object create/destroy (pthread_*_destroy hygiene) */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    if (mfp) {
        typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pMFShutdown)(void);
        typedef HRESULT (WINAPI *pMFCreateEventQueue)(void **);
        typedef HRESULT (WINAPI *pMFCreateCollection)(void **);
        pMFStartup fStart = (pMFStartup)GetProcAddress(mfp, "MFStartup");
        pMFShutdown fStop = (pMFShutdown)GetProcAddress(mfp, "MFShutdown");
        pMFCreateEventQueue fEq = (pMFCreateEventQueue)GetProcAddress(mfp, "MFCreateEventQueue");
        pMFCreateCollection fCol = (pMFCreateCollection)GetProcAddress(mfp, "MFCreateCollection");
        if (fStart && SUCCEEDED(fStart(0x20070, 0))) {
            IUnknown *eq = NULL, *col = NULL;
            if (fEq && SUCCEEDED(fEq((void **)&eq)) && eq) IUnknown_Release(eq);
            if (fCol && SUCCEEDED(fCol((void **)&col)) && col) IUnknown_Release(col);
            if (fStop) fStop();
            g_pass++;
        }
    }
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    if (xa) {
        typedef HRESULT (WINAPI *pCreateVM)(IUnknown **);
        typedef HRESULT (WINAPI *pCreateRev)(IUnknown **);
        pCreateVM fVM = (pCreateVM)GetProcAddress(xa, "CreateAudioVolumeMeter");
        pCreateRev fRev = (pCreateRev)GetProcAddress(xa, "CreateAudioReverb");
        IUnknown *u1 = NULL, *u2 = NULL;
        if (fVM && SUCCEEDED(fVM(&u1)) && u1) IUnknown_Release(u1);
        if (fRev && SUCCEEDED(fRev(&u2)) && u2) IUnknown_Release(u2);
        g_pass++;
    }
}

/* ================================================================== 4. DwmGetCompositionTimingInfo */

static void test_dwm_timing(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "load dwmapi");
    if (!dwm) return;
    typedef HRESULT (WINAPI *pDwmTiming)(HWND, void *);
    pDwmTiming fn = (pDwmTiming)GetProcAddress(dwm, "DwmGetCompositionTimingInfo");
    CHECK(fn != NULL, "GetProcAddress DwmGetCompositionTimingInfo");
    if (!fn) return;
#pragma pack(push, 1)
    struct {
        UINT32 cbSize;
        UINT32 rateRefresh[2];
        UINT32 qpcRefreshPeriod_lo;
        UINT32 qpcRefreshPeriod_hi;
        UINT32 rateCompose[2];
        UINT64 qpcVBlank;
        UINT64 cRefresh;
        UINT32 cDXRefresh;
        UINT64 qpcCompose;
        BYTE rest[292 - 56];
    } ti;
#pragma pack(pop)
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti;
    HRESULT hr = fn(NULL, &ti);
    CHECK(hr == S_OK, "DwmGetCompositionTimingInfo(NULL) == S_OK");
    CHECK(ti.qpcVBlank < (1ULL << 62), "DwmGetCompositionTimingInfo qpcVBlank not negative-wrapped");
    CHECK(ti.qpcCompose < (1ULL << 62), "DwmGetCompositionTimingInfo qpcCompose not negative-wrapped");
    UINT64 period = ((UINT64)ti.qpcRefreshPeriod_hi << 32) | ti.qpcRefreshPeriod_lo;
    CHECK(period > 0, "DwmGetCompositionTimingInfo qpcRefreshPeriod > 0");
}

/* ================================================================== 5. QueryServiceLockStatusW */

static void test_services_lock_monotonic(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;
    SC_LOCK lk = LockServiceDatabase(scm);
    CHECK(lk != NULL, "LockServiceDatabase");
    if (lk) {
        BYTE buf[512];
        DWORD needed = 0;
        BOOL ok = QueryServiceLockStatusW(scm, (QUERY_SERVICE_LOCK_STATUSW *)buf, sizeof buf, &needed);
        CHECK(ok, "QueryServiceLockStatusW while locked");
        if (ok) {
            QUERY_SERVICE_LOCK_STATUSW *st = (QUERY_SERVICE_LOCK_STATUSW *)buf;
            CHECK(st->fIsLocked == 1, "QueryServiceLockStatusW fIsLocked == 1");
            CHECK(st->dwLockDuration < 3600, "QueryServiceLockStatusW monotonic dwLockDuration sane");
        }
        CHECK(UnlockServiceDatabase(lk), "UnlockServiceDatabase");
        ok = QueryServiceLockStatusW(scm, (QUERY_SERVICE_LOCK_STATUSW *)buf, sizeof buf, &needed);
        CHECK(ok && ((QUERY_SERVICE_LOCK_STATUSW *)buf)->fIsLocked == 0, "QueryServiceLockStatusW unlocked");
    }
    CloseServiceHandle(scm);
}

/* ================================================================== 6. dcomp target destroy/cleanup */

static const GUID IID_IDCompositionDevice_t = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

typedef struct IDCompDevVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *WaitForCommitCompletion)(void *);
    HRESULT (WINAPI *GetFrameStatistics)(void *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(void *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(void *, void **);
} IDCompDevVtbl;
typedef struct { IDCompDevVtbl *lpVtbl; } IDCompDev;

typedef struct IDCompTargetVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetRoot)(void *, void *);
} IDCompTargetVtbl;
typedef struct { IDCompTargetVtbl *lpVtbl; } IDCompTarget;

static void test_dcomp_destroy(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibraryA(dcomp.dll)");
    if (!dc) return;
    typedef HRESULT (WINAPI *pCreateDev2)(IUnknown *, REFIID, void **);
    pCreateDev2 fCreate = (pCreateDev2)GetProcAddress(dc, "DCompositionCreateDevice2");
    CHECK(fCreate != NULL, "DCompositionCreateDevice2 export");
    if (!fCreate) return;
    IDCompDev *dev = NULL;
    HRESULT hr = fCreate(NULL, &IID_IDCompositionDevice_t, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "DCompositionCreateDevice2(NULL)");
    if (!dev) return;

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"hunt6_dcomp", WS_OVERLAPPEDWINDOW,
                                0, 0, 128, 128, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (hwnd) {
        IDCompTarget *tgt = NULL;
        IUnknown *vis = NULL;
        hr = dev->lpVtbl->CreateTargetForHwnd(dev, hwnd, TRUE, (void **)&tgt);
        CHECK(SUCCEEDED(hr) && tgt != NULL, "CreateTargetForHwnd");
        hr = dev->lpVtbl->CreateVisual(dev, (void **)&vis);
        CHECK(SUCCEEDED(hr) && vis != NULL, "CreateVisual");
        if (tgt && vis) {
            CHECK(SUCCEEDED(tgt->lpVtbl->SetRoot(tgt, vis)), "Target::SetRoot");
            CHECK(SUCCEEDED(dev->lpVtbl->Commit(dev)), "Device::Commit");
        }
        if (tgt) tgt->lpVtbl->Release(tgt);
        if (vis) IUnknown_Release(vis);
        DestroyWindow(hwnd);
    }
    dev->lpVtbl->Release(dev);
}

int main(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx");
    void *unmapped = alloc_noaccess();

    test_sync_and_zcache();
    test_nonregular_reads();
    test_com_probes_and_dtors(unmapped);
    test_dwm_timing();
    test_services_lock_monotonic();
    test_dcomp_destroy();

    if (unmapped && (uintptr_t)unmapped != 0x1000) VirtualFree(unmapped, 0, MEM_RELEASE);
    if (SUCCEEDED(co)) CoUninitialize();

    printf("HUNT6_DCOMP_SYNC_COM_PERF_1438: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("HUNT6_DCOMP_SYNC_COM_PERF_1438 OK\n");
    return g_fail ? 1 : 0;
}
