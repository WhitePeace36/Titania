/*
 * Regression test for Wave 1436 hostile-QueryInterface & spoofed-vtable hardening:
 * pins BOTH attack vectors across RTWorkQ, MF ASF, MFPlay, TaskSchd, WIC Meta,
 * OLE32 (ILockBytes, IFillLockBytes, IStorage), and WBEMDisp:
 *   (A) Type-confusion / spoofed vtable / private-IID QI returning &fake_guest_struct
 *   (B) Non-AddRef Release() UAF where hostile QI returns a real live host object
 *       WITHOUT calling AddRef() — verifying zero crash AND strictly unchanged refcount.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check(int cond, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL: %s\n", msg);
    }
}

/* Measure current refcount of a COM object without changing it (returns count before probe). */
static ULONG peek_refcount(IUnknown *u)
{
    ULONG r = IUnknown_AddRef(u);
    IUnknown_Release(u);
    return r - 1;
}

/* Fake guest struct padded with garbage + old magic values to trip any type confusion. */
typedef struct FakeGuestStruct {
    void *vtbl;
    uint32_t magic_hglb;
    uint32_t magic_stg;
    uintptr_t bad_ptr[16];
} FakeGuestStruct;

static FakeGuestStruct g_fake_guest;

/* ------------------------------------------------------------------ 1. GetHGlobalFromILockBytes */

typedef struct HostileLockBytes {
    const ILockBytesVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    void *qi_target; /* returned without AddRef */
} HostileLockBytes;

static HRESULT STDMETHODCALLTYPE hlb_qi(ILockBytes *This, REFIID riid, void **ppv)
{
    HostileLockBytes *self = (HostileLockBytes *)This;
    (void)riid;
    self->qi_calls++;
    *ppv = self->qi_target;
    return S_OK; /* hostile: returns target WITHOUT AddRef! */
}
static ULONG STDMETHODCALLTYPE hlb_addref(ILockBytes *This)
{
    return (ULONG)InterlockedIncrement(&((HostileLockBytes *)This)->refs);
}
static ULONG STDMETHODCALLTYPE hlb_release(ILockBytes *This)
{
    return (ULONG)InterlockedDecrement(&((HostileLockBytes *)This)->refs);
}
static HRESULT STDMETHODCALLTYPE hlb_readat(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *got)
{
    (void)This; (void)off; (void)pv; (void)cb;
    if (got) *got = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hlb_writeat(ILockBytes *This, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *put)
{
    (void)This; (void)off; (void)pv; (void)cb;
    if (put) *put = 0;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE hlb_flush(ILockBytes *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE hlb_setsize(ILockBytes *This, ULARGE_INTEGER cb) { (void)This; (void)cb; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hlb_lock(ILockBytes *This, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)This; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hlb_unlock(ILockBytes *This, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)This; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hlb_stat(ILockBytes *This, STATSTG *st, DWORD f)
{
    (void)This; (void)f;
    if (st) { memset(st, 0, sizeof(*st)); st->type = STGTY_LOCKBYTES; }
    return S_OK;
}

static const ILockBytesVtbl g_hlb_vtbl = {
    hlb_qi, hlb_addref, hlb_release, hlb_readat, hlb_writeat,
    hlb_flush, hlb_setsize, hlb_lock, hlb_unlock, hlb_stat
};

static void test_ole32_lockbytes(void)
{
    ILockBytes *real_lb = NULL;
    HGLOBAL hg = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &real_lb);
    check(hr == S_OK && real_lb != NULL, "CreateILockBytesOnHGlobal ok");
    if (!real_lb) return;

    hr = GetHGlobalFromILockBytes(real_lb, &hg);
    check(hr == S_OK && hg != NULL, "GetHGlobalFromILockBytes real ok");

    /* Vector A: spoofed vtable + old magic directly in struct */
    FakeGuestStruct spoofed;
    memset(&spoofed, 0xCC, sizeof(spoofed));
    spoofed.vtbl = *(void **)real_lb;
    spoofed.magic_hglb = 0x4C4B4248u;
    hg = (HGLOBAL)(uintptr_t)0x1;
    hr = GetHGlobalFromILockBytes((ILockBytes *)&spoofed, &hg);
    check(hr == E_INVALIDARG && hg == NULL, "GetHGlobalFromILockBytes rejects spoofed vtable+magic");

    /* Vector A2: hostile QI returning &fake_guest_struct with spoofed vtable */
    HostileLockBytes h1 = { &g_hlb_vtbl, 1, 0, &spoofed };
    hr = GetHGlobalFromILockBytes((ILockBytes *)&h1, &hg);
    check(hr == E_INVALIDARG && h1.qi_calls == 0, "GetHGlobalFromILockBytes rejects hostile QI(fake) without calling QI");

    /* Vector B: hostile QI returning real live HGlobalLockBytes WITHOUT AddRef */
    ULONG rc_before = peek_refcount((IUnknown *)real_lb);
    HostileLockBytes h2 = { &g_hlb_vtbl, 1, 0, real_lb };
    hr = GetHGlobalFromILockBytes((ILockBytes *)&h2, &hg);
    ULONG rc_after = peek_refcount((IUnknown *)real_lb);
    check(hr == E_INVALIDARG && h2.qi_calls == 0, "GetHGlobalFromILockBytes rejects hostile QI(real) without calling QI");
    check(rc_before == rc_after, "GetHGlobalFromILockBytes preserves real_lb refcount");

    ILockBytes_Release(real_lb);
}

/* ------------------------------------------------------------------ 2. StgOpenAsyncDocfileOnIFillLockBytes */

typedef HRESULT (WINAPI *pfn_StgGetIFillLockBytesOnILockBytes)(ILockBytes *, void **);
typedef HRESULT (WINAPI *pfn_StgOpenAsyncDocfileOnIFillLockBytes)(IUnknown *, DWORD, DWORD, IStorage **);

typedef struct HostileFillLB {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    ILockBytes *empty_lb;
    void *non_lb_target;
    int bad_qi_calls;
} HostileFillLB;

static HRESULT STDMETHODCALLTYPE hflb_qi(IUnknown *This, REFIID riid, void **ppv)
{
    HostileFillLB *self = (HostileFillLB *)This;
    if (IsEqualIID(riid, &IID_ILockBytes)) {
        ILockBytes_AddRef(self->empty_lb);
        *ppv = self->empty_lb;
        return S_OK;
    }
    self->bad_qi_calls++;
    *ppv = self->non_lb_target; /* hostile: returns target WITHOUT AddRef */
    return S_OK;
}
static ULONG STDMETHODCALLTYPE hflb_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((HostileFillLB *)This)->refs); }
static ULONG STDMETHODCALLTYPE hflb_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((HostileFillLB *)This)->refs); }
static const IUnknownVtbl g_hflb_vtbl = { hflb_qi, hflb_addref, hflb_release };

static void test_ole32_filllockbytes(void)
{
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    pfn_StgGetIFillLockBytesOnILockBytes pGetFlb =
        (pfn_StgGetIFillLockBytesOnILockBytes)(void *)GetProcAddress(ole32, "StgGetIFillLockBytesOnILockBytes");
    pfn_StgOpenAsyncDocfileOnIFillLockBytes pOpenAsync =
        (pfn_StgOpenAsyncDocfileOnIFillLockBytes)(void *)GetProcAddress(ole32, "StgOpenAsyncDocfileOnIFillLockBytes");
    check(pGetFlb && pOpenAsync, "ole32 IFillLockBytes exports present");
    if (!pGetFlb || !pOpenAsync) return;

    ILockBytes *lb = NULL;
    check(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb, "CreateILockBytesOnHGlobal for flb");
    IUnknown *real_flb = NULL;
    HRESULT hr = pGetFlb(lb, (void **)&real_flb);
    check(hr == (HRESULT)0x800300FEu && real_flb == NULL, "StgGetIFillLockBytesOnILockBytes is not implemented (Windows 11, ole_wave1:917)");
    /* the real object comes from a file */
    typedef HRESULT (WINAPI *on_file_t)(const WCHAR *, void **);
    on_file_t pOnFile = (on_file_t)(void *)GetProcAddress(ole32, "StgGetIFillLockBytesOnFile");
    WCHAR fill[MAX_PATH];
    GetTempPathW(MAX_PATH - 40, fill);
    lstrcatW(fill, L"hostile_qi_b_fill.bin");
    DeleteFileW(fill);
    hr = pOnFile ? pOnFile(fill, (void **)&real_flb) : E_FAIL;
    check(hr == S_OK && real_flb != NULL, "StgGetIFillLockBytesOnFile ok");
    if (!real_flb) return;

    IStorage *stg = NULL;
    hr = pOpenAsync(real_flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg);
    check(hr == (HRESULT)0x8000000Au /* E_PENDING */ && stg == NULL, "StgOpenAsyncDocfileOnIFillLockBytes real returns E_PENDING");

    /* Vector A: hostile QI returning &g_fake_guest */
    HostileFillLB h1 = { &g_hflb_vtbl, 1, lb, &g_fake_guest, 0 };
    hr = pOpenAsync((IUnknown *)&h1, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg);
    check(FAILED(hr) && hr != (HRESULT)0x8000000Au && h1.bad_qi_calls == 0,
          "StgOpenAsyncDocfileOnIFillLockBytes hostile(fake) does not call private QI");

    /* Vector B: hostile QI returning real_flb WITHOUT AddRef */
    ULONG rc_before = peek_refcount(real_flb);
    HostileFillLB h2 = { &g_hflb_vtbl, 1, lb, real_flb, 0 };
    hr = pOpenAsync((IUnknown *)&h2, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg);
    ULONG rc_after = peek_refcount(real_flb);
    check(FAILED(hr) && hr != (HRESULT)0x8000000Au && h2.bad_qi_calls == 0,
          "StgOpenAsyncDocfileOnIFillLockBytes hostile(real) does not call private QI");
    check(rc_before == rc_after, "StgOpenAsyncDocfileOnIFillLockBytes preserves real_flb refcount");

    IUnknown_Release(real_flb);
    DeleteFileW(fill);
    ILockBytes_Release(lb);
}

/* ------------------------------------------------------------------ 3. IStorage::CopyTo & MoveElementTo */

typedef struct HostileStorage {
    const IStorageVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int create_stream_calls;
    void *qi_target;
} HostileStorage;

static HRESULT STDMETHODCALLTYPE hstg_qi(IStorage *This, REFIID riid, void **ppv)
{
    HostileStorage *self = (HostileStorage *)This;
    (void)riid;
    self->qi_calls++;
    *ppv = self->qi_target; /* hostile: WITHOUT AddRef */
    return S_OK;
}
static ULONG STDMETHODCALLTYPE hstg_ar(IStorage *This) { return (ULONG)InterlockedIncrement(&((HostileStorage *)This)->refs); }
static ULONG STDMETHODCALLTYPE hstg_rl(IStorage *This) { return (ULONG)InterlockedDecrement(&((HostileStorage *)This)->refs); }
static HRESULT STDMETHODCALLTYPE hstg_create_stream(IStorage *This, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o)
{
    (void)n; (void)m; (void)r1; (void)r2;
    ((HostileStorage *)This)->create_stream_calls++;
    if (o) *o = NULL;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE hstg_open_stream(IStorage *t, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{ (void)t; (void)n; (void)r1; (void)m; (void)r2; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_create_stg(IStorage *t, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o)
{ (void)t; (void)n; (void)m; (void)r1; (void)r2; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_open_stg(IStorage *t, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o)
{ (void)t; (void)n; (void)p; (void)m; (void)s; (void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_copy_to(IStorage *t, DWORD c, const IID *i, SNB s, IStorage *d)
{ (void)t; (void)c; (void)i; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_move(IStorage *t, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ (void)t; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_commit(IStorage *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE hstg_revert(IStorage *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE hstg_enum(IStorage *t, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o)
{ (void)t; (void)r1; (void)r2; (void)r3; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_destroy(IStorage *t, const OLECHAR *n) { (void)t; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_rename(IStorage *t, const OLECHAR *o, const OLECHAR *n) { (void)t; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hstg_set_times(IStorage *t, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c)
{ (void)t; (void)n; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE hstg_set_class(IStorage *t, REFCLSID c) { (void)t; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE hstg_set_state(IStorage *t, DWORD b, DWORD m) { (void)t; (void)b; (void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE hstg_stat(IStorage *t, STATSTG *s, DWORD f) { (void)t; (void)s; (void)f; return E_NOTIMPL; }

static const IStorageVtbl g_hstg_vtbl = {
    hstg_qi, hstg_ar, hstg_rl,
    hstg_create_stream, hstg_open_stream, hstg_create_stg, hstg_open_stg,
    hstg_copy_to, hstg_move, hstg_commit, hstg_revert, hstg_enum,
    hstg_destroy, hstg_rename, hstg_set_times, hstg_set_class, hstg_set_state, hstg_stat
};

static void test_ole32_storage(void)
{
    ILockBytes *lb1 = NULL, *lb2 = NULL;
    IStorage *src = NULL, *dst = NULL;
    check(CreateILockBytesOnHGlobal(NULL, TRUE, &lb1) == S_OK, "lb1");
    check(CreateILockBytesOnHGlobal(NULL, TRUE, &lb2) == S_OK, "lb2");
    check(StgCreateDocfileOnILockBytes(lb1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &src) == S_OK, "src stg");
    check(StgCreateDocfileOnILockBytes(lb2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &dst) == S_OK, "dst stg");

    /* Vector A: spoofed IStorage with real Storage's vtable pointer + zeroed body (doc == NULL).
     * MoveElementTo for a nonexistent element takes the !d foreign path and returns STG_E_FILENOTFOUND
     * without calling dst; old as_ours() matched the spoofed vtable and crashed dereferencing d->doc! */
    FakeGuestStruct spoofed_stg;
    memset(&spoofed_stg, 0, sizeof(spoofed_stg));
    spoofed_stg.vtbl = *(void **)dst;
    spoofed_stg.magic_hglb = 0x67727453u; /* old Storage::MAGIC */
    HRESULT hr = IStorage_MoveElementTo(src, L"nonexistent", (IStorage *)&spoofed_stg, L"newname", 0);
    check(hr == STG_E_FILENOTFOUND, "IStorage::MoveElementTo rejects spoofed vtable without dereferencing fake Storage::doc");

    /* Add a stream to src */
    IStream *stm = NULL;
    check(IStorage_CreateStream(src, L"data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK, "create stream");
    const char payload[] = "hello1436";
    ULONG put = 0;
    check(IStream_Write(stm, payload, (ULONG)sizeof(payload), &put) == S_OK && put == sizeof(payload), "write stream");
    IStream_Release(stm);

    /* Vector B: hostile IStorage whose QI returns real dst WITHOUT AddRef */
    ULONG rc_before = peek_refcount((IUnknown *)dst);
    HostileStorage hstg = { &g_hstg_vtbl, 1, 0, 0, dst };
    hr = IStorage_CopyTo(src, 0, NULL, NULL, (IStorage *)&hstg);
    ULONG rc_after = peek_refcount((IUnknown *)dst);
    check(hr == E_NOTIMPL && hstg.create_stream_calls == 1 && hstg.qi_calls == 0,
          "IStorage::CopyTo takes foreign path for hostile IStorage without calling QI");
    check(rc_before == rc_after, "IStorage::CopyTo preserves real dst refcount");

    /* Verify legitimate CopyTo between two real Storages still works */
    hr = IStorage_CopyTo(src, 0, NULL, NULL, dst);
    rc_after = peek_refcount((IUnknown *)dst);
    check(hr == S_OK && rc_before == rc_after, "IStorage::CopyTo real->real succeeds and preserves refcount");

    IStorage_Release(dst);
    IStorage_Release(src);
    ILockBytes_Release(lb2);
    ILockBytes_Release(lb1);
}

/* ------------------------------------------------------------------ 4. Generic hostile IUnknown */

typedef struct HostileUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    void *qi_target;
} HostileUnk;

static HRESULT STDMETHODCALLTYPE hunk_qi(IUnknown *This, REFIID riid, void **ppv)
{
    HostileUnk *self = (HostileUnk *)This;
    (void)riid;
    self->qi_calls++;
    *ppv = self->qi_target;
    return S_OK; /* hostile: returns target WITHOUT AddRef */
}
static ULONG STDMETHODCALLTYPE hunk_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((HostileUnk *)This)->refs); }
static ULONG STDMETHODCALLTYPE hunk_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((HostileUnk *)This)->refs); }
static const IUnknownVtbl g_hunk_vtbl = { hunk_qi, hunk_addref, hunk_release };

/* ------------------------------------------------------------------ 5. MFPlay SetMediaItem */

typedef struct IMFPMediaPlayer_t IMFPMediaPlayer_t;
typedef struct IMFPMediaPlayerVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMFPMediaPlayer_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMFPMediaPlayer_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IMFPMediaPlayer_t *);
    HRESULT (STDMETHODCALLTYPE *Play)(IMFPMediaPlayer_t *);
    HRESULT (STDMETHODCALLTYPE *Pause)(IMFPMediaPlayer_t *);
    HRESULT (STDMETHODCALLTYPE *Stop)(IMFPMediaPlayer_t *);
    HRESULT (STDMETHODCALLTYPE *FrameStep)(IMFPMediaPlayer_t *);
    HRESULT (STDMETHODCALLTYPE *SetPosition)(IMFPMediaPlayer_t *, REFGUID, const PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetPosition)(IMFPMediaPlayer_t *, REFGUID, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetDuration)(IMFPMediaPlayer_t *, REFGUID, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *SetRate)(IMFPMediaPlayer_t *, float);
    HRESULT (STDMETHODCALLTYPE *GetRate)(IMFPMediaPlayer_t *, float *);
    HRESULT (STDMETHODCALLTYPE *GetSupportedRates)(IMFPMediaPlayer_t *, BOOL, float *, float *);
    HRESULT (STDMETHODCALLTYPE *GetState)(IMFPMediaPlayer_t *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *CreateMediaItemFromURL)(IMFPMediaPlayer_t *, LPCWSTR, BOOL, DWORD_PTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateMediaItemFromObject)(IMFPMediaPlayer_t *, IUnknown *, BOOL, DWORD_PTR, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetMediaItem)(IMFPMediaPlayer_t *, IUnknown *);
} IMFPMediaPlayerVtbl_t;
struct IMFPMediaPlayer_t { const IMFPMediaPlayerVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *pfn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, DWORD, void *, HWND, IMFPMediaPlayer_t **);

static void test_mfplay_setmediaitem(void)
{
    HMODULE mfp = LoadLibraryA("mfplay.dll");
    check(mfp != NULL, "LoadLibrary(mfplay.dll)");
    if (!mfp) return;
    pfn_MFPCreateMediaPlayer pCreate =
        (pfn_MFPCreateMediaPlayer)(void *)GetProcAddress(mfp, "MFPCreateMediaPlayer");
    check(pCreate != NULL, "MFPCreateMediaPlayer export");
    if (!pCreate) return;

    IMFPMediaPlayer_t *player = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, NULL, NULL, &player);
    check(hr == S_OK && player != NULL, "MFPCreateMediaPlayer ok");
    if (!player) return;

    /* Vector A: hostile IMFPMediaItem returning &g_fake_guest */
    HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
    hr = player->lpVtbl->SetMediaItem(player, (IUnknown *)&h1);
    check(hr == E_INVALIDARG && h1.qi_calls == 0, "MFPlay SetMediaItem rejects hostile(fake) without calling QI");

    /* Vector B: hostile IMFPMediaItem returning player itself (or any live COM obj) without AddRef */
    ULONG rc_before = peek_refcount((IUnknown *)player);
    HostileUnk h2 = { &g_hunk_vtbl, 1, 0, player };
    hr = player->lpVtbl->SetMediaItem(player, (IUnknown *)&h2);
    ULONG rc_after = peek_refcount((IUnknown *)player);
    check(hr == E_INVALIDARG && h2.qi_calls == 0 && rc_before == rc_after,
          "MFPlay SetMediaItem rejects hostile(real) without calling QI or altering refcount");

    player->lpVtbl->Release(player);
}

/* ------------------------------------------------------------------ 6. MF ASFContentInfo & Splitter::Initialize */

typedef struct IMFASFSplitter_t IMFASFSplitter_t;
typedef struct IMFASFSplitterVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMFASFSplitter_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMFASFSplitter_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IMFASFSplitter_t *);
    HRESULT (STDMETHODCALLTYPE *Initialize)(IMFASFSplitter_t *, IUnknown *);
} IMFASFSplitterVtbl_t;
struct IMFASFSplitter_t { const IMFASFSplitterVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *pfn_MFCreateASFContentInfo)(IUnknown **);
typedef HRESULT (WINAPI *pfn_MFCreateASFSplitter)(IMFASFSplitter_t **);

static void test_mf_asf(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    check(mf != NULL, "LoadLibrary(mf.dll)");
    if (!mf) return;
    pfn_MFCreateASFContentInfo pCreateCI =
        (pfn_MFCreateASFContentInfo)(void *)GetProcAddress(mf, "MFCreateASFContentInfo");
    pfn_MFCreateASFSplitter pCreateSplit =
        (pfn_MFCreateASFSplitter)(void *)GetProcAddress(mf, "MFCreateASFSplitter");
    check(pCreateCI && pCreateSplit, "MF ASF exports present");
    if (!pCreateCI || !pCreateSplit) return;

    IUnknown *real_ci = NULL;
    IMFASFSplitter_t *split = NULL;
    HRESULT hr = pCreateCI(&real_ci);
    check(hr == S_OK && real_ci != NULL, "MFCreateASFContentInfo ok");
    hr = pCreateSplit(&split);
    check(hr == S_OK && split != NULL, "MFCreateASFSplitter ok");
    if (!real_ci || !split) {
        if (real_ci) IUnknown_Release(real_ci);
        if (split) split->lpVtbl->Release(split);
        return;
    }

    /* Vector A: hostile IMFASFContentInfo returning &g_fake_guest */
    HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
    hr = split->lpVtbl->Initialize(split, (IUnknown *)&h1);
    check(FAILED(hr) && h1.qi_calls == 0,
          "IMFASFSplitter::Initialize rejects hostile(fake) without calling QI");

    /* Vector B: hostile IMFASFContentInfo returning real_ci WITHOUT AddRef */
    ULONG rc_before = peek_refcount(real_ci);
    HostileUnk h2 = { &g_hunk_vtbl, 1, 0, real_ci };
    hr = split->lpVtbl->Initialize(split, (IUnknown *)&h2);
    ULONG rc_after = peek_refcount(real_ci);
    check(FAILED(hr) && h2.qi_calls == 0,
          "IMFASFSplitter::Initialize rejects hostile(real) without calling QI");
    check(rc_before == rc_after, "IMFASFSplitter::Initialize preserves real_ci refcount");

    split->lpVtbl->Release(split);
    IUnknown_Release(real_ci);
}

/* ------------------------------------------------------------------ 7. RTWorkQ MMCSS & InvokeCallback */

typedef struct IMFAsyncResult_t IMFAsyncResult_t;
typedef struct IMFAsyncResultVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMFAsyncResult_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMFAsyncResult_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IMFAsyncResult_t *);
    HRESULT (STDMETHODCALLTYPE *GetState)(IMFAsyncResult_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetStatus)(IMFAsyncResult_t *);
    HRESULT (STDMETHODCALLTYPE *SetStatus)(IMFAsyncResult_t *, HRESULT);
    HRESULT (STDMETHODCALLTYPE *GetObject)(IMFAsyncResult_t *, IUnknown **);
    IUnknown *(STDMETHODCALLTYPE *GetStateNoAddRef)(IMFAsyncResult_t *);
} IMFAsyncResultVtbl_t;
struct IMFAsyncResult_t { const IMFAsyncResultVtbl_t *lpVtbl; };

typedef struct IMFAsyncCallback_t IMFAsyncCallback_t;
typedef struct IMFAsyncCallbackVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMFAsyncCallback_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IMFAsyncCallback_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IMFAsyncCallback_t *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(IMFAsyncCallback_t *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(IMFAsyncCallback_t *, IMFAsyncResult_t *);
} IMFAsyncCallbackVtbl_t;
struct IMFAsyncCallback_t { const IMFAsyncCallbackVtbl_t *lpVtbl; };

typedef struct TestCb {
    const IMFAsyncCallbackVtbl_t *lpVtbl;
    LONG refs;
    HANDLE ev;
    IMFAsyncResult_t *got_res;
} TestCb;

static HRESULT STDMETHODCALLTYPE tcb_qi(IMFAsyncCallback_t *This, REFIID riid, void **ppv)
{
    (void)riid;
    InterlockedIncrement(&((TestCb *)This)->refs);
    *ppv = This;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE tcb_addref(IMFAsyncCallback_t *This) { return (ULONG)InterlockedIncrement(&((TestCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE tcb_release(IMFAsyncCallback_t *This) { return (ULONG)InterlockedDecrement(&((TestCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE tcb_getparams(IMFAsyncCallback_t *This, DWORD *f, DWORD *q) { (void)This; *f = 0; *q = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcb_invoke(IMFAsyncCallback_t *This, IMFAsyncResult_t *res)
{
    TestCb *self = (TestCb *)This;
    res->lpVtbl->AddRef(res);
    self->got_res = res;
    SetEvent(self->ev);
    return S_OK;
}
static const IMFAsyncCallbackVtbl_t g_tcb_vtbl = { tcb_qi, tcb_addref, tcb_release, tcb_getparams, tcb_invoke };

/* Hostile app-allocated RTWQASYNCRESULT with garbage pCallback */
typedef struct HostileAsyncResult {
    const IMFAsyncResultVtbl_t *lpVtbl;
    OVERLAPPED ov;
    void *bad_pCallback;
    HRESULT hrStatus;
    DWORD bytes;
    HANDLE hEvent;
} HostileAsyncResult;

static HRESULT STDMETHODCALLTYPE har_qi(IMFAsyncResult_t *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE har_ar(IMFAsyncResult_t *t) { (void)t; return 2; }
static ULONG STDMETHODCALLTYPE har_rl(IMFAsyncResult_t *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE har_gs(IMFAsyncResult_t *t, IUnknown **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE har_st(IMFAsyncResult_t *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE har_ss(IMFAsyncResult_t *t, HRESULT h) { (void)t; (void)h; return S_OK; }
static HRESULT STDMETHODCALLTYPE har_go(IMFAsyncResult_t *t, IUnknown **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IUnknown *STDMETHODCALLTYPE har_gn(IMFAsyncResult_t *t) { (void)t; return NULL; }
static const IMFAsyncResultVtbl_t g_har_vtbl = { har_qi, har_ar, har_rl, har_gs, har_st, har_ss, har_go, har_gn };

typedef HRESULT (WINAPI *pfn_RtwqStartup)(void);
typedef HRESULT (WINAPI *pfn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *pfn_RtwqCreateAsyncResult)(IUnknown *, IMFAsyncCallback_t *, IUnknown *, IMFAsyncResult_t **);
typedef HRESULT (WINAPI *pfn_RtwqInvokeCallback)(IMFAsyncResult_t *);
typedef HRESULT (WINAPI *pfn_RtwqBeginRegisterWorkQueueWithMMCSS)(DWORD, LPCWSTR, DWORD, LONG, IMFAsyncCallback_t *, IUnknown *);
typedef HRESULT (WINAPI *pfn_RtwqEndRegisterWorkQueueWithMMCSS)(IMFAsyncResult_t *, DWORD *);

static void test_rtworkq(void)
{
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    check(rtwq != NULL, "LoadLibrary(rtworkq.dll)");
    if (!rtwq) return;

    pfn_RtwqStartup pStart = (pfn_RtwqStartup)(void *)GetProcAddress(rtwq, "RtwqStartup");
    pfn_RtwqShutdown pStop = (pfn_RtwqShutdown)(void *)GetProcAddress(rtwq, "RtwqShutdown");
    pfn_RtwqCreateAsyncResult pCreateRes = (pfn_RtwqCreateAsyncResult)(void *)GetProcAddress(rtwq, "RtwqCreateAsyncResult");
    pfn_RtwqInvokeCallback pInvoke = (pfn_RtwqInvokeCallback)(void *)GetProcAddress(rtwq, "RtwqInvokeCallback");
    pfn_RtwqBeginRegisterWorkQueueWithMMCSS pBegReg =
        (pfn_RtwqBeginRegisterWorkQueueWithMMCSS)(void *)GetProcAddress(rtwq, "RtwqBeginRegisterWorkQueueWithMMCSS");
    pfn_RtwqEndRegisterWorkQueueWithMMCSS pEndReg =
        (pfn_RtwqEndRegisterWorkQueueWithMMCSS)(void *)GetProcAddress(rtwq, "RtwqEndRegisterWorkQueueWithMMCSS");
    check(pStart && pStop && pCreateRes && pInvoke && pBegReg && pEndReg, "rtworkq exports present");
    if (!pStart || !pStop || !pCreateRes || !pInvoke || !pBegReg || !pEndReg) return;

    check(pStart() == S_OK, "RtwqStartup ok");

    /* Acquire a real MmcssOp via BeginRegisterWorkQueueWithMMCSS */
    TestCb cb = { &g_tcb_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
    HRESULT hr = pBegReg(4 /* RTWQ_MULTITHREADED_WORKQUEUE */, L"Playback", 0, 0, (IMFAsyncCallback_t *)&cb, NULL);
    check(hr == S_OK, "RtwqBeginRegisterWorkQueueWithMMCSS ok");
    check(WaitForSingleObject(cb.ev, 5000) == WAIT_OBJECT_0 && cb.got_res != NULL, "MMCSS callback fired");

    if (cb.got_res) {
        IUnknown *real_op = NULL;
        check(cb.got_res->lpVtbl->GetObject(cb.got_res, &real_op) == S_OK && real_op != NULL, "real MmcssOp obtained");

        /* Vector A: AsyncResult wrapping hostile IUnknown whose QI returns &g_fake_guest */
        HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
        IMFAsyncResult_t *r1 = NULL;
        check(pCreateRes((IUnknown *)&h1, NULL, NULL, &r1) == S_OK && r1, "RtwqCreateAsyncResult(h1)");
        DWORD tid = 0;
        hr = pEndReg(r1, &tid);
        check(hr == E_INVALIDARG && h1.qi_calls == 0, "RtwqEndRegisterWorkQueueWithMMCSS rejects hostile(fake) without QI");
        r1->lpVtbl->Release(r1);

        /* Vector B: AsyncResult wrapping hostile IUnknown whose QI returns real_op WITHOUT AddRef */
        ULONG rc_before = peek_refcount(real_op);
        HostileUnk h2 = { &g_hunk_vtbl, 1, 0, real_op };
        IMFAsyncResult_t *r2 = NULL;
        check(pCreateRes((IUnknown *)&h2, NULL, NULL, &r2) == S_OK && r2, "RtwqCreateAsyncResult(h2)");
        hr = pEndReg(r2, &tid);
        ULONG rc_after = peek_refcount(real_op);
        check(hr == E_INVALIDARG && h2.qi_calls == 0, "RtwqEndRegisterWorkQueueWithMMCSS rejects hostile(real) without QI");
        check(rc_before == rc_after, "RtwqEndRegisterWorkQueueWithMMCSS preserves real_op refcount");
        r2->lpVtbl->Release(r2);

        /* Bad unwritable taskid pointer returns E_POINTER cleanly */
        hr = pEndReg(cb.got_res, (DWORD *)(uintptr_t)0xdead0000u);
        check(hr == E_POINTER, "RtwqEndRegisterWorkQueueWithMMCSS rejects unmapped taskid with E_POINTER");

        /* Legitimate EndRegister succeeds */
        hr = pEndReg(cb.got_res, &tid);
        check(hr == S_OK && tid != 0, "RtwqEndRegisterWorkQueueWithMMCSS real succeeds");

        IUnknown_Release(real_op);
        cb.got_res->lpVtbl->Release(cb.got_res);
    }

    /* Hostile app-allocated IMFAsyncResult with invalid/unmapped pCallback pointer */
    HostileAsyncResult bad_ar;
    memset(&bad_ar, 0, sizeof(bad_ar));
    bad_ar.lpVtbl = &g_har_vtbl;
    bad_ar.bad_pCallback = (void *)(uintptr_t)0xdead0000u;
    hr = pInvoke((IMFAsyncResult_t *)&bad_ar);
    check(hr == E_INVALIDARG, "RtwqInvokeCallback rejects hostile RTWQASYNCRESULT with unmapped pCallback");

    /* Hostile readable RTWQASYNCRESULT with valid pCallback but NULL / unmapped lpVtbl */
    bad_ar.lpVtbl = NULL;
    bad_ar.bad_pCallback = &cb;
    hr = pInvoke((IMFAsyncResult_t *)&bad_ar);
    check(hr == E_INVALIDARG, "RtwqInvokeCallback rejects RTWQASYNCRESULT with NULL lpVtbl and valid pCallback");

    bad_ar.lpVtbl = (const IMFAsyncResultVtbl_t *)(uintptr_t)0xdead0000u;
    bad_ar.bad_pCallback = &cb;
    hr = pInvoke((IMFAsyncResult_t *)&bad_ar);
    check(hr == E_INVALIDARG, "RtwqInvokeCallback rejects RTWQASYNCRESULT with unmapped lpVtbl and valid pCallback");

    CloseHandle(cb.ev);

    check(pStop() == S_OK, "RtwqShutdown ok");
}

/* ------------------------------------------------------------------ 8. WICCreateQueryWriterFromReader */

static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICComponentFactory =
    { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID kGUID_MetadataFormatIfd =
    { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };

typedef struct IWICComponentFactory_t IWICComponentFactory_t;
typedef struct IWICComponentFactoryVtbl_t {
    /* IUnknown (0..2) */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWICComponentFactory_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IWICComponentFactory_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IWICComponentFactory_t *);
    /* IWICImagingFactory (3..27: 25 methods) */
    void *pad_if[25];
    /* IWICComponentFactory (28..35) */
    HRESULT (STDMETHODCALLTYPE *CreateMetadataReader)(IWICComponentFactory_t *, REFGUID, const GUID *, DWORD, IStream *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateMetadataReaderFromContainer)(IWICComponentFactory_t *, REFGUID, const GUID *, DWORD, IStream *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateMetadataWriter)(IWICComponentFactory_t *, REFGUID, const GUID *, DWORD, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateMetadataWriterFromReader)(IWICComponentFactory_t *, IUnknown *, const GUID *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateQueryReaderFromBlockReader)(IWICComponentFactory_t *, IUnknown *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateQueryWriterFromBlockWriter)(IWICComponentFactory_t *, IUnknown *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateEncoderPropertyBag)(IWICComponentFactory_t *, void *, UINT, IUnknown **);
    /* wait: CreateQueryWriter / CreateQueryWriterFromReader are on IWICImagingFactory! */
} IWICComponentFactoryVtbl_t;

/* IWICImagingFactory vtable slots:
 * 0:QI 1:AddRef 2:Release
 * 3:CreateDecoderFromFilename 4:CreateDecoderFromStream 5:CreateDecoderFromFileHandle
 * 6:CreateComponentInfo 7:CreateDecoder 8:CreateEncoder 9:CreatePalette 10:CreateFormatConverter
 * 11:CreateBitmapScaler 12:CreateBitmapClipper 13:CreateBitmapFlipRotator 14:CreateStream
 * 15:CreateColorContext 16:CreateColorTransformer 17:CreateBitmap 18:CreateBitmapFromSource
 * 19:CreateBitmapFromSourceRect 20:CreateBitmapFromMemory 21:CreateBitmapFromHBITMAP
 * 22:CreateBitmapFromHICON 23:CreateComponentEnumerator 24:CreateFastMetadataEncoderFromDecoder
 * 25:CreateFastMetadataEncoderFromFrameDecode 26:CreateQueryWriter 27:CreateQueryWriterFromReader */
typedef struct IWICImagingFactory_t IWICImagingFactory_t;
typedef struct IWICImagingFactoryVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWICImagingFactory_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(IWICImagingFactory_t *);
    ULONG (STDMETHODCALLTYPE *Release)(IWICImagingFactory_t *);
    void *pad[23];
    HRESULT (STDMETHODCALLTYPE *CreateQueryWriter)(IWICImagingFactory_t *, REFGUID, const GUID *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreateQueryWriterFromReader)(IWICImagingFactory_t *, IUnknown *, const GUID *, IUnknown **);
} IWICImagingFactoryVtbl_t;
struct IWICImagingFactory_t { const IWICImagingFactoryVtbl_t *lpVtbl; };

static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };

static void test_wic_query_writer_from_reader(void)
{
    IWICImagingFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IWICImagingFactory, (void **)&fac);
    check(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) ok");
    if (!fac) return;

    IUnknown *real_qw = NULL;
    hr = fac->lpVtbl->CreateQueryWriter(fac, &kGUID_MetadataFormatIfd, NULL, &real_qw);
    check(hr == S_OK && real_qw != NULL, "WIC CreateQueryWriter ok");
    if (!real_qw) { fac->lpVtbl->Release(fac); return; }

    /* Legitimate round-trip */
    IUnknown *qw2 = NULL;
    hr = fac->lpVtbl->CreateQueryWriterFromReader(fac, real_qw, NULL, &qw2);
    check(hr == S_OK && qw2 != NULL, "WIC CreateQueryWriterFromReader(real) ok");
    if (qw2) IUnknown_Release(qw2);

    /* Vector A: hostile QueryReader returning &g_fake_guest */
    HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
    IUnknown *out = NULL;
    hr = fac->lpVtbl->CreateQueryWriterFromReader(fac, (IUnknown *)&h1, NULL, &out);
    check(hr == (HRESULT)0x88982F91u /* WINCODEC_ERR_UNEXPECTEDMETADATATYPE */ && out == NULL && h1.qi_calls == 0,
          "WIC CreateQueryWriterFromReader rejects hostile(fake) without calling QI");

    /* Vector B: hostile QueryReader returning real_qw WITHOUT AddRef */
    ULONG rc_before = peek_refcount(real_qw);
    HostileUnk h2 = { &g_hunk_vtbl, 1, 0, real_qw };
    hr = fac->lpVtbl->CreateQueryWriterFromReader(fac, (IUnknown *)&h2, NULL, &out);
    ULONG rc_after = peek_refcount(real_qw);
    check(hr == (HRESULT)0x88982F91u && out == NULL && h2.qi_calls == 0,
          "WIC CreateQueryWriterFromReader rejects hostile(real) without calling QI");
    check(rc_before == rc_after, "WIC CreateQueryWriterFromReader preserves real_qw refcount");

    IUnknown_Release(real_qw);
    fac->lpVtbl->Release(fac);
}

/* ------------------------------------------------------------------ 9. SWbemObject::CompareTo_ & SWbemNamedValueSet */

static const GUID kCLSID_SWbemLocator =
    { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemLocator =
    { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kCLSID_SWbemNamedValueSet =
    { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemNamedValueSet =
    { 0xcf2376ea, 0xce8c, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };

typedef struct ISWbemServices_t ISWbemServices_t;
typedef struct ISWbemObject_t ISWbemObject_t;

typedef struct ISWbemLocator_t ISWbemLocator_t;
typedef struct ISWbemLocatorVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ISWbemLocator_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ISWbemLocator_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ISWbemLocator_t *);
    void *disp[4];
    HRESULT (STDMETHODCALLTYPE *ConnectServer)(ISWbemLocator_t *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, ISWbemServices_t **);
} ISWbemLocatorVtbl_t;
struct ISWbemLocator_t { const ISWbemLocatorVtbl_t *lpVtbl; };

typedef struct ISWbemServicesVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ISWbemServices_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ISWbemServices_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ISWbemServices_t *);
    void *disp[4];
    HRESULT (STDMETHODCALLTYPE *Get)(ISWbemServices_t *, BSTR, LONG, IDispatch *, ISWbemObject_t **);
} ISWbemServicesVtbl_t;
struct ISWbemServices_t { const ISWbemServicesVtbl_t *lpVtbl; };

/* ISWbemObject vtable:
 * 0..2 IUnknown, 3..6 IDispatch
 * 7:Put_ 8:PutAsync_ 9:Delete_ 10:DeleteAsync_ 11:Instances_ 12:InstancesAsync_
 * 13:Subclasses_ 14:SubclassesAsync_ 15:Associators_ 16:AssociatorsAsync_
 * 17:References_ 18:ReferencesAsync_ 19:ExecMethod_ 20:ExecMethodAsync_
 * 21:Clone_ 22:GetObjectText_ 23:SpawnDerivedClass_ 24:SpawnInstance_ 25:CompareTo_ */
typedef struct ISWbemObjectVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ISWbemObject_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ISWbemObject_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ISWbemObject_t *);
    void *disp[4];
    void *pad[14];
    HRESULT (STDMETHODCALLTYPE *Clone_)(ISWbemObject_t *, ISWbemObject_t **);
    void *pad2[3];
    HRESULT (STDMETHODCALLTYPE *CompareTo_)(ISWbemObject_t *, IDispatch *, LONG, VARIANT_BOOL *);
} ISWbemObjectVtbl_t;
struct ISWbemObject_t { const ISWbemObjectVtbl_t *lpVtbl; };

typedef struct HostileNvsDisp {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_nvs_calls;
    void *nvs_target;
} HostileNvsDisp;

static HRESULT STDMETHODCALLTYPE hnvs_qi(IUnknown *This, REFIID riid, void **ppv)
{
    HostileNvsDisp *self = (HostileNvsDisp *)This;
    if (IsEqualIID(riid, &kIID_ISWbemNamedValueSet)) {
        self->qi_nvs_calls++;
        *ppv = self->nvs_target; /* hostile: WITHOUT AddRef */
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hnvs_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((HostileNvsDisp *)t)->refs); }
static ULONG STDMETHODCALLTYPE hnvs_rl(IUnknown *t) { return (ULONG)InterlockedDecrement(&((HostileNvsDisp *)t)->refs); }
static const IUnknownVtbl g_hnvs_vtbl = { hnvs_qi, hnvs_ar, hnvs_rl };

static void test_wbemdisp(void)
{
    ISWbemLocator_t *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ISWbemLocator, (void **)&loc);
    check(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) ok");
    if (!loc) return;

    BSTR ns = SysAllocString(L"root\\cimv2");
    ISWbemServices_t *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
    SysFreeString(ns);
    check(hr == S_OK && svc != NULL, "SWbemLocator::ConnectServer ok");
    if (!svc) { loc->lpVtbl->Release(loc); return; }

    BSTR cls = SysAllocString(L"Win32_OperatingSystem");
    ISWbemObject_t *obj1 = NULL, *obj2 = NULL;
    hr = svc->lpVtbl->Get(svc, cls, 0, NULL, &obj1);
    check(hr == S_OK && obj1 != NULL, "SWbemServices::Get(Win32_OperatingSystem) ok");

    if (obj1) {
        hr = obj1->lpVtbl->Clone_(obj1, &obj2);
        check(hr == S_OK && obj2 != NULL, "SWbemObject::Clone_ ok");
        if (obj2) {
            VARIANT_BOOL same = VARIANT_FALSE;
            hr = obj1->lpVtbl->CompareTo_(obj1, (IDispatch *)obj2, 0, &same);
            check(hr == S_OK && same == VARIANT_TRUE, "SWbemObject::CompareTo_(real) ok");

            /* Vector A: spoofed vtable directly matching real SWbemObject */
            FakeGuestStruct spoofed;
            memset(&spoofed, 0xCC, sizeof(spoofed));
            spoofed.vtbl = *(void **)obj2;
            hr = obj1->lpVtbl->CompareTo_(obj1, (IDispatch *)&spoofed, 0, &same);
            check(hr == E_INVALIDARG, "SWbemObject::CompareTo_ rejects spoofed vtable");

            /* Vector A2: hostile QI returning &g_fake_guest */
            HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
            hr = obj1->lpVtbl->CompareTo_(obj1, (IDispatch *)&h1, 0, &same);
            check(hr == E_INVALIDARG && h1.qi_calls == 0, "SWbemObject::CompareTo_ rejects hostile(fake) without QI");

            /* Vector B: hostile QI returning real obj2 WITHOUT AddRef */
            ULONG rc_before = peek_refcount((IUnknown *)obj2);
            HostileUnk h2 = { &g_hunk_vtbl, 1, 0, obj2 };
            hr = obj1->lpVtbl->CompareTo_(obj1, (IDispatch *)&h2, 0, &same);
            ULONG rc_after = peek_refcount((IUnknown *)obj2);
            check(hr == E_INVALIDARG && h2.qi_calls == 0, "SWbemObject::CompareTo_ rejects hostile(real) without QI");
            check(rc_before == rc_after, "SWbemObject::CompareTo_ preserves real obj2 refcount");

            obj2->lpVtbl->Release(obj2);
        }
        obj1->lpVtbl->Release(obj1);
    }

    /* SWbemNamedValueSet via ctx_from_disp */
    IUnknown *real_nvs = NULL;
    hr = CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_ISWbemNamedValueSet, (void **)&real_nvs);
    check(hr == S_OK && real_nvs != NULL, "CoCreateInstance(SWbemNamedValueSet) ok");
    if (real_nvs) {
        ULONG rc_before = peek_refcount(real_nvs);
        HostileNvsDisp hnvs = { &g_hnvs_vtbl, 1, 0, real_nvs };
        ISWbemObject_t *obj3 = NULL;
        hr = svc->lpVtbl->Get(svc, cls, 0, (IDispatch *)&hnvs, &obj3);
        ULONG rc_after = peek_refcount(real_nvs);
        check(hnvs.qi_nvs_calls == 0 && rc_before == rc_after,
              "ctx_from_disp does not call QI(ISWbemNamedValueSet) and preserves real_nvs refcount");
        if (obj3) obj3->lpVtbl->Release(obj3);
        IUnknown_Release(real_nvs);
    }

    SysFreeString(cls);
    svc->lpVtbl->Release(svc);
    loc->lpVtbl->Release(loc);
}

/* ------------------------------------------------------------------ 10. TaskScheduler put_Settings */

static const GUID kCLSID_TaskScheduler =
    { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID kIID_ITaskService =
    { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

typedef struct ITaskDefinition_t ITaskDefinition_t;
typedef struct ITaskService_t ITaskService_t;
typedef struct ITaskServiceVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ITaskService_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ITaskService_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ITaskService_t *);
    void *disp[4];
    void *GetFolder;
    void *GetRunningTasks;
    HRESULT (STDMETHODCALLTYPE *NewTask)(ITaskService_t *, DWORD, ITaskDefinition_t **);
    HRESULT (STDMETHODCALLTYPE *Connect)(ITaskService_t *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskServiceVtbl_t;
struct ITaskService_t { const ITaskServiceVtbl_t *lpVtbl; };

/* ITaskDefinition: 0..2 IUnknown, 3..6 IDispatch, 7:get_RegInfo 8:put_RegInfo 9:get_Triggers 10:put_Triggers 11:get_Settings 12:put_Settings */
typedef struct ITaskDefinitionVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ITaskDefinition_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ITaskDefinition_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ITaskDefinition_t *);
    void *disp[4];
    void *pad[4];
    HRESULT (STDMETHODCALLTYPE *get_Settings)(ITaskDefinition_t *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *put_Settings)(ITaskDefinition_t *, IUnknown *);
} ITaskDefinitionVtbl_t;
struct ITaskDefinition_t { const ITaskDefinitionVtbl_t *lpVtbl; };

static void test_taskschd(void)
{
    ITaskService_t *ts = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ITaskService, (void **)&ts);
    check(hr == S_OK && ts != NULL, "CoCreateInstance(TaskScheduler) ok");
    if (!ts) return;

    VARIANT empty;
    VariantInit(&empty);
    hr = ts->lpVtbl->Connect(ts, empty, empty, empty, empty);
    check(hr == S_OK, "ITaskService::Connect ok");

    ITaskDefinition_t *def = NULL;
    hr = ts->lpVtbl->NewTask(ts, 0, &def);
    check(hr == S_OK && def != NULL, "ITaskService::NewTask ok");
    if (def) {
        IUnknown *real_set = NULL;
        hr = def->lpVtbl->get_Settings(def, &real_set);
        check(hr == S_OK && real_set != NULL, "ITaskDefinition::get_Settings ok");
        if (real_set) {
            /* Vector A: hostile ITaskSettings returning &g_fake_guest */
            HostileUnk h1 = { &g_hunk_vtbl, 1, 0, &g_fake_guest };
            hr = def->lpVtbl->put_Settings(def, (IUnknown *)&h1);
            check(hr == E_INVALIDARG && h1.qi_calls == 0,
                  "TaskSchd put_Settings rejects hostile(fake) without calling QI");

            /* Vector B: hostile ITaskSettings returning real_set WITHOUT AddRef */
            ULONG rc_before = peek_refcount(real_set);
            HostileUnk h2 = { &g_hunk_vtbl, 1, 0, real_set };
            hr = def->lpVtbl->put_Settings(def, (IUnknown *)&h2);
            ULONG rc_after = peek_refcount(real_set);
            check(hr == E_INVALIDARG && h2.qi_calls == 0,
                  "TaskSchd put_Settings rejects hostile(real) without calling QI");
            check(rc_before == rc_after, "TaskSchd put_Settings preserves real_set refcount");

            /* Legitimate put_Settings still succeeds and preserves refcount */
            hr = def->lpVtbl->put_Settings(def, real_set);
            ULONG rc_legit = peek_refcount(real_set);
            check(hr == S_OK && rc_legit == rc_before,
                  "TaskSchd put_Settings(real) succeeds and preserves refcount");

            IUnknown_Release(real_set);
        }
        def->lpVtbl->Release(def);
    }
    ts->lpVtbl->Release(ts);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&g_fake_guest, 0xDE, sizeof(g_fake_guest));
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    check(SUCCEEDED(hr), "CoInitializeEx ok");

    test_ole32_lockbytes();
    test_ole32_filllockbytes();
    test_ole32_storage();
    test_mfplay_setmediaitem();
    test_mf_asf();
    test_rtworkq();
    test_wic_query_writer_from_reader();
    test_wbemdisp();
    test_taskschd();

    CoUninitialize();
    printf("hostile_qi_b_1436: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("HOSTILE_QI_B_1436 OK\n");
    return g_fail ? 1 : 0;
}
