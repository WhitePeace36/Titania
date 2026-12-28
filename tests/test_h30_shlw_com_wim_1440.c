/*
 * test_h30_shlw_com_wim_1440.c — Bug Hunt 30 regression test:
 *  1. H30-NSCS-01 (P0): shlwapi Stream::CopyTo pins `this` across guest `in->Release()` via CreateRandomAccessStreamOverStream
 *  2. H30-NSCS-02 #3 (P1): iphlpapi if_indextoname / if_nametoindex / ConvertInterface* probe bad/RO guest pointers
 *  3. H30-NSCS-03 #6 & H30-NSCS-04 #3 (P1): wimgapi WIMCopyFile preserves existing dst on cancel/SEH; WIMCaptureImage/WIMApplyImage SEH unwind
 *  4. H30-NSCS-04 #1, H30-NSCS-05 #2, H30-NSCS-07 #1 (P1/P2): COM ROT atomic write/read + combase CoGetModuleType
 *  5. H30-NSCS-06 #1 (P2): WMI AsyncEnumerator::Next returns WBEM_S_FALSE when closed with 0 < n < count
 *  6. H30-NSCS-09 #1/#2 (P3): shell32 FindExecutableW & SHMapPIDLToSystemImageListIndex on >= 260-char paths
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- SEH helper via VEH + longjmp (portable across x86_64 & i386 MinGW) ---- */
static jmp_buf g_jb;
static volatile LONG g_expect_exc = 0;
static volatile DWORD g_caught_code = 0;

static LONG WINAPI test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_expect_exc && ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0483001u) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        g_expect_exc = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_expect_unwind(void (*fn)(void *), void *arg)
{
    g_caught_code = 0;
    g_expect_exc = 1;
    if (setjmp(g_jb) == 0) {
        fn(arg);
        g_expect_exc = 0;
        return 0;
    }
    return g_caught_code == 0xE0483001u;
}

/* ================================================================== 1. H30-NSCS-01: Stream::CopyTo */

static const GUID IID_IRandomAccessStream_t =
    { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };

typedef struct ReentInnerStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IStream *victim;
    int arm_drop;
    int dropped;
    BYTE buf[64];
    ULONG pos;
    ULONG len;
} ReentInnerStream;

static HRESULT WINAPI ri_QI(IStream *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = self;
        IStream_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ri_AddRef(IStream *self)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ri_Release(IStream *self)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    if (s->arm_drop && s->victim) {
        IStream *v = s->victim;
        s->arm_drop = 0;
        s->victim = NULL;
        s->dropped = 1;
        /* Drop caller's last external reference on the shlwapi Stream during CopyTo's in->Release()! */
        IStream_Release(v);
    }
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI ri_Read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    ULONG avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, s->buf + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI ri_Write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    ULONG room = s->pos < sizeof(s->buf) ? (ULONG)sizeof(s->buf) - s->pos : 0;
    ULONG n = cb < room ? cb : room;
    if (n && pv) memcpy(s->buf + s->pos, pv, n);
    s->pos += n;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI ri_Seek(IStream *self, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPos)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    LONGLONG base = dwOrigin == STREAM_SEEK_SET ? 0 : (dwOrigin == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (LONGLONG)s->len);
    LONGLONG np = base + dlibMove.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    if (np > (LONGLONG)sizeof(s->buf)) np = (LONGLONG)sizeof(s->buf);
    s->pos = (ULONG)np;
    if (plibNewPos) plibNewPos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI ri_SetSize(IStream *self, ULARGE_INTEGER libNewSize)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    s->len = libNewSize.QuadPart < sizeof(s->buf) ? (ULONG)libNewSize.QuadPart : (ULONG)sizeof(s->buf);
    return S_OK;
}
static HRESULT WINAPI ri_CopyTo(IStream *self, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *pcbRead, ULARGE_INTEGER *pcbWritten)
{
    (void)self; (void)pstm; (void)cb; (void)pcbRead; (void)pcbWritten;
    return E_NOTIMPL;
}
static HRESULT WINAPI ri_Commit(IStream *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI ri_Revert(IStream *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI ri_LockRegion(IStream *self, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)self; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ri_UnlockRegion(IStream *self, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)self; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ri_Stat(IStream *self, STATSTG *st, DWORD f)
{
    ReentInnerStream *s = (ReentInnerStream *)self;
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->len;
    return S_OK;
}
static HRESULT WINAPI ri_Clone(IStream *self, IStream **ppstm)
{ (void)self; if (ppstm) *ppstm = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ri_vtbl = {
    ri_QI, ri_AddRef, ri_Release,
    ri_Read, ri_Write, ri_Seek, ri_SetSize, ri_CopyTo,
    ri_Commit, ri_Revert, ri_LockRegion, ri_UnlockRegion, ri_Stat, ri_Clone
};

/* Thin guest IUnknown wrapper whose QI(IID_IRandomAccessStream) returns the real RandomAccessStreamObj
 * so CreateStreamOverRandomAccessStream creates a StreamOverRas adapter wrapping it. */
typedef struct RasPassthrough {
    const IUnknownVtbl *lpVtbl;
    IUnknown *target;
} RasPassthrough;

static HRESULT WINAPI rp_QI(IUnknown *self, REFIID riid, void **ppv)
{
    RasPassthrough *r = (RasPassthrough *)self;
    return IUnknown_QueryInterface(r->target, riid, ppv);
}
static ULONG WINAPI rp_AddRef(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI rp_Release(IUnknown *self) { (void)self; return 1; }
static const IUnknownVtbl g_rp_vtbl = { rp_QI, rp_AddRef, rp_Release };

static void test_shlwapi_copyto_pin(void)
{
    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL, "LoadLibrary(shcore.dll)");
    if (!shc) return;
    typedef HRESULT (WINAPI *pCreateRas_t)(IStream *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pCreateStmOverRas_t)(IUnknown *, REFIID, void **);
    pCreateRas_t pCreateRas = (pCreateRas_t)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
    pCreateStmOverRas_t pCreateStmOverRas = (pCreateStmOverRas_t)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
    CHECK(pCreateRas && pCreateStmOverRas, "shcore RAS exports");
    if (!pCreateRas || !pCreateStmOverRas) return;

    const BYTE payload[] = "H30-NSCS-01-COPYTO-PIN";
    IStream *src = SHCreateMemStream(payload, (UINT)(sizeof(payload) - 1));
    CHECK(src != NULL, "SHCreateMemStream");
    if (!src) return;

    ReentInnerStream inner;
    memset(&inner, 0, sizeof(inner));
    inner.lpVtbl = &g_ri_vtbl;
    inner.refs = 1;
    inner.victim = src;

    IUnknown *ras = NULL;
    HRESULT hr = pCreateRas((IStream *)&inner, 0 /* BSOS_DEFAULT */, &IID_IRandomAccessStream_t, (void **)&ras);
    CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !ras) { IStream_Release(src); return; }

    RasPassthrough rp = { &g_rp_vtbl, ras };
    IStream *dst = NULL;
    hr = pCreateStmOverRas((IUnknown *)&rp, &IID_IStream, (void **)&dst);
    CHECK(SUCCEEDED(hr) && dst != NULL, "CreateStreamOverRandomAccessStream hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !dst) { IUnknown_Release(ras); IStream_Release(src); return; }

    /* Arm reentrant Release on `src` when CopyTo calls tt_stream_inside(dst) -> in->Release(). */
    inner.arm_drop = 1;
    ULARGE_INTEGER cb, rd, wr;
    cb.QuadPart = sizeof(payload) - 1;
    rd.QuadPart = 0;
    wr.QuadPart = 0;
    hr = IStream_CopyTo(src, dst, cb, &rd, &wr);
    inner.arm_drop = 0;
    CHECK(inner.dropped == 1, "expected reentrant Release(src) inside CopyTo");
    CHECK(SUCCEEDED(hr), "Stream::CopyTo failed after reentrant Release: hr=0x%lx", (unsigned long)hr);
    CHECK(rd.QuadPart == sizeof(payload) - 1 && wr.QuadPart == sizeof(payload) - 1,
          "Stream::CopyTo rd=%llu wr=%llu", (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
    CHECK(memcmp(inner.buf, payload, sizeof(payload) - 1) == 0, "Stream::CopyTo payload mismatch");

    /* If somehow not dropped, release src; otherwise CopyTo's CallRefs already destroyed src safely. */
    if (!inner.dropped) IStream_Release(src);
    IStream_Release(dst);
    IUnknown_Release(ras);
}

/* ================================================================== 2. H30-NSCS-02 #3: iphlpapi probes */

static void test_iphlpapi_probes(void)
{
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    CHECK(hip != NULL, "LoadLibrary(iphlpapi.dll)");
    if (!hip) return;

    typedef char *(WINAPI *p_i2n_t)(DWORD, char *);
    typedef DWORD (WINAPI *p_n2i_t)(const char *);
    typedef DWORD (WINAPI *p_idx2luid_t)(DWORD, ULONG64 *);
    typedef DWORD (WINAPI *p_luid2idx_t)(const ULONG64 *, DWORD *);
    typedef DWORD (WINAPI *p_na2luid_t)(const char *, ULONG64 *);
    typedef DWORD (WINAPI *p_nw2luid_t)(const WCHAR *, ULONG64 *);
    typedef DWORD (WINAPI *p_luid2guid_t)(const ULONG64 *, GUID *);
    typedef DWORD (WINAPI *p_guid2luid_t)(const GUID *, ULONG64 *);

    p_i2n_t       p_i2n       = (p_i2n_t)GetProcAddress(hip, "if_indextoname");
    p_n2i_t       p_n2i       = (p_n2i_t)GetProcAddress(hip, "if_nametoindex");
    p_idx2luid_t  p_idx2luid  = (p_idx2luid_t)GetProcAddress(hip, "ConvertInterfaceIndexToLuid");
    p_luid2idx_t  p_luid2idx  = (p_luid2idx_t)GetProcAddress(hip, "ConvertInterfaceLuidToIndex");
    p_na2luid_t   p_na2luid   = (p_na2luid_t)GetProcAddress(hip, "ConvertInterfaceNameToLuidA");
    p_nw2luid_t   p_nw2luid   = (p_nw2luid_t)GetProcAddress(hip, "ConvertInterfaceNameToLuidW");
    p_luid2guid_t p_luid2guid = (p_luid2guid_t)GetProcAddress(hip, "ConvertInterfaceLuidToGuid");
    p_guid2luid_t p_guid2luid = (p_guid2luid_t)GetProcAddress(hip, "ConvertInterfaceGuidToLuid");
    CHECK(p_i2n && p_n2i && p_idx2luid && p_luid2idx && p_na2luid && p_nw2luid && p_luid2guid && p_guid2luid,
          "iphlpapi exports missing");
    if (!p_i2n || !p_n2i || !p_idx2luid || !p_luid2idx || !p_na2luid || !p_nw2luid || !p_luid2guid || !p_guid2luid)
        return;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro    = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc && ro, "VirtualAlloc guard pages");
    if (!noacc || !ro) return;

    DWORD valid_idx = 0;
    ULONG64 valid_luid = 0;
    for (DWORD i = 1; i <= 64; i++) {
        if (p_idx2luid(i, &valid_luid) == NO_ERROR) {
            valid_idx = i;
            break;
        }
    }
    CHECK(valid_idx != 0 && valid_luid != 0, "find valid interface index");

    char valid_name_a[256] = { 0 };
    WCHAR valid_name_w[256] = { 0 };
    GUID valid_guid;
    memset(&valid_guid, 0, sizeof(valid_guid));
    if (valid_idx) {
        CHECK(p_i2n(valid_idx, valid_name_a) == valid_name_a && valid_name_a[0] != 0, "if_indextoname happy");
        for (size_t k = 0; valid_name_a[k] && k < 255; k++) valid_name_w[k] = (WCHAR)(unsigned char)valid_name_a[k];
        CHECK(p_luid2guid(&valid_luid, &valid_guid) == NO_ERROR, "ConvertInterfaceLuidToGuid happy");
    }

    /* Probe bad/RO pointers across all 8 functions */
    CHECK(p_i2n(valid_idx, (char *)noacc) == NULL, "if_indextoname(noacc)");
    CHECK(p_i2n(valid_idx, (char *)ro) == NULL, "if_indextoname(ro)");
    CHECK(p_n2i((const char *)noacc) == 0, "if_nametoindex(noacc)");

    CHECK(p_idx2luid(valid_idx, (ULONG64 *)noacc) == ERROR_INVALID_PARAMETER, "IndexToLuid(noacc)");
    CHECK(p_idx2luid(valid_idx, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "IndexToLuid(ro)");
    CHECK(p_idx2luid(0, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "IndexToLuid(0, ro)");

    DWORD tmp_idx = 0;
    CHECK(p_luid2idx((const ULONG64 *)noacc, &tmp_idx) == ERROR_INVALID_PARAMETER, "LuidToIndex(noacc, out)");
    CHECK(p_luid2idx(&valid_luid, (DWORD *)noacc) == ERROR_INVALID_PARAMETER, "LuidToIndex(luid, noacc)");
    CHECK(p_luid2idx(&valid_luid, (DWORD *)ro) == ERROR_INVALID_PARAMETER, "LuidToIndex(luid, ro)");

    ULONG64 tmp_luid = 0;
    CHECK(p_na2luid((const char *)noacc, &tmp_luid) == ERROR_INVALID_PARAMETER, "NameToLuidA(noacc, out)");
    CHECK(p_na2luid(valid_name_a, (ULONG64 *)noacc) == ERROR_INVALID_PARAMETER, "NameToLuidA(name, noacc)");
    CHECK(p_na2luid(valid_name_a, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "NameToLuidA(name, ro)");

    CHECK(p_nw2luid((const WCHAR *)noacc, &tmp_luid) == ERROR_INVALID_PARAMETER, "NameToLuidW(noacc, out)");
    CHECK(p_nw2luid(valid_name_w, (ULONG64 *)noacc) == ERROR_INVALID_PARAMETER, "NameToLuidW(name, noacc)");
    CHECK(p_nw2luid(valid_name_w, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "NameToLuidW(name, ro)");
    CHECK(p_nw2luid(NULL, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "NameToLuidW(NULL, ro)");

    GUID tmp_guid;
    CHECK(p_luid2guid((const ULONG64 *)noacc, &tmp_guid) == ERROR_INVALID_PARAMETER, "LuidToGuid(noacc, out)");
    CHECK(p_luid2guid(&valid_luid, (GUID *)noacc) == ERROR_INVALID_PARAMETER, "LuidToGuid(luid, noacc)");
    CHECK(p_luid2guid(&valid_luid, (GUID *)ro) == ERROR_INVALID_PARAMETER, "LuidToGuid(luid, ro)");

    CHECK(p_guid2luid((const GUID *)noacc, &tmp_luid) == ERROR_INVALID_PARAMETER, "GuidToLuid(noacc, out)");
    CHECK(p_guid2luid(&valid_guid, (ULONG64 *)noacc) == ERROR_INVALID_PARAMETER, "GuidToLuid(guid, noacc)");
    CHECK(p_guid2luid(&valid_guid, (ULONG64 *)ro) == ERROR_INVALID_PARAMETER, "GuidToLuid(guid, ro)");

    /* Round-trip happy path */
    if (valid_idx) {
        ULONG64 l2 = 0, l3 = 0, l4 = 0;
        DWORD idx2 = 0;
        CHECK(p_guid2luid(&valid_guid, &l2) == NO_ERROR && l2 == valid_luid, "GuidToLuid round-trip");
        CHECK(p_na2luid(valid_name_a, &l3) == NO_ERROR && l3 == valid_luid, "NameToLuidA round-trip");
        CHECK(p_nw2luid(valid_name_w, &l4) == NO_ERROR && l4 == valid_luid, "NameToLuidW round-trip");
        CHECK(p_luid2idx(&valid_luid, &idx2) == NO_ERROR && idx2 == valid_idx, "LuidToIndex round-trip");
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================== 3. H30-NSCS-03 #6 & H30-NSCS-04 #3: WIMGAPI */

static int write_file_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok ? 1 : 0;
}

static int read_file_str_w(const WCHAR *path, char *out, DWORD cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD r = 0;
    BOOL ok = ReadFile(h, out, cap - 1, &r, NULL);
    CloseHandle(h);
    if (!ok) return -1;
    out[r] = 0;
    return (int)r;
}

static DWORD WINAPI wim_copy_cancel_cb(LARGE_INTEGER t, LARGE_INTEGER c, LARGE_INTEGER s, LARGE_INTEGER st,
                                       DWORD sn, DWORD cr, HANDLE sf, HANDLE df, void *d)
{
    (void)t; (void)c; (void)s; (void)st; (void)sn; (void)cr; (void)sf; (void)df; (void)d;
    return 1 /* PROGRESS_CANCEL */;
}

static DWORD WINAPI wim_copy_raise_cb(LARGE_INTEGER t, LARGE_INTEGER c, LARGE_INTEGER s, LARGE_INTEGER st,
                                      DWORD sn, DWORD cr, HANDLE sf, HANDLE df, void *d)
{
    (void)t; (void)c; (void)s; (void)st; (void)sn; (void)cr; (void)sf; (void)df; (void)d;
    RaiseException(0xE0483001u, 0, 0, NULL);
    return 0;
}

typedef BOOL (WINAPI *p_wim_copy_t)(const WCHAR *, const WCHAR *, void *, void *, BOOL *, DWORD);
struct wim_copy_arg { p_wim_copy_t fn; const WCHAR *src; const WCHAR *dst; void *cb; };
static void call_wim_copy(void *p)
{
    struct wim_copy_arg *a = (struct wim_copy_arg *)p;
    a->fn(a->src, a->dst, a->cb, NULL, NULL, 0);
}

static volatile int g_wim_cb_raise = 0;
static DWORD WINAPI wim_msg_cb(DWORD msg, WPARAM wp, LPARAM lp, void *ctx)
{
    (void)wp; (void)lp; (void)ctx;
    if (msg == 0x9402 /* WIM_MSG_PROCESS */ && g_wim_cb_raise)
        RaiseException(0xE0483001u, 0, 0, NULL);
    return 0 /* WIM_MSG_SUCCESS */;
}

typedef HANDLE (WINAPI *p_wim_cap_t)(HANDLE, const WCHAR *, DWORD);
typedef BOOL   (WINAPI *p_wim_apply_t)(HANDLE, const WCHAR *, DWORD);
struct wim_cap_arg { p_wim_cap_t fn; HANDLE wim; const WCHAR *dir; };
static void call_wim_cap(void *p) { struct wim_cap_arg *a = (struct wim_cap_arg *)p; a->fn(a->wim, a->dir, 0); }
struct wim_app_arg { p_wim_apply_t fn; HANDLE img; const WCHAR *dir; };
static void call_wim_apply(void *p) { struct wim_app_arg *a = (struct wim_app_arg *)p; a->fn(a->img, a->dir, 0); }

static void test_wimgapi_atomic_and_unwind(void)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    p_wim_copy_t  pCopy   = (p_wim_copy_t)GetProcAddress(hw, "WIMCopyFile");
    p_wim_cap_t   pCap    = (p_wim_cap_t)GetProcAddress(hw, "WIMCaptureImage");
    p_wim_apply_t pApply  = (p_wim_apply_t)GetProcAddress(hw, "WIMApplyImage");
    typedef HANDLE (WINAPI *p_cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *p_ch_t)(HANDLE);
    typedef BOOL   (WINAPI *p_stp_t)(HANDLE, const WCHAR *);
    typedef DWORD  (WINAPI *p_reg_t)(HANDLE, void *, void *);
    typedef BOOL   (WINAPI *p_unreg_t)(HANDLE, void *);
    typedef BOOL   (WINAPI *p_ext_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    p_cf_t    pCreate = (p_cf_t)GetProcAddress(hw, "WIMCreateFile");
    p_ch_t    pClose  = (p_ch_t)GetProcAddress(hw, "WIMCloseHandle");
    p_stp_t   pTmp    = (p_stp_t)GetProcAddress(hw, "WIMSetTemporaryPath");
    p_reg_t   pReg    = (p_reg_t)GetProcAddress(hw, "WIMRegisterMessageCallback");
    p_unreg_t pUnreg  = (p_unreg_t)GetProcAddress(hw, "WIMUnregisterMessageCallback");
    p_ext_t   pExt    = (p_ext_t)GetProcAddress(hw, "WIMExtractImagePath");
    CHECK(pCopy && pCap && pApply && pCreate && pClose && pTmp && pReg && pUnreg && pExt, "wimgapi exports");
    if (!pCopy || !pCap || !pApply || !pCreate || !pClose || !pTmp || !pReg || !pUnreg || !pExt) return;

    WCHAR tmp[MAX_PATH], base[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%sh30wim_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    swprintf(src, MAX_PATH, L"%s\\src.txt", base);
    swprintf(dst, MAX_PATH, L"%s\\dst.txt", base);

    const char *orig = "ORIGINAL_SENTINEL_12345";
    const char *newv = "NEW_COPY_PAYLOAD_67890";
    CHECK(write_file_w(src, newv, (DWORD)strlen(newv)), "write WIM src");
    CHECK(write_file_w(dst, orig, (DWORD)strlen(orig)), "write WIM orig dst");

    /* Cancel mid-copy must preserve existing dst untouched */
    CHECK(!pCopy(src, dst, (void *)wim_copy_cancel_cb, NULL, NULL, 0), "WIMCopyFile cancel returns FALSE");
    char got[64] = { 0 };
    CHECK(read_file_str_w(dst, got, sizeof(got)) > 0 && strcmp(got, orig) == 0,
          "WIMCopyFile cancel corrupted existing dst: '%s'", got);

    /* SEH unwind mid-copy must also preserve existing dst untouched */
    struct wim_copy_arg ca = { pCopy, src, dst, (void *)wim_copy_raise_cb };
    CHECK(run_expect_unwind(call_wim_copy, &ca), "WIMCopyFile SEH unwind");
    memset(got, 0, sizeof(got));
    CHECK(read_file_str_w(dst, got, sizeof(got)) > 0 && strcmp(got, orig) == 0,
          "WIMCopyFile SEH unwind corrupted existing dst: '%s'", got);

    /* Happy path atomically replaces dst */
    CHECK(pCopy(src, dst, NULL, NULL, NULL, 0), "WIMCopyFile happy");
    memset(got, 0, sizeof(got));
    CHECK(read_file_str_w(dst, got, sizeof(got)) > 0 && strcmp(got, newv) == 0,
          "WIMCopyFile happy mismatch: '%s'", got);

    /* Capture + Apply + Extract + SEH unwind across nested directories */
    WCHAR capdir[MAX_PATH], sub[MAX_PATH], f1[MAX_PATH], wimf[MAX_PATH], appdir[MAX_PATH], extf[MAX_PATH];
    swprintf(capdir, MAX_PATH, L"%s\\cap", base);
    swprintf(sub,    MAX_PATH, L"%s\\sub", capdir);
    swprintf(f1,     MAX_PATH, L"%s\\hello.txt", sub);
    swprintf(wimf,   MAX_PATH, L"%s\\img.wim", base);
    swprintf(appdir, MAX_PATH, L"%s\\app", base);
    swprintf(extf,   MAX_PATH, L"%s\\extracted.txt", base);
    CreateDirectoryW(capdir, NULL);
    CreateDirectoryW(sub, NULL);
    CHECK(write_file_w(f1, "WIM_NESTED_DATA", 15), "write nested cap file");

    DWORD cr = 0;
    HANDLE hwim = pCreate(wimf, GENERIC_READ | GENERIC_WRITE, 2 /* WIM_CREATE_ALWAYS */, 0, 0, &cr);
    CHECK(hwim != NULL, "WIMCreateFile");
    if (hwim) {
        pTmp(hwim, base);
        pReg(hwim, (void *)wim_msg_cb, NULL);

        /* SEH unwind during wim_scan_walk (repeated 8x) */
        g_wim_cb_raise = 1;
        for (int i = 0; i < 8; i++) {
            struct wim_cap_arg a = { pCap, hwim, capdir };
            CHECK(run_expect_unwind(call_wim_cap, &a), "WIMCaptureImage SEH unwind iter %d", i);
        }

        /* Normal capture */
        g_wim_cb_raise = 0;
        HANDLE himg = pCap(hwim, capdir, 0);
        CHECK(himg != NULL, "WIMCaptureImage happy");
        if (himg) {
            /* SEH unwind during WIMApplyImage (repeated 8x) */
            g_wim_cb_raise = 1;
            for (int i = 0; i < 8; i++) {
                struct wim_app_arg a = { pApply, himg, appdir };
                CHECK(run_expect_unwind(call_wim_apply, &a), "WIMApplyImage SEH unwind iter %d", i);
            }

            /* Normal apply & extract */
            g_wim_cb_raise = 0;
            CHECK(pApply(himg, appdir, 0), "WIMApplyImage happy");
            WCHAR appf[MAX_PATH];
            swprintf(appf, MAX_PATH, L"%s\\sub\\hello.txt", appdir);
            memset(got, 0, sizeof(got));
            CHECK(read_file_str_w(appf, got, sizeof(got)) == 15 && strcmp(got, "WIM_NESTED_DATA") == 0,
                  "WIMApplyImage output mismatch: '%s'", got);

            CHECK(pExt(himg, L"sub\\hello.txt", extf, 0), "WIMExtractImagePath happy");
            memset(got, 0, sizeof(got));
            CHECK(read_file_str_w(extf, got, sizeof(got)) == 15 && strcmp(got, "WIM_NESTED_DATA") == 0,
                  "WIMExtractImagePath output mismatch: '%s'", got);
            pClose(himg);
        }
        pUnreg(hwim, (void *)wim_msg_cb);
        pClose(hwim);
    }

    DeleteFileW(extf);
    WCHAR appf2[MAX_PATH], appsub[MAX_PATH];
    swprintf(appf2,  MAX_PATH, L"%s\\sub\\hello.txt", appdir);
    swprintf(appsub, MAX_PATH, L"%s\\sub", appdir);
    DeleteFileW(appf2); RemoveDirectoryW(appsub); RemoveDirectoryW(appdir);
    DeleteFileW(f1); RemoveDirectoryW(sub); RemoveDirectoryW(capdir);
    DeleteFileW(wimf); DeleteFileW(src); DeleteFileW(dst); RemoveDirectoryW(base);
}

/* ================================================================== 4. ROT atomic write/read & CoGetModuleType */

static void test_rot_and_module_type(void)
{
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHECK(SUCCEEDED(hr) && rot != NULL, "GetRunningObjectTable hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rot) {
        IMoniker *mk = NULL;
        WCHAR item[64];
        swprintf(item, 64, L"H30RotTest_%lu", (unsigned long)GetCurrentProcessId());
        hr = CreateItemMoniker(L"!", item, &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateItemMoniker hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mk) {
            IStream *obj = SHCreateMemStream((const BYTE *)"rot", 3);
            CHECK(obj != NULL, "SHCreateMemStream for ROT");
            if (obj) {
                DWORD cookie = 0;
                hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)obj, mk, &cookie);
                CHECK(SUCCEEDED(hr) && cookie != 0, "ROT::Register hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && cookie) {
                    FILETIME ft = { 123456, 789 };
                    for (int i = 0; i < 4; i++) {
                        ft.dwLowDateTime += 100;
                        hr = IRunningObjectTable_NoteChangeTime(rot, cookie, &ft);
                        CHECK(SUCCEEDED(hr), "ROT::NoteChangeTime iter %d hr=0x%lx", i, (unsigned long)hr);
                    }
                    FILETIME got_ft = { 0, 0 };
                    hr = IRunningObjectTable_GetTimeOfLastChange(rot, mk, &got_ft);
                    CHECK(SUCCEEDED(hr) && got_ft.dwLowDateTime == ft.dwLowDateTime,
                          "ROT::GetTimeOfLastChange hr=0x%lx", (unsigned long)hr);
                    IUnknown *found = NULL;
                    hr = IRunningObjectTable_GetObject(rot, mk, &found);
                    CHECK(SUCCEEDED(hr) && found != NULL, "ROT::GetObject hr=0x%lx", (unsigned long)hr);
                    if (found) IUnknown_Release(found);
                    hr = IRunningObjectTable_Revoke(rot, cookie);
                    CHECK(SUCCEEDED(hr), "ROT::Revoke hr=0x%lx", (unsigned long)hr);
                }
                IStream_Release(obj);
            }
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }

    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *p_cgmt_t)(const WCHAR *, int *);
        p_cgmt_t pModType = (p_cgmt_t)GetProcAddress(hcb, "CoGetModuleType");
        CHECK(pModType != NULL, "CoGetModuleType export");
        if (pModType) {
            WCHAR exe[MAX_PATH];
            DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
            CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
            int mt = 0;
            hr = pModType(exe, &mt);
            int expected = (sizeof(void *) == 8) ? 2 : 1;
            CHECK(hr == S_OK && mt == expected, "CoGetModuleType hr=0x%lx mt=%d expected=%d",
                  (unsigned long)hr, mt, expected);
        }
    }
}

/* ================================================================== 5. H30-NSCS-06 #1: WMI AsyncEnumerator::Next */

static const GUID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID IID_IWbemLocator_t  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

#define WBEM_FLAG_RETURN_IMMEDIATELY_ 0x10
#define WBEM_FLAG_FORWARD_ONLY_       0x20
#define WBEM_INFINITE_                ((LONG)-1)
#define WBEM_S_FALSE_                 ((HRESULT)1)
#define WBEM_S_TIMEDOUT_              ((HRESULT)0x40004)

typedef struct W_Loc W_Loc;
typedef struct W_Svc W_Svc;
typedef struct W_Enum W_Enum;

typedef struct W_LocVtbl {
    HRESULT (WINAPI *QI)(W_Loc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Loc *);
    ULONG   (WINAPI *Release)(W_Loc *);
    HRESULT (WINAPI *ConnectServer)(W_Loc *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, W_Svc **);
} W_LocVtbl;
struct W_Loc { const W_LocVtbl *lpVtbl; };

typedef struct W_SvcVtbl {
    HRESULT (WINAPI *QI)(W_Svc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Svc *);
    ULONG   (WINAPI *Release)(W_Svc *);
    void *pad[17]; /* OpenNamespace..CreateInstanceEnumAsync (17 slots: indices 3..19) */
    HRESULT (WINAPI *ExecQuery)(W_Svc *, BSTR, BSTR, LONG, void *, W_Enum **);
} W_SvcVtbl;
struct W_Svc { const W_SvcVtbl *lpVtbl; };

typedef struct W_EnumVtbl {
    HRESULT (WINAPI *QI)(W_Enum *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(W_Enum *);
    ULONG   (WINAPI *Release)(W_Enum *);
    HRESULT (WINAPI *Reset)(W_Enum *);
    HRESULT (WINAPI *Next)(W_Enum *, LONG, ULONG, IUnknown **, ULONG *);
} W_EnumVtbl;
struct W_Enum { const W_EnumVtbl *lpVtbl; };

static void test_wmi_async_next_false(void)
{
    W_Loc *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    W_Svc *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "WMI ConnectServer hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && svc) {
        BSTR lang = SysAllocString(L"WQL");
        BSTR q    = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem");
        W_Enum *en = NULL;
        hr = svc->lpVtbl->ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY_ | WBEM_FLAG_RETURN_IMMEDIATELY_, NULL, &en);
        SysFreeString(lang);
        SysFreeString(q);
        CHECK(SUCCEEDED(hr) && en != NULL, "WMI async ExecQuery hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && en) {
            /* Give async producer thread plenty of time to finish and close the queue */
            Sleep(50);
            IUnknown *objs[10];
            memset(objs, 0, sizeof(objs));
            ULONG got = 0;
            hr = en->lpVtbl->Next(en, WBEM_INFINITE_, 10, objs, &got);
            CHECK(got == 1, "WMI AsyncEnumerator::Next got=%lu expected=1", (unsigned long)got);
            CHECK(hr == WBEM_S_FALSE_, "WMI AsyncEnumerator::Next closed partial hr=0x%lx expected=WBEM_S_FALSE (0x1)",
                  (unsigned long)hr);
            for (ULONG i = 0; i < got; i++) if (objs[i]) IUnknown_Release(objs[i]);

            got = 99;
            hr = en->lpVtbl->Next(en, WBEM_INFINITE_, 10, objs, &got);
            CHECK(hr == WBEM_S_FALSE_ && got == 0, "WMI AsyncEnumerator::Next EOF hr=0x%lx got=%lu",
                  (unsigned long)hr, (unsigned long)got);
            en->lpVtbl->Release(en);
        }
        svc->lpVtbl->Release(svc);
    }
    loc->lpVtbl->Release(loc);
}

/* ================================================================== 6. H30-NSCS-09 #1/#2: Long-path shell32 */

static void test_shell32_long_paths(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    size_t tlen = wcslen(tmp);
    while (tlen > 0 && (tmp[tlen - 1] == L'\\' || tmp[tlen - 1] == L'/')) tmp[--tlen] = 0;

    WCHAR dirs[6][512];
    WCHAR cur[512];
    swprintf(cur, 512, L"%s\\h30lp_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wcscpy(dirs[0], cur);
    WCHAR ext[520];
    swprintf(ext, 520, L"\\\\?\\%s", cur);
    CreateDirectoryW(ext, NULL);

    for (int i = 1; i < 6; i++) {
        WCHAR next[512];
        swprintf(next, 512, L"%s\\d%d_0123456789abcdef0123456789abcdef0123456789abcdef", cur, i);
        wcscpy(cur, next);
        wcscpy(dirs[i], cur);
        swprintf(ext, 520, L"\\\\?\\%s", cur);
        CreateDirectoryW(ext, NULL);
    }

    WCHAR exe_path[512];
    swprintf(exe_path, 512, L"%s\\longapp.exe", cur);
    CHECK(wcslen(exe_path) >= 270, "expected >= 270 char path, got %u", (unsigned)wcslen(exe_path));

    swprintf(ext, 520, L"\\\\?\\%s", exe_path);
    CHECK(write_file_w(ext, "MZ", 2), "create long-path dummy exe");

    /* Direct path >= 260 chars (exercises dynamic GetFullPathNameW in FindExecutableW) */
    WCHAR res[MAX_PATH] = { 0 };
    HINSTANCE h1 = FindExecutableW(exe_path, NULL, res);
    CHECK((INT_PTR)h1 > 32 && res[0] != 0, "FindExecutableW(long_exe) ret=%ld", (long)(INT_PTR)h1);

    /* Bare name + long lpDirectory >= 260 chars (exercises dynamic SearchPathW in FindExecutableW) */
    memset(res, 0, sizeof(res));
    HINSTANCE h2 = FindExecutableW(L"longapp", cur, res);
    CHECK((INT_PTR)h2 > 32 && res[0] != 0, "FindExecutableW(longapp, long_dir) ret=%ld", (long)(INT_PTR)h2);

    /* SHMapPIDLToSystemImageListIndex on >= 260-char PIDL */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        typedef int (WINAPI *p_map_t)(void *, LPCITEMIDLIST, int *);
        p_map_t pMap = (p_map_t)GetProcAddress(hsh, "SHMapPIDLToSystemImageListIndex");
        if (!pMap) pMap = (p_map_t)GetProcAddress(hsh, (LPCSTR)(uintptr_t)77);
        CHECK(pMap != NULL, "SHMapPIDLToSystemImageListIndex export");
        LPITEMIDLIST pidl = ILCreateFromPathW(exe_path);
        CHECK(pidl != NULL, "ILCreateFromPathW(long_exe)");
        if (pMap && pidl) {
            int sel = -1;
            int idx = pMap(NULL, pidl, &sel);
            CHECK(idx >= 0 && sel == idx, "SHMapPIDLToSystemImageListIndex long path idx=%d sel=%d", idx, sel);
            ILFree(pidl);
        }
    }

    DeleteFileW(ext);
    for (int i = 5; i >= 0; i--) {
        swprintf(ext, 520, L"\\\\?\\%s", dirs[i]);
        RemoveDirectoryW(ext);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_shlwapi_copyto_pin();
    test_iphlpapi_probes();
    test_wimgapi_atomic_and_unwind();
    test_rot_and_module_type();
    test_wmi_async_next_false();
    test_shell32_long_paths();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H30_SHLW_COM_WIM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H30_SHLW_COM_WIM_1440 OK\n");
    return 0;
}
