/*
 * Dual-arch regression test for Bug Hunt 49 Wave 4:
 *   H49-AV-03/04/05/07, H49-COM-02/03, H48-COM-06 (d3d10), H49-UNI-03 (oleclip), H49-UNI-06 (kernel32_ext).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H49_1 0xE0490001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H49_1) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Throwing IUnknown mock ---- */
typedef struct ThrowUnk ThrowUnk;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowUnk *);
    ULONG   (WINAPI *Release)(ThrowUnk *);
} ThrowUnkVtbl;

struct ThrowUnk {
    const ThrowUnkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_code;
};

static HRESULT WINAPI tu_qi(ThrowUnk *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(ThrowUnk *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tu_release(ThrowUnk *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_code) RaiseException(s->raise_code, 0, 0, NULL);
    return (ULONG)r;
}
static const ThrowUnkVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

/* =========================================================================
 * 1. kernel32_ext: H49-AV-07 (DsRole RO *out), H49-UNI-06 (>32KiB USERPROFILE),
 *    H49-AV-04 (CreateToolhelp32Snapshot heap list)
 * ========================================================================= */
static void test_k32_ext(void *ro_page, void *noacc_page)
{
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    CHECK(hNet != NULL, "LoadLibraryA(netapi32.dll)");
    if (hNet) {
        typedef DWORD (WINAPI *dsrole_get_t)(LPCWSTR, int, BYTE **);
        typedef void  (WINAPI *dsrole_free_t)(PVOID);
        dsrole_get_t pGet = (dsrole_get_t)(void *)GetProcAddress(hNet, "DsRoleGetPrimaryDomainInformation");
        dsrole_free_t pFree = (dsrole_free_t)(void *)GetProcAddress(hNet, "DsRoleFreeMemory");
        CHECK(pGet && pFree, "DsRole exports");
        if (pGet && pFree) {
            BYTE *info = NULL;
            DWORD rc = pGet(NULL, 1, &info);
            CHECK(rc == 0 && info != NULL, "DsRole level 1 rc=%lu", (unsigned long)rc);
            if (info) {
                const WCHAR *flat = *(const WCHAR **)(info + 8);
                CHECK(flat && wcscmp(flat, L"WORKGROUP") == 0, "DsRole WORKGROUP");
                pFree(info);
            }
            info = NULL;
            rc = pGet(NULL, 2, &info);
            CHECK(rc == 0 && info != NULL, "DsRole level 2 rc=%lu", (unsigned long)rc);
            if (info) pFree(info);
            info = NULL;
            rc = pGet(NULL, 3, &info);
            CHECK(rc == 0 && info != NULL, "DsRole level 3 rc=%lu", (unsigned long)rc);
            if (info) pFree(info);

            CHECK(pGet(NULL, 1, NULL) == ERROR_INVALID_PARAMETER, "DsRole NULL buf");
            CHECK(pGet(NULL, 1, (BYTE **)ro_page) == ERROR_NOACCESS, "DsRole RO level 1");
            CHECK(pGet(NULL, 2, (BYTE **)ro_page) == ERROR_NOACCESS, "DsRole RO level 2");
            CHECK(pGet(NULL, 3, (BYTE **)noacc_page) == ERROR_NOACCESS, "DsRole NOACCESS level 3");
        }
        FreeLibrary(hNet);
    }

    /* H49-UNI-06: userenv_get_env_u16 > 32768 WCHARs */
    HMODULE hUe = LoadLibraryA("userenv.dll");
    CHECK(hUe != NULL, "LoadLibraryA(userenv.dll)");
    if (hUe) {
        typedef BOOL (WINAPI *gupd_t)(HANDLE, LPWSTR, LPDWORD);
        typedef BOOL (WINAPI *gupda_t)(HANDLE, LPSTR, LPDWORD);
        gupd_t pGupd = (gupd_t)(void *)GetProcAddress(hUe, "GetUserProfileDirectoryW");
        gupda_t pGupda = (gupda_t)(void *)GetProcAddress(hUe, "GetUserProfileDirectoryA");
        CHECK(pGupd != NULL && pGupda != NULL, "GetUserProfileDirectoryW/A exports");
        if (pGupd && pGupda) {
            DWORD old_len = GetEnvironmentVariableW(L"USERPROFILE", NULL, 0);
            WCHAR *saved = old_len ? (WCHAR *)malloc((size_t)old_len * sizeof(WCHAR)) : NULL;
            if (saved) GetEnvironmentVariableW(L"USERPROFILE", saved, old_len);

            HANDLE tok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL, "OpenProcessToken");
            const DWORD big_len = 34000u; /* > old 32768 cap */
            WCHAR *big = (WCHAR *)malloc(((size_t)big_len + 1u) * sizeof(WCHAR));
            CHECK(big != NULL, "malloc big USERPROFILE");
            if (big && tok) {
                big[0] = L'C'; big[1] = L':'; big[2] = L'\\';
                for (DWORD i = 3; i < big_len; i++) big[i] = (WCHAR)(L'a' + (i % 26));
                big[big_len] = 0;
                CHECK(SetEnvironmentVariableW(L"USERPROFILE", big), "SetEnvironmentVariableW big");

                DWORD need = 0;
                BOOL ok = pGupd(tok, NULL, &need);
                CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == big_len + 1u,
                      "GetUserProfileDirectoryW query ok=%d gle=%lu need=%lu",
                      (int)ok, (unsigned long)GetLastError(), (unsigned long)need);

                WCHAR *got = (WCHAR *)calloc((size_t)big_len + 1u, sizeof(WCHAR));
                if (got) {
                    DWORD cap = big_len + 1u;
                    ok = pGupd(tok, got, &cap);
                    CHECK(ok && cap == big_len + 1u && wcscmp(got, big) == 0,
                          "GetUserProfileDirectoryW >32KiB ok=%d cap=%lu", (int)ok, (unsigned long)cap);
                    free(got);
                }
                char *gota = (char *)calloc((size_t)big_len + 1u, 1);
                if (gota) {
                    DWORD capa = big_len + 1u;
                    ok = pGupda(tok, gota, &capa);
                    CHECK(ok && capa == big_len + 1u && strlen(gota) == big_len && gota[0] == 'C' && gota[big_len - 1] == (char)('a' + ((big_len - 1) % 26)),
                          "GetUserProfileDirectoryA >32KiB ok=%d cap=%lu", (int)ok, (unsigned long)capa);
                    free(gota);
                }
            }
            free(big);
            if (tok) CloseHandle(tok);
            SetEnvironmentVariableW(L"USERPROFILE", saved);
            free(saved);
        }
        FreeLibrary(hUe);
    }

    /* H49-AV-04: CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST) */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot(SNAPHEAPLIST)");
    if (snap != INVALID_HANDLE_VALUE) {
        HEAPLIST32 hl;
        memset(&hl, 0, sizeof hl);
        hl.dwSize = sizeof hl;
        CHECK(Heap32ListFirst(snap, &hl), "Heap32ListFirst");
        CloseHandle(snap);
    }
}

/* =========================================================================
 * 2. process_env + writewatch: H49-AV-04
 * ========================================================================= */
static void test_env_and_writewatch(void)
{
    const DWORD vlen = 40000u;
    WCHAR *val = (WCHAR *)malloc(((size_t)vlen + 1u) * sizeof(WCHAR));
    CHECK(val != NULL, "malloc big env");
    if (val) {
        for (DWORD i = 0; i < vlen; i++) val[i] = (WCHAR)(L'A' + (i % 26));
        val[vlen] = 0;
        CHECK(SetEnvironmentVariableW(L"TT_H49_BIG_ENV", val), "SetEnvironmentVariableW TT_H49_BIG_ENV");
        LPWCH block = GetEnvironmentStringsW();
        CHECK(block != NULL, "GetEnvironmentStringsW");
        if (block) {
            int found = 0;
            for (const WCHAR *p = block; *p; p += wcslen(p) + 1) {
                if (wcsncmp(p, L"TT_H49_BIG_ENV=", 15) == 0 && wcslen(p + 15) == vlen) {
                    found = 1;
                    break;
                }
            }
            CHECK(found == 1, "big env var present in GetEnvironmentStringsW block");
            FreeEnvironmentStringsW(block);
        }
        SetEnvironmentVariableW(L"TT_H49_BIG_ENV", NULL);
        free(val);
    }

    BYTE *ww = (BYTE *)VirtualAlloc(NULL, 16384, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        ww[0] = 1;
        ww[8192] = 2;
        void *addrs[8];
        ULONG_PTR cnt = 8;
        DWORD gran = 0;
        UINT rc = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 16384, addrs, &cnt, &gran);
        CHECK(rc == 0 && cnt == 2, "GetWriteWatch rc=%u cnt=%lu", rc, (unsigned long)cnt);
        cnt = 8;
        rc = GetWriteWatch(0, ww, 16384, addrs, &cnt, &gran);
        CHECK(rc == 0 && cnt == 0, "GetWriteWatch after reset rc=%u cnt=%lu", rc, (unsigned long)cnt);
        VirtualFree(ww, 0, MEM_RELEASE);
    } else {
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc(MEM_WRITE_WATCH) gle=%lu", (unsigned long)GetLastError());
    }
}

/* =========================================================================
 * 3. oleclip: H49-UNI-03 (chunked IStream Read/Write/Stat/Seek) & H49-COM-02 (SEH)
 * ========================================================================= */
typedef struct {
    IStream iface;
    volatile LONG refs;
    BYTE buf[256];
    ULONG len;
    ULONG pos;
    ULONG max_chunk;
    LONG stat_calls;
    LONG seek_calls;
    LONG read_calls;
    LONG write_calls;
    LONG read_past_eof;
} ChunkStream;

static HRESULT WINAPI cs_qi(IStream *s, REFIID riid, void **out)
{
    ChunkStream *c = (ChunkStream *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&c->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((ChunkStream *)s)->refs); }
static ULONG WINAPI cs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((ChunkStream *)s)->refs); }
static HRESULT WINAPI cs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ChunkStream *c = (ChunkStream *)s;
    InterlockedIncrement(&c->read_calls);
    if (!pv) return E_POINTER;
    if (c->pos >= c->len) {
        InterlockedIncrement(&c->read_past_eof);
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    ULONG avail = c->len - c->pos;
    ULONG n = cb < avail ? cb : avail;
    if (c->max_chunk && n > c->max_chunk) n = c->max_chunk;
    memcpy(pv, c->buf + c->pos, n);
    c->pos += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI cs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ChunkStream *c = (ChunkStream *)s;
    InterlockedIncrement(&c->write_calls);
    if (!pv) return E_POINTER;
    ULONG room = (ULONG)sizeof(c->buf) - c->pos;
    ULONG n = cb < room ? cb : room;
    if (c->max_chunk && n > c->max_chunk) n = c->max_chunk;
    if (n) { memcpy(c->buf + c->pos, pv, n); c->pos += n; if (c->pos > c->len) c->len = c->pos; }
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI cs_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    ChunkStream *c = (ChunkStream *)s;
    InterlockedIncrement(&c->seek_calls);
    LONGLONG base = (origin == STREAM_SEEK_SET) ? 0 : (origin == STREAM_SEEK_CUR) ? (LONGLONG)c->pos : (LONGLONG)c->len;
    LONGLONG np = base + move.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(c->buf)) return STG_E_INVALIDFUNCTION;
    c->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = c->pos;
    return S_OK;
}
static HRESULT WINAPI cs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI cs_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI cs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI cs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI cs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI cs_stat(IStream *s, STATSTG *pst, DWORD flags)
{
    ChunkStream *c = (ChunkStream *)s;
    (void)flags;
    InterlockedIncrement(&c->stat_calls);
    if (!pst) return E_POINTER;
    memset(pst, 0, sizeof *pst);
    pst->type = STGTY_STREAM;
    pst->cbSize.QuadPart = c->len;
    return S_OK;
}
static HRESULT WINAPI cs_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }
static IStreamVtbl g_cs_vtbl = {
    cs_qi, cs_addref, cs_release, cs_read, cs_write, cs_seek, cs_setsize,
    cs_copyto, cs_commit, cs_revert, cs_lock, cs_unlock, cs_stat, cs_clone
};

typedef struct {
    IEnumFORMATETC iface;
    volatile LONG refs;
    FORMATETC fe;
    int done;
} OneFmtEnum;

static HRESULT WINAPI ofe_qi(IEnumFORMATETC *e, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((OneFmtEnum *)e)->refs); *o = e; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ofe_addref(IEnumFORMATETC *e) { return (ULONG)InterlockedIncrement(&((OneFmtEnum *)e)->refs); }
static ULONG WINAPI ofe_release(IEnumFORMATETC *e)
{
    LONG r = InterlockedDecrement(&((OneFmtEnum *)e)->refs);
    if (!r) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI ofe_next(IEnumFORMATETC *e, ULONG celt, FORMATETC *rg, ULONG *fetched)
{
    OneFmtEnum *o = (OneFmtEnum *)e;
    if (fetched) *fetched = 0;
    if (!celt || o->done) return S_FALSE;
    rg[0] = o->fe;
    o->done = 1;
    if (fetched) *fetched = 1;
    return celt == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI ofe_skip(IEnumFORMATETC *e, ULONG c) { if (c) ((OneFmtEnum *)e)->done = 1; return S_OK; }
static HRESULT WINAPI ofe_reset(IEnumFORMATETC *e) { ((OneFmtEnum *)e)->done = 0; return S_OK; }
static HRESULT WINAPI ofe_clone(IEnumFORMATETC *e, IEnumFORMATETC **o) { (void)e; (void)o; return E_NOTIMPL; }
static IEnumFORMATETCVtbl g_ofe_vtbl = { ofe_qi, ofe_addref, ofe_release, ofe_next, ofe_skip, ofe_reset, ofe_clone };

typedef struct {
    IDataObject iface;
    volatile LONG refs;
    CLIPFORMAT cf;
    DWORD tymed;
    ChunkStream *stm;
    ThrowUnk *release_unk;
} ClipDO;

static HRESULT WINAPI cdo_qi(IDataObject *d, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((ClipDO *)d)->refs); *o = d; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cdo_addref(IDataObject *d) { return (ULONG)InterlockedIncrement(&((ClipDO *)d)->refs); }
static ULONG WINAPI cdo_release(IDataObject *d) { return (ULONG)InterlockedDecrement(&((ClipDO *)d)->refs); }
static HRESULT WINAPI cdo_getdata(IDataObject *d, FORMATETC *fe, STGMEDIUM *m)
{
    ClipDO *c = (ClipDO *)d;
    if (!fe || !m) return E_INVALIDARG;
    memset(m, 0, sizeof *m);
    if (fe->cfFormat != c->cf) return DV_E_FORMATETC;
    if (c->tymed == TYMED_ISTREAM && c->stm) {
        m->tymed = TYMED_ISTREAM;
        m->pstm = &c->stm->iface;
        IStream_AddRef(m->pstm);
        return S_OK;
    }
    if (c->tymed == TYMED_HGLOBAL) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 16);
        if (!hg) return E_OUTOFMEMORY;
        void *p = GlobalLock(hg);
        if (p) { memcpy(p, "H49_SEH_CLIP", 13); GlobalUnlock(hg); }
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = hg;
        if (c->release_unk) {
            InterlockedIncrement(&c->release_unk->refs);
            m->pUnkForRelease = (IUnknown *)c->release_unk;
        }
        return S_OK;
    }
    return DV_E_TYMED;
}
static HRESULT WINAPI cdo_getdatahere(IDataObject *d, FORMATETC *f, STGMEDIUM *m) { (void)d; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI cdo_querygetdata(IDataObject *d, FORMATETC *f) { return (f && f->cfFormat == ((ClipDO *)d)->cf) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI cdo_canon(IDataObject *d, FORMATETC *i, FORMATETC *o) { (void)d; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI cdo_setdata(IDataObject *d, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)d; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI cdo_enumfmt(IDataObject *d, DWORD dir, IEnumFORMATETC **out)
{
    ClipDO *c = (ClipDO *)d;
    if (dir != DATADIR_GET || !out) return E_INVALIDARG;
    OneFmtEnum *e = (OneFmtEnum *)calloc(1, sizeof *e);
    if (!e) return E_OUTOFMEMORY;
    e->iface.lpVtbl = &g_ofe_vtbl;
    e->refs = 1;
    e->fe.cfFormat = c->cf;
    e->fe.dwAspect = DVASPECT_CONTENT;
    e->fe.lindex = -1;
    e->fe.tymed = c->tymed;
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI cdo_dadvise(IDataObject *d, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)d; (void)f; (void)fl; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI cdo_dunadvise(IDataObject *d, DWORD c) { (void)d; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI cdo_enumdadvise(IDataObject *d, IEnumSTATDATA **o) { (void)d; (void)o; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_cdo_vtbl = {
    cdo_qi, cdo_addref, cdo_release, cdo_getdata, cdo_getdatahere, cdo_querygetdata,
    cdo_canon, cdo_setdata, cdo_enumfmt, cdo_dadvise, cdo_dunadvise, cdo_enumdadvise
};

static void test_oleclip(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hOle != NULL, "LoadLibraryA(ole32.dll)");
    if (!hOle) return;
    typedef HRESULT (WINAPI *ole_init_t)(LPVOID);
    typedef void    (WINAPI *ole_uninit_t)(void);
    typedef HRESULT (WINAPI *ole_set_t)(IDataObject *);
    typedef HRESULT (WINAPI *ole_flush_t)(void);
    typedef HRESULT (WINAPI *ole_get_t)(IDataObject **);
    ole_init_t   pInit  = (ole_init_t)(void *)GetProcAddress(hOle, "OleInitialize");
    ole_uninit_t pUninit = (ole_uninit_t)(void *)GetProcAddress(hOle, "OleUninitialize");
    ole_set_t    pSet   = (ole_set_t)(void *)GetProcAddress(hOle, "OleSetClipboard");
    ole_flush_t  pFlush = (ole_flush_t)(void *)GetProcAddress(hOle, "OleFlushClipboard");
    ole_get_t    pGet   = (ole_get_t)(void *)GetProcAddress(hOle, "OleGetClipboard");
    CHECK(pInit && pUninit && pSet && pFlush && pGet, "ole32 clipboard exports");
    if (!pInit || !pUninit || !pSet || !pFlush || !pGet) { FreeLibrary(hOle); return; }

    HRESULT hr = pInit(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%lx", (unsigned long)hr);

    UINT cf = RegisterClipboardFormatW(L"TT_H49_CHUNK_STREAM");
    CHECK(cf != 0, "RegisterClipboardFormatW");

    /* (a) H49-UNI-03: partial-chunk IStream read (medium_to_clip) + partial-chunk write (GetDataHere) */
    const char payload[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!";
    const ULONG plen = (ULONG)strlen(payload);
    ChunkStream src;
    memset(&src, 0, sizeof src);
    src.iface.lpVtbl = &g_cs_vtbl;
    src.refs = 1;
    memcpy(src.buf, payload, plen);
    src.len = plen;
    src.pos = 9; /* verify Seek restores original pos */
    src.max_chunk = 5;

    ClipDO dobj;
    memset(&dobj, 0, sizeof dobj);
    dobj.iface.lpVtbl = &g_cdo_vtbl;
    dobj.refs = 1;
    dobj.cf = (CLIPFORMAT)cf;
    dobj.tymed = TYMED_ISTREAM;
    dobj.stm = &src;

    CHECK(pSet(&dobj.iface) == S_OK, "OleSetClipboard(ISTREAM)");
    CHECK(pFlush() == S_OK, "OleFlushClipboard(ISTREAM)");
    CHECK(src.stat_calls >= 1 && src.seek_calls >= 2 && src.read_calls >= 5,
          "chunked IStream stat=%ld seek=%ld read=%ld",
          (long)src.stat_calls, (long)src.seek_calls, (long)src.read_calls);
    CHECK(src.read_past_eof == 0 && src.pos == 9,
          "IStream no-read-past-eof=%ld pos=%lu", (long)src.read_past_eof, (unsigned long)src.pos);

    IDataObject *clip = NULL;
    CHECK(pGet(&clip) == S_OK && clip != NULL, "OleGetClipboard");
    if (clip) {
        ChunkStream sink;
        memset(&sink, 0, sizeof sink);
        sink.iface.lpVtbl = &g_cs_vtbl;
        sink.refs = 1;
        sink.max_chunk = 7;

        FORMATETC fe = { (CLIPFORMAT)cf, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
        STGMEDIUM med;
        memset(&med, 0, sizeof med);
        med.tymed = TYMED_ISTREAM;
        med.pstm = &sink.iface;
        hr = IDataObject_GetDataHere(clip, &fe, &med);
        CHECK(hr == S_OK && sink.write_calls >= 4 && sink.len == plen &&
              memcmp(sink.buf, payload, plen) == 0,
              "GetDataHere partial-write hr=0x%lx calls=%ld len=%lu/%lu",
              (unsigned long)hr, (long)sink.write_calls, (unsigned long)sink.len, (unsigned long)plen);
        IEnumFORMATETC *ef = NULL;
        hr = IDataObject_EnumFormatEtc(clip, DATADIR_GET, &ef);
        CHECK(hr == S_OK && ef != NULL, "ClipDataObject::EnumFormatEtc hr=0x%lx", (unsigned long)hr);
        if (ef) {
            FORMATETC got_fe;
            ULONG nf = 0;
            int saw_cf = 0;
            while (IEnumFORMATETC_Next(ef, 1, &got_fe, &nf) == S_OK && nf == 1) {
                if (got_fe.cfFormat == (CLIPFORMAT)cf) saw_cf = 1;
            }
            CHECK(saw_cf == 1, "EnumFormatEtc returned custom cf");
            IEnumFORMATETC_Release(ef);
        }
        IDataObject_Release(clip);
    }

    /* (b) H49-COM-02: SEH in ReleaseStgMedium(&done_m) after medium_to_clip must unwind clip_h cleanly */
    ThrowUnk tu = { &g_tu_vtbl, 1, 0, EXC_H49_1 };
    ClipDO seh_do;
    memset(&seh_do, 0, sizeof seh_do);
    seh_do.iface.lpVtbl = &g_cdo_vtbl;
    seh_do.refs = 1;
    seh_do.cf = (CLIPFORMAT)cf;
    seh_do.tymed = TYMED_HGLOBAL;
    seh_do.release_unk = &tu;

    CHECK(pSet(&seh_do.iface) == S_OK, "OleSetClipboard(SEH)");
    int caught = 0;
    RUN_CATCH(caught, pFlush());
    CHECK(caught == 1 && tu.rel_calls == 1 && tu.refs == 1,
          "H49-COM-02 SEH caught=%d rel_calls=%ld refs=%ld",
          caught, (long)tu.rel_calls, (long)tu.refs);
    /* Clipboard must be unlocked & usable after unwind */
    CHECK(pSet(NULL) == S_OK, "OleSetClipboard(NULL) after SEH unwind");

    pUninit();
    FreeLibrary(hOle);
}

/* =========================================================================
 * 4. wintab32: H49-AV-05 guard-page / read-only packet fetch
 * ========================================================================= */
static void test_wintab32(void *ro_page)
{
    HMODULE wt = LoadLibraryA("wintab32.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintab32.dll)");
    if (!wt) return;

    typedef UINT   (WINAPI *wt_info_w_t)(UINT, UINT, LPVOID);
    typedef HANDLE (WINAPI *wt_open_w_t)(HWND, void *, BOOL);
    typedef BOOL   (WINAPI *wt_close_t)(HANDLE);
    typedef BOOL   (WINAPI *wt_qex_t)(HANDLE, UINT *, UINT *);
    typedef int    (WINAPI *wt_data_t)(HANDLE, UINT, UINT, int, LPVOID, INT *);
    typedef int    (WINAPI *wt_pkts_t)(HANDLE, int, LPVOID);

    wt_info_w_t pInfo = (wt_info_w_t)(void *)GetProcAddress(wt, "WTInfoW");
    wt_open_w_t pOpen = (wt_open_w_t)(void *)GetProcAddress(wt, "WTOpenW");
    wt_close_t  pClose = (wt_close_t)(void *)GetProcAddress(wt, "WTClose");
    wt_qex_t    pQex = (wt_qex_t)(void *)GetProcAddress(wt, "WTQueuePacketsEx");
    wt_data_t   pDataGet = (wt_data_t)(void *)GetProcAddress(wt, "WTDataGet");
    wt_data_t   pDataPeek = (wt_data_t)(void *)GetProcAddress(wt, "WTDataPeek");
    wt_pkts_t   pPktsGet = (wt_pkts_t)(void *)GetProcAddress(wt, "WTPacketsGet");
    wt_pkts_t   pPktsPeek = (wt_pkts_t)(void *)GetProcAddress(wt, "WTPacketsPeek");
    CHECK(pInfo && pOpen && pClose && pQex && pDataGet && pDataPeek && pPktsGet && pPktsPeek, "wintab32 exports");
    if (!pInfo || !pOpen || !pClose || !pQex || !pDataGet || !pDataPeek || !pPktsGet || !pPktsPeek) {
        FreeLibrary(wt);
        return;
    }

    BYTE logctx[512];
    memset(logctx, 0, sizeof logctx);
    UINT sz = pInfo(3 /* WTI_DEFCONTEXT */, 0, logctx);
    CHECK(sz > 0 && sz <= sizeof logctx, "WTInfoW(WTI_DEFCONTEXT) sz=%u", sz);

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"WT49", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HANDLE ctx = pOpen(hwnd, logctx, TRUE);
    CHECK(ctx != NULL, "WTOpenW");
    if (ctx) {
        void *guard = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
        CHECK(guard != NULL, "VirtualAlloc(PAGE_GUARD)");
        INT npkts = 123;
        BYTE buf[256];
        CHECK(pDataGet(ctx, 0, 0xFFFFFFFFu, 4, ro_page, &npkts) == 0 && npkts == 0, "WTDataGet RO lpPkts");
        CHECK(pDataGet(ctx, 0, 0xFFFFFFFFu, 4, buf, (INT *)ro_page) == 0, "WTDataGet RO lpNPkts");
        if (guard) {
            CHECK(pDataPeek(ctx, 0, 0xFFFFFFFFu, 4, guard, &npkts) == 0, "WTDataPeek PAGE_GUARD lpPkts");
            CHECK(pPktsPeek(ctx, 4, guard) == 0, "WTPacketsPeek PAGE_GUARD");
            VirtualFree(guard, 0, MEM_RELEASE);
        }
        CHECK(pPktsGet(ctx, 4, ro_page) == 0, "WTPacketsGet RO");
        UINT old_s = 99, new_s = 99;
        CHECK(pQex(ctx, &old_s, &new_s) == TRUE && old_s == 0 && new_s == 0, "WTQueuePacketsEx");
        CHECK(pQex(ctx, (UINT *)ro_page, (UINT *)ro_page) == TRUE, "WTQueuePacketsEx RO no crash");
        pClose(ctx);
    }
    if (hwnd) DestroyWindow(hwnd);
    FreeLibrary(wt);
}

/* =========================================================================
 * 5. webservices, d3d10, msdrm, winspool, oleaut32 smoke
 * ========================================================================= */
static void test_smoke_subsystems(void)
{
    /* webservices: WsCopyError with 20 strings (H49-AV-05 deque map probe) */
    HMODULE hWs = LoadLibraryA("webservices.dll");
    CHECK(hWs != NULL, "LoadLibraryA(webservices.dll)");
    if (hWs) {
        typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
        typedef HRESULT (WINAPI *ws_create_t)(const void *, ULONG, void **);
        typedef HRESULT (WINAPI *ws_add_t)(void *, const WS_STRING_ *);
        typedef HRESULT (WINAPI *ws_copy_t)(void *, void *);
        typedef HRESULT (WINAPI *ws_getp_t)(void *, int, void *, ULONG);
        typedef void    (WINAPI *ws_free_t)(void *);
        ws_create_t pCreate = (ws_create_t)(void *)GetProcAddress(hWs, "WsCreateError");
        ws_add_t    pAdd    = (ws_add_t)(void *)GetProcAddress(hWs, "WsAddErrorString");
        ws_copy_t   pCopy   = (ws_copy_t)(void *)GetProcAddress(hWs, "WsCopyError");
        ws_getp_t   pGetP   = (ws_getp_t)(void *)GetProcAddress(hWs, "WsGetErrorProperty");
        ws_free_t   pFree   = (ws_free_t)(void *)GetProcAddress(hWs, "WsFreeError");
        CHECK(pCreate && pAdd && pCopy && pGetP && pFree, "webservices exports");
        if (pCreate && pAdd && pCopy && pGetP && pFree) {
            void *src = NULL, *dst = NULL;
            CHECK(pCreate(NULL, 0, &src) == S_OK && pCreate(NULL, 0, &dst) == S_OK, "WsCreateError");
            if (src && dst) {
                WCHAR msg[32];
                for (int i = 0; i < 20; i++) {
                    int n = swprintf(msg, 32, L"ws_err_%d", i);
                    WS_STRING_ s = { (ULONG)n, msg };
                    CHECK(pAdd(src, &s) == S_OK, "WsAddErrorString[%d]", i);
                }
                CHECK(pCopy(src, dst) == S_OK, "WsCopyError");
                ULONG cnt = 0;
                CHECK(pGetP(dst, 0 /* WS_ERROR_PROPERTY_STRING_COUNT */, &cnt, sizeof cnt) == S_OK && cnt == 20u,
                      "WsGetErrorProperty count=%lu", (unsigned long)cnt);
            }
            if (src) pFree(src);
            if (dst) pFree(dst);
        }
        FreeLibrary(hWs);
    }

    /* d3d10: StateBlock chained-SEH destroy_cb + normal Release (H48-COM-06) */
    HMODULE hD3d = LoadLibraryA("d3d10.dll");
    CHECK(hD3d != NULL, "LoadLibraryA(d3d10.dll)");
    if (hD3d) {
        typedef HRESULT (WINAPI *create_sb_t)(IUnknown *, const void *, IUnknown **);
        create_sb_t pCreateSB = (create_sb_t)(void *)GetProcAddress(hD3d, "D3D10CreateStateBlock");
        CHECK(pCreateSB != NULL, "D3D10CreateStateBlock export");
        if (pCreateSB) {
            BYTE zero_mask[128];
            memset(zero_mask, 0, sizeof zero_mask);
            ThrowUnk dev = { &g_tu_vtbl, 1, 0, 0 };
            IUnknown *sb = NULL;
            HRESULT hr = pCreateSB((IUnknown *)&dev, zero_mask, &sb);
            CHECK(hr == S_OK && sb != NULL && dev.refs == 2,
                  "D3D10CreateStateBlock normal hr=0x%lx refs=%ld", (unsigned long)hr, (long)dev.refs);
            if (sb) {
                IUnknown_Release(sb);
                CHECK(dev.refs == 1 && dev.rel_calls == 1, "StateBlock Release dev refs=%ld", (long)dev.refs);
            }

            /* SEH during StateBlock::destroy_cb dev->Release() */
            ThrowUnk dev_seh = { &g_tu_vtbl, 1, 0, EXC_H49_1 };
            sb = NULL;
            hr = pCreateSB((IUnknown *)&dev_seh, zero_mask, &sb);
            CHECK(hr == S_OK && sb != NULL && dev_seh.refs == 2, "D3D10CreateStateBlock SEH");
            if (sb) {
                int caught = 0;
                RUN_CATCH(caught, IUnknown_Release(sb));
                CHECK(caught == 1 && dev_seh.refs == 1 && dev_seh.rel_calls == 1,
                      "StateBlock destroy_cb SEH caught=%d refs=%ld rel=%ld",
                      caught, (long)dev_seh.refs, (long)dev_seh.rel_calls);
            }
        }
        FreeLibrary(hD3d);
    }

    /* p4_doc_satellites (msdrm): DRMRegisterProtectedWindow dual-container combined probe */
    HMODULE hDrm = LoadLibraryA("msdrm.dll");
    if (hDrm) {
        typedef HRESULT (WINAPI *drm_init_t)(UINT, UINT, WCHAR *, WCHAR *, WCHAR *, ULONG *, ULONG *);
        typedef HRESULT (WINAPI *drm_reg_t)(ULONG, HWND);
        typedef HRESULT (WINAPI *drm_is_t)(HWND, BOOL *);
        typedef HRESULT (WINAPI *drm_close_t)(ULONG);
        drm_init_t  pInit  = (drm_init_t)(void *)GetProcAddress(hDrm, "DRMInitEnvironment");
        drm_reg_t   pReg   = (drm_reg_t)(void *)GetProcAddress(hDrm, "DRMRegisterProtectedWindow");
        drm_is_t    pIs    = (drm_is_t)(void *)GetProcAddress(hDrm, "DRMIsWindowProtected");
        drm_close_t pClose = (drm_close_t)(void *)GetProcAddress(hDrm, "DRMCloseEnvironmentHandle");
        if (pInit && pReg && pIs && pClose) {
            ULONG hEnv = 0, hLib = 0;
            HRESULT hr = pInit(0, 0, (WCHAR *)L"prov", (WCHAR *)L"manifest", (WCHAR *)L"machine", &hEnv, &hLib);
            CHECK(SUCCEEDED(hr) && hEnv != 0, "DRMInitEnvironment hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && hEnv) {
                HWND w = (HWND)(uintptr_t)0x12340;
                BOOL prot = FALSE;
                CHECK(pReg(hEnv, w) == S_OK, "DRMRegisterProtectedWindow");
                CHECK(pIs(w, &prot) == S_OK && prot == TRUE, "DRMIsWindowProtected true");
                CHECK(pClose(hEnv) == S_OK, "DRMCloseEnvironmentHandle");
                if (hLib) {
                    typedef HRESULT (WINAPI *drm_ch_t)(ULONG);
                    drm_ch_t pCh = (drm_ch_t)(void *)GetProcAddress(hDrm, "DRMCloseHandle");
                    if (pCh) pCh(hLib);
                }
                prot = TRUE;
                CHECK(pIs(w, &prot) == S_OK && prot == FALSE, "DRMIsWindowProtected false after close");
            }
        }
        FreeLibrary(hDrm);
    }

    /* winspool_ext: EnumPrintersW smoke */
    HMODULE hSp = LoadLibraryA("winspool.drv");
    if (hSp) {
        typedef BOOL (WINAPI *ep_t)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
        ep_t pEp = (ep_t)(void *)GetProcAddress(hSp, "EnumPrintersW");
        if (pEp) {
            DWORD need = 0, ret = 0;
            pEp(2 /* PRINTER_ENUM_LOCAL */, NULL, 2, NULL, 0, &need, &ret);
            CHECK(need < (64u << 20), "EnumPrintersW smoke need=%lu", (unsigned long)need);
        }
        FreeLibrary(hSp);
    }

    /* oleaut32_typelib: CreateTypeLib2 smoke */
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    if (hOa) {
        typedef HRESULT (WINAPI *ctl2_t)(int, LPCOLESTR, IUnknown **);
        ctl2_t pCtl2 = (ctl2_t)(void *)GetProcAddress(hOa, "CreateTypeLib2");
        if (pCtl2) {
            IUnknown *tl = NULL;
            HRESULT hr = pCtl2(1 /* SYS_WIN32 */, L"h49_smoke.tlb", &tl);
            CHECK(SUCCEEDED(hr) && tl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
            if (tl) IUnknown_Release(tl);
        }
        FreeLibrary(hOa);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h49_veh);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc ro/noacc");

    test_k32_ext(ro_page, noacc_page);
    test_env_and_writewatch();
    test_oleclip();
    test_wintab32(ro_page);
    test_smoke_subsystems();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        printf("TEST_H49_P1_AV3_5_UNI6_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H49_P1_AV3_5_UNI6_1440 OK (%d checks)\n", g_pass);
    return 0;
}
