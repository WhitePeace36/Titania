/*
 * Regression test for SIB-P135-SH32-PIDL (src/shell32_folder.cpp artificial 0x2000 path cap)
 * and SIB-STK64K-25/26 (8-14 KiB guest-stack frames across COM/OPC/UI/Input/DbgHelp/GDI modules).
 *
 * Each API is exercised on a freshly created 4 KiB-commit thread
 * (CreateThread(..., 4096, ..., 0, ...)) so any >= 8 KiB single-shot stack drop skips the
 * 4 KiB PAGE_GUARD into uncommitted memory and crashes on an unfixed runtime.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef DWORD (WINAPI *small_fn_t)(void *);

typedef struct {
    small_fn_t fn;
    void *arg;
    DWORD rc;
} small_ctx_t;

/* Step down the thread stack cleanly until <= 1500 B remain above TEB->StackLimit (the 4 KiB PAGE_GUARD),
 * then invoke fn(arg). Any unprobed >= 8 KiB stack frame jumps past the 4 KiB guard page into MEM_RESERVE -> AV. */
static __attribute__((noinline)) DWORD run_near_guard(small_fn_t fn, void *arg, int depth)
{
    volatile char pad[512];
    pad[0] = (char)depth;
    pad[sizeof(pad) - 1] = (char)depth;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t sp = (uintptr_t)&pad[0];
    uintptr_t lim = (uintptr_t)tib->StackLimit;
    if (sp > lim + 1500u && depth < 1024)
        return run_near_guard(fn, arg, depth + 1);
    return fn(arg);
}

static DWORD WINAPI small_thread_entry(LPVOID param)
{
    small_ctx_t *c = (small_ctx_t *)param;
    c->rc = run_near_guard(c->fn, c->arg, 0);
    return c->rc;
}

/* Run fn on a freshly created 4 KiB-commit thread (guard page sits immediately below the first page). */
static DWORD run_on_4k_thread(const char *label, small_fn_t fn, void *arg)
{
    small_ctx_t ctx = { fn, arg, 0xDEAD0001u };
    HANDLE th = CreateThread(NULL, 4096, small_thread_entry, &ctx, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread(4096) failed err=%lu", label, (unsigned long)GetLastError());
    if (!th) return 0xDEAD0002u;
    DWORD w = WaitForSingleObject(th, 10000);
    DWORD ec = 0xDEAD0003u;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CloseHandle(th);
    CHECK(w == WAIT_OBJECT_0, "%s: WaitForSingleObject=%lu", label, (unsigned long)w);
    CHECK(ec == 0, "%s: 4K-thread exit code=0x%08lx", label, (unsigned long)ec);
    return ec;
}

/* =========================================================================
 * 1. SIB-P135-SH32-PIDL: >8192-char UNC path PIDL round-trip + 0xFFFF wire bound
 * ========================================================================= */
static void test_sh32_pidl_bounds(void)
{
    typedef LPITEMIDLIST (WINAPI *simple_idlist_t)(LPCWSTR);
    typedef HRESULT (WINAPI *get_name_t)(LPCITEMIDLIST, DWORD, PWSTR *);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32.dll)");
    if (!sh32) return;
    simple_idlist_t pSHSimpleIDListFromPath = (simple_idlist_t)GetProcAddress(sh32, "SHSimpleIDListFromPath");
    get_name_t pSHGetNameFromIDList = (get_name_t)GetProcAddress(sh32, "SHGetNameFromIDList");
    CHECK(pSHSimpleIDListFromPath && pSHGetNameFromIDList, "shell32 PIDL exports missing");
    if (!pSHSimpleIDListFromPath || !pSHGetNameFromIDList) return;

    /* Build a valid ~9100-char UNC path: \\srv\sh + 60 segments of 150 'a's (~22 KiB PIDL < 0xFFFF). */
    size_t segs = 60, seglen = 150;
    size_t cap = 16 + segs * (seglen + 1) + 1;
    WCHAR *long_unc = (WCHAR *)malloc(cap * sizeof(WCHAR));
    CHECK(long_unc != NULL, "malloc long_unc");
    if (!long_unc) return;
    WCHAR *p = long_unc;
    memcpy(p, L"\\\\srv\\sh", 8 * sizeof(WCHAR));
    p += 8;
    for (size_t i = 0; i < segs; i++) {
        *p++ = L'\\';
        WCHAR ch = (WCHAR)(L'a' + (i % 26));
        for (size_t j = 0; j < seglen; j++) *p++ = ch;
    }
    *p = 0;
    size_t ulen = (size_t)(p - long_unc);
    CHECK(ulen > 0x2000u, "test UNC length=%zu must exceed old 0x2000 cap", ulen);

    LPITEMIDLIST pidl = pSHSimpleIDListFromPath(long_unc);
    CHECK(pidl != NULL, "SIB-P135-SH32-PIDL: SHSimpleIDListFromPath rejected valid %zu-char UNC path", ulen);
    if (pidl) {
        PWSTR out_name = NULL;
        HRESULT hr = pSHGetNameFromIDList(pidl, 0x80058000u /* SIGDN_FILESYSPATH */, &out_name);
        CHECK(hr == S_OK && out_name != NULL, "SHGetNameFromIDList hr=0x%08lx", (unsigned long)hr);
        if (out_name) {
            CHECK(wcscmp(out_name, long_unc) == 0, "round-trip UNC mismatch (got len=%zu want len=%zu)",
                  wcslen(out_name), ulen);
            CoTaskMemFree(out_name);
        }
        CoTaskMemFree(pidl);
    }
    free(long_unc);

    /* Genuine 16-bit 0xFFFF wire limit: a 32758-char UNC share exceeds total 0xFFFF IDList bytes (20 + 6 + 32759*2 + 2 = 65546). */
    size_t huge_len = 32754;
    WCHAR *huge_unc = (WCHAR *)malloc((huge_len + 16) * sizeof(WCHAR));
    if (huge_unc) {
        WCHAR *q = huge_unc;
        *q++ = L'\\'; *q++ = L'\\'; *q++ = L's'; *q++ = L'\\';
        for (size_t i = 0; i < huge_len; i++) *q++ = L'x';
        *q = 0;
        LPITEMIDLIST bad = pSHSimpleIDListFromPath(huge_unc);
        CHECK(bad == NULL, "oversized >0xFFFF UNC share PIDL must be rejected cleanly");
        if (bad) CoTaskMemFree(bad);
        free(huge_unc);
    }

    /* Multi-segment UNC whose total serialized PIDL exceeds 0xFFFF bytes must fail cleanly (no truncation). */
    size_t many = 200;
    size_t mcap = 16 + many * 151 + 1;
    WCHAR *over_unc = (WCHAR *)malloc(mcap * sizeof(WCHAR));
    if (over_unc) {
        WCHAR *q = over_unc;
        memcpy(q, L"\\\\srv\\sh", 8 * sizeof(WCHAR));
        q += 8;
        for (size_t i = 0; i < many; i++) {
            *q++ = L'\\';
            for (size_t j = 0; j < 150; j++) *q++ = L'b';
        }
        *q = 0;
        LPITEMIDLIST bad2 = pSHSimpleIDListFromPath(over_unc);
        CHECK(bad2 == NULL, "total PIDL >0xFFFF bytes must be rejected cleanly");
        if (bad2) CoTaskMemFree(bad2);
        free(over_unc);
    }
}

/* =========================================================================
 * 2. url.dll: TranslateURLW (8.4 KiB) & TranslateURLA (4.3 KiB) on 4K thread
 * ========================================================================= */
static DWORD WINAPI thr_url_translate(void *arg)
{
    (void)arg;
    typedef HRESULT (WINAPI *tuw_t)(LPCWSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *tua_t)(LPCSTR, DWORD, LPSTR *);
    HMODULE u = LoadLibraryA("url.dll");
    if (!u) return 1;
    tuw_t pW = (tuw_t)GetProcAddress(u, "TranslateURLW");
    tua_t pA = (tua_t)GetProcAddress(u, "TranslateURLA");
    if (!pW || !pA) return 2;

    LPWSTR outW = NULL;
    HRESULT hr = pW(L"www.example.org/stk64k", 1 /* TRANSLATEURL_FL_GUESS_PROTOCOL */, &outW);
    if (hr != S_OK || !outW) return 3;
    int okW = (wcsstr(outW, L"http://www.example.org/stk64k") != NULL);
    LocalFree(outW);
    if (!okW) return 4;

    LPSTR outA = NULL;
    hr = pA("www.example.org/stk64k", 1, &outA);
    if (hr != S_OK || !outA) return 5;
    int okA = (strstr(outA, "http://www.example.org/stk64k") != NULL);
    LocalFree(outA);
    return okA ? 0 : 6;
}

/* =========================================================================
 * 3. gdi32.dll: ExtCreateRegion (8.5 KiB) & CreatePolyPolygonRgn (7.3 KiB)
 * ========================================================================= */
static DWORD WINAPI thr_gdi_ext_region(void *arg)
{
    (void)arg;
    /* Exercise both <=64 (inline SBO) and >64 (heap fallback) rectangle counts. */
    const DWORD counts[2] = { 16, 100 };
    for (int k = 0; k < 2; k++) {
        DWORD n = counts[k];
        DWORD sz = sizeof(RGNDATAHEADER) + n * sizeof(RECT);
        RGNDATA *rd = (RGNDATA *)malloc(sz);
        if (!rd) return 1;
        memset(rd, 0, sz);
        rd->rdh.dwSize = sizeof(RGNDATAHEADER);
        rd->rdh.iType = RDH_RECTANGLES;
        rd->rdh.nCount = n;
        rd->rdh.nRgnSize = n * sizeof(RECT);
        RECT *rc = (RECT *)rd->Buffer;
        for (DWORD i = 0; i < n; i++) {
            rc[i].left = (LONG)(i * 2);
            rc[i].top = 0;
            rc[i].right = (LONG)(i * 2 + 2);
            rc[i].bottom = 10;
        }
        HRGN hrgn = ExtCreateRegion(NULL, sz, rd);
        free(rd);
        if (!hrgn) return 2 + (DWORD)k;
        RECT box = {0};
        GetRgnBox(hrgn, &box);
        DeleteObject(hrgn);
        if (box.left != 0 || box.top != 0 || box.right != (LONG)(n * 2) || box.bottom != 10)
            return 10 + (DWORD)k;
    }
    return 0;
}

static DWORD WINAPI thr_gdi_polypoly(void *arg)
{
    (void)arg;
    POINT pts[100];
    INT cnt[25];
    for (int i = 0; i < 25; i++) {
        cnt[i] = 4;
        pts[i * 4 + 0].x = i * 4;     pts[i * 4 + 0].y = 0;
        pts[i * 4 + 1].x = i * 4 + 3; pts[i * 4 + 1].y = 0;
        pts[i * 4 + 2].x = i * 4 + 3; pts[i * 4 + 2].y = 8;
        pts[i * 4 + 3].x = i * 4;     pts[i * 4 + 3].y = 8;
    }
    HRGN r = CreatePolyPolygonRgn(pts, cnt, 25, ALTERNATE);
    if (!r) return 1;
    RECT box = {0};
    GetRgnBox(r, &box);
    DeleteObject(r);
    return (box.left == 0 && box.top == 0 && box.right == 99 && box.bottom == 8) ? 0 : 2;
}

/* =========================================================================
 * 4. user32.dll: idle_shm_ensure (12.4 KiB) & WaitForInputIdle (8.4 KiB)
 * ========================================================================= */
static DWORD WINAPI thr_user32_idle_shm(void *arg)
{
    (void)arg;
    MSG msg;
    /* Empty PeekMessageW(PM_REMOVE) triggers idle_peek_empty -> idle_shm_ensure(). */
    PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    return 0;
}

static DWORD WINAPI thr_user32_wait_idle(void *arg)
{
    (void)arg;
    DWORD r = WaitForInputIdle(GetCurrentProcess(), 0);
    if (r != WAIT_FAILED) return 1;
    return 0;
}

/* =========================================================================
 * 5. dbghelp.dll: MiniDumpWriteDump (8.9 KiB) on 4K thread
 * ========================================================================= */
static DWORD WINAPI thr_dbghelp_minidump(void *arg)
{
    const WCHAR *path = (const WCHAR *)arg;
    typedef BOOL (WINAPI *mdwd_t)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
    HMODULE d = LoadLibraryA("dbghelp.dll");
    if (!d) return 1;
    mdwd_t pMiniDumpWriteDump = (mdwd_t)GetProcAddress(d, "MiniDumpWriteDump");
    if (!pMiniDumpWriteDump) return 2;
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 3;
    BOOL ok = pMiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hf, 0 /* MiniDumpNormal */, NULL, NULL, NULL);
    if (!ok) { CloseHandle(hf); return 4; }
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    char sig[4] = {0};
    DWORD got = 0;
    ReadFile(hf, sig, 4, &got, NULL);
    CloseHandle(hf);
    return (got == 4 && memcmp(sig, "MDMP", 4) == 0) ? 0 : 5;
}

/* =========================================================================
 * 6. opcservices.dll: OpcFileStream::CopyTo (to guest IStream!), Write/ReadPackageFromStream
 * ========================================================================= */
static const GUID CLSID_OpcFactory_ = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const GUID IID_IOpcFactory_  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

typedef struct {
    IStream iface;
    LONG ref;
    BYTE *buf;
    size_t len;
    size_t cap;
    size_t pos;
    int saw_write;
} GuestMemStream;

static HRESULT WINAPI gms_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gms_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((GuestMemStream *)s)->ref); }
static ULONG WINAPI gms_Release(IStream *s)
{
    GuestMemStream *m = (GuestMemStream *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->ref);
    if (r == 0) { free(m->buf); free(m); }
    return r;
}
static HRESULT WINAPI gms_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestMemStream *m = (GuestMemStream *)s;
    ULONG avail = m->pos < m->len ? (ULONG)(m->len - m->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) { memcpy(pv, m->buf + m->pos, take); m->pos += take; }
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI gms_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestMemStream *m = (GuestMemStream *)s;
    m->saw_write++;
    if (m->pos + cb > m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 4096;
        while (nc < m->pos + cb) nc *= 2;
        BYTE *nb = (BYTE *)realloc(m->buf, nc);
        if (!nb) return E_OUTOFMEMORY;
        m->buf = nb; m->cap = nc;
    }
    if (cb) memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI gms_Seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    GuestMemStream *m = (GuestMemStream *)s;
    int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)m->pos : (int64_t)m->len;
    int64_t pos = base + move.QuadPart;
    if (pos < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (size_t)pos;
    if (np) np->QuadPart = (ULONGLONG)m->pos;
    return S_OK;
}
static HRESULT WINAPI gms_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI gms_CopyTo(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI gms_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI gms_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI gms_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gms_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gms_Stat(IStream *s, STATSTG *st, DWORD f)
{
    GuestMemStream *m = (GuestMemStream *)s;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (ULONGLONG)m->len;
    return S_OK;
}
static HRESULT WINAPI gms_Clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_gms_vtbl = {
    gms_QI, gms_AddRef, gms_Release, gms_Read, gms_Write, gms_Seek, gms_SetSize,
    gms_CopyTo, gms_Commit, gms_Revert, gms_Lock, gms_Unlock, gms_Stat, gms_Clone
};

static GuestMemStream *gms_new(void)
{
    GuestMemStream *m = (GuestMemStream *)calloc(1, sizeof(*m));
    if (!m) return NULL;
    m->iface.lpVtbl = &g_gms_vtbl;
    m->ref = 1;
    return m;
}

typedef struct IOpcPartVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
} IOpcPartVtbl_;
typedef struct { IOpcPartVtbl_ *lpVtbl; } IOpcPart_;

typedef struct IOpcPartSetVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, void *, IOpcPart_ **);
    HRESULT (WINAPI *CreatePart)(void *, void *, LPCWSTR, int32_t, IOpcPart_ **);
} IOpcPartSetVtbl_;
typedef struct { IOpcPartSetVtbl_ *lpVtbl; } IOpcPartSet_;

typedef struct IOpcPackageVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, IOpcPartSet_ **);
} IOpcPackageVtbl_;
typedef struct { IOpcPackageVtbl_ *lpVtbl; } IOpcPackage_;

typedef struct IOpcFactoryVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, LPCWSTR, DWORD, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, IOpcPackage_ **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, IStream *, DWORD, IOpcPackage_ **);
    HRESULT (WINAPI *WritePackageToStream)(void *, IOpcPackage_ *, DWORD, IStream *);
} IOpcFactoryVtbl_;
typedef struct { IOpcFactoryVtbl_ *lpVtbl; } IOpcFactory_;

static DWORD WINAPI thr_opc_roundtrip(void *arg)
{
    const WCHAR *path = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IOpcFactory_ *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_, (void **)&fac);
    if (FAILED(hr) || !fac) { CoUninitialize(); return 1; }

    IOpcPackage_ *pkg = NULL;
    IOpcPartSet_ *pset = NULL;
    void *puri = NULL;
    IOpcPart_ *part = NULL;
    IStream *cstm = NULL, *fstm = NULL;
    GuestMemStream *dst = NULL;
    IOpcPackage_ *pkg2 = NULL;
    IOpcPartSet_ *pset2 = NULL;
    IOpcPart_ *part2 = NULL;
    IStream *cstm2 = NULL;
    DWORD rc = 0;

    /* 12 KiB payload exercises deflate_raw, inflate_raw, read_stream_all, PartContentStream, OpcFileStream::CopyTo. */
    const ULONG pay_sz = 12288;
    BYTE *payload = (BYTE *)malloc(pay_sz);
    BYTE *got_buf = (BYTE *)malloc(pay_sz);
    if (!payload || !got_buf) { rc = 2; goto done; }
    for (ULONG i = 0; i < pay_sz; i++) payload[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    if (FAILED(fac->lpVtbl->CreatePackage(fac, &pkg))) { rc = 3; goto done; }
    if (FAILED(pkg->lpVtbl->GetPartSet(pkg, &pset))) { rc = 4; goto done; }
    if (FAILED(fac->lpVtbl->CreatePartUri(fac, L"/data/blob.bin", &puri))) { rc = 5; goto done; }
    if (FAILED(pset->lpVtbl->CreatePart(pset, puri, L"application/octet-stream", 0 /* NORMAL */, &part))) { rc = 6; goto done; }
    if (FAILED(part->lpVtbl->GetContentStream(part, &cstm))) { rc = 7; goto done; }
    ULONG wr = 0;
    if (FAILED(IStream_Write(cstm, payload, pay_sz, &wr)) || wr != pay_sz) { rc = 8; goto done; }
    IStream_Release(cstm); cstm = NULL;

    /* Write package to OpcFileStream (mode 2 = OPC_STREAM_IO_WRITE). */
    if (FAILED(fac->lpVtbl->CreateStreamOnFile(fac, path, 2, NULL, FILE_ATTRIBUTE_NORMAL, &fstm))) { rc = 9; goto done; }
    if (FAILED(fac->lpVtbl->WritePackageToStream(fac, pkg, 0, fstm))) { rc = 10; goto done; }
    IStream_Release(fstm); fstm = NULL;

    /* Reopen as read stream (mode 1 = OPC_STREAM_IO_READ) and CopyTo our custom guest COM IStream. */
    if (FAILED(fac->lpVtbl->CreateStreamOnFile(fac, path, 1, NULL, FILE_ATTRIBUTE_NORMAL, &fstm))) { rc = 11; goto done; }
    dst = gms_new();
    if (!dst) { rc = 12; goto done; }
    ULARGE_INTEGER cb_all, cr, cw;
    cb_all.QuadPart = 1024u * 1024u;
    cr.QuadPart = 0; cw.QuadPart = 0;
    if (FAILED(IStream_CopyTo(fstm, &dst->iface, cb_all, &cr, &cw)) || cr.QuadPart == 0 || cw.QuadPart != cr.QuadPart || !dst->saw_write) {
        rc = 13; goto done;
    }

    /* Seek guest stream back to 0 and ReadPackageFromStream. */
    LARGE_INTEGER zero = {{0}};
    IStream_Seek(&dst->iface, zero, STREAM_SEEK_SET, NULL);
    if (FAILED(fac->lpVtbl->ReadPackageFromStream(fac, &dst->iface, 0, &pkg2))) { rc = 14; goto done; }
    if (FAILED(pkg2->lpVtbl->GetPartSet(pkg2, &pset2))) { rc = 15; goto done; }
    if (FAILED(pset2->lpVtbl->GetPart(pset2, puri, &part2))) { rc = 16; goto done; }
    if (FAILED(part2->lpVtbl->GetContentStream(part2, &cstm2))) { rc = 17; goto done; }
    ULONG rd = 0;
    if (FAILED(IStream_Read(cstm2, got_buf, pay_sz, &rd)) || rd != pay_sz || memcmp(got_buf, payload, pay_sz) != 0) {
        rc = 18; goto done;
    }

done:
    if (cstm2) IStream_Release(cstm2);
    if (part2) part2->lpVtbl->Release(part2);
    if (pset2) pset2->lpVtbl->Release(pset2);
    if (pkg2) pkg2->lpVtbl->Release(pkg2);
    if (dst) IStream_Release(&dst->iface);
    if (fstm) IStream_Release(fstm);
    if (cstm) IStream_Release(cstm);
    if (part) part->lpVtbl->Release(part);
    if (puri) ((IUnknown *)puri)->lpVtbl->Release((IUnknown *)puri);
    if (pset) pset->lpVtbl->Release(pset);
    if (pkg) pkg->lpVtbl->Release(pkg);
    fac->lpVtbl->Release(fac);
    free(payload);
    free(got_buf);
    CoUninitialize();
    return rc;
}

/* =========================================================================
 * 7. atl.dll: Registrar::FileRegister -> read_rgs_file (8.4 KiB) on 4K thread
 * ========================================================================= */
static DWORD WINAPI thr_atl_file_reg(void *arg)
{
    const WCHAR *rgs_path = (const WCHAR *)arg;
    static const GUID CLSID_Reg = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    static const GUID IID_IReg  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *AddReplacement)(void *, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *ClearReplacements)(void *);
        HRESULT (WINAPI *ResourceRegisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *ResourceUnregisterSz)(void *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
        HRESULT (WINAPI *FileRegister)(void *, LPCOLESTR);
        HRESULT (WINAPI *FileUnregister)(void *, LPCOLESTR);
    } IRegVtbl_;
    typedef struct { IRegVtbl_ *lpVtbl; } IReg_;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IReg_ *reg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Reg, NULL, CLSCTX_INPROC_SERVER, &IID_IReg, (void **)&reg);
    if (FAILED(hr) || !reg) { CoUninitialize(); return 1; }
    hr = reg->lpVtbl->FileRegister(reg, rgs_path);
    HRESULT hr2 = reg->lpVtbl->FileUnregister(reg, rgs_path);
    reg->lpVtbl->Release(reg);
    CoUninitialize();
    return (SUCCEEDED(hr) && SUCCEEDED(hr2)) ? 0 : 2;
}

/* =========================================================================
 * 8. p123_com_classes: MsiInstallerObj::Invoke(Environment) (8.5 KiB) on 4K thread
 *    Also verifies >4096-char environment values are returned intact (no 4096 cap).
 * ========================================================================= */
static DWORD WINAPI thr_msi_installer_env(void *arg)
{
    const WCHAR *expected = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CLSID clsid;
    if (FAILED(CLSIDFromProgID(L"WindowsInstaller.Installer", &clsid))) { CoUninitialize(); return 1; }
    IDispatch *disp = NULL;
    if (FAILED(CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp)) || !disp) {
        CoUninitialize(); return 2;
    }
    LPOLESTR nm = (LPOLESTR)L"Environment";
    DISPID did = 0;
    HRESULT hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &did);
    if (FAILED(hr)) { IDispatch_Release(disp); CoUninitialize(); return 3; }

    VARIANT varg, vres;
    VariantInit(&varg);
    VariantInit(&vres);
    varg.vt = VT_BSTR;
    varg.bstrVal = SysAllocString(L"TITANIA_STK64K_ENV");
    DISPPARAMS dp = { &varg, NULL, 1, 0 };
    hr = IDispatch_Invoke(disp, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &vres, NULL, NULL);
    VariantClear(&varg);
    IDispatch_Release(disp);
    CoUninitialize();
    if (FAILED(hr) || vres.vt != VT_BSTR || !vres.bstrVal) { VariantClear(&vres); return 4; }
    int eq = (wcscmp(vres.bstrVal, expected) == 0);
    VariantClear(&vres);
    return eq ? 0 : 5;
}

/* =========================================================================
 * 9. webservices.dll: resolve_dict_id (8.3 KiB) & decode_text_to_utf8 (4.2 KiB)
 * ========================================================================= */
typedef struct {
    ULONG length;
    BYTE *bytes;
    void *dictionary;
    ULONG id;
} WS_XML_STRING_;

typedef struct {
    GUID guid;
    WS_XML_STRING_ *strings;
    ULONG stringCount;
    BOOL isConst;
} WS_XML_DICTIONARY_;

typedef struct { ULONG encodingType; } WS_XML_READER_ENCODING_;
typedef struct {
    WS_XML_READER_ENCODING_ encoding;
    WS_XML_DICTIONARY_ *staticDictionary;
    WS_XML_DICTIONARY_ *dynamicDictionary;
} WS_XML_READER_BINARY_ENCODING_;
typedef struct {
    WS_XML_READER_ENCODING_ encoding;
    ULONG charSet;
} WS_XML_READER_TEXT_ENCODING_;
typedef struct { ULONG inputType; } WS_XML_READER_INPUT_;
typedef struct {
    WS_XML_READER_INPUT_ input;
    void *encodedData;
    ULONG encodedDataSize;
} WS_XML_READER_BUFFER_INPUT_;

static DWORD WINAPI thr_webservices_xml(void *arg)
{
    (void)arg;
    typedef HRESULT (WINAPI *cr_t)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *si_t)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *rn_t)(void *, void *);
    typedef void    (WINAPI *fr_t)(void *);

    HMODULE ws = LoadLibraryA("webservices.dll");
    if (!ws) return 1;
    cr_t pCreate = (cr_t)GetProcAddress(ws, "WsCreateReader");
    si_t pSetIn  = (si_t)GetProcAddress(ws, "WsSetInput");
    rn_t pRead   = (rn_t)GetProcAddress(ws, "WsReadNode");
    fr_t pFree   = (fr_t)GetProcAddress(ws, "WsFreeReader");
    if (!pCreate || !pSetIn || !pRead || !pFree) return 2;

    void *reader = NULL;
    if (FAILED(pCreate(NULL, 0, &reader, NULL)) || !reader) return 3;

    /* Binary XML with custom dictionary -> exercises ws::resolve_dict_id */
    static const BYTE bin_id0[] = { 0x42, 0x00, 0x01 };
    WS_XML_STRING_ str = { 4, (BYTE *)"root", NULL, 0 };
    WS_XML_DICTIONARY_ dict;
    memset(&dict, 0, sizeof(dict));
    dict.strings = &str;
    dict.stringCount = 1;
    dict.isConst = TRUE;

    WS_XML_READER_BINARY_ENCODING_ benc;
    memset(&benc, 0, sizeof(benc));
    benc.encoding.encodingType = 2 /* WS_XML_READER_ENCODING_TYPE_BINARY */;
    benc.staticDictionary = &dict;

    WS_XML_READER_BUFFER_INPUT_ inp;
    memset(&inp, 0, sizeof(inp));
    inp.input.inputType = 1 /* WS_XML_READER_INPUT_TYPE_BUFFER */;
    inp.encodedData = (void *)bin_id0;
    inp.encodedDataSize = sizeof(bin_id0);

    HRESULT hr = pSetIn(reader, &benc.encoding, &inp.input, NULL, 0, NULL);
    if (SUCCEEDED(hr)) hr = pRead(reader, NULL);
    if (FAILED(hr)) { pFree(reader); return 4; }

    /* UTF-16LE XML text -> exercises ws::decode_text_to_utf8 */
    static const WCHAR xml16[] = L"<ok>hello</ok>";
    WS_XML_READER_TEXT_ENCODING_ tenc;
    memset(&tenc, 0, sizeof(tenc));
    tenc.encoding.encodingType = 1 /* WS_XML_READER_ENCODING_TYPE_TEXT */;
    tenc.charSet = 2 /* WS_CHARSET_UTF16LE */;
    inp.encodedData = (void *)xml16;
    inp.encodedDataSize = (ULONG)(wcslen(xml16) * sizeof(WCHAR));
    hr = pSetIn(reader, &tenc.encoding, &inp.input, NULL, 0, NULL);
    if (SUCCEEDED(hr)) hr = pRead(reader, NULL);
    pFree(reader);
    return SUCCEEDED(hr) ? 0 : 5;
}

/* =========================================================================
 * 10. devenum: rescan_mounts_text (13.4 KiB) via TitaniaDevNotifyTestMount
 * ========================================================================= */
static DWORD WINAPI thr_devenum_mounts(void *arg)
{
    const char *mnt_path = (const char *)arg;
    typedef BOOL (WINAPI *tm_t)(const char *);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    tm_t pTestMount = u32 ? (tm_t)GetProcAddress(u32, "TitaniaDevNotifyTestMount") : NULL;
    if (!pTestMount) return 0; /* only available when TITANIA_TEST_HOOKS=1 */
    if (!pTestMount(mnt_path)) return 1;
    if (!pTestMount(NULL)) return 2;
    return 0;
}

int main(int argc, char **argv)
{
    const char *only = (argc >= 2) ? argv[1] : NULL;
    char tmpdir[MAX_PATH] = {0};
    GetTempPathA(sizeof(tmpdir), tmpdir);

    if (!only || strcmp(only, "pidl") == 0)
        test_sh32_pidl_bounds();

    if (!only || strcmp(only, "url") == 0)
        run_on_4k_thread("url TranslateURLW/A", thr_url_translate, NULL);

    if (!only || strcmp(only, "gdi") == 0) {
        run_on_4k_thread("gdi ExtCreateRegion", thr_gdi_ext_region, NULL);
        run_on_4k_thread("gdi CreatePolyPolygonRgn", thr_gdi_polypoly, NULL);
    }

    if (!only || strcmp(only, "user32") == 0) {
        run_on_4k_thread("user32 idle_shm_ensure", thr_user32_idle_shm, NULL);
        run_on_4k_thread("user32 WaitForInputIdle", thr_user32_wait_idle, NULL);
    }

    if (!only || strcmp(only, "dbghelp") == 0) {
        WCHAR dmp[MAX_PATH];
        GetTempPathW(MAX_PATH, dmp);
        wcscat(dmp, L"stk64k_p2u_1440.dmp");
        run_on_4k_thread("dbghelp MiniDumpWriteDump", thr_dbghelp_minidump, dmp);
        DeleteFileW(dmp);
    }

    if (!only || strcmp(only, "opc") == 0) {
        WCHAR opcp[MAX_PATH];
        GetTempPathW(MAX_PATH, opcp);
        wcscat(opcp, L"stk64k_p2u_1440.opc");
        run_on_4k_thread("opcservices roundtrip+CopyTo", thr_opc_roundtrip, opcp);
        DeleteFileW(opcp);
    }

    if (!only || strcmp(only, "atl") == 0) {
        WCHAR rgsp[MAX_PATH];
        GetTempPathW(MAX_PATH, rgsp);
        wcscat(rgsp, L"stk64k_p2u_1440.rgs");
        HANDLE hf = CreateFileW(rgsp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *txt = "HKCU { NoRemove Software { ForceRemove TitaniaStk64kP2uTest { val Ping = s 'ok' } } }\r\n";
            DWORD w = 0;
            WriteFile(hf, txt, (DWORD)strlen(txt), &w, NULL);
            CloseHandle(hf);
        }
        run_on_4k_thread("atl FileRegister", thr_atl_file_reg, rgsp);
        DeleteFileW(rgsp);
    }

    if (!only || strcmp(only, "msi") == 0) {
        /* 5000-char env value verifies both <4K stack frame and removal of artificial 4096-char cap. */
        const size_t elen = 5000;
        WCHAR *eval = (WCHAR *)malloc((elen + 1) * sizeof(WCHAR));
        CHECK(eval != NULL, "malloc env val");
        if (eval) {
            for (size_t i = 0; i < elen; i++) eval[i] = (WCHAR)(L'A' + (i % 26));
            eval[elen] = 0;
            CHECK(SetEnvironmentVariableW(L"TITANIA_STK64K_ENV", eval), "SetEnvironmentVariableW");
            run_on_4k_thread("msi MsiInstallerObj::Invoke(Environment)", thr_msi_installer_env, eval);
            SetEnvironmentVariableW(L"TITANIA_STK64K_ENV", NULL);
            free(eval);
        }
    }

    if (!only || strcmp(only, "ws") == 0)
        run_on_4k_thread("webservices resolve_dict_id+decode_text", thr_webservices_xml, NULL);

    if (!only || strcmp(only, "devenum") == 0) {
        char mntp[MAX_PATH];
        snprintf(mntp, sizeof(mntp), "%sstk64k_p2u_mountinfo.txt", tmpdir);
        HANDLE hf = CreateFileA(mntp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *line = "20 1 8:1 / /mnt/stk64k_usb rw - vfat /dev/sda1 rw\n";
            DWORD w = 0;
            WriteFile(hf, line, (DWORD)strlen(line), &w, NULL);
            CloseHandle(hf);
        }
        run_on_4k_thread("devenum rescan_mounts_text", thr_devenum_mounts, mntp);
        DeleteFileA(mntp);
    }

    if (g_fail) {
        fprintf(stderr, "TEST_STK64K_P2U_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_STK64K_P2U_1440 OK\n");
    return 0;
}
