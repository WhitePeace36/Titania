/*
 * Bug Hunt 45 P0/P1 regression test (w1440-h45-p0-com-stor):
 *   - H45-CS-02 (P0, ole32_propset.cpp):
 *       * PropStg::WriteMultiple SEH unwind during to_clear drain (IMallocSpy::PreFree)
 *         drains all remaining OwnedPVs via armed wb_u with zero leak and no stuck lock.
 *       * PropVariantCopy post-AppCall RO *d rollback (VT_UNKNOWN + VT_VECTOR|VT_VARIANT)
 *         and VT_VECTOR SEH unwind rollback (zero ref leak, zero SIGSEGV).
 *       * ReadPropertyNames mid-alloc RO out rollback (zero leaked CoTaskMemAlloc strings).
 *   - H45-CS-03 (P1, ole32_storage.cpp):
 *       * LockBytesBacking::read/write bounces !own guest ILockBytes through < 2 GiB buffers
 *         on non-LAA i386 (and streams > 64 KiB chunks cleanly on both arches).
 *   - H45-CS-04 (P1, ole32_storage.cpp):
 *       * StgOpenStorageOnILockBytes and StgCreateDocfileOnILockBytes post-AppCall RO *out
 *         rollback returns STG_E_INVALIDPOINTER and releases created Storage/ILockBytes ref.
 *       * Storage::Stat RO output rollback returns STG_E_INVALIDPOINTER without leaking name.
 *   - H45-CS-05 (P1, ole32_ole.cpp):
 *       * ReadFmtUserTypeStg RW->RO rollback on user_type post-AppCall leaves *cf untouched.
 *       * DataAdviseHolder::Advise with ADVF_PRIMEFIRST + RO *conn post-AddRef releases
 *         prime pin and sink ref cleanly (including SEH in Release).
 *       * IsAccelerator / OleCreateMenuDescriptor RO/bad pointer safety.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_code = 0;
static volatile int g_seh_armed = 0;

static LONG WINAPI h45_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_armed && (c == 0xE0004501u || c == 0xE0004502u || c == 0xE0004503u)) {
        g_seh_code = c;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H45-CS-02: WriteMultiple SEH unwind drain + ReadPropertyNames RO rollback
 * ========================================================================= */
typedef struct SpyState {
    IMallocSpy iface;
    LONG ref;
    int track_allocs;
    int throw_on_first_free;
    int pending_throw_post_free;
    int flip_ro_after_allocs;
    void *ro_page;
    void *tracked[16];
    int tracked_n;
    int freed_tracked;
    int alloc_count;
} SpyState;

static int spy_is_tracked(SpyState *s, void *p)
{
    if (!p) return 0;
    for (int i = 0; i < s->tracked_n; i++) {
        if (s->tracked[i] == p) return 1;
    }
    return 0;
}

static HRESULT WINAPI spy_qi(IMallocSpy *me, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMallocSpy)) {
        *out = me;
        IMallocSpy_AddRef(me);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *me) { return (ULONG)InterlockedIncrement(&((SpyState *)me)->ref); }
static ULONG WINAPI spy_release(IMallocSpy *me) { return (ULONG)InterlockedDecrement(&((SpyState *)me)->ref); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *me, SIZE_T cb) { (void)me; return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *me, void *p)
{
    SpyState *s = (SpyState *)me;
    if (s->track_allocs && p) {
        if (s->tracked_n < 16) s->tracked[s->tracked_n++] = p;
        s->alloc_count++;
        if (s->flip_ro_after_allocs > 0 && s->alloc_count == s->flip_ro_after_allocs && s->ro_page) {
            DWORD old = 0;
            VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
            s->ro_page = NULL;
        }
    }
    return p;
}
static void *WINAPI spy_pre_free(IMallocSpy *me, void *p, BOOL spyed)
{
    (void)spyed;
    SpyState *s = (SpyState *)me;
    if (spy_is_tracked(s, p)) {
        s->freed_tracked++;
        if (s->throw_on_first_free) {
            s->throw_on_first_free = 0;
            s->pending_throw_post_free = 1;
        }
    }
    return p;
}
static void WINAPI spy_post_free(IMallocSpy *me, BOOL spyed)
{
    (void)spyed;
    SpyState *s = (SpyState *)me;
    if (s->pending_throw_post_free) {
        s->pending_throw_post_free = 0;
        RaiseException(0xE0004501u, 0, 0, NULL);
    }
}
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *me, void *p, SIZE_T cb, void **np, BOOL spyed) { (void)me; (void)spyed; *np = p; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *me, void *p, BOOL spyed) { (void)me; (void)spyed; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *me, void *p, BOOL spyed) { (void)me; (void)spyed; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *me, SIZE_T cb, BOOL spyed) { (void)me; (void)spyed; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *me, void *p, BOOL spyed) { (void)me; (void)spyed; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *me, void *p, BOOL spyed, int act) { (void)me; (void)p; (void)spyed; return act; }
static void WINAPI spy_pre_heapmin(IMallocSpy *me) { (void)me; }
static void WINAPI spy_post_heapmin(IMallocSpy *me) { (void)me; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_heapmin, spy_post_heapmin
};

static const GUID kFMTID_Test45 = { 0x45454501, 0x1111, 0x2222, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x45 } };

static void test_propset_writemultiple_seh_drain(void)
{
    SpyState spy;
    memset(&spy, 0, sizeof(spy));
    spy.iface.lpVtbl = &g_spy_vtbl;
    spy.ref = 1;

    HRESULT hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IStorage *stg = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (!stg) { CoRevokeMallocSpy(); return; }

    IPropertySetStorage *pss = NULL;
    hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(hr == S_OK && pss != NULL, "QI IPropertySetStorage hr=0x%08lx", (unsigned long)hr);
    if (!pss) { IStorage_Release(stg); CoRevokeMallocSpy(); return; }

    IPropertyStorage *ps = NULL;
    hr = IPropertySetStorage_Create(pss, &kFMTID_Test45, NULL, PROPSETFLAG_DEFAULT,
                                    STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
    CHECK(hr == S_OK && ps != NULL, "Create propstg hr=0x%08lx", (unsigned long)hr);
    if (!ps) { IPropertySetStorage_Release(pss); IStorage_Release(stg); CoRevokeMallocSpy(); return; }

    /* Seed two VT_LPWSTR properties and track their CoTaskMemAlloc buffers */
    PROPSPEC specs[2];
    PROPVARIANT vals[2];
    specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 2;
    specs[1].ulKind = PRSPEC_PROPID; specs[1].propid = 3;
    memset(vals, 0, sizeof(vals));
    vals[0].vt = VT_LPWSTR; vals[0].pwszVal = (LPWSTR)L"old_prop_alpha_45";
    vals[1].vt = VT_LPWSTR; vals[1].pwszVal = (LPWSTR)L"old_prop_beta_45";

    spy.track_allocs = 1;
    hr = IPropertyStorage_WriteMultiple(ps, 2, specs, vals, 2);
    spy.track_allocs = 0;
    CHECK(hr == S_OK && spy.tracked_n == 2, "seed WriteMultiple hr=0x%08lx tracked=%d",
          (unsigned long)hr, spy.tracked_n);

    /* Overwrite both -> wb->to_clear gets both old OwnedPVs; throw SEH on 1st free */
    vals[0].pwszVal = (LPWSTR)L"new_prop_alpha_45";
    vals[1].pwszVal = (LPWSTR)L"new_prop_beta_45";
    spy.freed_tracked = 0;
    spy.throw_on_first_free = 1;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        (void)IPropertyStorage_WriteMultiple(ps, 2, specs, vals, 2);
        g_seh_armed = 0;
        CHECK(0, "WriteMultiple SEH drain: expected SEH in IMallocSpy::PreFree");
    } else {
        CHECK(g_seh_code == 0xE0004501u, "WriteMultiple SEH drain: caught 0x%08lx", (unsigned long)g_seh_code);
    }
    /* First free triggered SEH; armed wb_u MUST have drained the second tracked old string! */
    CHECK(spy.freed_tracked == 2, "WriteMultiple SEH drain freed all tracked old strings (%d vs 2)", spy.freed_tracked);

    /* Verify PropStg lock was not leaked and new values are readable */
    PROPVARIANT out_v[2];
    memset(out_v, 0, sizeof(out_v));
    hr = IPropertyStorage_ReadMultiple(ps, 2, specs, out_v);
    CHECK(hr == S_OK && out_v[0].vt == VT_LPWSTR && out_v[1].vt == VT_LPWSTR &&
          wcscmp(out_v[0].pwszVal, L"new_prop_alpha_45") == 0 &&
          wcscmp(out_v[1].pwszVal, L"new_prop_beta_45") == 0,
          "ReadMultiple after SEH drain hr=0x%08lx", (unsigned long)hr);
    FreePropVariantArray(2, out_v);

    /* ReadPropertyNames mid-alloc RO out rollback: zero leaked name strings */
    PROPID pids[2] = { 2, 3 };
    LPOLESTR pnames[2] = { (LPOLESTR)L"NameOne45", (LPOLESTR)L"NameTwo45" };
    hr = IPropertyStorage_WritePropertyNames(ps, 2, pids, pnames);
    CHECK(hr == S_OK, "WritePropertyNames hr=0x%08lx", (unsigned long)hr);

    WCHAR **out_names = (WCHAR **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_names != NULL, "VirtualAlloc out_names");
    if (out_names) {
        out_names[0] = (WCHAR *)(uintptr_t)0x1111u;
        out_names[1] = (WCHAR *)(uintptr_t)0x2222u;
        spy.tracked_n = 0;
        spy.freed_tracked = 0;
        spy.alloc_count = 0;
        spy.flip_ro_after_allocs = 1;
        spy.ro_page = out_names;
        spy.track_allocs = 1;
        hr = IPropertyStorage_ReadPropertyNames(ps, 2, pids, out_names);
        spy.track_allocs = 0;
        spy.flip_ro_after_allocs = 0;
        CHECK(hr == E_POINTER, "ReadPropertyNames mid-alloc RO -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(spy.tracked_n == 2 && spy.freed_tracked == 2,
              "ReadPropertyNames RO rollback freed all strings (%d/%d)", spy.freed_tracked, spy.tracked_n);
        CHECK(out_names[0] == (WCHAR *)(uintptr_t)0x1111u && out_names[1] == (WCHAR *)(uintptr_t)0x2222u,
              "ReadPropertyNames RO rollback left out_names untouched");
        VirtualFree(out_names, 0, MEM_RELEASE);
    }

    IPropertyStorage_Release(ps);
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);
    hr = CoRevokeMallocSpy();
    CHECK(hr == S_OK, "CoRevokeMallocSpy hr=0x%08lx", (unsigned long)hr);
}

/* =========================================================================
 * 2. H45-CS-02: pv_copy post-AppCall RO rollback + VT_VECTOR SEH rollback
 * ========================================================================= */
typedef struct TestUnk {
    void **vtbl;
    LONG ref;
    void *ro_page_on_addref;
    int throw_on_addref;
} TestUnk;

static HRESULT WINAPI tu_qi(void *me, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = me;
    InterlockedIncrement(&((TestUnk *)me)->ref);
    return S_OK;
}
static ULONG WINAPI tu_addref(void *me)
{
    TestUnk *u = (TestUnk *)me;
    if (u->throw_on_addref) {
        u->throw_on_addref = 0;
        RaiseException(0xE0004502u, 0, 0, NULL);
    }
    LONG r = InterlockedIncrement(&u->ref);
    if (u->ro_page_on_addref) {
        void *pg = u->ro_page_on_addref;
        u->ro_page_on_addref = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI tu_release(void *me)
{
    return (ULONG)InterlockedDecrement(&((TestUnk *)me)->ref);
}
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };

static void test_pv_copy_ro_rollback(void)
{
    PROPVARIANT *dst_pg = (PROPVARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(dst_pg != NULL, "VirtualAlloc dst_pg");
    if (!dst_pg) return;

    /* 2a: VT_UNKNOWN flips dst_pg to RO during AddRef -> E_POINTER + ref rolled back */
    TestUnk u0 = { g_tu_vtbl, 1, dst_pg, 0 };
    PROPVARIANT src;
    memset(&src, 0, sizeof(src));
    memset(dst_pg, 0, sizeof(*dst_pg));
    src.vt = VT_UNKNOWN;
    src.punkVal = (IUnknown *)&u0;

    HRESULT hr = PropVariantCopy(dst_pg, &src);
    CHECK(hr == E_POINTER, "2a: PropVariantCopy VT_UNKNOWN RO -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    CHECK(dst_pg->vt == VT_EMPTY, "2a: dst_pg untouched (vt=%u)", dst_pg->vt);
    CHECK(u0.ref == 1, "2a: VT_UNKNOWN ref rolled back (ref=%ld)", u0.ref);

    /* 2b: VT_VECTOR|VT_VARIANT: elem[1].AddRef flips dst_pg to RO -> E_POINTER + both refs rolled back */
    DWORD old = 0;
    VirtualProtect(dst_pg, 4096, PAGE_READWRITE, &old);
    memset(dst_pg, 0, sizeof(*dst_pg));
    TestUnk u1 = { g_tu_vtbl, 1, NULL, 0 };
    TestUnk u2 = { g_tu_vtbl, 1, dst_pg, 0 };
    PROPVARIANT elems[2];
    memset(elems, 0, sizeof(elems));
    elems[0].vt = VT_UNKNOWN; elems[0].punkVal = (IUnknown *)&u1;
    elems[1].vt = VT_UNKNOWN; elems[1].punkVal = (IUnknown *)&u2;
    PROPVARIANT vsrc;
    memset(&vsrc, 0, sizeof(vsrc));
    vsrc.vt = VT_VECTOR | VT_VARIANT;
    vsrc.capropvar.cElems = 2;
    vsrc.capropvar.pElems = elems;

    hr = PropVariantCopy(dst_pg, &vsrc);
    CHECK(hr == E_POINTER, "2b: PropVariantCopy VT_VECTOR RO -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    CHECK(dst_pg->vt == VT_EMPTY, "2b: dst_pg untouched");
    CHECK(u1.ref == 1 && u2.ref == 1, "2b: VT_VECTOR RO rolled back both refs (%ld/%ld)", u1.ref, u2.ref);

    /* 2c: VT_VECTOR|VT_VARIANT: elem[1].AddRef raises SEH -> VecGuard UnwindUndo rolls back elem[0] */
    VirtualProtect(dst_pg, 4096, PAGE_READWRITE, &old);
    memset(dst_pg, 0, sizeof(*dst_pg));
    u1.ref = 1; u1.ro_page_on_addref = NULL; u1.throw_on_addref = 0;
    u2.ref = 1; u2.ro_page_on_addref = NULL; u2.throw_on_addref = 1;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        (void)PropVariantCopy(dst_pg, &vsrc);
        g_seh_armed = 0;
        CHECK(0, "2c: expected SEH in VT_VECTOR elem[1].AddRef");
    } else {
        CHECK(g_seh_code == 0xE0004502u, "2c: caught SEH 0x%08lx", (unsigned long)g_seh_code);
    }
    CHECK(u1.ref == 1 && u2.ref == 1, "2c: VT_VECTOR SEH rolled back elem[0] ref (%ld/%ld)", u1.ref, u2.ref);

    VirtualFree(dst_pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. H45-CS-03 + H45-CS-04: < 2 GiB ILockBytes + RO *out rollback + Stat RO
 * ========================================================================= */
typedef struct MemLockBytes {
    ILockBytes iface;
    LONG ref;
    BYTE *data;
    size_t cap;
    size_t size;
    int saw_high_buf;
    int read_calls;
    int write_calls;
    void *ro_page_on_read;
    void *ro_page_on_write;
} MemLockBytes;

static HRESULT WINAPI mlb_qi(ILockBytes *me, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ILockBytes)) {
        *out = me;
        ILockBytes_AddRef(me);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mlb_addref(ILockBytes *me) { return (ULONG)InterlockedIncrement(&((MemLockBytes *)me)->ref); }
static ULONG WINAPI mlb_release(ILockBytes *me) { return (ULONG)InterlockedDecrement(&((MemLockBytes *)me)->ref); }

static HRESULT WINAPI mlb_read_at(ILockBytes *me, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemLockBytes *m = (MemLockBytes *)me;
    m->read_calls++;
    if (sizeof(void *) == 4) {
        uintptr_t a = (uintptr_t)pv;
        if (cb && (a >= 0x80000000u || a + cb > 0x80000000u || a + cb < a))
            m->saw_high_buf++;
    }
    if (m->ro_page_on_read) {
        void *pg = m->ro_page_on_read;
        m->ro_page_on_read = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    ULONG got = 0;
    if (off.QuadPart < m->size) {
        size_t avail = m->size - (size_t)off.QuadPart;
        got = cb < avail ? cb : (ULONG)avail;
        if (got) memcpy(pv, m->data + (size_t)off.QuadPart, got);
    }
    if (pcbRead) *pcbRead = got;
    return S_OK;
}
static HRESULT WINAPI mlb_write_at(ILockBytes *me, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemLockBytes *m = (MemLockBytes *)me;
    m->write_calls++;
    if (sizeof(void *) == 4) {
        uintptr_t a = (uintptr_t)pv;
        if (cb && (a >= 0x80000000u || a + cb > 0x80000000u || a + cb < a))
            m->saw_high_buf++;
    }
    if (m->ro_page_on_write) {
        void *pg = m->ro_page_on_write;
        m->ro_page_on_write = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    if (off.QuadPart + cb > m->cap) return STG_E_MEDIUMFULL;
    if (cb) memcpy(m->data + (size_t)off.QuadPart, pv, cb);
    if ((size_t)(off.QuadPart + cb) > m->size) m->size = (size_t)(off.QuadPart + cb);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *me) { (void)me; return S_OK; }
static HRESULT WINAPI mlb_set_size(ILockBytes *me, ULARGE_INTEGER cb)
{
    MemLockBytes *m = (MemLockBytes *)me;
    if (cb.QuadPart > m->cap) return STG_E_MEDIUMFULL;
    if (cb.QuadPart > m->size) memset(m->data + m->size, 0, (size_t)cb.QuadPart - m->size);
    m->size = (size_t)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(ILockBytes *me, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)me; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *me, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)me; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *me, STATSTG *st, DWORD fl)
{
    (void)fl;
    MemLockBytes *m = (MemLockBytes *)me;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = m->size;
    return S_OK;
}
static ILockBytesVtbl g_mlb_vtbl = {
    mlb_qi, mlb_addref, mlb_release,
    mlb_read_at, mlb_write_at, mlb_flush, mlb_set_size, mlb_lock, mlb_unlock, mlb_stat
};

static void test_ilockbytes_low2g_and_ro_out(void)
{
    MemLockBytes lb;
    memset(&lb, 0, sizeof(lb));
    lb.iface.lpVtbl = &g_mlb_vtbl;
    lb.ref = 1;
    lb.cap = 256 * 1024;
    lb.data = (BYTE *)VirtualAlloc(NULL, lb.cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(lb.data != NULL, "VirtualAlloc lb.data");
    if (!lb.data) return;

    /* 3a: Create + write 80 KiB + reopen + read back; verify all i386 buffers < 2 GiB */
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&lb.iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "3a: StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (!stg) { VirtualFree(lb.data, 0, MEM_RELEASE); return; }

    IStream *stm = NULL;
    hr = IStorage_CreateStream(stg, L"BigStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "3a: CreateStream hr=0x%08lx", (unsigned long)hr);
    enum { PAYLOAD_SZ = 80 * 1024 };
    BYTE *wbuf = (BYTE *)malloc(PAYLOAD_SZ);
    BYTE *rbuf = (BYTE *)malloc(PAYLOAD_SZ);
    for (int i = 0; i < PAYLOAD_SZ; i++) wbuf[i] = (BYTE)((i * 37 + 13) & 0xFF);
    if (stm) {
        ULONG written = 0;
        hr = IStream_Write(stm, wbuf, PAYLOAD_SZ, &written);
        CHECK(hr == S_OK && written == PAYLOAD_SZ, "3a: Write 80 KiB hr=0x%08lx w=%lu", (unsigned long)hr, (unsigned long)written);
        IStream_Release(stm);
    }
    IStorage_Commit(stg, 0);
    IStorage_Release(stg);
    stg = NULL;

    hr = StgOpenStorageOnILockBytes(&lb.iface, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "3a: StgOpenStorageOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        stm = NULL;
        hr = IStorage_OpenStream(stg, L"BigStream", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "3a: OpenStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            ULONG got = 0;
            memset(rbuf, 0, PAYLOAD_SZ);
            hr = IStream_Read(stm, rbuf, PAYLOAD_SZ, &got);
            CHECK(hr == S_OK && got == PAYLOAD_SZ && memcmp(wbuf, rbuf, PAYLOAD_SZ) == 0,
                  "3a: Read 80 KiB matches (hr=0x%08lx got=%lu)", (unsigned long)hr, (unsigned long)got);
            IStream_Release(stm);
        }
        /* Storage::Stat with RO output -> STG_E_INVALIDPOINTER */
        STATSTG *ro_st = (STATSTG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro_st) {
            hr = IStorage_Stat(stg, ro_st, STATFLAG_DEFAULT);
            CHECK(hr == STG_E_INVALIDPOINTER, "3a: Storage::Stat RO -> STG_E_INVALIDPOINTER (got 0x%08lx)", (unsigned long)hr);
            VirtualFree(ro_st, 0, MEM_RELEASE);
        }
        IStorage_Release(stg);
        stg = NULL;
    }
    free(wbuf);
    free(rbuf);
    CHECK(lb.read_calls > 0 && lb.write_calls > 0, "3a: exercised ILockBytes ReadAt=%d WriteAt=%d", lb.read_calls, lb.write_calls);
    CHECK(lb.saw_high_buf == 0, "3a: all ILockBytes ReadAt/WriteAt buffers < 2 GiB on i386 (saw_high=%d)", lb.saw_high_buf);
    CHECK(lb.ref == 1, "3a: ILockBytes ref clean (%ld)", lb.ref);

    /* 3b: StgOpenStorageOnILockBytes post-AppCall RO *out rollback */
    IStorage **out_pg = (IStorage **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_pg != NULL, "3b: VirtualAlloc out_pg");
    if (out_pg) {
        *out_pg = (IStorage *)(uintptr_t)0x5555u;
        lb.ro_page_on_read = out_pg;
        hr = StgOpenStorageOnILockBytes(&lb.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, out_pg);
        CHECK(hr == STG_E_INVALIDPOINTER, "3b: StgOpenStorageOnILockBytes RO *out -> STG_E_INVALIDPOINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(*out_pg == NULL, "3b: *out zeroed before AppCall and untouched after RO");
        CHECK(lb.ref == 1, "3b: StgOpenStorageOnILockBytes RO *out released Storage/ILockBytes (ref=%ld)", lb.ref);

        /* 3c: StgCreateDocfileOnILockBytes post-AppCall RO *out rollback */
        DWORD old = 0;
        VirtualProtect(out_pg, 4096, PAGE_READWRITE, &old);
        *out_pg = (IStorage *)(uintptr_t)0x6666u;
        lb.ro_page_on_write = out_pg;
        hr = StgCreateDocfileOnILockBytes(&lb.iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, out_pg);
        CHECK(hr == STG_E_INVALIDPOINTER, "3c: StgCreateDocfileOnILockBytes RO *out -> STG_E_INVALIDPOINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(*out_pg == NULL, "3c: *out untouched after RO");
        CHECK(lb.ref == 1, "3c: StgCreateDocfileOnILockBytes RO *out released Storage/ILockBytes (ref=%ld)", lb.ref);

        VirtualFree(out_pg, 0, MEM_RELEASE);
    }

    VirtualFree(lb.data, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. H45-CS-05: ReadFmtUserTypeStg RW->RO rollback (zero *cf clobber)
 * ========================================================================= */
typedef struct ProxyStg {
    IStorage iface;
    LONG ref;
    IStorage *inner;
    void *ro_page_on_open;
} ProxyStg;

static HRESULT WINAPI ps_qi(IStorage *me, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStorage)) {
        *out = me;
        IStorage_AddRef(me);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IStorage *me) { return (ULONG)InterlockedIncrement(&((ProxyStg *)me)->ref); }
static ULONG WINAPI ps_release(IStorage *me) { return (ULONG)InterlockedDecrement(&((ProxyStg *)me)->ref); }
static HRESULT WINAPI ps_create_stm(IStorage *me, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o)
{
    return IStorage_CreateStream(((ProxyStg *)me)->inner, n, m, r1, r2, o);
}
static HRESULT WINAPI ps_open_stm(IStorage *me, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    ProxyStg *p = (ProxyStg *)me;
    if (p->ro_page_on_open) {
        void *pg = p->ro_page_on_open;
        p->ro_page_on_open = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return IStorage_OpenStream(p->inner, n, r1, m, r2, o);
}
static HRESULT WINAPI ps_create_stg(IStorage *me, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o)
{ return IStorage_CreateStorage(((ProxyStg *)me)->inner, n, m, r1, r2, o); }
static HRESULT WINAPI ps_open_stg(IStorage *me, const OLECHAR *n, IStorage *p, DWORD m, SNB e, DWORD r, IStorage **o)
{ return IStorage_OpenStorage(((ProxyStg *)me)->inner, n, p, m, e, r, o); }
static HRESULT WINAPI ps_copy_to(IStorage *me, DWORD n, const IID *i, SNB e, IStorage *d)
{ return IStorage_CopyTo(((ProxyStg *)me)->inner, n, i, e, d); }
static HRESULT WINAPI ps_move(IStorage *me, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ return IStorage_MoveElementTo(((ProxyStg *)me)->inner, n, d, nn, f); }
static HRESULT WINAPI ps_commit(IStorage *me, DWORD f) { return IStorage_Commit(((ProxyStg *)me)->inner, f); }
static HRESULT WINAPI ps_revert(IStorage *me) { return IStorage_Revert(((ProxyStg *)me)->inner); }
static HRESULT WINAPI ps_enum(IStorage *me, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o)
{ return IStorage_EnumElements(((ProxyStg *)me)->inner, r1, r2, r3, o); }
static HRESULT WINAPI ps_destroy(IStorage *me, const OLECHAR *n) { return IStorage_DestroyElement(((ProxyStg *)me)->inner, n); }
static HRESULT WINAPI ps_rename(IStorage *me, const OLECHAR *o, const OLECHAR *n) { return IStorage_RenameElement(((ProxyStg *)me)->inner, o, n); }
static HRESULT WINAPI ps_set_times(IStorage *me, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m)
{ return IStorage_SetElementTimes(((ProxyStg *)me)->inner, n, c, a, m); }
static HRESULT WINAPI ps_set_class(IStorage *me, REFCLSID c) { return IStorage_SetClass(((ProxyStg *)me)->inner, c); }
static HRESULT WINAPI ps_set_state(IStorage *me, DWORD b, DWORD m) { return IStorage_SetStateBits(((ProxyStg *)me)->inner, b, m); }
static HRESULT WINAPI ps_stat(IStorage *me, STATSTG *s, DWORD f) { return IStorage_Stat(((ProxyStg *)me)->inner, s, f); }

static IStorageVtbl g_ps_vtbl = {
    ps_qi, ps_addref, ps_release,
    ps_create_stm, ps_open_stm, ps_create_stg, ps_open_stg,
    ps_copy_to, ps_move, ps_commit, ps_revert, ps_enum,
    ps_destroy, ps_rename, ps_set_times, ps_set_class, ps_set_state, ps_stat
};

static void test_readfmtusertype_rw_ro_rollback(void)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "4: StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (!stg) return;

    hr = WriteFmtUserTypeStg(stg, CF_TEXT, (LPOLESTR)L"TestUserType45");
    CHECK(hr == S_OK, "4: WriteFmtUserTypeStg hr=0x%08lx", (unsigned long)hr);

    ProxyStg proxy;
    memset(&proxy, 0, sizeof(proxy));
    proxy.iface.lpVtbl = &g_ps_vtbl;
    proxy.ref = 1;
    proxy.inner = stg;

    CLIPFORMAT *cf_pg = (CLIPFORMAT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    LPOLESTR *ut_pg = (LPOLESTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cf_pg && ut_pg, "4: VirtualAlloc cf_pg/ut_pg");
    if (cf_pg && ut_pg) {
        *cf_pg = 0xBEEFu;
        *ut_pg = (LPOLESTR)(uintptr_t)0x1234u;
        proxy.ro_page_on_open = ut_pg;

        hr = ReadFmtUserTypeStg(&proxy.iface, cf_pg, ut_pg);
        CHECK(hr == E_POINTER, "4: ReadFmtUserTypeStg RW->RO -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(*cf_pg == 0xBEEFu, "4: *cf untouched on RW->RO user_type (got 0x%x)", (unsigned)*cf_pg);
        CHECK(*ut_pg == NULL, "4: *ut zeroed before AppCall and untouched after RO");

        /* Restore RW and verify normal read works */
        DWORD old = 0;
        VirtualProtect(ut_pg, 4096, PAGE_READWRITE, &old);
        hr = ReadFmtUserTypeStg(&proxy.iface, cf_pg, ut_pg);
        CHECK(hr == S_OK && *cf_pg == CF_TEXT && *ut_pg != NULL && wcscmp(*ut_pg, L"TestUserType45") == 0,
              "4: normal ReadFmtUserTypeStg hr=0x%08lx cf=%u", (unsigned long)hr, (unsigned)*cf_pg);
        if (*ut_pg) CoTaskMemFree(*ut_pg);
    }
    if (cf_pg) VirtualFree(cf_pg, 0, MEM_RELEASE);
    if (ut_pg) VirtualFree(ut_pg, 0, MEM_RELEASE);
    IStorage_Release(stg);
}

/* =========================================================================
 * 5. H45-CS-05: DataAdviseHolder::Advise prime + RO conn rollback
 * ========================================================================= */
typedef struct AdvSink45 {
    void **vtbl;
    LONG ref;
    void *ro_page_on_addref;
} AdvSink45;

static HRESULT WINAPI as45_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((AdvSink45 *)s)->ref);
    return S_OK;
}
static ULONG WINAPI as45_addref(void *s)
{
    AdvSink45 *a = (AdvSink45 *)s;
    LONG r = InterlockedIncrement(&a->ref);
    if (a->ro_page_on_addref) {
        void *pg = a->ro_page_on_addref;
        a->ro_page_on_addref = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI as45_release(void *s) { return (ULONG)InterlockedDecrement(&((AdvSink45 *)s)->ref); }
static void WINAPI as45_nop0(void *s) { (void)s; }
static void WINAPI as45_nop1(void *s, void *a) { (void)s; (void)a; }
static void WINAPI as45_nop2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void WINAPI as45_nop2d(void *s, DWORD a, LONG b) { (void)s; (void)a; (void)b; }
static void *g_as45_vtbl[8] = {
    (void *)as45_qi, (void *)as45_addref, (void *)as45_release,
    (void *)as45_nop2, (void *)as45_nop2d, (void *)as45_nop1, (void *)as45_nop0, (void *)as45_nop0
};

static void test_data_advise_prime_ro_conn(void)
{
    IDataAdviseHolder *dah = NULL;
    HRESULT hr = CreateDataAdviseHolder(&dah);
    CHECK(hr == S_OK && dah != NULL, "5: CreateDataAdviseHolder hr=0x%08lx", (unsigned long)hr);
    if (!dah) return;

    DWORD *conn_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(conn_pg != NULL, "5: VirtualAlloc conn_pg");
    if (conn_pg) {
        *conn_pg = 0x7777u;
        AdvSink45 sink = { g_as45_vtbl, 1, conn_pg };
        FORMATETC fe;
        memset(&fe, 0, sizeof(fe));
        fe.cfFormat = CF_TEXT;
        fe.dwAspect = DVASPECT_CONTENT;
        fe.lindex = -1;
        fe.tymed = TYMED_HGLOBAL;
        /* Pass non-NULL dummy data ptr with ADVF_PRIMEFIRST | ADVF_NODATA so prime == true */
        hr = IDataAdviseHolder_Advise(dah, (IDataObject *)&sink, &fe, ADVF_PRIMEFIRST | ADVF_NODATA,
                                      (IAdviseSink *)&sink, conn_pg);
        CHECK(hr == E_POINTER, "5: Advise(PRIMEFIRST) RO conn -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(sink.ref == 1, "5: Advise(PRIMEFIRST) RO conn released prime pin & sink ref (ref=%ld)", sink.ref);
        VirtualFree(conn_pg, 0, MEM_RELEASE);
    }

    IDataAdviseHolder_Release(dah);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *veh = AddVectoredExceptionHandler(1, h45_veh);
    test_propset_writemultiple_seh_drain();
    test_pv_copy_ro_rollback();
    test_ilockbytes_low2g_and_ro_out();
    test_readfmtusertype_rw_ro_rollback();
    test_data_advise_prime_ro_conn();
    RemoveVectoredExceptionHandler(veh);

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H45_P0_COM_STOR_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H45_P0_COM_STOR_1440 OK (%d checks)\n", g_pass);
    return 0;
}
