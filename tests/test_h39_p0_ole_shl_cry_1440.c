/* Regression test for 5 Bug Hunt 38/39/40 P0/P1 fixes across ole32_propset, shell32_pidl, crypt32_ext:
 *  1. H39-UNW-01 [P0]  ole32_propset: PropStg::DeleteMultiple & Revert SEH unwind in BoxVec drain (no double-free)
 *  2. H39-I386-01 [P0] shell32_pidl:  CFSTR_SHELLIDLIST (CIDA) cidl == 0xFFFFFFFFu checked_add before checked_mul
 *  3. H38-UI-01 [P0]   shell32_pidl:  ShellItem2Impl::Compare ItemSelfPin across AppCall + *piOrder RO protection
 *  4. H40-OOM-01 [P0]  shell32_pidl:  TransferStub_s32::CreateItem local staging + zero RW->RO clobber
 *  5. H38-SEC-01 [P0] + H40-SEC-06 [P1] crypt32_ext: CryptVerifyTimeStampSignature staged *store/*tsa/*ctx +
 *                                       g_cr26_mu ScopedLock/OOM-probe + off-lock CertDuplicateCertificateContext
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper (from callback_exceptions_1440.c) ---- */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int seh_take_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == 0xE0001440u ? 1 : 0;
}

/* ============================================================================
 * 1. H39-UNW-01: PropStg::DeleteMultiple / Revert BoxVec SEH unwind
 * ============================================================================ */
typedef struct {
    IMallocSpy iface;
    LONG refs;
    volatile LONG arm_raise;
    volatile LONG prefree_hits;
    volatile LONG raised_hits;
} UnwSpy;

static HRESULT STDMETHODCALLTYPE spy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        *ppv = This;
        InterlockedIncrement(&((UnwSpy *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE spy_addref(IMallocSpy *This) { return (ULONG)InterlockedIncrement(&((UnwSpy *)This)->refs); }
static ULONG STDMETHODCALLTYPE spy_release(IMallocSpy *This) { return (ULONG)InterlockedDecrement(&((UnwSpy *)This)->refs); }
static SIZE_T STDMETHODCALLTYPE spy_prealloc(IMallocSpy *t, SIZE_T cb) { (void)t; return cb; }
static void *STDMETHODCALLTYPE spy_postalloc(IMallocSpy *t, void *p) { (void)t; return p; }
static void *STDMETHODCALLTYPE spy_prefree(IMallocSpy *This, void *p, BOOL spyed)
{
    UnwSpy *s = (UnwSpy *)This;
    (void)spyed;
    if (p) {
        InterlockedIncrement(&s->prefree_hits);
        if (InterlockedCompareExchange(&s->arm_raise, 0, 1) == 1) {
            InterlockedIncrement(&s->raised_hits);
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
    }
    return p;
}
static void STDMETHODCALLTYPE spy_postfree(IMallocSpy *t, BOOL s) { (void)t; (void)s; }
static SIZE_T STDMETHODCALLTYPE spy_prerealloc(IMallocSpy *t, void *p, SIZE_T cb, void **np, BOOL s) { (void)t; (void)s; *np = p; return cb; }
static void *STDMETHODCALLTYPE spy_postrealloc(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static void *STDMETHODCALLTYPE spy_pregetsize(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static SIZE_T STDMETHODCALLTYPE spy_postgetsize(IMallocSpy *t, SIZE_T cb, BOOL s) { (void)t; (void)s; return cb; }
static void *STDMETHODCALLTYPE spy_predidalloc(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static int STDMETHODCALLTYPE spy_postdidalloc(IMallocSpy *t, void *p, BOOL s, int a) { (void)t; (void)p; (void)s; return a; }
static void STDMETHODCALLTYPE spy_preheapmin(IMallocSpy *t) { (void)t; }
static void STDMETHODCALLTYPE spy_postheapmin(IMallocSpy *t) { (void)t; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_prealloc, spy_postalloc, spy_prefree, spy_postfree,
    spy_prerealloc, spy_postrealloc, spy_pregetsize, spy_postgetsize,
    spy_predidalloc, spy_postdidalloc, spy_preheapmin, spy_postheapmin
};

typedef struct {
    IPropertyStorage *ps;
    PROPSPEC specs[2];
} PropCallCtx;

static void call_delete_multiple(void *arg)
{
    PropCallCtx *c = (PropCallCtx *)arg;
    IPropertyStorage_DeleteMultiple(c->ps, 2, c->specs);
}

static void call_revert(void *arg)
{
    IPropertyStorage *ps = (IPropertyStorage *)arg;
    IPropertyStorage_Revert(ps);
}

static UnwSpy g_unw_spy;

static void test_h39_unw01_propset(void)
{
    UnwSpy *spyp = &g_unw_spy;
    memset(spyp, 0, sizeof(*spyp));
    spyp->iface.lpVtbl = &g_spy_vtbl;
    spyp->refs = 1;

    HRESULT hr = CoRegisterMallocSpy(&spyp->iface);
    CHECK(hr == S_OK, "H39-UNW-01 CoRegisterMallocSpy hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IStorage *stg = NULL;
    hr = StgCreateDocfile(NULL,
                          STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE,
                          0, &stg);
    CHECK(hr == S_OK && stg != NULL, "H39-UNW-01 StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (stg) {
        IPropertySetStorage *pss = NULL;
        hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
        CHECK(hr == S_OK && pss != NULL, "H39-UNW-01 QI IPropertySetStorage hr=0x%lx", (unsigned long)hr);
        if (pss) {
            IPropertyStorage *ps = NULL;
            hr = IPropertySetStorage_Create(pss, &FMTID_UserDefinedProperties, NULL,
                                            PROPSETFLAG_DEFAULT,
                                            STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                            &ps);
            CHECK(hr == S_OK && ps != NULL, "H39-UNW-01 Create propset hr=0x%lx", (unsigned long)hr);
            if (ps) {
                PROPSPEC sp[2];
                PROPVARIANT pv[2];
                sp[0].ulKind = PRSPEC_PROPID; sp[0].propid = 2;
                sp[1].ulKind = PRSPEC_PROPID; sp[1].propid = 3;
                memset(pv, 0, sizeof(pv));
                pv[0].vt = VT_LPWSTR; pv[0].pwszVal = (LPWSTR)L"alpha-unwind-test-string-1";
                pv[1].vt = VT_LPWSTR; pv[1].pwszVal = (LPWSTR)L"beta-unwind-test-string-2";
                hr = IPropertyStorage_WriteMultiple(ps, 2, sp, pv, 2);
                CHECK(hr == S_OK, "H39-UNW-01 WriteMultiple #1 hr=0x%lx", (unsigned long)hr);

                /* DeleteMultiple SEH unwind inside IMallocSpy::PreFree */
                PropCallCtx dctx;
                dctx.ps = ps;
                dctx.specs[0] = sp[0];
                dctx.specs[1] = sp[1];
                struct seh_node sn = { seh_take_custom, 0 };
                spyp->prefree_hits = 0;
                spyp->raised_hits = 0;
                InterlockedExchange(&spyp->arm_raise, 1);
                int caught = seh_call(call_delete_multiple, &dctx, &sn);
                InterlockedExchange(&spyp->arm_raise, 0);
                CHECK(caught == 1 && sn.code == 0xE0001440u,
                      "H39-UNW-01 DeleteMultiple SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(spyp->raised_hits == 1 && spyp->prefree_hits >= 2,
                      "H39-UNW-01 DeleteMultiple raised=%ld prefree=%ld", spyp->raised_hits, spyp->prefree_hits);

                /* PropStg must remain healthy after DeleteMultiple unwind */
                pv[0].pwszVal = (LPWSTR)L"gamma-commit-string-1";
                pv[1].pwszVal = (LPWSTR)L"delta-commit-string-2";
                hr = IPropertyStorage_WriteMultiple(ps, 2, sp, pv, 2);
                CHECK(hr == S_OK, "H39-UNW-01 WriteMultiple #2 hr=0x%lx", (unsigned long)hr);
                hr = IPropertyStorage_Commit(ps, STGC_DEFAULT);
                CHECK(hr == S_OK, "H39-UNW-01 Commit hr=0x%lx", (unsigned long)hr);

                /* Overwrite without committing, then Revert with SEH unwind */
                pv[0].pwszVal = (LPWSTR)L"dirty-revert-string-1";
                pv[1].pwszVal = (LPWSTR)L"dirty-revert-string-2";
                hr = IPropertyStorage_WriteMultiple(ps, 2, sp, pv, 2);
                CHECK(hr == S_OK, "H39-UNW-01 WriteMultiple #3 hr=0x%lx", (unsigned long)hr);

                sn.code = 0;
                spyp->prefree_hits = 0;
                spyp->raised_hits = 0;
                InterlockedExchange(&spyp->arm_raise, 1);
                caught = seh_call(call_revert, ps, &sn);
                InterlockedExchange(&spyp->arm_raise, 0);
                CHECK(caught == 1 && sn.code == 0xE0001440u,
                      "H39-UNW-01 Revert SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(spyp->raised_hits == 1 && spyp->prefree_hits >= 2,
                      "H39-UNW-01 Revert raised=%ld prefree=%ld", spyp->raised_hits, spyp->prefree_hits);

                /* Verify PropStg is still readable and healthy */
                PROPVARIANT out[2];
                memset(out, 0, sizeof(out));
                hr = IPropertyStorage_ReadMultiple(ps, 2, sp, out);
                CHECK(hr == S_OK && out[0].vt == VT_LPWSTR && out[1].vt == VT_LPWSTR,
                      "H39-UNW-01 post-Revert ReadMultiple hr=0x%lx vt0=%u vt1=%u",
                      (unsigned long)hr, out[0].vt, out[1].vt);
                FreePropVariantArray(2, out);
                IPropertyStorage_Release(ps);
            }
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
    CoRevokeMallocSpy();
}

/* ============================================================================
 * 2. H39-I386-01: CFSTR_SHELLIDLIST (CIDA) cidl == 0xFFFFFFFFu wrap on i386
 * ============================================================================ */
typedef struct {
    IDataObject iface;
    LONG refs;
    CLIPFORMAT cf_cida;
    const void *payload;
    SIZE_T payload_len;
} FakeCidaDataObj;

static HRESULT STDMETHODCALLTYPE fdo_qi(IDataObject *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = This;
        InterlockedIncrement(&((FakeCidaDataObj *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fdo_addref(IDataObject *t) { return (ULONG)InterlockedIncrement(&((FakeCidaDataObj *)t)->refs); }
static ULONG STDMETHODCALLTYPE fdo_release(IDataObject *t) { return (ULONG)InterlockedDecrement(&((FakeCidaDataObj *)t)->refs); }
static HRESULT STDMETHODCALLTYPE fdo_getdata(IDataObject *This, FORMATETC *fmt, STGMEDIUM *med)
{
    FakeCidaDataObj *o = (FakeCidaDataObj *)This;
    if (!fmt || !med) return E_INVALIDARG;
    memset(med, 0, sizeof(*med));
    if (fmt->cfFormat != o->cf_cida || !(fmt->tymed & TYMED_HGLOBAL))
        return DV_E_FORMATETC;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, o->payload_len);
    if (!hg) return E_OUTOFMEMORY;
    void *p = GlobalLock(hg);
    memcpy(p, o->payload, o->payload_len);
    GlobalUnlock(hg);
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = hg;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fdo_getdatahere(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_querygetdata(IDataObject *t, FORMATETC *f) { (void)t; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_getcanon(IDataObject *t, FORMATETC *a, FORMATETC *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_setdata(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)t; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_enumfmt(IDataObject *t, DWORD d, IEnumFORMATETC **e) { (void)t; (void)d; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_dadvise(IDataObject *t, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)fl; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_dunadvise(IDataObject *t, DWORD c) { (void)t; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fdo_enumdadvise(IDataObject *t, IEnumSTATDATA **e) { (void)t; if (e) *e = NULL; return E_NOTIMPL; }

static IDataObjectVtbl g_fdo_vtbl = {
    fdo_qi, fdo_addref, fdo_release,
    fdo_getdata, fdo_getdatahere, fdo_querygetdata, fdo_getcanon,
    fdo_setdata, fdo_enumfmt, fdo_dadvise, fdo_dunadvise, fdo_enumdadvise
};

typedef HRESULT (WINAPI *pSHCreateShellItemArrayFromDataObject_t)(IDataObject *, REFIID, void **);
typedef HRESULT (WINAPI *pSHCreateItemFromParsingName_t)(PCWSTR, IBindCtx *, REFIID, void **);
typedef HRESULT (WINAPI *pSHParseDisplayName_t)(PCWSTR, IBindCtx *, PIDLIST_ABSOLUTE *, SFGAOF, SFGAOF *);

static void test_h39_i386_01_cida(HMODULE hShell32, const WCHAR *tmp_dir)
{
    pSHCreateShellItemArrayFromDataObject_t fnFromDO =
        (pSHCreateShellItemArrayFromDataObject_t)(void *)GetProcAddress(hShell32, "SHCreateShellItemArrayFromDataObject");
    pSHParseDisplayName_t fnParse =
        (pSHParseDisplayName_t)(void *)GetProcAddress(hShell32, "SHParseDisplayName");
    CHECK(fnFromDO != NULL, "H39-I386-01 resolve SHCreateShellItemArrayFromDataObject");
    if (!fnFromDO) return;

    CLIPFORMAT cf = (CLIPFORMAT)RegisterClipboardFormatW(L"Shell IDList Array");
    CHECK(cf != 0, "H39-I386-01 RegisterClipboardFormatW(Shell IDList Array)");

    /* Malicious CIDA: cidl = 0xFFFFFFFFu wraps (size_t)cidl + 1 to 0 on i386 */
    UINT bad_cida[4] = { 0xFFFFFFFFu, 12u, 14u, 0u };
    FakeCidaDataObj fdo = { { &g_fdo_vtbl }, 1, cf, bad_cida, sizeof(bad_cida) };
    IShellItemArray *arr = (IShellItemArray *)(uintptr_t)0xCAFEBABEu;
    HRESULT hr = fnFromDO(&fdo.iface, &IID_IShellItemArray, (void **)&arr);
    CHECK(FAILED(hr), "H39-I386-01 cidl=0xFFFFFFFF must fail hr=0x%lx", (unsigned long)hr);

    /* Valid 1-item CIDA must still parse cleanly */
    if (fnParse) {
        PIDLIST_ABSOLUTE pidl = NULL;
        if (SUCCEEDED(fnParse(tmp_dir, NULL, &pidl, 0, NULL)) && pidl) {
            /* Compute pidl byte size */
            const BYTE *b = (const BYTE *)pidl;
            SIZE_T plen = 0;
            for (;;) {
                USHORT cb = (USHORT)(b[plen] | ((USHORT)b[plen + 1] << 8));
                plen += 2;
                if (cb == 0) break;
                plen += cb - 2;
            }
            SIZE_T hdr = sizeof(UINT) * 3;
            BYTE *good = (BYTE *)calloc(1, hdr + 2 + plen);
            if (good) {
                UINT cidl = 1, off0 = (UINT)hdr, off1 = (UINT)(hdr + 2);
                memcpy(good + 0, &cidl, sizeof(UINT));
                memcpy(good + 4, &off0, sizeof(UINT));
                memcpy(good + 8, &off1, sizeof(UINT));
                /* parent = empty desktop PIDL (2 zero bytes), child = full pidl */
                memcpy(good + hdr + 2, pidl, plen);
                FakeCidaDataObj good_do = { { &g_fdo_vtbl }, 1, cf, good, hdr + 2 + plen };
                IShellItemArray *garr = NULL;
                hr = fnFromDO(&good_do.iface, &IID_IShellItemArray, (void **)&garr);
                DWORD cnt = 0;
                CHECK(hr == S_OK && garr != NULL, "H39-I386-01 valid CIDA hr=0x%lx", (unsigned long)hr);
                if (garr) {
                    CHECK(IShellItemArray_GetCount(garr, &cnt) == S_OK && cnt == 1,
                          "H39-I386-01 valid CIDA count=%lu", (unsigned long)cnt);
                    IShellItemArray_Release(garr);
                }
                free(good);
            }
            CoTaskMemFree(pidl);
        }
    }
}

/* ============================================================================
 * 3. H38-UI-01: ShellItem2Impl::Compare ItemSelfPin + *piOrder RO safety
 * ============================================================================ */
typedef struct {
    IShellItem iface;
    LONG refs;
    IShellItem *target_to_release;
    void *page_to_ro;
    const WCHAR *name;
    int called;
} ReentrantShellItem;

static HRESULT STDMETHODCALLTYPE rsi_qi(IShellItem *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IShellItem)) {
        *ppv = This;
        InterlockedIncrement(&((ReentrantShellItem *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rsi_addref(IShellItem *t) { return (ULONG)InterlockedIncrement(&((ReentrantShellItem *)t)->refs); }
static ULONG STDMETHODCALLTYPE rsi_release(IShellItem *t) { return (ULONG)InterlockedDecrement(&((ReentrantShellItem *)t)->refs); }
static HRESULT STDMETHODCALLTYPE rsi_bind(IShellItem *t, IBindCtx *b, REFGUID bh, REFIID r, void **p)
{ (void)t; (void)b; (void)bh; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rsi_parent(IShellItem *t, IShellItem **p) { (void)t; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rsi_getname(IShellItem *This, SIGDN sigdn, LPWSTR *ppszName)
{
    ReentrantShellItem *s = (ReentrantShellItem *)This;
    (void)sigdn;
    s->called++;
    if (s->target_to_release) {
        IShellItem *drop = s->target_to_release;
        s->target_to_release = NULL;
        /* Drop caller's last external reference to `this` inside Compare() AppCall! */
        IShellItem_Release(drop);
    }
    if (s->page_to_ro) {
        DWORD oldp = 0;
        VirtualProtect(s->page_to_ro, 4096, PAGE_READONLY, &oldp);
    }
    if (!ppszName) return E_POINTER;
    SIZE_T n = wcslen(s->name) + 1;
    WCHAR *w = (WCHAR *)CoTaskMemAlloc(n * sizeof(WCHAR));
    if (!w) return E_OUTOFMEMORY;
    memcpy(w, s->name, n * sizeof(WCHAR));
    *ppszName = w;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rsi_getattr(IShellItem *t, SFGAOF m, SFGAOF *o) { (void)t; (void)m; if (o) *o = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE rsi_compare(IShellItem *t, IShellItem *o, SICHINTF h, int *r) { (void)t; (void)o; (void)h; if (r) *r = 0; return S_OK; }

static IShellItemVtbl g_rsi_vtbl = {
    rsi_qi, rsi_addref, rsi_release,
    rsi_bind, rsi_parent, rsi_getname, rsi_getattr, rsi_compare
};

static void test_h38_ui01_compare_selfpin(HMODULE hShell32, const WCHAR *tmp_dir, void *ro_page)
{
    pSHCreateItemFromParsingName_t fnCreate =
        (pSHCreateItemFromParsingName_t)(void *)GetProcAddress(hShell32, "SHCreateItemFromParsingName");
    CHECK(fnCreate != NULL, "H38-UI-01 resolve SHCreateItemFromParsingName");
    if (!fnCreate) return;

    /* 3a. Re-entrant Release() of `this` inside other->GetDisplayName() */
    IShellItem *si = NULL;
    HRESULT hr = fnCreate(tmp_dir, NULL, &IID_IShellItem, (void **)&si);
    CHECK(hr == S_OK && si != NULL, "H38-UI-01 create item #1 hr=0x%lx", (unsigned long)hr);
    if (si) {
        ReentrantShellItem other = { { &g_rsi_vtbl }, 1, si, NULL, L"Z:\\zzz_other_item", 0 };
        int order = 0x12345678;
        hr = IShellItem_Compare(si, &other.iface, 0, &order);
        CHECK(other.called == 1 && (hr == S_OK || hr == S_FALSE) && order != 0x12345678,
              "H38-UI-01 Compare survived re-entrant Release hr=0x%lx order=%d called=%d",
              (unsigned long)hr, order, other.called);
        /* si was already released inside rsi_getname and freed on Compare() return */
    }

    /* 3b. RO *piOrder upfront and flipped RW->RO during AppCall */
    IShellItem *si2 = NULL;
    hr = fnCreate(tmp_dir, NULL, &IID_IShellItem, (void **)&si2);
    CHECK(hr == S_OK && si2 != NULL, "H38-UI-01 create item #2 hr=0x%lx", (unsigned long)hr);
    if (si2) {
        hr = IShellItem_Compare(si2, si2, 0, (int *)ro_page);
        CHECK(hr == E_INVALIDARG, "H38-UI-01 Compare(RO *piOrder) hr=0x%lx", (unsigned long)hr);

        void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(flip_pg != NULL, "H38-UI-01 VirtualAlloc flip_pg");
        if (flip_pg) {
            *(int *)flip_pg = 0x55AA1234;
            ReentrantShellItem flip_other = { { &g_rsi_vtbl }, 1, NULL, flip_pg, L"Z:\\zzz_flip", 0 };
            hr = IShellItem_Compare(si2, &flip_other.iface, 0, (int *)flip_pg);
            CHECK(hr == E_INVALIDARG && *(int *)flip_pg == 0x55AA1234,
                  "H38-UI-01 Compare(RW->RO flip) hr=0x%lx val=0x%x",
                  (unsigned long)hr, *(unsigned *)flip_pg);
            VirtualFree(flip_pg, 0, MEM_RELEASE);
        }
        IShellItem_Release(si2);
    }
}

/* ============================================================================
 * 4. H40-OOM-01: TransferStub_s32::CreateItem local staging + zero RW->RO clobber
 * ============================================================================ */
static const GUID LOCAL_BHID_Transfer =
    { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
static const GUID LOCAL_IID_ITransferDestination =
    { 0x48addd32, 0x3ca5, 0x4124, { 0xab, 0xe3, 0xb5, 0xa7, 0x25, 0x31, 0xb2, 0x07 } };

typedef struct ITransferDestLocal ITransferDestLocal;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ITransferDestLocal *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(ITransferDestLocal *);
    ULONG   (STDMETHODCALLTYPE *Release)(ITransferDestLocal *);
    HRESULT (STDMETHODCALLTYPE *Advise)(ITransferDestLocal *, void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Unadvise)(ITransferDestLocal *, DWORD);
    HRESULT (STDMETHODCALLTYPE *CreateItem)(ITransferDestLocal *, LPCWSTR, DWORD, ULONGLONG, DWORD, REFIID, void **, REFIID, void **);
} ITransferDestLocalVtbl;
struct ITransferDestLocal { ITransferDestLocalVtbl *lpVtbl; };

static void test_h40_oom01_transfer_createitem(HMODULE hShell32, const WCHAR *tmp_dir, void *ro_page)
{
    pSHCreateItemFromParsingName_t fnCreate =
        (pSHCreateItemFromParsingName_t)(void *)GetProcAddress(hShell32, "SHCreateItemFromParsingName");
    if (!fnCreate) return;

    IShellItem *dir_item = NULL;
    HRESULT hr = fnCreate(tmp_dir, NULL, &IID_IShellItem, (void **)&dir_item);
    CHECK(hr == S_OK && dir_item != NULL, "H40-OOM-01 dir_item hr=0x%lx", (unsigned long)hr);
    if (!dir_item) return;

    ITransferDestLocal *td = NULL;
    hr = IShellItem_BindToHandler(dir_item, NULL, &LOCAL_BHID_Transfer, &LOCAL_IID_ITransferDestination, (void **)&td);
    CHECK(hr == S_OK && td != NULL, "H40-OOM-01 BindToHandler(BHID_Transfer) hr=0x%lx", (unsigned long)hr);
    if (td) {
        void *const SENTINEL = (void *)(uintptr_t)0xDEADBEEFu;

        /* 4a. RW p1 + RO p2 -> E_POINTER, ZERO clobber of *p1 */
        void *out1 = SENTINEL;
        hr = td->lpVtbl->CreateItem(td, L"h40_ro_p2.txt", FILE_ATTRIBUTE_NORMAL, 0, 2u,
                                    &IID_IShellItem, &out1, &IID_IStream, (void **)ro_page);
        CHECK(hr == E_POINTER && out1 == SENTINEL,
              "H40-OOM-01 RW->RO (p1 RW, p2 RO) hr=0x%lx out1=%p", (unsigned long)hr, out1);

        /* 4b. RO p1 + RW p2 -> E_POINTER, ZERO clobber of *p2 */
        void *out2 = SENTINEL;
        hr = td->lpVtbl->CreateItem(td, L"h40_ro_p1.txt", FILE_ATTRIBUTE_NORMAL, 0, 2u,
                                    &IID_IShellItem, (void **)ro_page, &IID_IStream, &out2);
        CHECK(hr == E_POINTER && out2 == SENTINEL,
              "H40-OOM-01 RO->RW (p1 RO, p2 RW) hr=0x%lx out2=%p", (unsigned long)hr, out2);

        /* 4c. Stream QI failure must release local out1 (never re-reading guest *p1) and zero valid RW out-params */
        out1 = SENTINEL;
        out2 = SENTINEL;
        hr = td->lpVtbl->CreateItem(td, L"h40_bad_res_iid.txt", FILE_ATTRIBUTE_NORMAL, 0, 2u,
                                    &IID_IShellItem, &out1, &LOCAL_IID_ITransferDestination, &out2);
        CHECK(FAILED(hr) && out1 == NULL && out2 == NULL,
              "H40-OOM-01 bad riidResources hr=0x%lx out1=%p out2=%p", (unsigned long)hr, out1, out2);

        /* 4d. Normal file creation commits both p1 and p2 */
        out1 = SENTINEL;
        out2 = SENTINEL;
        hr = td->lpVtbl->CreateItem(td, L"h40_ok.txt", FILE_ATTRIBUTE_NORMAL, 16, 2u,
                                    &IID_IShellItem, &out1, &IID_IStream, &out2);
        CHECK(hr == S_OK && out1 != NULL && out1 != SENTINEL && out2 != NULL && out2 != SENTINEL,
              "H40-OOM-01 valid file CreateItem hr=0x%lx out1=%p out2=%p", (unsigned long)hr, out1, out2);
        if (out1 && out1 != SENTINEL) IUnknown_Release((IUnknown *)out1);
        if (out2 && out2 != SENTINEL) IUnknown_Release((IUnknown *)out2);

        /* 4e. Directory creation sets *p1 non-NULL and *p2 NULL */
        out1 = SENTINEL;
        out2 = SENTINEL;
        hr = td->lpVtbl->CreateItem(td, L"h40_subdir", FILE_ATTRIBUTE_DIRECTORY, 0, 0,
                                    &IID_IShellItem, &out1, &IID_IStream, &out2);
        CHECK(hr == S_OK && out1 != NULL && out1 != SENTINEL && out2 == NULL,
              "H40-OOM-01 dir CreateItem hr=0x%lx out1=%p out2=%p", (unsigned long)hr, out1, out2);
        if (out1 && out1 != SENTINEL) IUnknown_Release((IUnknown *)out1);

        td->lpVtbl->Release(td);
    }
    IShellItem_Release(dir_item);
}

/* ============================================================================
 * 5. H38-SEC-01 + H40-SEC-06: crypt32_ext timestamp staging + g_cr26_mu
 * ============================================================================ */
static size_t der_tlv_write(BYTE *out, BYTE tag, const BYTE *val, size_t len)
{
    size_t pos = 0;
    out[pos++] = tag;
    if (len < 128) {
        out[pos++] = (BYTE)len;
    } else if (len < 256) {
        out[pos++] = 0x81;
        out[pos++] = (BYTE)len;
    } else {
        out[pos++] = 0x82;
        out[pos++] = (BYTE)(len >> 8);
        out[pos++] = (BYTE)(len & 0xFF);
    }
    memcpy(out + pos, val, len);
    return pos + len;
}

static PCCERT_CONTEXT make_test_cert(void)
{
    HCRYPTPROV hprov = 0;
    HCRYPTKEY hkey = 0;
    WCHAR cname[64];
    wsprintfW(cname, L"TitaniaH39Test_%lu_%lu", GetCurrentProcessId(), GetTickCount());
    if (!CryptAcquireContextW(&hprov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    if (!CryptGenKey(hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hkey)) {
        CryptReleaseContext(hprov, 0);
        CryptAcquireContextW(&hprov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        return NULL;
    }
    BYTE subj_buf[128];
    DWORD subj_cb = sizeof(subj_buf);
    CERT_NAME_BLOB subj = { subj_cb, subj_buf };
    PCCERT_CONTEXT cert = NULL;
    if (CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaH39Test", CERT_X500_NAME_STR, NULL, subj_buf, &subj.cbData, NULL)) {
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = cname;
        kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_SIGNATURE;
        CRYPT_ALGORITHM_IDENTIFIER sig_alg;
        memset(&sig_alg, 0, sizeof(sig_alg));
        sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
        cert = CertCreateSelfSignCertificate(hprov, &subj, 0, &kpi, &sig_alg, NULL, NULL, NULL);
    }
    CryptDestroyKey(hkey);
    CryptReleaseContext(hprov, 0);
    return cert;
}

typedef BOOL (WINAPI *pCryptVerifyTimeStampSignature_t)(
    const BYTE *, DWORD, const BYTE *, DWORD, HCERTSTORE, void **, PCCERT_CONTEXT *, HCERTSTORE *);
typedef BOOL (WINAPI *pCryptObjectLocatorInitialize_t)(const void *, void *, void *, void **, void **);
typedef void (WINAPI *pCryptObjectLocatorRelease_t)(void *, void *);
typedef BOOL (WINAPI *pCryptObjectLocatorGet_t)(void *, const CRYPT_DATA_BLOB *, void **);
typedef void *(WINAPI *pCryptObjectLocatorGetContent_t)(void *);
typedef BOOL (WINAPI *pCryptObjectLocatorIsChanged_t)(void *);
typedef BOOL (WINAPI *pCryptInstallDefaultContext_t)(HCRYPTPROV, DWORD, const void *, DWORD, void *, void **);
typedef BOOL (WINAPI *pCryptUninstallDefaultContext_t)(void *, DWORD, void *);
typedef BOOL (WINAPI *pI_CryptRegisterSmartCardStore_t)(HCERTSTORE, void *, void *, void *, void *);
typedef BOOL (WINAPI *pI_CryptUnregisterSmartCardStore_t)(HCERTSTORE);
typedef void *(WINAPI *pCertOpenServerOcspResponse_t)(PCCERT_CHAIN_CONTEXT, DWORD, void *);
typedef void (WINAPI *pCertAddRefServerOcspResponse_t)(void *);
typedef const void *(WINAPI *pCertGetServerOcspResponseContext_t)(void *, DWORD, void *);
typedef void (WINAPI *pCertCloseServerOcspResponse_t)(void *, DWORD);

static void test_h38_sec01_and_h40_sec06_crypt32(void *ro_page)
{
    HMODULE hCry = LoadLibraryA("crypt32.dll");
    CHECK(hCry != NULL, "H38-SEC-01 load crypt32.dll");
    if (!hCry) return;

    pCryptVerifyTimeStampSignature_t fnVerifyTS =
        (pCryptVerifyTimeStampSignature_t)(void *)GetProcAddress(hCry, "CryptVerifyTimeStampSignature");
    pCryptObjectLocatorInitialize_t fnLocInit =
        (pCryptObjectLocatorInitialize_t)(void *)GetProcAddress(hCry, "CryptObjectLocatorInitialize");
    pCryptObjectLocatorRelease_t fnLocRel =
        (pCryptObjectLocatorRelease_t)(void *)GetProcAddress(hCry, "CryptObjectLocatorRelease");
    pCryptObjectLocatorGet_t fnLocGet =
        (pCryptObjectLocatorGet_t)(void *)GetProcAddress(hCry, "CryptObjectLocatorGet");
    pCryptObjectLocatorGetContent_t fnLocContent =
        (pCryptObjectLocatorGetContent_t)(void *)GetProcAddress(hCry, "CryptObjectLocatorGetContent");
    pCryptObjectLocatorIsChanged_t fnLocChg =
        (pCryptObjectLocatorIsChanged_t)(void *)GetProcAddress(hCry, "CryptObjectLocatorIsChanged");
    pCryptInstallDefaultContext_t fnInstDef =
        (pCryptInstallDefaultContext_t)(void *)GetProcAddress(hCry, "CryptInstallDefaultContext");
    pCryptUninstallDefaultContext_t fnUninstDef =
        (pCryptUninstallDefaultContext_t)(void *)GetProcAddress(hCry, "CryptUninstallDefaultContext");
    pI_CryptRegisterSmartCardStore_t fnRegSC =
        (pI_CryptRegisterSmartCardStore_t)(void *)GetProcAddress(hCry, "I_CryptRegisterSmartCardStore");
    pI_CryptUnregisterSmartCardStore_t fnUnregSC =
        (pI_CryptUnregisterSmartCardStore_t)(void *)GetProcAddress(hCry, "I_CryptUnregisterSmartCardStore");
    pCertOpenServerOcspResponse_t fnOpenOcsp =
        (pCertOpenServerOcspResponse_t)(void *)GetProcAddress(hCry, "CertOpenServerOcspResponse");
    pCertAddRefServerOcspResponse_t fnAddRefOcsp =
        (pCertAddRefServerOcspResponse_t)(void *)GetProcAddress(hCry, "CertAddRefServerOcspResponse");
    pCertGetServerOcspResponseContext_t fnGetOcsp =
        (pCertGetServerOcspResponseContext_t)(void *)GetProcAddress(hCry, "CertGetServerOcspResponseContext");
    pCertCloseServerOcspResponse_t fnCloseOcsp =
        (pCertCloseServerOcspResponse_t)(void *)GetProcAddress(hCry, "CertCloseServerOcspResponse");

    PCCERT_CONTEXT scert = make_test_cert();
    CHECK(scert != NULL, "H38-SEC-01 make_test_cert");

    /* 5a. CryptVerifyTimeStampSignature staged *store/*tsa/*ctx & zero RW->RO clobber */
    if (fnVerifyTS && scert) {
        static const BYTE payload[] = "titania-h38-sec01-payload";
        static const BYTE wrong_payload[] = "titania-wrong-hash-payload";
        BYTE msg_hash[32] = { 0 };
        BCRYPT_ALG_HANDLE sh = NULL;
        if (BCryptOpenAlgorithmProvider(&sh, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
            BCryptHash(sh, NULL, 0, (PUCHAR)payload, sizeof(payload) - 1, msg_hash, sizeof(msg_hash));
            BCryptCloseAlgorithmProvider(sh, 0);
        }
        BYTE mi_alg[] = { 0x30, 0x0D, 0x06, 0x09, 0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01, 0x05, 0x00 };
        BYTE mi_h[40], mi_body[64], mi_seq[70];
        size_t mhl = der_tlv_write(mi_h, 0x04, msg_hash, 32);
        memcpy(mi_body, mi_alg, sizeof(mi_alg));
        memcpy(mi_body + sizeof(mi_alg), mi_h, mhl);
        size_t msl = der_tlv_write(mi_seq, 0x30, mi_body, sizeof(mi_alg) + mhl);
        BYTE tst_b[160], tst_der[180];
        size_t tb = 0;
        static const BYTE v1[]  = { 0x02, 0x01, 0x01 };
        static const BYTE pol[] = { 0x06, 0x04, 0x2A, 0x03, 0x04, 0x01 };
        static const BYTE ser[] = { 0x02, 0x01, 0x09 };
        static const BYTE gtm[] = { 0x18, 0x0F, '2','0','2','6','1','2','2','9','1','2','0','0','0','0','Z' };
        memcpy(tst_b + tb, v1, sizeof(v1)); tb += sizeof(v1);
        memcpy(tst_b + tb, pol, sizeof(pol)); tb += sizeof(pol);
        memcpy(tst_b + tb, mi_seq, msl); tb += msl;
        memcpy(tst_b + tb, ser, sizeof(ser)); tb += sizeof(ser);
        memcpy(tst_b + tb, gtm, sizeof(gtm)); tb += sizeof(gtm);
        size_t tst_len = der_tlv_write(tst_der, 0x30, tst_b, tb);

        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hprov = 0;
        DWORD kspec = 0;
        BOOL free_prov = FALSE;
        CHECK(CryptAcquireCertificatePrivateKey(scert, 0, NULL, &hprov, &kspec, &free_prov),
              "H38-SEC-01 CryptAcquireCertificatePrivateKey");
        if (hprov) {
            CMSG_SIGNER_ENCODE_INFO sei;
            memset(&sei, 0, sizeof(sei));
            sei.cbSize = sizeof(sei);
            sei.pCertInfo = scert->pCertInfo;
            sei.hCryptProv = hprov;
            sei.dwKeySpec = kspec;
            sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            CERT_BLOB cblob = { scert->cbCertEncoded, scert->pbCertEncoded };
            CMSG_SIGNED_ENCODE_INFO sinfo;
            memset(&sinfo, 0, sizeof(sinfo));
            sinfo.cbSize = sizeof(sinfo);
            sinfo.cSigners = 1;
            sinfo.rgSigners = &sei;
            sinfo.cCertEncoded = 1;
            sinfo.rgCertEncoded = &cblob;
            HCRYPTMSG hmsg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                  CMSG_CMS_ENCAPSULATED_CONTENT_FLAG, CMSG_SIGNED, &sinfo,
                                                  "1.2.840.113549.1.9.16.1.4", NULL);
            CHECK(hmsg != NULL, "H38-SEC-01 CryptMsgOpenToEncode");
            if (hmsg) {
                DWORD enc_cb = 0;
                BYTE *enc = NULL;
                if (CryptMsgUpdate(hmsg, tst_der, (DWORD)tst_len, TRUE) &&
                    CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, NULL, &enc_cb) && enc_cb > 0) {
                    enc = (BYTE *)malloc(enc_cb);
                    if (enc && !CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, enc, &enc_cb)) {
                        free(enc);
                        enc = NULL;
                    }
                }
                CHECK(enc != NULL, "H38-SEC-01 encode CMS TSTInfo");
                if (enc) {
                    /* Live sentinel store must NOT be overwritten or closed on hash mismatch */
                    HCERTSTORE live_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                    CHECK(live_store != NULL, "H38-SEC-01 open sentinel store");
                    if (live_store) {
                        CHECK(CertAddCertificateContextToStore(live_store, scert, CERT_STORE_ADD_ALWAYS, NULL),
                              "H38-SEC-01 populate sentinel store");
                        void *const SENTINEL = (void *)(uintptr_t)0xBEEFCAFEu;
                        void *out_ctx = SENTINEL;
                        PCCERT_CONTEXT out_tsa = (PCCERT_CONTEXT)SENTINEL;
                        HCERTSTORE out_store = live_store;

                        SetLastError(0);
                        BOOL ok = fnVerifyTS(enc, enc_cb, wrong_payload, sizeof(wrong_payload) - 1,
                                             NULL, &out_ctx, &out_tsa, &out_store);
                        CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_NO_MATCH,
                              "H38-SEC-01 mismatch must fail CRYPT_E_NO_MATCH ok=%d gle=0x%lx",
                              ok, (unsigned long)GetLastError());
                        CHECK(out_ctx == SENTINEL && out_tsa == (PCCERT_CONTEXT)SENTINEL && out_store == live_store,
                              "H38-SEC-01 mismatch must not touch out-ptrs ctx=%p tsa=%p store=%p",
                              out_ctx, (const void *)out_tsa, out_store);
                        PCCERT_CONTEXT still_there = CertEnumCertificatesInStore(live_store, NULL);
                        CHECK(still_there != NULL, "H38-SEC-01 sentinel live_store must remain open & valid");
                        if (still_there) CertFreeCertificateContext(still_there);
                        CertCloseStore(live_store, 0);
                    }

                    /* RW ctx/tsa + RO store -> ERROR_INVALID_PARAMETER with ZERO RW->RO clobber */
                    {
                        void *const SENTINEL = (void *)(uintptr_t)0xFEEDFACEu;
                        void *out_ctx = SENTINEL;
                        PCCERT_CONTEXT out_tsa = (PCCERT_CONTEXT)SENTINEL;
                        SetLastError(0);
                        BOOL ok = fnVerifyTS(enc, enc_cb, payload, sizeof(payload) - 1,
                                             NULL, &out_ctx, &out_tsa, (HCERTSTORE *)ro_page);
                        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER &&
                              out_ctx == SENTINEL && out_tsa == (PCCERT_CONTEXT)SENTINEL,
                              "H38-SEC-01 RW->RO zero clobber ok=%d gle=%lu ctx=%p tsa=%p",
                              ok, (unsigned long)GetLastError(), out_ctx, (const void *)out_tsa);
                    }

                    /* Valid payload -> succeeds and publishes all 3 out-ptrs cleanly */
                    {
                        void *out_ctx = NULL;
                        PCCERT_CONTEXT out_tsa = NULL;
                        HCERTSTORE out_store = NULL;
                        BOOL ok = fnVerifyTS(enc, enc_cb, payload, sizeof(payload) - 1,
                                             NULL, &out_ctx, &out_tsa, &out_store);
                        CHECK(ok && out_ctx != NULL && out_tsa != NULL && out_store != NULL,
                              "H38-SEC-01 valid verify ok=%d gle=0x%lx ctx=%p tsa=%p store=%p",
                              ok, (unsigned long)GetLastError(), out_ctx, (const void *)out_tsa, out_store);
                        if (out_store) {
                            PCCERT_CONTEXT c = CertEnumCertificatesInStore(out_store, NULL);
                            CHECK(c != NULL, "H38-SEC-01 returned store contains TSA cert");
                            if (c) CertFreeCertificateContext(c);
                            CertCloseStore(out_store, 0);
                        }
                        if (out_tsa) CertFreeCertificateContext(out_tsa);
                        if (out_ctx) LocalFree(out_ctx);
                    }
                    free(enc);
                }
                CryptMsgClose(hmsg);
            }
            if (free_prov) CryptReleaseContext(hprov, 0);
        }
    }

    /* 5b. H40-SEC-06: CryptObjectLocator RW->RO zero clobber + ScopedLock lifecycle */
    if (fnLocInit && fnLocRel && fnLocGet && fnLocContent && fnLocChg) {
        void *const SENTINEL = (void *)(uintptr_t)0x11223344u;
        void *h = SENTINEL;
        SetLastError(0);
        BOOL ok = fnLocInit(NULL, NULL, NULL, &h, (void **)ro_page);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && h == SENTINEL,
              "H40-SEC-06 LocatorInit RW->RO ok=%d gle=%lu h=%p", ok, (unsigned long)GetLastError(), h);

        void *ctx = SENTINEL;
        h = NULL;
        ok = fnLocInit(NULL, NULL, NULL, &h, &ctx);
        CHECK(ok && h != NULL && ctx == NULL, "H40-SEC-06 LocatorInit ok=%d h=%p ctx=%p", ok, h, ctx);
        if (h) {
            void *data = SENTINEL;
            CHECK(!fnLocGet(h, NULL, &data) && data == NULL, "H40-SEC-06 LocatorGet");
            CHECK(fnLocContent(h) == NULL, "H40-SEC-06 LocatorGetContent");
            CHECK(!fnLocChg(h), "H40-SEC-06 LocatorIsChanged");
            fnLocRel(h, NULL);
        }
    }

    /* 5c. H40-SEC-06: CryptInstallDefaultContext / SmartCardStore / ServerOcsp off-lock dup */
    if (fnInstDef && fnUninstDef) {
        void *dc = NULL;
        CHECK(fnInstDef((HCRYPTPROV)(uintptr_t)0x1234, 1, NULL, 0, NULL, &dc) && dc != NULL,
              "H40-SEC-06 CryptInstallDefaultContext");
        if (dc) CHECK(fnUninstDef(dc, 0, NULL), "H40-SEC-06 CryptUninstallDefaultContext");
    }
    if (fnRegSC && fnUnregSC) {
        HCERTSTORE dummy = (HCERTSTORE)(uintptr_t)0x56780000u;
        CHECK(fnRegSC(dummy, NULL, NULL, NULL, NULL), "H40-SEC-06 I_CryptRegisterSmartCardStore");
        CHECK(fnUnregSC(dummy), "H40-SEC-06 I_CryptUnregisterSmartCardStore");
    }
    if (fnOpenOcsp && fnAddRefOcsp && fnGetOcsp && fnCloseOcsp && scert) {
        CERT_CHAIN_ELEMENT elem;
        memset(&elem, 0, sizeof(elem));
        elem.cbSize = sizeof(elem);
        elem.pCertContext = scert;
        PCERT_CHAIN_ELEMENT pelem = &elem;
        CERT_SIMPLE_CHAIN sc;
        memset(&sc, 0, sizeof(sc));
        sc.cbSize = sizeof(sc);
        sc.cElement = 1;
        sc.rgpElement = &pelem;
        PCERT_SIMPLE_CHAIN psc = &sc;
        CERT_CHAIN_CONTEXT cc;
        memset(&cc, 0, sizeof(cc));
        cc.cbSize = sizeof(cc);
        cc.cChain = 1;
        cc.rgpChain = &psc;

        void *hocsp = fnOpenOcsp(&cc, 0, NULL);
        CHECK(hocsp != NULL, "H40-SEC-06 CertOpenServerOcspResponse");
        if (hocsp) {
            fnAddRefOcsp(hocsp);
            /* No OCSP AIA URL on self-signed cert -> exercises off-lock CertDuplicateCertificateContext cleanly */
            const void *octx = fnGetOcsp(hocsp, 0, NULL);
            CHECK(octx == NULL && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
                  "H40-SEC-06 CertGetServerOcspResponseContext octx=%p gle=0x%lx",
                  octx, (unsigned long)GetLastError());
            fnCloseOcsp(hocsp, 0);
            fnCloseOcsp(hocsp, 0);
        }
    }

    if (scert) CertFreeCertificateContext(scert);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        memset(ro_page, 0xA5, 4096);
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }

    WCHAR tmp_base[MAX_PATH], tmp_dir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_base);
    while (tlen > 0 && (tmp_base[tlen - 1] == L'\\' || tmp_base[tlen - 1] == L'/'))
        tmp_base[--tlen] = 0;
    wsprintfW(tmp_dir, L"%s\\tt_h39_1440_%lu", tmp_base, GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);

    HMODULE hShell32 = LoadLibraryA("shell32.dll");
    CHECK(hShell32 != NULL, "load shell32.dll");

    test_h39_unw01_propset();
    if (hShell32) {
        test_h39_i386_01_cida(hShell32, tmp_dir);
        if (ro_page) {
            test_h38_ui01_compare_selfpin(hShell32, tmp_dir, ro_page);
            test_h40_oom01_transfer_createitem(hShell32, tmp_dir, ro_page);
        }
    }
    if (ro_page) test_h38_sec01_and_h40_sec06_crypt32(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H39_P0_OLE_SHL_CRY_1440 OK\n");
        return 0;
    }
    printf("TEST_H39_P0_OLE_SHL_CRY_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
