/*
 * Bug Hunt 31 regression test (OLE / Moniker / PropSet / MSHTML / MSI):
 *   - H31-CSW-01 (P0): PropStg `this` pin & heap-boxed vectors across guest
 *     IStream/IStorage CallOuts in all 11 PropStg methods (Commit, Stat,
 *     ReadMultiple, DeleteMultiple, ReadPropertyNames, WritePropertyNames,
 *     DeletePropertyNames, Revert, Enum, SetTimes, SetClass).
 *   - H31-CSW-02 (P0): CompositeMoniker::IsRunning & ParseDisplayName `this` pin
 *     across guest ComposeWith/IsRunning AppCalls.
 *   - H31-CSW-03 (P1): CompositeMoniker::GetDisplayName & mshtml_doc
 *     SegmentObj::GetElement / SelectionServicesObj::GetSelectionServicesListener
 *     SEH unwind safety (no ComBox/STL leak on unwind).
 *   - H31-CSW-04 (P1): Bad guest pointers in ole32_ole (IsEqualGUID,
 *     StringFromIID), oleaut32_record (GetRecordInfoFromGuids),
 *     oleaut32_typelib (LoadRegTypeLib, TypeLib/TypeInfo/TypeComp::QI),
 *     oleaut32 (ErrorInfo::QI), oleclip (EnumFormatEtc, FormatList::Clone/Next,
 *     EnumDAdvise), and ole32_moniker (CompositeMoniker BindToObject/Storage/
 *     ComposeWith/ParseDisplayName).
 *   - H31-CSW-09 (P3): MsiCreateAndVerifyInstallerDirectory dynamic buffer.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <servprov.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0003140u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node { volatile DWORD code; };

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
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* =========================================================================
 * Part 1: PropStg reentrant Release() & SEH unwind (H31-CSW-01)
 * ========================================================================= */

typedef enum {
    PS_HOOK_NONE = 0,
    PS_HOOK_RELEASE_ON_STAT,
    PS_HOOK_RELEASE_ON_SET_TIMES,
    PS_HOOK_THROW_ON_STAT
} PsHookMode;

typedef struct {
    IStream iface;
    LONG refs;
    IStream *inner;
    PsHookMode mode;
    IPropertyStorage **drop_slot;
    int fired;
} WrapStm;

static HRESULT WINAPI WStm_QI(IStream *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI WStm_AddRef(IStream *iface) { return (ULONG)InterlockedIncrement(&((WrapStm *)iface)->refs); }
static ULONG WINAPI WStm_Release(IStream *iface)
{
    WrapStm *s = (WrapStm *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->inner) IStream_Release(s->inner);
        free(s);
    }
    return r;
}
static HRESULT WINAPI WStm_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcb)
{
    return IStream_Read(((WrapStm *)iface)->inner, pv, cb, pcb);
}
static HRESULT WINAPI WStm_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pcb)
{
    return IStream_Write(((WrapStm *)iface)->inner, pv, cb, pcb);
}
static HRESULT WINAPI WStm_Seek(IStream *iface, LARGE_INTEGER dlib, DWORD org, ULARGE_INTEGER *pos)
{
    return IStream_Seek(((WrapStm *)iface)->inner, dlib, org, pos);
}
static HRESULT WINAPI WStm_SetSize(IStream *iface, ULARGE_INTEGER sz)
{
    return IStream_SetSize(((WrapStm *)iface)->inner, sz);
}
static HRESULT WINAPI WStm_CopyTo(IStream *iface, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *rd, ULARGE_INTEGER *wr)
{
    return IStream_CopyTo(((WrapStm *)iface)->inner, pstm, cb, rd, wr);
}
static HRESULT WINAPI WStm_Commit(IStream *iface, DWORD fl) { return IStream_Commit(((WrapStm *)iface)->inner, fl); }
static HRESULT WINAPI WStm_Revert(IStream *iface) { return IStream_Revert(((WrapStm *)iface)->inner); }
static HRESULT WINAPI WStm_LockRegion(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{
    return IStream_LockRegion(((WrapStm *)iface)->inner, o, c, t);
}
static HRESULT WINAPI WStm_UnlockRegion(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t)
{
    return IStream_UnlockRegion(((WrapStm *)iface)->inner, o, c, t);
}
static HRESULT WINAPI WStm_Stat(IStream *iface, STATSTG *pstat, DWORD fl)
{
    WrapStm *s = (WrapStm *)iface;
    if (s->mode == PS_HOOK_RELEASE_ON_STAT && s->drop_slot && *s->drop_slot) {
        IPropertyStorage *ps = *s->drop_slot;
        *s->drop_slot = NULL;
        s->mode = PS_HOOK_NONE;
        s->fired++;
        IPropertyStorage_Release(ps);
    } else if (s->mode == PS_HOOK_THROW_ON_STAT) {
        s->mode = PS_HOOK_NONE;
        s->fired++;
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    return IStream_Stat(s->inner, pstat, fl);
}
static HRESULT WINAPI WStm_Clone(IStream *iface, IStream **pp) { return IStream_Clone(((WrapStm *)iface)->inner, pp); }

static IStreamVtbl g_wstm_vtbl = {
    WStm_QI, WStm_AddRef, WStm_Release,
    WStm_Read, WStm_Write, WStm_Seek, WStm_SetSize, WStm_CopyTo,
    WStm_Commit, WStm_Revert, WStm_LockRegion, WStm_UnlockRegion,
    WStm_Stat, WStm_Clone
};

static WrapStm *make_wrap_stm(void)
{
    WrapStm *s = (WrapStm *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = &g_wstm_vtbl;
    s->refs = 1;
    CreateStreamOnHGlobal(NULL, TRUE, &s->inner);
    return s;
}

/* Mock IStorage for non-simple PropStg Commit/SetTimes/Stat reentrant Release */
typedef struct {
    IStorage iface;
    LONG refs;
    WrapStm *contents;
    PsHookMode mode;
    IPropertyStorage **drop_slot;
    int set_times_fired;
    int commit_calls;
} WrapStg;

static HRESULT WINAPI WStg_QI(IStorage *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        IStorage_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI WStg_AddRef(IStorage *iface) { return (ULONG)InterlockedIncrement(&((WrapStg *)iface)->refs); }
static ULONG WINAPI WStg_Release(IStorage *iface)
{
    WrapStg *s = (WrapStg *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->contents) IStream_Release(&s->contents->iface);
        free(s);
    }
    return r;
}
static HRESULT WINAPI WStg_CreateStream(IStorage *iface, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **pp)
{
    (void)n; (void)m; (void)r1; (void)r2;
    WrapStg *s = (WrapStg *)iface;
    IStream_AddRef(&s->contents->iface);
    *pp = &s->contents->iface;
    return S_OK;
}
static HRESULT WINAPI WStg_OpenStream(IStorage *iface, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **pp)
{
    (void)n; (void)r1; (void)m; (void)r2;
    WrapStg *s = (WrapStg *)iface;
    IStream_AddRef(&s->contents->iface);
    *pp = &s->contents->iface;
    return S_OK;
}
static HRESULT WINAPI WStg_CreateStorage(IStorage *i, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **pp)
{ (void)i; (void)n; (void)m; (void)r1; (void)r2; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI WStg_OpenStorage(IStorage *i, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **pp)
{ (void)i; (void)n; (void)p; (void)m; (void)s; (void)r; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI WStg_CopyTo(IStorage *i, DWORD c, const IID *g, SNB s, IStorage *d)
{ (void)i; (void)c; (void)g; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI WStg_MoveElementTo(IStorage *i, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ (void)i; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI WStg_Commit(IStorage *iface, DWORD f)
{
    (void)f;
    ((WrapStg *)iface)->commit_calls++;
    return S_OK;
}
static HRESULT WINAPI WStg_Revert(IStorage *i) { (void)i; return S_OK; }
static HRESULT WINAPI WStg_EnumElements(IStorage *i, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp)
{ (void)i; (void)r1; (void)r2; (void)r3; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI WStg_DestroyElement(IStorage *i, const OLECHAR *n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI WStg_RenameElement(IStorage *i, const OLECHAR *o, const OLECHAR *n) { (void)i; (void)o; (void)n; return S_OK; }
static HRESULT WINAPI WStg_SetElementTimes(IStorage *iface, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m)
{
    (void)n; (void)c; (void)a; (void)m;
    WrapStg *s = (WrapStg *)iface;
    if (s->mode == PS_HOOK_RELEASE_ON_SET_TIMES && s->drop_slot && *s->drop_slot) {
        IPropertyStorage *ps = *s->drop_slot;
        *s->drop_slot = NULL;
        s->mode = PS_HOOK_NONE;
        s->set_times_fired++;
        IPropertyStorage_Release(ps);
    }
    return S_OK;
}
static HRESULT WINAPI WStg_SetClass(IStorage *i, REFCLSID c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI WStg_SetStateBits(IStorage *i, DWORD b, DWORD m) { (void)i; (void)b; (void)m; return S_OK; }
static HRESULT WINAPI WStg_Stat(IStorage *iface, STATSTG *st, DWORD f)
{
    (void)iface; (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STORAGE;
    return S_OK;
}

static IStorageVtbl g_wstg_vtbl = {
    WStg_QI, WStg_AddRef, WStg_Release,
    WStg_CreateStream, WStg_OpenStream, WStg_CreateStorage, WStg_OpenStorage,
    WStg_CopyTo, WStg_MoveElementTo, WStg_Commit, WStg_Revert,
    WStg_EnumElements, WStg_DestroyElement, WStg_RenameElement,
    WStg_SetElementTimes, WStg_SetClass, WStg_SetStateBits, WStg_Stat
};

static WrapStg *make_wrap_stg(void)
{
    WrapStg *s = (WrapStg *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = &g_wstg_vtbl;
    s->refs = 1;
    s->contents = make_wrap_stm();
    return s;
}

struct ps_seh_ctx {
    IPropertyStorage *ps;
    int op;
};

static void ps_seh_runner(void *arg)
{
    struct ps_seh_ctx *c = (struct ps_seh_ctx *)arg;
    PROPSPEC sp;
    sp.ulKind = PRSPEC_PROPID;
    sp.propid = 100;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    PROPID pid = 100;
    LPOLESTR nm = (LPOLESTR)L"NameA";
    LPOLESTR out_nm = NULL;
    switch (c->op) {
    case 0: IPropertyStorage_ReadMultiple(c->ps, 1, &sp, &pv); break;
    case 1: IPropertyStorage_DeleteMultiple(c->ps, 1, &sp); break;
    case 2: IPropertyStorage_ReadPropertyNames(c->ps, 1, &pid, &out_nm); break;
    case 3: IPropertyStorage_WritePropertyNames(c->ps, 1, &pid, &nm); break;
    case 4: IPropertyStorage_DeletePropertyNames(c->ps, 1, &pid); break;
    case 5: IPropertyStorage_Revert(c->ps); break;
    }
}

static void test_propset_pins_and_seh(void)
{
    /* 1. Non-simple PropStg Commit: SetElementTimes drops last ref on PropStg */
    {
        WrapStg *stg = make_wrap_stg();
        IPropertyStorage *ps = NULL;
        HRESULT hr = StgCreatePropStg((IUnknown *)&stg->iface, &FMTID_SummaryInformation, NULL,
                                      PROPSETFLAG_NONSIMPLE, 0, &ps);
        CHECK(hr == S_OK && ps != NULL, "StgCreatePropStg non-simple hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            PROPSPEC sp = { PRSPEC_PROPID, { 100 } };
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_UI4;
            pv.ulVal = 42;
            hr = IPropertyStorage_WriteMultiple(ps, 1, &sp, &pv, PID_FIRST_USABLE);
            CHECK(hr == S_OK, "WriteMultiple hr=0x%08lx", (unsigned long)hr);

            stg->mode = PS_HOOK_RELEASE_ON_SET_TIMES;
            stg->drop_slot = &ps;
            hr = IPropertyStorage_Commit(ps, STGC_DEFAULT);
            CHECK(hr == S_OK, "Commit after reentrant Release hr=0x%08lx", (unsigned long)hr);
            CHECK(stg->set_times_fired == 1, "SetElementTimes hook fired=%d", stg->set_times_fired);
            CHECK(stg->commit_calls >= 1, "holder->Commit called=%d", stg->commit_calls);
            CHECK(ps == NULL, "caller ref dropped during Commit");
        }
        IStorage_Release(&stg->iface);
    }

    /* 2. Simple PropStg reentrant Release in Stat, ReadMultiple, DeleteMultiple,
     *    ReadPropertyNames, WritePropertyNames, DeletePropertyNames, Revert, Enum, SetTimes, SetClass */
    for (int op = 0; op < 10; op++) {
        WrapStm *stm = make_wrap_stm();
        IPropertyStorage *ps = NULL;
        HRESULT hr = StgCreatePropStg((IUnknown *)&stm->iface, &FMTID_SummaryInformation, NULL,
                                      PROPSETFLAG_DEFAULT, 0, &ps);
        CHECK(hr == S_OK && ps != NULL, "StgCreatePropStg simple op=%d hr=0x%08lx", op, (unsigned long)hr);
        if (ps) {
            PROPSPEC sp = { PRSPEC_PROPID, { 100 } };
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_UI4;
            pv.ulVal = 77;
            IPropertyStorage_WriteMultiple(ps, 1, &sp, &pv, PID_FIRST_USABLE);
            PROPID pid = 100;
            LPOLESTR nm = (LPOLESTR)L"PropName";
            IPropertyStorage_WritePropertyNames(ps, 1, &pid, &nm);

            stm->mode = PS_HOOK_RELEASE_ON_STAT;
            stm->drop_slot = &ps;
            switch (op) {
            case 0: {
                STATPROPSETSTG st;
                memset(&st, 0, sizeof(st));
                hr = IPropertyStorage_Stat(ps, &st);
                CHECK(hr == S_OK && IsEqualGUID(&st.fmtid, &FMTID_SummaryInformation),
                      "Stat reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            }
            case 1: {
                PROPVARIANT out_pv;
                PropVariantInit(&out_pv);
                hr = IPropertyStorage_ReadMultiple(ps, 1, &sp, &out_pv);
                CHECK(hr == S_OK && out_pv.vt == VT_UI4 && out_pv.ulVal == 77,
                      "ReadMultiple reentrant Release hr=0x%08lx val=%lu", (unsigned long)hr, (unsigned long)out_pv.ulVal);
                PropVariantClear(&out_pv);
                break;
            }
            case 2:
                hr = IPropertyStorage_DeleteMultiple(ps, 1, &sp);
                CHECK(hr == S_OK, "DeleteMultiple reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            case 3: {
                LPOLESTR out_nm = NULL;
                hr = IPropertyStorage_ReadPropertyNames(ps, 1, &pid, &out_nm);
                CHECK(hr == S_OK && out_nm != NULL, "ReadPropertyNames reentrant Release hr=0x%08lx", (unsigned long)hr);
                if (out_nm) CoTaskMemFree(out_nm);
                break;
            }
            case 4: {
                LPOLESTR nm2 = (LPOLESTR)L"PropName2";
                hr = IPropertyStorage_WritePropertyNames(ps, 1, &pid, &nm2);
                CHECK(hr == S_OK, "WritePropertyNames reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            }
            case 5:
                hr = IPropertyStorage_DeletePropertyNames(ps, 1, &pid);
                CHECK(hr == S_OK, "DeletePropertyNames reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            case 6:
                hr = IPropertyStorage_Revert(ps);
                CHECK(hr == S_OK, "Revert reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            case 7: {
                IEnumSTATPROPSTG *en = NULL;
                hr = IPropertyStorage_Enum(ps, &en);
                CHECK(hr == S_OK && en != NULL, "Enum reentrant Release hr=0x%08lx", (unsigned long)hr);
                if (en) IEnumSTATPROPSTG_Release(en);
                break;
            }
            case 8: {
                FILETIME ft = { 1, 2 };
                hr = IPropertyStorage_SetTimes(ps, &ft, NULL, NULL);
                CHECK(hr == S_OK, "SetTimes reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            }
            case 9:
                hr = IPropertyStorage_SetClass(ps, &FMTID_SummaryInformation);
                CHECK(hr == S_OK, "SetClass reentrant Release hr=0x%08lx", (unsigned long)hr);
                break;
            }
            CHECK(stm->fired == 1 && ps == NULL, "op=%d hook fired=%d ps=%p", op, stm->fired, (void *)ps);
        }
        IStream_Release(&stm->iface);
    }

    /* 3. SEH unwind across ReadMultiple/DeleteMultiple/Read/Write/DeletePropertyNames/Revert */
    {
        WrapStm *stm = make_wrap_stm();
        IPropertyStorage *ps = NULL;
        HRESULT hr = StgCreatePropStg((IUnknown *)&stm->iface, &FMTID_SummaryInformation, NULL,
                                      PROPSETFLAG_DEFAULT, 0, &ps);
        CHECK(hr == S_OK && ps != NULL, "StgCreatePropStg SEH hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            for (int op = 0; op < 6; op++) {
                stm->mode = PS_HOOK_THROW_ON_STAT;
                struct seh_node sn = { 0 };
                struct ps_seh_ctx ctx = { ps, op };
                int caught = seh_call(ps_seh_runner, &ctx, &sn);
                CHECK(caught && sn.code == TEST_EXC, "PropStg SEH op=%d caught=%d code=0x%08lx",
                      op, caught, (unsigned long)sn.code);
            }
            /* Lock must be unwound and object still usable */
            STATPROPSETSTG st;
            hr = IPropertyStorage_Stat(ps, &st);
            CHECK(hr == S_OK, "PropStg usable after 6 SEH unwinds hr=0x%08lx", (unsigned long)hr);
            IPropertyStorage_Release(ps);
        }
        IStream_Release(&stm->iface);
    }
}

/* =========================================================================
 * Part 2: CompositeMoniker IsRunning / ParseDisplayName pin, GetDisplayName
 *         SEH unwind, and bad guest pointers (H31-CSW-02, 03, 04)
 * ========================================================================= */

typedef enum {
    MK_MODE_NORMAL = 0,
    MK_MODE_COMPOSE_DROP_COMP,
    MK_MODE_GETDISP_THROW
} MkHookMode;

typedef struct {
    IMoniker iface;
    LONG refs;
    MkHookMode mode;
    IMoniker **drop_slot;
    int compose_fired;
    int parse_called;
    const WCHAR *disp;
} MockMk;

static HRESULT WINAPI MM_QI(IMoniker *i, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        IMoniker_AddRef(i);
        *ppv = i;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI MM_AddRef(IMoniker *i) { return (ULONG)InterlockedIncrement(&((MockMk *)i)->refs); }
static ULONG WINAPI MM_Release(IMoniker *i)
{
    MockMk *m = (MockMk *)i;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (!r) free(m);
    return r;
}
static HRESULT WINAPI MM_GetClassID(IMoniker *i, CLSID *c) { (void)i; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI MM_IsDirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI MM_Load(IMoniker *i, IStream *s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI MM_Save(IMoniker *i, IStream *s, BOOL b) { (void)i; (void)s; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI MM_GetSizeMax(IMoniker *i, ULARGE_INTEGER *u) { (void)i; u->QuadPart = 0; return S_OK; }
static HRESULT WINAPI MM_BindToObject(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o)
{ (void)i; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI MM_BindToStorage(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o)
{ (void)i; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI MM_Reduce(IMoniker *i, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o)
{ (void)b; (void)h; (void)l; IMoniker_AddRef(i); *o = i; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI MM_ComposeWith(IMoniker *i, IMoniker *r, BOOL only_ng, IMoniker **o)
{
    MockMk *m = (MockMk *)i;
    (void)r;
    if (only_ng) { *o = NULL; return MK_E_NEEDGENERIC; }
    if (m->mode == MK_MODE_COMPOSE_DROP_COMP && m->drop_slot && *m->drop_slot) {
        IMoniker *cm = *m->drop_slot;
        *m->drop_slot = NULL;
        m->mode = MK_MODE_NORMAL;
        m->compose_fired++;
        IMoniker_Release(cm);
    }
    IMoniker_AddRef(i);
    *o = i;
    return S_OK;
}
static HRESULT WINAPI MM_Enum(IMoniker *i, BOOL f, IEnumMoniker **o) { (void)i; (void)f; *o = NULL; return S_OK; }
static HRESULT WINAPI MM_IsEqual(IMoniker *i, IMoniker *o) { return i == o ? S_OK : S_FALSE; }
static HRESULT WINAPI MM_Hash(IMoniker *i, DWORD *h) { (void)i; *h = 1; return S_OK; }
static HRESULT WINAPI MM_IsRunning(IMoniker *i, IBindCtx *b, IMoniker *l, IMoniker *n)
{ (void)i; (void)b; (void)l; (void)n; return S_OK; }
static HRESULT WINAPI MM_GetTimeOfLastChange(IMoniker *i, IBindCtx *b, IMoniker *l, FILETIME *f)
{ (void)i; (void)b; (void)l; memset(f, 0, sizeof(*f)); return S_OK; }
static HRESULT WINAPI MM_Inverse(IMoniker *i, IMoniker **o) { (void)i; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI MM_CommonPrefixWith(IMoniker *i, IMoniker *o, IMoniker **p)
{ (void)i; (void)o; *p = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI MM_RelativePathTo(IMoniker *i, IMoniker *o, IMoniker **p)
{ (void)i; (void)o; *p = NULL; return MK_E_NOTBINDABLE; }
static HRESULT WINAPI MM_GetDisplayName(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *o)
{
    (void)b; (void)l;
    MockMk *m = (MockMk *)i;
    if (m->mode == MK_MODE_GETDISP_THROW) {
        RaiseException(TEST_EXC, 0, 0, NULL);
    }
    const WCHAR *s = m->disp ? m->disp : L"mock";
    size_t len = wcslen(s);
    WCHAR *p = (WCHAR *)CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
    memcpy(p, s, (len + 1) * sizeof(WCHAR));
    *o = p;
    return S_OK;
}
static HRESULT WINAPI MM_ParseDisplayName(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR nm, ULONG *eaten, IMoniker **o)
{
    (void)b; (void)l; (void)nm;
    MockMk *m = (MockMk *)i;
    m->parse_called++;
    *eaten = 3;
    IMoniker_AddRef(i);
    *o = i;
    return S_OK;
}
static HRESULT WINAPI MM_IsSystemMoniker(IMoniker *i, DWORD *k) { (void)i; *k = MKSYS_NONE; return S_FALSE; }

static IMonikerVtbl g_mm_vtbl = {
    MM_QI, MM_AddRef, MM_Release,
    MM_GetClassID, MM_IsDirty, MM_Load, MM_Save, MM_GetSizeMax,
    MM_BindToObject, MM_BindToStorage, MM_Reduce, MM_ComposeWith,
    MM_Enum, MM_IsEqual, MM_Hash, MM_IsRunning, MM_GetTimeOfLastChange,
    MM_Inverse, MM_CommonPrefixWith, MM_RelativePathTo, MM_GetDisplayName,
    MM_ParseDisplayName, MM_IsSystemMoniker
};

static MockMk *make_mock_mk(const WCHAR *disp)
{
    MockMk *m = (MockMk *)calloc(1, sizeof(*m));
    m->iface.lpVtbl = &g_mm_vtbl;
    m->refs = 1;
    m->disp = disp;
    return m;
}

struct gd_ctx { IMoniker *cm; IBindCtx *bc; };
static void gd_runner(void *arg)
{
    struct gd_ctx *c = (struct gd_ctx *)arg;
    LPOLESTR out = NULL;
    IMoniker_GetDisplayName(c->cm, c->bc, NULL, &out);
    if (out) CoTaskMemFree(out);
}

static void test_monikers(void *bad)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);

    /* 1. CompositeMoniker::IsRunning reentrant Release via left->ComposeWith */
    {
        MockMk *p1 = make_mock_mk(L"a"), *p2 = make_mock_mk(L"b"), *left = make_mock_mk(L"l");
        IMoniker *cm = NULL;
        hr = CreateGenericComposite(&p1->iface, &p2->iface, &cm);
        CHECK(hr == S_OK && cm != NULL, "CreateGenericComposite (IsRunning) hr=0x%08lx", (unsigned long)hr);
        left->mode = MK_MODE_COMPOSE_DROP_COMP;
        left->drop_slot = &cm;
        hr = IMoniker_IsRunning(cm, bc, &left->iface, NULL);
        CHECK(hr == S_OK, "CompositeMoniker::IsRunning after reentrant Release hr=0x%08lx", (unsigned long)hr);
        CHECK(left->compose_fired == 1 && cm == NULL, "IsRunning drop fired=%d cm=%p", left->compose_fired, (void *)cm);
        IMoniker_Release(&left->iface);
        IMoniker_Release(&p1->iface);
        IMoniker_Release(&p2->iface);
    }

    /* 2. CompositeMoniker::ParseDisplayName reentrant Release via left->ComposeWith */
    {
        MockMk *p1 = make_mock_mk(L"a"), *p2 = make_mock_mk(L"b"), *left = make_mock_mk(L"l");
        IMoniker *cm = NULL;
        hr = CreateGenericComposite(&p1->iface, &p2->iface, &cm);
        CHECK(hr == S_OK && cm != NULL, "CreateGenericComposite (ParseDisplayName) hr=0x%08lx", (unsigned long)hr);
        left->mode = MK_MODE_COMPOSE_DROP_COMP;
        left->drop_slot = &cm;
        ULONG eaten = 0;
        IMoniker *parsed = NULL;
        hr = IMoniker_ParseDisplayName(cm, bc, &left->iface, (LPOLESTR)L"xyz", &eaten, &parsed);
        CHECK(hr == S_OK && eaten == 3 && parsed != NULL,
              "CompositeMoniker::ParseDisplayName after reentrant Release hr=0x%08lx eaten=%lu",
              (unsigned long)hr, (unsigned long)eaten);
        CHECK(left->compose_fired == 1 && p2->parse_called == 1 && cm == NULL,
              "ParseDisplayName drop fired=%d p2.parse=%d cm=%p", left->compose_fired, p2->parse_called, (void *)cm);
        if (parsed) IMoniker_Release(parsed);
        IMoniker_Release(&left->iface);
        IMoniker_Release(&p1->iface);
        IMoniker_Release(&p2->iface);
    }

    /* 3. CompositeMoniker::GetDisplayName SEH unwind & bad guest pointer probes */
    {
        MockMk *p1 = make_mock_mk(L"first_part_long_string_to_allocate_heap_buffer_1234567890");
        MockMk *p2 = make_mock_mk(L"second");
        p2->mode = MK_MODE_GETDISP_THROW;
        IMoniker *cm = NULL;
        hr = CreateGenericComposite(&p1->iface, &p2->iface, &cm);
        CHECK(hr == S_OK && cm != NULL, "CreateGenericComposite (GetDisplayName) hr=0x%08lx", (unsigned long)hr);
        struct seh_node sn = { 0 };
        struct gd_ctx ctx = { cm, bc };
        int caught = seh_call(gd_runner, &ctx, &sn);
        CHECK(caught && sn.code == TEST_EXC, "GetDisplayName SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);

        /* Bad guest output pointers on CompositeMoniker */
        hr = IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, (void **)bad);
        CHECK(hr == E_POINTER, "CompositeMoniker::BindToObject bad out hr=0x%08lx", (unsigned long)hr);
        hr = IMoniker_BindToStorage(cm, bc, NULL, &IID_IUnknown, (void **)bad);
        CHECK(hr == E_POINTER, "CompositeMoniker::BindToStorage bad out hr=0x%08lx", (unsigned long)hr);
        hr = IMoniker_ComposeWith(cm, NULL, FALSE, (IMoniker **)bad);
        CHECK(hr == E_POINTER, "CompositeMoniker::ComposeWith bad out hr=0x%08lx", (unsigned long)hr);
        ULONG eaten = 0;
        IMoniker *mout = NULL;
        hr = IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"x", (ULONG *)bad, &mout);
        CHECK(hr == E_POINTER, "CompositeMoniker::ParseDisplayName bad eaten hr=0x%08lx", (unsigned long)hr);
        hr = IMoniker_ParseDisplayName(cm, bc, NULL, (LPOLESTR)L"x", &eaten, (IMoniker **)bad);
        CHECK(hr == E_POINTER, "CompositeMoniker::ParseDisplayName bad out hr=0x%08lx", (unsigned long)hr);

        IMoniker_Release(cm);
        IMoniker_Release(&p1->iface);
        IMoniker_Release(&p2->iface);
    }

    if (bc) IBindCtx_Release(bc);
}

/* =========================================================================
 * Part 3: Bad guest pointers in ole32_ole, oleaut32_record, oleaut32_typelib,
 *         oleaut32, oleclip (H31-CSW-04)
 * ========================================================================= */

static const GUID LIBID_stdole2_t = { 0x00020430, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static void test_bad_ptrs(void *bad, void *ro)
{
    /* ole32_ole: IsEqualGUID & StringFromIID */
    typedef BOOL (WINAPI *pfn_IsEqualGUID)(const GUID *, const GUID *);
    HMODULE hole32 = GetModuleHandleW(L"ole32.dll");
    pfn_IsEqualGUID fn_eq = (pfn_IsEqualGUID)GetProcAddress(hole32, "IsEqualGUID");
    CHECK(fn_eq != NULL, "GetProcAddress(ole32, IsEqualGUID)");
    if (fn_eq) {
        CHECK(fn_eq(&IID_IUnknown, &IID_IUnknown) == TRUE, "IsEqualGUID valid eq");
        CHECK(fn_eq((const GUID *)bad, &IID_IUnknown) == FALSE, "IsEqualGUID bad a");
        CHECK(fn_eq(&IID_IUnknown, (const GUID *)bad) == FALSE, "IsEqualGUID bad b");
    }
    LPOLESTR s = NULL;
    HRESULT hr = StringFromIID((const IID *)bad, &s);
    CHECK(hr == E_POINTER, "StringFromIID bad iid hr=0x%08lx", (unsigned long)hr);
    hr = StringFromIID(&IID_IUnknown, (LPOLESTR *)bad);
    CHECK(hr == E_POINTER, "StringFromIID bad out hr=0x%08lx", (unsigned long)hr);

    /* oleaut32_record: GetRecordInfoFromGuids */
    IRecordInfo *ri = NULL;
    hr = GetRecordInfoFromGuids((const GUID *)bad, 1, 0, 0, &IID_IUnknown, &ri);
    CHECK(hr == E_POINTER, "GetRecordInfoFromGuids bad lib hr=0x%08lx", (unsigned long)hr);
    hr = GetRecordInfoFromGuids(&IID_IUnknown, 1, 0, 0, (const GUID *)bad, &ri);
    CHECK(hr == E_POINTER, "GetRecordInfoFromGuids bad type hr=0x%08lx", (unsigned long)hr);
    hr = GetRecordInfoFromGuids(&IID_IUnknown, 1, 0, 0, &IID_IUnknown, (IRecordInfo **)bad);
    CHECK(hr == E_POINTER, "GetRecordInfoFromGuids bad out hr=0x%08lx", (unsigned long)hr);

    /* oleaut32_typelib: LoadRegTypeLib, TypeLibImpl/TypeInfoImpl/TypeCompImpl::QI */
    ITypeLib *tl = NULL;
    hr = LoadRegTypeLib((const GUID *)bad, 2, 0, 0, &tl);
    CHECK(hr == E_POINTER, "LoadRegTypeLib bad guid hr=0x%08lx", (unsigned long)hr);
    hr = LoadRegTypeLib(&LIBID_stdole2_t, 2, 0, 0, (ITypeLib **)bad);
    CHECK(hr == E_POINTER, "LoadRegTypeLib bad out hr=0x%08lx", (unsigned long)hr);

    hr = LoadRegTypeLib(&LIBID_stdole2_t, 2, 0, 0, &tl);
    CHECK(hr == S_OK && tl != NULL, "LoadRegTypeLib stdole2 hr=0x%08lx", (unsigned long)hr);
    if (tl) {
        ULONG base_refs = ITypeLib_AddRef(tl) - 1;
        ITypeLib_Release(tl);

        void *pv = (void *)(uintptr_t)0x1234;
        hr = ITypeLib_QueryInterface(tl, &IID_IUnknown, NULL);
        CHECK(hr == E_POINTER, "TypeLib::QI NULL out hr=0x%08lx", (unsigned long)hr);
        hr = ITypeLib_QueryInterface(tl, &IID_IUnknown, (void **)bad);
        CHECK(hr == E_POINTER, "TypeLib::QI bad out hr=0x%08lx", (unsigned long)hr);
        hr = ITypeLib_QueryInterface(tl, &IID_ITypeLib, (void **)ro);
        CHECK(hr == E_POINTER, "TypeLib::QI ro out hr=0x%08lx", (unsigned long)hr);
        hr = ITypeLib_QueryInterface(tl, (const IID *)bad, &pv);
        CHECK(hr == E_POINTER && pv == NULL, "TypeLib::QI bad iid hr=0x%08lx pv=%p", (unsigned long)hr, pv);
        pv = NULL;
        hr = ITypeLib_QueryInterface(tl, &IID_ITypeLib, &pv);
        CHECK(hr == S_OK && pv != NULL, "TypeLib::QI valid ITypeLib hr=0x%08lx pv=%p", (unsigned long)hr, pv);
        if (pv) IUnknown_Release((IUnknown *)pv);

        ITypeComp *tc = NULL;
        hr = ITypeLib_GetTypeComp(tl, &tc);
        CHECK(hr == S_OK && tc != NULL, "TypeLib::GetTypeComp hr=0x%08lx", (unsigned long)hr);
        if (tc) {
            pv = (void *)(uintptr_t)0x1234;
            hr = ITypeComp_QueryInterface(tc, &IID_ITypeComp, NULL);
            CHECK(hr == E_POINTER, "TypeComp::QI NULL out hr=0x%08lx", (unsigned long)hr);
            hr = ITypeComp_QueryInterface(tc, &IID_IUnknown, (void **)bad);
            CHECK(hr == E_POINTER, "TypeComp::QI bad out hr=0x%08lx", (unsigned long)hr);
            hr = ITypeComp_QueryInterface(tc, &IID_ITypeComp, (void **)ro);
            CHECK(hr == E_POINTER, "TypeComp::QI ro out hr=0x%08lx", (unsigned long)hr);
            hr = ITypeComp_QueryInterface(tc, (const IID *)bad, &pv);
            CHECK(hr == E_POINTER && pv == NULL, "TypeComp::QI bad iid hr=0x%08lx pv=%p", (unsigned long)hr, pv);
            pv = NULL;
            hr = ITypeComp_QueryInterface(tc, &IID_ITypeComp, &pv);
            CHECK(hr == S_OK && pv == tc, "TypeComp::QI valid ITypeComp hr=0x%08lx pv=%p", (unsigned long)hr, pv);
            if (pv) ITypeComp_Release((ITypeComp *)pv);
            pv = NULL;
            hr = ITypeComp_QueryInterface(tc, &IID_ITypeLib, &pv);
            CHECK(hr == S_OK && pv != NULL, "TypeComp::QI delegate ITypeLib hr=0x%08lx pv=%p", (unsigned long)hr, pv);
            if (pv) ITypeLib_Release((ITypeLib *)pv);
            ITypeComp_Release(tc);
        }

        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(hr == S_OK && ti != NULL, "TypeLib::GetTypeInfo(0) hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            hr = ITypeInfo_QueryInterface(ti, &IID_IUnknown, (void **)bad);
            CHECK(hr == E_POINTER, "TypeInfo::QI bad out hr=0x%08lx", (unsigned long)hr);
            hr = ITypeInfo_QueryInterface(ti, (const IID *)bad, &pv);
            CHECK(hr == E_POINTER, "TypeInfo::QI bad iid hr=0x%08lx", (unsigned long)hr);
            ITypeInfo_Release(ti);
        }
        ULONG end_refs = ITypeLib_AddRef(tl) - 1;
        ITypeLib_Release(tl);
        CHECK(end_refs == base_refs, "TypeLib refs balanced: base=%lu end=%lu",
              (unsigned long)base_refs, (unsigned long)end_refs);
        ITypeLib_Release(tl);
    }

    /* oleaut32: ErrorInfoImpl::QueryInterface */
    ICreateErrorInfo *cei = NULL;
    hr = CreateErrorInfo(&cei);
    CHECK(hr == S_OK && cei != NULL, "CreateErrorInfo hr=0x%08lx", (unsigned long)hr);
    if (cei) {
        void *pv = NULL;
        hr = ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)bad);
        CHECK(hr == E_POINTER, "ErrorInfo::QI bad out hr=0x%08lx", (unsigned long)hr);
        hr = ICreateErrorInfo_QueryInterface(cei, (const IID *)bad, &pv);
        CHECK(hr == E_POINTER, "ErrorInfo::QI bad iid hr=0x%08lx", (unsigned long)hr);
        ICreateErrorInfo_Release(cei);
    }

    /* oleclip: ClipData::EnumFormatEtc / EnumDAdvise, FormatList::Clone / Next */
    IDataObject *clip = NULL;
    hr = OleGetClipboard(&clip);
    CHECK(hr == S_OK && clip != NULL, "OleGetClipboard hr=0x%08lx", (unsigned long)hr);
    if (clip) {
        hr = IDataObject_EnumFormatEtc(clip, DATADIR_GET, (IEnumFORMATETC **)bad);
        CHECK(hr == E_POINTER, "ClipData::EnumFormatEtc bad out hr=0x%08lx", (unsigned long)hr);
        hr = IDataObject_EnumDAdvise(clip, (IEnumSTATDATA **)bad);
        CHECK(hr == OLE_E_ADVISENOTSUPPORTED, "ClipData::EnumDAdvise bad out hr=0x%08lx", (unsigned long)hr);

        IEnumFORMATETC *ef = NULL;
        hr = IDataObject_EnumFormatEtc(clip, DATADIR_GET, &ef);
        CHECK(hr == S_OK && ef != NULL, "ClipData::EnumFormatEtc valid hr=0x%08lx", (unsigned long)hr);
        if (ef) {
            hr = IEnumFORMATETC_Clone(ef, (IEnumFORMATETC **)bad);
            CHECK(hr == E_POINTER, "FormatList::Clone bad out hr=0x%08lx", (unsigned long)hr);
            FORMATETC fe;
            ULONG got = 0;
            hr = IEnumFORMATETC_Next(ef, 1, (FORMATETC *)bad, &got);
            CHECK(hr == E_POINTER, "FormatList::Next bad out hr=0x%08lx", (unsigned long)hr);
            hr = IEnumFORMATETC_Next(ef, 1, &fe, (ULONG *)bad);
            CHECK(hr == E_POINTER, "FormatList::Next bad fetched hr=0x%08lx", (unsigned long)hr);
            IEnumFORMATETC_Release(ef);
        }
        IDataObject_Release(clip);
    }
}

/* =========================================================================
 * Part 4: mshtml_doc ComBox SEH unwind (H31-CSW-03 #3) & msi (H31-CSW-09)
 * ========================================================================= */

typedef struct {
    IUnknown iface;
    LONG refs;
    int throw_on_addref;
    void *protect_ro_page;
} ThrowUnk;

static HRESULT WINAPI TU_QI(IUnknown *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(i); *o = i; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI TU_AddRef(IUnknown *i)
{
    ThrowUnk *u = (ThrowUnk *)i;
    if (u->throw_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    if (u->protect_ro_page) {
        DWORD old = 0;
        VirtualProtect(u->protect_ro_page, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI TU_Release(IUnknown *i)
{
    ThrowUnk *u = (ThrowUnk *)i;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static IUnknownVtbl g_tu_vtbl = { TU_QI, TU_AddRef, TU_Release };

/* Minimal C vtables for IHTMLEditServices / ISelectionServices / IElementSegment */
typedef struct IEditSvc IEditSvc;
typedef struct ISelSvc ISelSvc;
typedef struct IElemSeg IElemSeg;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEditSvc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEditSvc *);
    ULONG   (WINAPI *Release)(IEditSvc *);
    HRESULT (WINAPI *AddDesigner)(IEditSvc *, void *);
    HRESULT (WINAPI *RemoveDesigner)(IEditSvc *, void *);
    HRESULT (WINAPI *GetSelectionServices)(IEditSvc *, void *, void **);
} IEditSvcVtbl;
struct IEditSvc { IEditSvcVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISelSvc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISelSvc *);
    ULONG   (WINAPI *Release)(ISelSvc *);
    HRESULT (WINAPI *SetSelectionType)(ISelSvc *, DWORD, void *);
    HRESULT (WINAPI *GetMarkupContainer)(ISelSvc *, void **);
    HRESULT (WINAPI *AddSegment)(ISelSvc *, void *, void *, void **);
    HRESULT (WINAPI *AddElementSegment)(ISelSvc *, void *, void **);
    HRESULT (WINAPI *RemoveSegment)(ISelSvc *, void *);
    HRESULT (WINAPI *GetSelectionServicesListener)(ISelSvc *, void **);
} ISelSvcVtbl;
struct ISelSvc { ISelSvcVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IElemSeg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IElemSeg *);
    ULONG   (WINAPI *Release)(IElemSeg *);
    HRESULT (WINAPI *GetPointers)(IElemSeg *, void *, void *);
    HRESULT (WINAPI *GetElement)(IElemSeg *, void **);
} IElemSegVtbl;
struct IElemSeg { IElemSegVtbl *lpVtbl; };

static void get_elem_runner(void *arg)
{
    void *out = NULL;
    ((IElemSeg *)arg)->lpVtbl->GetElement((IElemSeg *)arg, &out);
}
static void get_listener_runner(void *arg)
{
    void *out = NULL;
    ((ISelSvc *)arg)->lpVtbl->GetSelectionServicesListener((ISelSvc *)arg, &out);
}

static void test_mshtml_and_msi(void *bad, void *ro)
{
    /* mshtml_doc: SegmentObj::GetElement & SelectionServicesObj::GetSelectionServicesListener
     * probe/poke fault recovery, rollback, and SEH unwind */
    static const CLSID clsid_html = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    static const GUID sid_edit = { 0x3050F7F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
    static const GUID iid_edit = { 0x3050F663, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

    void *flip = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(flip != NULL, "VirtualAlloc flip page");

    IServiceProvider *sp = NULL;
    HRESULT hr = CoCreateInstance(&clsid_html, NULL, CLSCTX_INPROC_SERVER, &IID_IServiceProvider, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "CoCreateInstance(HTMLDocument, IServiceProvider) hr=0x%08lx", (unsigned long)hr);
    if (sp) {
        IEditSvc *es = NULL;
        hr = IServiceProvider_QueryService(sp, &sid_edit, &iid_edit, (void **)&es);
        CHECK(hr == S_OK && es != NULL, "QueryService(SID_SHTMLEditServices) hr=0x%08lx", (unsigned long)hr);
        if (es) {
            ISelSvc *ss = NULL;
            hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
            CHECK(hr == S_OK && ss != NULL, "GetSelectionServices hr=0x%08lx", (unsigned long)hr);
            if (ss) {
                ThrowUnk tu = { { &g_tu_vtbl }, 1, 0, NULL };
                hr = ss->lpVtbl->SetSelectionType(ss, 1, &tu.iface);
                CHECK(hr == S_OK && tu.refs == 2, "SetSelectionType hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tu.refs);

                IElemSeg *seg = NULL;
                hr = ss->lpVtbl->AddElementSegment(ss, &tu.iface, (void **)&seg);
                CHECK(hr == S_OK && seg != NULL && tu.refs == 3, "AddElementSegment hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tu.refs);

                /* Upfront probe/poke failure cases (NULL / NOACCESS / READONLY) */
                CHECK(seg->lpVtbl->GetElement(seg, NULL) == E_POINTER && tu.refs == 3, "GetElement(NULL)");
                CHECK(seg->lpVtbl->GetElement(seg, (void **)bad) == E_POINTER && tu.refs == 3, "GetElement(bad)");
                CHECK(seg->lpVtbl->GetElement(seg, (void **)ro) == E_POINTER && tu.refs == 3, "GetElement(ro)");
                CHECK(ss->lpVtbl->GetSelectionServicesListener(ss, NULL) == E_POINTER && tu.refs == 3, "GetListener(NULL)");
                CHECK(ss->lpVtbl->GetSelectionServicesListener(ss, (void **)bad) == E_POINTER && tu.refs == 3, "GetListener(bad)");
                CHECK(ss->lpVtbl->GetSelectionServicesListener(ss, (void **)ro) == E_POINTER && tu.refs == 3, "GetListener(ro)");

                /* Normal success path exercising tt_probe_poke_copy */
                void *out = NULL;
                hr = seg->lpVtbl->GetElement(seg, &out);
                CHECK(hr == S_OK && out == &tu.iface && tu.refs == 4, "GetElement valid hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tu.refs);
                if (out) IUnknown_Release((IUnknown *)out);
                out = NULL;
                hr = ss->lpVtbl->GetSelectionServicesListener(ss, &out);
                CHECK(hr == S_OK && out == &tu.iface && tu.refs == 4, "GetListener valid hr=0x%08lx refs=%ld", (unsigned long)hr, (long)tu.refs);
                if (out) IUnknown_Release((IUnknown *)out);

                /* Mid-call page flip to READONLY during u->AddRef(): exercises non-COMDAT
                 * tt_probe_poke_copy fault recovery + com_release_safe rollback */
                if (flip) {
                    DWORD old = 0;
                    *(void **)flip = (void *)(uintptr_t)0x5678;
                    tu.protect_ro_page = flip;
                    hr = seg->lpVtbl->GetElement(seg, (void **)flip);
                    CHECK(hr == E_POINTER && *(void **)flip == NULL && tu.refs == 3,
                          "GetElement mid-call RO flip hr=0x%08lx slot=%p refs=%ld",
                          (unsigned long)hr, *(void **)flip, (long)tu.refs);
                    VirtualProtect(flip, 4096, PAGE_READWRITE, &old);

                    *(void **)flip = (void *)(uintptr_t)0x5678;
                    hr = ss->lpVtbl->GetSelectionServicesListener(ss, (void **)flip);
                    CHECK(hr == E_POINTER && *(void **)flip == NULL && tu.refs == 3,
                          "GetListener mid-call RO flip hr=0x%08lx slot=%p refs=%ld",
                          (unsigned long)hr, *(void **)flip, (long)tu.refs);
                    VirtualProtect(flip, 4096, PAGE_READWRITE, &old);
                    tu.protect_ro_page = NULL;
                }

                tu.throw_on_addref = 1;
                struct seh_node sn = { 0 };
                int caught = seh_call(get_listener_runner, ss, &sn);
                CHECK(caught && sn.code == TEST_EXC, "GetSelectionServicesListener SEH caught=%d code=0x%08lx",
                      caught, (unsigned long)sn.code);

                sn.code = 0;
                caught = seh_call(get_elem_runner, seg, &sn);
                CHECK(caught && sn.code == TEST_EXC, "GetElement SEH caught=%d code=0x%08lx",
                      caught, (unsigned long)sn.code);

                tu.throw_on_addref = 0;
                seg->lpVtbl->Release(seg);
                ss->lpVtbl->Release(ss);
                /* If ComBoxNodes leaked on SEH unwind, tu.refs would still be > 1! */
                CHECK(tu.refs == 1, "ThrowUnk refs balanced after SEH unwinds: refs=%ld", (long)tu.refs);
            }
            es->lpVtbl->Release(es);
        }
        IServiceProvider_Release(sp);
    }
    if (flip) VirtualFree(flip, 0, MEM_RELEASE);

    /* msi_product: MsiCreateAndVerifyInstallerDirectory */
    HMODULE hmsi = LoadLibraryW(L"msi.dll");
    CHECK(hmsi != NULL, "LoadLibraryW(msi.dll)");
    if (hmsi) {
        typedef UINT (WINAPI *pfn_MsiCreateVerify)(DWORD);
        pfn_MsiCreateVerify fn = (pfn_MsiCreateVerify)GetProcAddress(hmsi, "MsiCreateAndVerifyInstallerDirectory");
        CHECK(fn != NULL, "GetProcAddress(MsiCreateAndVerifyInstallerDirectory)");
        if (fn) {
            CHECK(fn(1) == ERROR_INVALID_PARAMETER, "MsiCreateAndVerifyInstallerDirectory(1) == ERROR_INVALID_PARAMETER");
            SetLastError(0x13572468u);
            UINT r = fn(0);
            DWORD gle = GetLastError();
            CHECK(r == ERROR_SUCCESS && gle == 0x13572468u,
                  "MsiCreateAndVerifyInstallerDirectory(0) r=%u gle=0x%08lx", r, (unsigned long)gle);
            WCHAR wdir[512];
            UINT n = GetWindowsDirectoryW(wdir, 512);
            CHECK(n > 0 && n < 490, "GetWindowsDirectoryW n=%u", n);
            if (n > 0 && n < 490) {
                if (wdir[n - 1] != L'\\') wdir[n++] = L'\\';
                wcscpy(wdir + n, L"Installer");
                DWORD attr = GetFileAttributesW(wdir);
                CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
                      "Installer dir verified attr=0x%08lx", (unsigned long)attr);
            }
        }
        FreeLibrary(hmsi);
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");

    test_propset_pins_and_seh();
    test_monikers(bad);
    test_bad_ptrs(bad, ro);
    test_mshtml_and_msi(bad, ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(bad, 0, MEM_RELEASE);
    OleUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H31_OLE_MON_PROP_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H31_OLE_MON_PROP_1440 OK (%d checks)\n", g_pass);
    return 0;
}
