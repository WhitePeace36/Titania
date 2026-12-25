/* Hunt-12 Wave 5B2 regression test:
 *  - H12T-10 (src/shcore_ext.cpp): StreamOverRas Read/Write/Seek/SetSize/Stat/Commit/Clone/CopyTo
 *      * tt_probe_com_slots on guest WinRT COM vtables (bad/corrupt slots fail cleanly, no crash)
 *      * tt::AppCall + tt::CallRefs + tt::com_release_safe on all intermediate refs (0 leaked refs on SEH unwind)
 *      * Self-pin this across guest COM calls (re-entrant Release of IStream during method)
 *      * Write GetResults > step clamp (no ULONG wrap/infinite loop)
 *  - H11S-1-P4 (src/security_objects.cpp): sa_read single fault-safe tt_peek_copy under concurrent SA protection flip
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <ole2.h>
#include <initguid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

#define TEST_SEH_CODE 0xE0001440u

static BYTE *g_noaccess;
static volatile int g_veh_mode; /* 0 = off, 1 = catch TEST_SEH_CODE, 2 = catch AV too */
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if ((g_veh_mode == 1 && code == TEST_SEH_CODE) ||
        (g_veh_mode == 2 && (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION))) {
        g_veh_mode = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_test_seh(void)
{
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

/* WinRT GUIDs matching src/shcore_ext.cpp */
static const GUID MY_IID_IRandomAccessStream = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IInputStream        = { 0x905a0fe2, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IOutputStream       = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IBuffer             = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IBufferByteAccess   = { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID MY_IID_IAsyncInfo          = { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef HRESULT (WINAPI *pCreateStmOverRas_t)(IUnknown *, REFIID, void **);

enum ThrowPoint {
    TP_NONE = 0,
    TP_READ_ASYNC,
    TP_WRITE_ASYNC,
    TP_FLUSH_ASYNC,
    TP_AI_GET_STATUS,
    TP_OP_PUT_COMPLETED,
    TP_AI_GET_ERROR,
    TP_OP_GET_RESULTS_BUF,
    TP_OP_GET_RESULTS_U32,
    TP_BUF_GET_LEN,
    TP_BUF_QI_BA,
    TP_BA_BUFFER,
    TP_RAS_CLONE,
    TP_RAS_GET_SIZE,
    TP_RAS_PUT_SIZE,
    TP_RAS_GET_POS,
    TP_RAS_SEEK,
    TP_RAS_CAN_READ,
    TP_RAS_CAN_WRITE,
};

typedef struct MockState MockState;

typedef struct {
    void **vtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
    MockState *st;
    int kind; /* 0=ras, 1=inp, 2=outp, 3=op_buf, 4=op_u32, 5=op_bool, 6=ai, 7=buf, 8=ba, 9=cloned_bad */
} MockObj;

struct MockState {
    BYTE data[1024];
    uint64_t size;
    uint64_t pos;
    int throw_at;
    int ai_started_mode; /* if 1, get_Status returns STARTED (0) until put_Completed invokes waiter */
    int ai_error_mode;   /* if 1, get_Status returns ERROR (3) */
    uint32_t last_len;
    uint32_t force_write_results; /* if != 0, WriteAsync GetResults returns this */
    int clone_returns_bad;
    IStream *drop_self;  /* if non-NULL, released re-entrantly inside next guest call */

    MockObj ras;
    MockObj inp;
    MockObj outp;
    MockObj op_buf;
    MockObj op_u32;
    MockObj op_bool;
    MockObj ai;
    MockObj res_buf;
    MockObj res_ba;
    MockObj cloned_ras;
    MockObj bad_cloned;

    void *ras_vtbl[15];
    void *inp_vtbl[7];
    void *outp_vtbl[8];
    void *op_buf_vtbl[11];
    void *op_u32_vtbl[11];
    void *op_bool_vtbl[9];
    void *ai_vtbl[11];
    void *buf_vtbl[9];
    void *ba_vtbl[4];
    void *bad_cloned_vtbl[15];
};

static void maybe_drop_self(MockState *st)
{
    if (st->drop_self) {
        IStream *d = st->drop_self;
        st->drop_self = NULL;
        IStream_Release(d);
    }
}

static void obj_addref_raw(MockObj *o)
{
    InterlockedIncrement(&o->refs);
    InterlockedIncrement(&o->addrefs);
}

static ULONG WINAPI m_addref(void *self)
{
    MockObj *o = (MockObj *)self;
    InterlockedIncrement(&o->addrefs);
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG WINAPI m_release(void *self)
{
    MockObj *o = (MockObj *)self;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}

static HRESULT WINAPI m_stub_iids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI m_stub_rname(void *s, void **n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI m_stub_trust(void *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI m_stub_at(void *s, uint64_t p, void **o) { (void)s; (void)p; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI m_stub_prog(void *s, void *h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI m_stub_getp(void *s, void **h) { (void)s; if (h) *h = NULL; return S_OK; }
static HRESULT WINAPI m_stub_id(void *s, uint32_t *id) { (void)s; if (id) *id = 1; return S_OK; }
static HRESULT WINAPI m_stub_void(void *s) { (void)s; return S_OK; }

static HRESULT WINAPI m_ras_qi(void *self, REFIID riid, void **ppv)
{
    MockObj *o = (MockObj *)self;
    MockState *st = o->st;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IRandomAccessStream)) {
        obj_addref_raw(o);
        *ppv = o;
        return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IInputStream)) {
        maybe_drop_self(st);
        obj_addref_raw(&st->inp);
        *ppv = &st->inp;
        return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IOutputStream)) {
        maybe_drop_self(st);
        obj_addref_raw(&st->outp);
        *ppv = &st->outp;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static HRESULT WINAPI m_ras_get_size(void *self, uint64_t *v)
{
    MockState *st = ((MockObj *)self)->st;
    maybe_drop_self(st);
    if (st->throw_at == TP_RAS_GET_SIZE) raise_test_seh();
    *v = st->size;
    return S_OK;
}

static HRESULT WINAPI m_ras_put_size(void *self, uint64_t v)
{
    MockState *st = ((MockObj *)self)->st;
    maybe_drop_self(st);
    if (st->throw_at == TP_RAS_PUT_SIZE) raise_test_seh();
    if (v > sizeof(st->data)) return E_OUTOFMEMORY;
    st->size = v;
    return S_OK;
}

static HRESULT WINAPI m_ras_get_pos(void *self, uint64_t *v)
{
    MockState *st = ((MockObj *)self)->st;
    maybe_drop_self(st);
    if (st->throw_at == TP_RAS_GET_POS) raise_test_seh();
    *v = st->pos;
    return S_OK;
}

static HRESULT WINAPI m_ras_seek(void *self, uint64_t p)
{
    MockState *st = ((MockObj *)self)->st;
    maybe_drop_self(st);
    if (st->throw_at == TP_RAS_SEEK) raise_test_seh();
    st->pos = p;
    return S_OK;
}

static HRESULT WINAPI m_ras_clone(void *self, void **out)
{
    MockState *st = ((MockObj *)self)->st;
    *out = NULL;
    maybe_drop_self(st);
    if (st->throw_at == TP_RAS_CLONE) raise_test_seh();
    if (st->clone_returns_bad) {
        obj_addref_raw(&st->bad_cloned);
        *out = &st->bad_cloned;
        return S_OK;
    }
    obj_addref_raw(&st->cloned_ras);
    *out = &st->cloned_ras;
    return S_OK;
}

static HRESULT WINAPI m_ras_can_read(void *self, BYTE *v)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_RAS_CAN_READ) raise_test_seh();
    *v = 1;
    return S_OK;
}

static HRESULT WINAPI m_ras_can_write(void *self, BYTE *v)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_RAS_CAN_WRITE) raise_test_seh();
    *v = 1;
    return S_OK;
}

static HRESULT WINAPI m_plain_qi(void *self, REFIID riid, void **ppv)
{
    MockObj *o = (MockObj *)self;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) { obj_addref_raw(o); *ppv = o; return S_OK; }
    return E_NOINTERFACE;
}

static HRESULT WINAPI m_inp_read_async(void *self, void *buf, uint32_t count, uint32_t opts, void **op)
{
    MockState *st = ((MockObj *)self)->st;
    (void)buf; (void)opts;
    *op = NULL;
    if (st->throw_at == TP_READ_ASYNC) raise_test_seh();
    uint64_t avail = st->pos < st->size ? st->size - st->pos : 0;
    uint32_t take = count < avail ? count : (uint32_t)avail;
    st->last_len = take;
    obj_addref_raw(&st->op_buf);
    *op = &st->op_buf;
    return S_OK;
}

static HRESULT WINAPI m_outp_write_async(void *self, void *buf, void **op)
{
    MockState *st = ((MockObj *)self)->st;
    *op = NULL;
    if (st->throw_at == TP_WRITE_ASYNC) raise_test_seh();
    /* Read bytes from caller's MemWinRtBuffer via IBuffer::get_Length + IBufferByteAccess::Buffer */
    uint32_t len = 0;
    typedef HRESULT (WINAPI *pGetLen)(void *, uint32_t *);
    typedef HRESULT (WINAPI *pQi)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pBuf)(void *, BYTE **);
    typedef ULONG (WINAPI *pRel)(void *);
    void **bvt = *(void ***)buf;
    ((pGetLen)bvt[7])(buf, &len);
    void *ba = NULL;
    if (((pQi)bvt[0])(buf, &MY_IID_IBufferByteAccess, &ba) >= 0 && ba) {
        BYTE *ptr = NULL;
        void **bavt = *(void ***)ba;
        if (((pBuf)bavt[3])(ba, &ptr) >= 0 && ptr) {
            if (st->pos + len <= sizeof(st->data)) {
                memcpy(st->data + st->pos, ptr, len);
                st->pos += len;
                if (st->pos > st->size) st->size = st->pos;
            }
        }
        ((pRel)bavt[2])(ba);
    }
    st->last_len = st->force_write_results ? st->force_write_results : len;
    obj_addref_raw(&st->op_u32);
    *op = &st->op_u32;
    return S_OK;
}

static HRESULT WINAPI m_outp_flush_async(void *self, void **op)
{
    MockState *st = ((MockObj *)self)->st;
    *op = NULL;
    if (st->throw_at == TP_FLUSH_ASYNC) raise_test_seh();
    obj_addref_raw(&st->op_bool);
    *op = &st->op_bool;
    return S_OK;
}

static HRESULT WINAPI m_op_qi(void *self, REFIID riid, void **ppv)
{
    MockObj *o = (MockObj *)self;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) { obj_addref_raw(o); *ppv = o; return S_OK; }
    if (IsEqualIID(riid, &MY_IID_IAsyncInfo)) {
        obj_addref_raw(&o->st->ai);
        *ppv = &o->st->ai;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static HRESULT WINAPI m_ai_get_status(void *self, int *status)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_AI_GET_STATUS) raise_test_seh();
    if (st->ai_started_mode) *status = 0; /* ASYNC_STARTED */
    else if (st->ai_error_mode) *status = 3; /* ASYNC_ERROR */
    else *status = 1; /* ASYNC_COMPLETED */
    return S_OK;
}

static HRESULT WINAPI m_ai_get_error(void *self, HRESULT *err)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_AI_GET_ERROR) raise_test_seh();
    *err = E_FAIL;
    return S_OK;
}

static HRESULT WINAPI m_op_put_completed(void *self, void *handler)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_OP_PUT_COMPLETED) raise_test_seh();
    st->ai_started_mode = 0;
    if (handler) {
        typedef HRESULT (WINAPI *pInvoke)(void *, void *, int);
        void **hvt = *(void ***)handler;
        ((pInvoke)hvt[3])(handler, self, 1 /* ASYNC_COMPLETED */);
    }
    return S_OK;
}

static HRESULT WINAPI m_op_buf_get_results(void *self, void **res)
{
    MockState *st = ((MockObj *)self)->st;
    *res = NULL;
    if (st->throw_at == TP_OP_GET_RESULTS_BUF) raise_test_seh();
    obj_addref_raw(&st->res_buf);
    *res = &st->res_buf;
    return S_OK;
}

static HRESULT WINAPI m_op_u32_get_results(void *self, uint32_t *res)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_OP_GET_RESULTS_U32) raise_test_seh();
    *res = st->last_len;
    return S_OK;
}

static HRESULT WINAPI m_op_bool_get_results(void *self, BYTE *res)
{
    (void)self;
    *res = 1;
    return S_OK;
}

static HRESULT WINAPI m_buf_qi(void *self, REFIID riid, void **ppv)
{
    MockObj *o = (MockObj *)self;
    MockState *st = o->st;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &MY_IID_IBuffer)) {
        obj_addref_raw(o);
        *ppv = o;
        return S_OK;
    }
    if (IsEqualIID(riid, &MY_IID_IBufferByteAccess)) {
        if (st->throw_at == TP_BUF_QI_BA) raise_test_seh();
        obj_addref_raw(&st->res_ba);
        *ppv = &st->res_ba;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static HRESULT WINAPI m_buf_get_cap(void *self, uint32_t *v) { (void)self; *v = 1024; return S_OK; }
static HRESULT WINAPI m_buf_put_len(void *self, uint32_t v) { (void)self; (void)v; return S_OK; }
static HRESULT WINAPI m_buf_get_len(void *self, uint32_t *v)
{
    MockState *st = ((MockObj *)self)->st;
    if (st->throw_at == TP_BUF_GET_LEN) raise_test_seh();
    *v = st->last_len;
    return S_OK;
}

static HRESULT WINAPI m_ba_buffer(void *self, BYTE **ptr)
{
    MockState *st = ((MockObj *)self)->st;
    *ptr = NULL;
    if (st->throw_at == TP_BA_BUFFER) raise_test_seh();
    *ptr = st->data + st->pos;
    st->pos += st->last_len;
    return S_OK;
}

static void init_mock(MockState *st)
{
    memset(st, 0, sizeof(*st));

    st->ras_vtbl[0]  = (void *)m_ras_qi;
    st->ras_vtbl[1]  = (void *)m_addref;
    st->ras_vtbl[2]  = (void *)m_release;
    st->ras_vtbl[3]  = (void *)m_stub_iids;
    st->ras_vtbl[4]  = (void *)m_stub_rname;
    st->ras_vtbl[5]  = (void *)m_stub_trust;
    st->ras_vtbl[6]  = (void *)m_ras_get_size;
    st->ras_vtbl[7]  = (void *)m_ras_put_size;
    st->ras_vtbl[8]  = (void *)m_stub_at;
    st->ras_vtbl[9]  = (void *)m_stub_at;
    st->ras_vtbl[10] = (void *)m_ras_get_pos;
    st->ras_vtbl[11] = (void *)m_ras_seek;
    st->ras_vtbl[12] = (void *)m_ras_clone;
    st->ras_vtbl[13] = (void *)m_ras_can_read;
    st->ras_vtbl[14] = (void *)m_ras_can_write;

    st->inp_vtbl[0] = (void *)m_plain_qi;
    st->inp_vtbl[1] = (void *)m_addref;
    st->inp_vtbl[2] = (void *)m_release;
    st->inp_vtbl[3] = (void *)m_stub_iids;
    st->inp_vtbl[4] = (void *)m_stub_rname;
    st->inp_vtbl[5] = (void *)m_stub_trust;
    st->inp_vtbl[6] = (void *)m_inp_read_async;

    st->outp_vtbl[0] = (void *)m_plain_qi;
    st->outp_vtbl[1] = (void *)m_addref;
    st->outp_vtbl[2] = (void *)m_release;
    st->outp_vtbl[3] = (void *)m_stub_iids;
    st->outp_vtbl[4] = (void *)m_stub_rname;
    st->outp_vtbl[5] = (void *)m_stub_trust;
    st->outp_vtbl[6] = (void *)m_outp_write_async;
    st->outp_vtbl[7] = (void *)m_outp_flush_async;

    st->op_buf_vtbl[0]  = (void *)m_op_qi;
    st->op_buf_vtbl[1]  = (void *)m_addref;
    st->op_buf_vtbl[2]  = (void *)m_release;
    st->op_buf_vtbl[3]  = (void *)m_stub_iids;
    st->op_buf_vtbl[4]  = (void *)m_stub_rname;
    st->op_buf_vtbl[5]  = (void *)m_stub_trust;
    st->op_buf_vtbl[6]  = (void *)m_stub_prog;
    st->op_buf_vtbl[7]  = (void *)m_stub_getp;
    st->op_buf_vtbl[8]  = (void *)m_op_put_completed;
    st->op_buf_vtbl[9]  = (void *)m_stub_getp;
    st->op_buf_vtbl[10] = (void *)m_op_buf_get_results;

    memcpy(st->op_u32_vtbl, st->op_buf_vtbl, sizeof(st->op_u32_vtbl));
    st->op_u32_vtbl[10] = (void *)m_op_u32_get_results;

    st->op_bool_vtbl[0] = (void *)m_op_qi;
    st->op_bool_vtbl[1] = (void *)m_addref;
    st->op_bool_vtbl[2] = (void *)m_release;
    st->op_bool_vtbl[3] = (void *)m_stub_iids;
    st->op_bool_vtbl[4] = (void *)m_stub_rname;
    st->op_bool_vtbl[5] = (void *)m_stub_trust;
    st->op_bool_vtbl[6] = (void *)m_op_put_completed;
    st->op_bool_vtbl[7] = (void *)m_stub_getp;
    st->op_bool_vtbl[8] = (void *)m_op_bool_get_results;

    st->ai_vtbl[0]  = (void *)m_plain_qi;
    st->ai_vtbl[1]  = (void *)m_addref;
    st->ai_vtbl[2]  = (void *)m_release;
    st->ai_vtbl[3]  = (void *)m_stub_iids;
    st->ai_vtbl[4]  = (void *)m_stub_rname;
    st->ai_vtbl[5]  = (void *)m_stub_trust;
    st->ai_vtbl[6]  = (void *)m_stub_id;
    st->ai_vtbl[7]  = (void *)m_ai_get_status;
    st->ai_vtbl[8]  = (void *)m_ai_get_error;
    st->ai_vtbl[9]  = (void *)m_stub_void;
    st->ai_vtbl[10] = (void *)m_stub_void;

    st->buf_vtbl[0] = (void *)m_buf_qi;
    st->buf_vtbl[1] = (void *)m_addref;
    st->buf_vtbl[2] = (void *)m_release;
    st->buf_vtbl[3] = (void *)m_stub_iids;
    st->buf_vtbl[4] = (void *)m_stub_rname;
    st->buf_vtbl[5] = (void *)m_stub_trust;
    st->buf_vtbl[6] = (void *)m_buf_get_cap;
    st->buf_vtbl[7] = (void *)m_buf_get_len;
    st->buf_vtbl[8] = (void *)m_buf_put_len;

    st->ba_vtbl[0] = (void *)m_plain_qi;
    st->ba_vtbl[1] = (void *)m_addref;
    st->ba_vtbl[2] = (void *)m_release;
    st->ba_vtbl[3] = (void *)m_ba_buffer;

    /* bad_cloned: only IUnknown 0..2 valid, slots 3..14 NULL */
    st->bad_cloned_vtbl[0] = (void *)m_plain_qi;
    st->bad_cloned_vtbl[1] = (void *)m_addref;
    st->bad_cloned_vtbl[2] = (void *)m_release;

    MockObj *objs[] = { &st->ras, &st->inp, &st->outp, &st->op_buf, &st->op_u32, &st->op_bool, &st->ai, &st->res_buf, &st->res_ba, &st->cloned_ras, &st->bad_cloned };
    void **vtbls[]  = { st->ras_vtbl, st->inp_vtbl, st->outp_vtbl, st->op_buf_vtbl, st->op_u32_vtbl, st->op_bool_vtbl, st->ai_vtbl, st->buf_vtbl, st->ba_vtbl, st->ras_vtbl, st->bad_cloned_vtbl };
    for (int i = 0; i < 11; i++) {
        objs[i]->vtbl = vtbls[i];
        objs[i]->refs = 0;
        objs[i]->addrefs = 0;
        objs[i]->releases = 0;
        objs[i]->st = st;
        objs[i]->kind = i;
    }
}

static void check_zero_intermediate_refs(MockState *st, const char *label)
{
    if (st->inp.refs != 0 || st->outp.refs != 0 || st->op_buf.refs != 0 ||
        st->op_u32.refs != 0 || st->op_bool.refs != 0 || st->ai.refs != 0 ||
        st->res_buf.refs != 0 || st->res_ba.refs != 0 || st->bad_cloned.refs != 0) {
        printf("FAIL [%s]: leaked intermediate refs inp=%ld outp=%ld op_buf=%ld op_u32=%ld op_bool=%ld ai=%ld res_buf=%ld res_ba=%ld bad_cloned=%ld\n",
               label, (long)st->inp.refs, (long)st->outp.refs, (long)st->op_buf.refs,
               (long)st->op_u32.refs, (long)st->op_bool.refs, (long)st->ai.refs,
               (long)st->res_buf.refs, (long)st->res_ba.refs, (long)st->bad_cloned.refs);
        fails++;
    }
}

/* Bad external IStream for CopyTo test (slot 4 Write = NULL) */
typedef struct { void **vtbl; LONG refs; } BadExtStream;
static void *g_bad_ext_vtbl[14];

static void test_h12t10_stream_over_ras(pCreateStmOverRas_t pCreate)
{
    MockState st;
    init_mock(&st);

    /* 1. Happy path round-trip */
    IStream *stm = NULL;
    CHECKHR(pCreate((IUnknown *)&st.ras, &IID_IStream, (void **)&stm), S_OK);
    CHECK(stm != NULL);
    CHECK(st.ras.refs == 1);

    const char msg[] = "Hello-H12T-10-StreamOverRas!";
    ULONG wr = 0, rd = 0;
    CHECKHR(IStream_Write(stm, msg, (ULONG)sizeof(msg), &wr), S_OK);
    CHECK(wr == sizeof(msg));

    LARGE_INTEGER z; z.QuadPart = 0;
    ULARGE_INTEGER np; np.QuadPart = 999;
    CHECKHR(IStream_Seek(stm, z, STREAM_SEEK_SET, &np), S_OK);
    CHECK(np.QuadPart == 0);

    char outbuf[64] = {0};
    CHECKHR(IStream_Read(stm, outbuf, (ULONG)sizeof(msg), &rd), S_OK);
    CHECK(rd == sizeof(msg) && memcmp(outbuf, msg, sizeof(msg)) == 0);

    STATSTG sg;
    memset(&sg, 0, sizeof(sg));
    CHECKHR(IStream_Stat(stm, &sg, STATFLAG_NONAME), S_OK);
    CHECK(sg.cbSize.QuadPart == sizeof(msg) && sg.grfMode == STGM_READWRITE);

    ULARGE_INTEGER ns; ns.QuadPart = 16;
    CHECKHR(IStream_SetSize(stm, ns), S_OK);
    CHECK(st.size == 16);

    CHECKHR(IStream_Commit(stm, 0), S_OK);

    IStream *cloned = NULL;
    CHECKHR(IStream_Clone(stm, &cloned), S_OK);
    CHECK(cloned != NULL && st.cloned_ras.refs == 1);
    IStream_Release(cloned);
    CHECK(st.cloned_ras.refs == 0);

    check_zero_intermediate_refs(&st, "happy-path");

    /* 2. SEH unwind ref-leak tests across ALL Read/Write/Commit/Seek/SetSize/Stat/Clone paths */
    struct { int tp; int op; int started; int err; const char *name; } seh_cases[] = {
        { TP_READ_ASYNC,         0, 0, 0, "Read:ReadAsync" },
        { TP_AI_GET_STATUS,      0, 0, 0, "Read:ai.get_Status" },
        { TP_OP_PUT_COMPLETED,   0, 1, 0, "Read:op.put_Completed" },
        { TP_AI_GET_ERROR,       0, 0, 1, "Read:ai.get_ErrorCode" },
        { TP_OP_GET_RESULTS_BUF, 0, 0, 0, "Read:op.GetResults" },
        { TP_BUF_GET_LEN,        0, 0, 0, "Read:res.get_Length" },
        { TP_BUF_QI_BA,          0, 0, 0, "Read:res.QI(IBufferByteAccess)" },
        { TP_BA_BUFFER,          0, 0, 0, "Read:ba.Buffer" },
        { TP_WRITE_ASYNC,        1, 0, 0, "Write:WriteAsync" },
        { TP_AI_GET_STATUS,      1, 0, 0, "Write:ai.get_Status" },
        { TP_OP_PUT_COMPLETED,   1, 1, 0, "Write:op.put_Completed" },
        { TP_OP_GET_RESULTS_U32, 1, 0, 0, "Write:op.GetResults" },
        { TP_FLUSH_ASYNC,        2, 0, 0, "Commit:FlushAsync" },
        { TP_AI_GET_STATUS,      2, 0, 0, "Commit:ai.get_Status" },
        { TP_OP_PUT_COMPLETED,   2, 1, 0, "Commit:op.put_Completed" },
        { TP_RAS_GET_POS,        3, 0, 0, "Seek:get_Position" },
        { TP_RAS_GET_SIZE,       4, 0, 0, "Seek:get_Size" },
        { TP_RAS_SEEK,           5, 0, 0, "Seek:Seek" },
        { TP_RAS_PUT_SIZE,       6, 0, 0, "SetSize:put_Size" },
        { TP_RAS_GET_SIZE,       7, 0, 0, "Stat:get_Size" },
        { TP_RAS_CAN_READ,       7, 0, 0, "Stat:get_CanRead" },
        { TP_RAS_CAN_WRITE,      7, 0, 0, "Stat:get_CanWrite" },
        { TP_RAS_CLONE,          8, 0, 0, "Clone:CloneStream" },
    };

    for (size_t i = 0; i < sizeof(seh_cases) / sizeof(seh_cases[0]); i++) {
        st.pos = 0;
        st.size = 16;
        st.throw_at = seh_cases[i].tp;
        st.ai_started_mode = seh_cases[i].started;
        st.ai_error_mode = seh_cases[i].err;

        int caught = 0;
        g_veh_mode = 1;
        if (setjmp(g_veh_jb) == 0) {
            BYTE buf[16] = {1,2,3,4};
            ULONG n = 0;
            LARGE_INTEGER mv; mv.QuadPart = 0;
            ULARGE_INTEGER u; u.QuadPart = 8;
            STATSTG s2;
            IStream *c2 = NULL;
            switch (seh_cases[i].op) {
            case 0: IStream_Read(stm, buf, 8, &n); break;
            case 1: IStream_Write(stm, buf, 8, &n); break;
            case 2: IStream_Commit(stm, 0); break;
            case 3: IStream_Seek(stm, mv, STREAM_SEEK_CUR, &u); break;
            case 4: IStream_Seek(stm, mv, STREAM_SEEK_END, &u); break;
            case 5: IStream_Seek(stm, mv, STREAM_SEEK_SET, &u); break;
            case 6: IStream_SetSize(stm, u); break;
            case 7: IStream_Stat(stm, &s2, STATFLAG_NONAME); break;
            case 8: IStream_Clone(stm, &c2); break;
            }
            g_veh_mode = 0;
        } else {
            caught = 1;
        }
        st.throw_at = TP_NONE;
        st.ai_started_mode = 0;
        st.ai_error_mode = 0;
        CHECK(caught == 1);
        check_zero_intermediate_refs(&st, seh_cases[i].name);
    }

    /* Verify stm itself still has refcount 1 (no leaked self-pins!) */
    IStream_AddRef(stm);
    ULONG r_check = IStream_Release(stm);
    CHECK(r_check == 1);

    /* 3. Bad / corrupt vtable slots (must return E_UNEXPECTED without crashing or leaking) */
    {
        BYTE buf[16] = {0};
        ULONG n = 0;
        LARGE_INTEGER mv; mv.QuadPart = 0;
        ULARGE_INTEGER u; u.QuadPart = 8;
        STATSTG s2;
        IStream *c2 = NULL;
        void *saved;

        /* Read: bad inp slot 6 */
        st.pos = 0; st.size = 16;
        saved = st.inp_vtbl[6]; st.inp_vtbl[6] = NULL;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.inp_vtbl[6] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:inp.ReadAsync");

        /* Read: bad op slot 10 (GetResults) */
        st.pos = 0;
        saved = st.op_buf_vtbl[10]; st.op_buf_vtbl[10] = (void *)g_noaccess;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.op_buf_vtbl[10] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:op_buf.GetResults");

        /* Read: bad ai slot 7 (get_Status) */
        st.pos = 0;
        saved = st.ai_vtbl[7]; st.ai_vtbl[7] = NULL;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.ai_vtbl[7] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:ai.get_Status");

        /* Read: bad op slot 8 (put_Completed when STARTED) */
        st.pos = 0; st.ai_started_mode = 1;
        saved = st.op_buf_vtbl[8]; st.op_buf_vtbl[8] = NULL;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.op_buf_vtbl[8] = saved; st.ai_started_mode = 0;
        check_zero_intermediate_refs(&st, "bad-vtable:op_buf.put_Completed");

        /* Read: bad res slot 7 (get_Length) */
        st.pos = 0;
        saved = st.buf_vtbl[7]; st.buf_vtbl[7] = NULL;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.buf_vtbl[7] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:res.get_Length");

        /* Read: bad ba slot 3 (Buffer) */
        st.pos = 0;
        saved = st.ba_vtbl[3]; st.ba_vtbl[3] = NULL;
        CHECKHR(IStream_Read(stm, buf, 8, &n), E_UNEXPECTED);
        st.ba_vtbl[3] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:ba.Buffer");

        /* Write: bad outp slot 6 (WriteAsync) */
        st.pos = 0;
        saved = st.outp_vtbl[6]; st.outp_vtbl[6] = NULL;
        CHECKHR(IStream_Write(stm, buf, 8, &n), E_UNEXPECTED);
        st.outp_vtbl[6] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:outp.WriteAsync");

        /* Write: bad op_u32 slot 10 (GetResults) */
        st.pos = 0;
        saved = st.op_u32_vtbl[10]; st.op_u32_vtbl[10] = NULL;
        CHECKHR(IStream_Write(stm, buf, 8, &n), E_UNEXPECTED);
        st.op_u32_vtbl[10] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:op_u32.GetResults");

        /* Commit: bad outp slot 7 (FlushAsync) */
        saved = st.outp_vtbl[7]; st.outp_vtbl[7] = NULL;
        CHECKHR(IStream_Commit(stm, 0), E_UNEXPECTED);
        st.outp_vtbl[7] = saved;
        check_zero_intermediate_refs(&st, "bad-vtable:outp.FlushAsync");

        /* Commit: bad op_bool slot 6 (put_Completed when STARTED) */
        st.ai_started_mode = 1;
        saved = st.op_bool_vtbl[6]; st.op_bool_vtbl[6] = NULL;
        CHECKHR(IStream_Commit(stm, 0), E_UNEXPECTED);
        st.op_bool_vtbl[6] = saved; st.ai_started_mode = 0;
        check_zero_intermediate_refs(&st, "bad-vtable:op_bool.put_Completed");

        /* Seek: bad ras slots 10, 6, 11 */
        saved = st.ras_vtbl[10]; st.ras_vtbl[10] = NULL;
        CHECKHR(IStream_Seek(stm, mv, STREAM_SEEK_CUR, &u), E_UNEXPECTED);
        st.ras_vtbl[10] = saved;

        saved = st.ras_vtbl[6]; st.ras_vtbl[6] = NULL;
        CHECKHR(IStream_Seek(stm, mv, STREAM_SEEK_END, &u), E_UNEXPECTED);
        st.ras_vtbl[6] = saved;

        saved = st.ras_vtbl[11]; st.ras_vtbl[11] = NULL;
        CHECKHR(IStream_Seek(stm, mv, STREAM_SEEK_SET, &u), E_UNEXPECTED);
        st.ras_vtbl[11] = saved;

        /* SetSize: bad ras slot 7 */
        saved = st.ras_vtbl[7]; st.ras_vtbl[7] = NULL;
        CHECKHR(IStream_SetSize(stm, u), E_UNEXPECTED);
        st.ras_vtbl[7] = saved;

        /* Stat: bad ras slots 6, 13, 14 */
        saved = st.ras_vtbl[6]; st.ras_vtbl[6] = NULL;
        CHECKHR(IStream_Stat(stm, &s2, STATFLAG_NONAME), E_UNEXPECTED);
        st.ras_vtbl[6] = saved;

        saved = st.ras_vtbl[13]; st.ras_vtbl[13] = NULL;
        CHECKHR(IStream_Stat(stm, &s2, STATFLAG_NONAME), E_UNEXPECTED);
        st.ras_vtbl[13] = saved;

        saved = st.ras_vtbl[14]; st.ras_vtbl[14] = NULL;
        CHECKHR(IStream_Stat(stm, &s2, STATFLAG_NONAME), E_UNEXPECTED);
        st.ras_vtbl[14] = saved;

        /* Clone: bad ras slot 12, and Clone returning partial 15-slot cloned RAS */
        saved = st.ras_vtbl[12]; st.ras_vtbl[12] = NULL;
        CHECKHR(IStream_Clone(stm, &c2), E_UNEXPECTED);
        CHECK(c2 == NULL);
        st.ras_vtbl[12] = saved;

        st.clone_returns_bad = 1;
        CHECKHR(IStream_Clone(stm, &c2), E_UNEXPECTED);
        CHECK(c2 == NULL);
        st.clone_returns_bad = 0;
        CHECK(st.bad_cloned.releases == 1 && st.bad_cloned.refs == 0);

        /* CopyTo: bad external target pstm slot 4 (Write) */
        st.pos = 0; st.size = 16;
        memset(g_bad_ext_vtbl, 0, sizeof(g_bad_ext_vtbl));
        g_bad_ext_vtbl[0] = (void *)m_plain_qi;
        g_bad_ext_vtbl[1] = (void *)m_addref;
        g_bad_ext_vtbl[2] = (void *)m_release;
        BadExtStream bad_ext = { g_bad_ext_vtbl, 1 };
        ULARGE_INTEGER cr, cw, cb; cb.QuadPart = 8;
        CHECKHR(IStream_CopyTo(stm, (IStream *)&bad_ext, cb, &cr, &cw), E_UNEXPECTED);
        check_zero_intermediate_refs(&st, "bad-vtable:CopyTo.pstm.Write");
    }

    /* 4. Hostile Write GetResults returning 0xFFFFFFFF (must clamp to step, no wrap/loop) */
    {
        BYTE buf[16] = { 0x41 };
        ULONG written = 0;
        st.pos = 0;
        st.force_write_results = 0xFFFFFFFFu;
        CHECKHR(IStream_Write(stm, buf, 16, &written), S_OK);
        CHECK(written == 16);
        st.force_write_results = 0;
    }

    /* Release primary stm and verify ras ref drops to 0 */
    IStream_Release(stm);
    CHECK(st.ras.refs == 0);

    /* 5. Re-entrant self-release during Read/Write/Seek/SetSize/Stat/Commit/Clone */
    for (int op = 0; op < 7; op++) {
        IStream *s2 = NULL;
        CHECKHR(pCreate((IUnknown *)&st.ras, &IID_IStream, (void **)&s2), S_OK);
        CHECK(st.ras.refs == 1);
        st.pos = 0; st.size = 16;
        st.drop_self = s2;
        BYTE buf[16] = { 1, 2, 3, 4 };
        ULONG n = 0;
        LARGE_INTEGER mv; mv.QuadPart = 0;
        ULARGE_INTEGER u; u.QuadPart = 16;
        STATSTG sg2;
        IStream *c2 = NULL;
        switch (op) {
        case 0: CHECKHR(IStream_Read(s2, buf, 8, &n), S_OK); break;
        case 1: CHECKHR(IStream_Write(s2, buf, 8, &n), S_OK); break;
        case 2: CHECKHR(IStream_Seek(s2, mv, STREAM_SEEK_CUR, &u), S_OK); break;
        case 3: CHECKHR(IStream_SetSize(s2, u), S_OK); break;
        case 4: CHECKHR(IStream_Stat(s2, &sg2, STATFLAG_NONAME), S_OK); break;
        case 5: CHECKHR(IStream_Commit(s2, 0), S_OK); break;
        case 6: CHECKHR(IStream_Clone(s2, &c2), S_OK); if (c2) IStream_Release(c2); break;
        }
        CHECK(st.drop_self == NULL);
        CHECK(st.ras.refs == 0);
        check_zero_intermediate_refs(&st, "reentrant-self-drop");
    }
}

/* ---------- H11S-1-P4: sa_read fault-safe tt_peek_copy under concurrent VirtualProtect ---------- */

typedef struct {
    SECURITY_ATTRIBUTES *sa;
    volatile LONG stop;
    HANDLE ready;
} SaFlipCtx;

static DWORD WINAPI sa_flip_thread(void *arg)
{
    SaFlipCtx *ctx = (SaFlipCtx *)arg;
    SetEvent(ctx->ready);
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->sa, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ctx->sa, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->sa, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h11s1_p4_sa_read(void)
{
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE));

    SECURITY_ATTRIBUTES *sa = (SECURITY_ATTRIBUTES *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sa != NULL);
    if (!sa) return;
    sa->nLength = sizeof(*sa);
    sa->lpSecurityDescriptor = &sd;
    sa->bInheritHandle = FALSE;

    /* Valid custom SD */
    HANDLE ev = CreateEventW(sa, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    if (ev) CloseHandle(ev);

    /* Unreadable SA raises guest 0xC0000005 (Win11 RUN30 parity) */
    DWORD oldp = 0;
    VirtualProtect(sa, 4096, PAGE_NOACCESS, &oldp);
    int caught = 0;
    g_veh_mode = 2;
    if (setjmp(g_veh_jb) == 0) {
        HANDLE ev2 = CreateEventW(sa, TRUE, FALSE, NULL);
        g_veh_mode = 0;
        if (ev2) CloseHandle(ev2);
    } else {
        caught = 1;
    }
    CHECK(caught == 1);
    VirtualProtect(sa, 4096, PAGE_READWRITE, &oldp);

    /* Concurrent VirtualProtect race: must never crash host or hang */
    SaFlipCtx ctx = { sa, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, sa_flip_thread, &ctx, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        WaitForSingleObject(ctx.ready, 2000);
        int ok_cnt = 0, av_cnt = 0;
        for (int i = 0; i < 200; i++) {
            g_veh_mode = 2;
            if (setjmp(g_veh_jb) == 0) {
                HANDLE h = CreateEventW(sa, TRUE, FALSE, NULL);
                g_veh_mode = 0;
                if (h) { ok_cnt++; CloseHandle(h); }
            } else {
                av_cnt++;
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ok_cnt + av_cnt > 0);
    }
    if (ctx.ready) CloseHandle(ctx.ready);
    VirtualFree(sa, 0, MEM_RELEASE);
}

int main(void)
{
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL);

    HMODULE shc = LoadLibraryA("shcore.dll");
    CHECK(shc != NULL);
    pCreateStmOverRas_t pCreate = shc ? (pCreateStmOverRas_t)GetProcAddress(shc, "CreateStreamOverRandomAccessStream") : NULL;
    CHECK(pCreate != NULL);

    if (pCreate) test_h12t10_stream_over_ras(pCreate);
    test_h11s1_p4_sa_read();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H12_W5B2_SHCORE_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H12_W5B2_SHCORE_1440 OK\n");
    return 0;
}
