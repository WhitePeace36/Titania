/* Bug Hunt 50 regression test (H50-AV-01/02/04/05/06/07/09):
 * - AV-01 comctl32 DPA/DSA: negative counts, bad headers/sources, and count shrink/grow races against Insert/Delete/Set
 *   (one snapshot of the header drives every size: no (count - i) underflow, no clone overflow)
 * - AV-02 NdrClient/ServerContextMarshall racing m->Buffer, CertSaveStore racing pbData, tab TCIF_PARAM racing mask,
 *   IAMFilterData::CreateFilterData (REGFILTER2 serialization) with bad pointers and a growing nMediaTypes
 * - AV-06 ndr full pointer tables / Mes handles, AV-09 GdipBitmap(Create)ApplyEffect bad roi/aux/outrc
 * - AV-04/05 smoke: LPC request/reply, exclusive TCP binds, MF event queue, BCryptCreateMultiHash
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <objbase.h>
#include <mfapi.h>
#include <mfobjects.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na;     /* PAGE_NOACCESS */
static BYTE *g_ro;     /* PAGE_READONLY */
static BYTE *g_edge;   /* read-write page followed by g_edge + 4096 PAGE_NOACCESS */
static BYTE *g_edge2;  /* another */

typedef struct { volatile LONG stop; void *volatile *slot; void *a, *b; } PtrFlip;
static DWORD WINAPI ptr_flip_proc(void *p)
{
    PtrFlip *f = (PtrFlip *)p;
    for (unsigned i = 0; !f->stop; i++) *f->slot = (i & 1) ? f->a : f->b;
    return 0;
}
typedef struct { volatile LONG stop; volatile LONG *slot; LONG a, b; } IntFlip;
static DWORD WINAPI int_flip_proc(void *p)
{
    IntFlip *f = (IntFlip *)p;
    for (unsigned i = 0; !f->stop; i++) *f->slot = (i & 1) ? f->a : f->b;
    return 0;
}

/* ---- AV-01: DPA / DSA ---- */
typedef struct { int count; void **ptrs; HANDLE heap; int grow, max; } T_DPA;
typedef struct { int count; void *data; int max, item_size, grow; } T_DSA;
/* comctl32 exports these by name to v6 users only (DSA_Clone): through the import library */
#define dCreate(n) ((T_DPA *)DPA_Create(n))
#define dDestroy(d) DPA_Destroy((HDPA)(d))
#define dIns(d, i, p) DPA_InsertPtr((HDPA)(d), (i), (p))
#define dDel(d, i) DPA_DeletePtr((HDPA)(d), (i))
#define dClone(d, e) ((T_DPA *)DPA_Clone((HDPA)(d), (HDPA)(e)))
#define sCreate(n, g) ((T_DSA *)DSA_Create((n), (g)))
#define sDestroy(d) DSA_Destroy((HDSA)(d))
#define sIns(d, i, p) DSA_InsertItem((HDSA)(d), (i), (p))
#define sSet(d, i, p) DSA_SetItem((HDSA)(d), (i), (p))
#define sDel(d, i) DSA_DeleteItem((HDSA)(d), (i))
#define sClone(d) ((T_DSA *)DSA_Clone((HDSA)(d)))
#define dSet(d, i, p) DPA_SetPtr((HDPA)(d), (i), (p))
#define dGrow(d, n) DPA_Grow((HDPA)(d), (n))
#define sGet(d, i, p) DSA_GetItem((HDSA)(d), (i), (p))

static void test_dpa_dsa(void)
{
    /* DPA: function, then a bad header */
    T_DPA *d = dCreate(4);
    for (INT_PTR i = 0; i < 6; i++) CHECK(dIns(d, 0x7FFF, (void *)(i + 1)) == (int)i, "DPA_InsertPtr %d", (int)i);
    CHECK(dIns(d, 2, (void *)0x99) == 2 && d->count == 7 && d->ptrs[2] == (void *)0x99 && d->ptrs[3] == (void *)3, "DPA insert middle");
    CHECK(dDel(d, 2) == (void *)0x99 && d->count == 6 && d->ptrs[2] == (void *)3, "DPA delete middle");
    T_DPA *cl = dClone(d, NULL);
    CHECK(cl && cl->count == 6 && cl->ptrs[5] == (void *)6, "DPA_Clone copy");
    if (cl) dDestroy(cl);
    int saved = d->count;
    d->count = -5;
    CHECK(dIns(d, 0, (void *)1) == -1, "DPA_InsertPtr negative count");
    CHECK(dDel(d, 0) == NULL, "DPA_DeletePtr negative count");
    CHECK(dClone(d, NULL) == NULL, "DPA_Clone negative count");
    CHECK(!dSet(d, 0, (void *)1), "DPA_SetPtr negative count");
    d->count = saved;
    CHECK(dSet(d, 1, (void *)0x77) && d->count == 6 && d->ptrs[1] == (void *)0x77, "DPA_SetPtr in range");
    CHECK(dSet(d, 9, (void *)0x88) && d->count == 10 && d->ptrs[9] == (void *)0x88 && d->ptrs[7] == NULL, "DPA_SetPtr grows, gap zeroed");
    void **real = d->ptrs;
    d->ptrs = (void **)g_ro;
    CHECK(!dSet(d, 1, NULL) && dIns(d, 1, NULL) == -1 && dDel(d, 1) == NULL, "DPA RO ptrs");
    d->ptrs = real;
    d->count = 6;
    CHECK(!dSet((T_DPA *)g_na, 0, NULL) && !dGrow((T_DPA *)g_na, 4), "DPA_SetPtr/Grow NA header");
    CHECK(dIns((T_DPA *)g_na, 0, NULL) == -1 && dDel((T_DPA *)g_na, 0) == NULL && dClone((T_DPA *)g_na, NULL) == NULL, "DPA NA header");
    CHECK(dIns((T_DPA *)g_ro, 0, NULL) == -1 && dDel((T_DPA *)g_ro, 0) == NULL, "DPA RO header");
    /* the count shrinks and grows under Insert/Delete (was: (count - i) underflow -> memmove of ~SIZE_MAX) */
    IntFlip f = { 0, (volatile LONG *)&d->count, 0, 6 };
    HANDLE th = CreateThread(NULL, 0, int_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 20000; i++) {
        dIns(d, 3, (void *)0x55);
        dDel(d, 4);
        dSet(d, 2, (void *)0x66);
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    /* grow flips to 0 while the array grows (was: rem / grow with the second read 0 -> SIGFPE) */
    IntFlip gf = { 0, (volatile LONG *)&d->grow, 0, 1 };
    th = CreateThread(NULL, 0, int_flip_proc, &gf, 0, NULL);
    for (int i = 0; i < 4000; i++) {
        d->count = 0;
        dIns(d, 0, (void *)1);
        dGrow(d, d->max + 1);
    }
    gf.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    d->count = 0;
    dDestroy(d);

    /* DSA */
    T_DSA *s = sCreate(sizeof(DWORD), 2);
    for (DWORD i = 0; i < 5; i++) CHECK(sIns(s, 0x7FFF, &i) == (int)i, "DSA_InsertItem %lu", (unsigned long)i);
    DWORD v = 0xAA;
    CHECK(sIns(s, 1, &v) == 1 && s->count == 6 && ((DWORD *)s->data)[1] == 0xAA && ((DWORD *)s->data)[2] == 1, "DSA insert middle");
    CHECK(sDel(s, 1) && s->count == 5 && ((DWORD *)s->data)[1] == 1, "DSA delete middle");
    v = 0xBB;
    CHECK(sSet(s, 8, &v) && s->count == 9 && ((DWORD *)s->data)[8] == 0xBB && ((DWORD *)s->data)[6] == 0, "DSA_SetItem grows, gap zeroed");
    T_DSA *sc = sClone(s);
    CHECK(sc && sc->count == 9 && ((DWORD *)sc->data)[8] == 0xBB, "DSA_Clone copy");
    if (sc) sDestroy(sc);
    CHECK(!sSet(s, 0, g_na) && sIns(s, 0, g_na) == -1, "DSA NA source");
    DWORD got = 0;
    CHECK(sGet(s, 8, &got) && got == 0xBB, "DSA_GetItem");
    CHECK(!sGet(s, 8, g_ro) && !sGet(s, 9, &got) && !sGet((T_DSA *)g_na, 0, &got), "DSA_GetItem RO dst / range / NA header");
    saved = s->count;
    s->count = -3;
    CHECK(sIns(s, 0, &v) == -1 && !sDel(s, 0) && !sSet(s, 0, &v) && sClone(s) == NULL, "DSA negative count");
    s->count = saved;
    int isz = s->item_size;
    s->item_size = 0;
    CHECK(!sSet(s, 0, &v) && sIns(s, 0, &v) == -1 && !sDel(s, 0) && sClone(s) == NULL && !sGet(s, 0, &got), "DSA zero item size");
    s->item_size = -1;
    CHECK(!sGet(s, 0, &got), "DSA_GetItem negative item size");
    s->item_size = isz;
    CHECK(sIns((T_DSA *)g_na, 0, &v) == -1 && !sDel((T_DSA *)g_na, 0) && !sSet((T_DSA *)g_na, 0, &v) && sClone((T_DSA *)g_na) == NULL, "DSA NA header");
    CHECK(sIns((T_DSA *)g_ro, 0, &v) == -1 && !sDel((T_DSA *)g_ro, 0) && !sSet((T_DSA *)g_ro, 0, &v), "DSA RO header");
    IntFlip g = { 0, (volatile LONG *)&s->count, 0, 9 };
    th = CreateThread(NULL, 0, int_flip_proc, &g, 0, NULL);
    for (int i = 0; i < 20000; i++) {
        sIns(s, 4, &v);
        sDel(s, 5);
        sSet(s, 2, &v);
    }
    g.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    /* grow flips to 0 while the array grows (SIGFPE), item_size shrinks under Insert (heap overrun) */
    IntFlip sg = { 0, (volatile LONG *)&s->grow, 0, 1 };
    th = CreateThread(NULL, 0, int_flip_proc, &sg, 0, NULL);
    for (int i = 0; i < 4000; i++) {
        s->count = s->max;
        sIns(s, 0, &v);
    }
    sg.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    s->count = 0;
    sDestroy(s);
}

/* ---- AV-02 / AV-06: rpcrt4 ---- */
typedef struct {
    void *RpcMsg;
    unsigned char *Buffer;
    unsigned char *BufferStart;
    unsigned char *BufferEnd;
    unsigned char *BufferMark;
    unsigned long BufferLength;
    unsigned long MemorySize;
    unsigned char *Memory;
    int IsClient;
    int Pad[64];
} MIDL_STUB_MSG_T;

static jmp_buf g_jmp;
static volatile LONG g_armed;
static volatile DWORD g_code;
static LONG CALLBACK rpc_veh(PEXCEPTION_POINTERS ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_armed && (c == 87u || c == 1783u || c == 14u /* RPC_S_OUT_OF_MEMORY */)) {
        g_code = c;
        g_armed = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define CATCH_RPC(code_var, stmt) do { \
    g_code = 0; \
    if (setjmp(g_jmp) == 0) { g_armed = 1; stmt; g_armed = 0; } \
    (code_var) = g_code; \
} while (0)

typedef void (WINAPI *pCliMarsh)(MIDL_STUB_MSG_T *, void *, int);
typedef void (WINAPI *pSrvMarsh)(MIDL_STUB_MSG_T *, void *, void *);
typedef void *(WINAPI *pXlatInit)(ULONG, int);
typedef void (WINAPI *pXlatFree)(void *);
typedef int (WINAPI *pQueryPtr)(void *, void *, unsigned char, ULONG *);
typedef int (WINAPI *pQueryRef)(void *, ULONG, unsigned char, void **);
typedef void (WINAPI *pInsertRef)(void *, ULONG, void *);
typedef int (WINAPI *pFpFree)(void *, void *);
typedef void (WINAPI *mes_alloc_t)(void *, char **, unsigned int *);
typedef void (WINAPI *mes_write_t)(void *, char *, unsigned int);
typedef LONG (WINAPI *pMesEncCreate)(void *, mes_alloc_t, mes_write_t, void **);
typedef LONG (WINAPI *pMesFree)(void *);
static void WINAPI mes_alloc(void *st, char **b, unsigned int *n) { (void)st; (void)b; (void)n; }
static void WINAPI mes_write(void *st, char *b, unsigned int n) { (void)st; (void)b; (void)n; }

static void test_ndr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    pCliMarsh cli = (pCliMarsh)(void *)GetProcAddress(rpc, "NdrClientContextMarshall");
    pSrvMarsh srv = (pSrvMarsh)(void *)GetProcAddress(rpc, "NdrServerContextMarshall");
    pXlatInit xinit = (pXlatInit)(void *)GetProcAddress(rpc, "NdrFullPointerXlatInit");
    pXlatFree xfree = (pXlatFree)(void *)GetProcAddress(rpc, "NdrFullPointerXlatFree");
    pQueryPtr qptr = (pQueryPtr)(void *)GetProcAddress(rpc, "NdrFullPointerQueryPointer");
    pQueryRef qref = (pQueryRef)(void *)GetProcAddress(rpc, "NdrFullPointerQueryRefId");
    pInsertRef iref = (pInsertRef)(void *)GetProcAddress(rpc, "NdrFullPointerInsertRefId");
    pFpFree fpfree = (pFpFree)(void *)GetProcAddress(rpc, "NdrFullPointerFree");
    pMesEncCreate mcreate = (pMesEncCreate)(void *)GetProcAddress(rpc, "MesEncodeIncrementalHandleCreate");
    pMesFree mfree = (pMesFree)(void *)GetProcAddress(rpc, "MesHandleFree");
    CHECK(cli && srv && xinit && xfree && qptr && qref && iref && fpfree && mcreate && mfree, "rpcrt4 exports");
    if (!cli || !srv || !xinit || !xfree || !qptr || !qref || !iref || !fpfree || !mcreate || !mfree) return;
    void *veh = AddVectoredExceptionHandler(1, rpc_veh);

    static unsigned char buf[4096];
    MIDL_STUB_MSG_T m;
    DWORD code = 0;
    memset(&m, 0, sizeof m);
    memset(buf, 0xCC, sizeof buf);
    m.Buffer = buf + 1;
    CATCH_RPC(code, cli(&m, NULL, 0));
    CHECK(code == 0 && m.Buffer == buf + 24 && buf[1] == 0 && buf[3] == 0 && buf[4] == 0 && buf[23] == 0 && buf[24] == 0xCC,
          "NdrClientContextMarshall pads and writes 20 (code %lu)", (unsigned long)code);
    memset(buf, 0xCC, sizeof buf);
    m.Buffer = buf + 2;
    CATCH_RPC(code, srv(&m, NULL, NULL));
    CHECK(code == 0 && m.Buffer == buf + 24 && buf[2] == 0 && buf[23] == 0, "NdrServerContextMarshall (code %lu)", (unsigned long)code);
    /* m->Buffer moves between a good buffer and an unmapped page under the marshal (was: probe the one, zero the other) */
    PtrFlip f = { 0, (void *volatile *)&m.Buffer, buf + 1, g_na + 1 };
    HANDLE th = CreateThread(NULL, 0, ptr_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 20000; i++) {
        m.Buffer = buf + 1;   /* (a marshal moves it on) */
        CATCH_RPC(code, (i & 1) ? cli(&m, NULL, 0) : srv(&m, NULL, NULL));
        CHECK(code == 0 || code == 1783u, "context marshal race code %lu", (unsigned long)code);
        if (code != 0 && code != 1783u) break;
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    /* full pointer tables */
    void *t = xinit(0, 1);
    CHECK(t != NULL, "NdrFullPointerXlatInit");
    if (t) {
        ULONG id = 0, id2 = 0;
        int x = 0;
        CHECK(qptr(t, &x, 1, &id) == 0 && id != 0, "QueryPointer new");
        CHECK(qptr(t, &x, 1, &id2) == 1 && id2 == id, "QueryPointer known");
        void *pp = NULL;
        CHECK(qref(t, id, 2, &pp) == 0 && pp == &x, "QueryRefId known");
        CHECK(qref(t, 77, 1, &pp) == 0 && pp == NULL, "QueryRefId new");
        iref(t, 77, &id2);
        CHECK(qref(t, 77, 1, &pp) == 1 && pp == &id2, "InsertRefId");
        CHECK(fpfree(t, &x) == 1 && fpfree(t, &x) == 0, "NdrFullPointerFree");
        xfree(t);
    }
    void *mh = NULL;
    CHECK(mcreate(NULL, mes_alloc, mes_write, &mh) == 0 && mh, "MesEncodeIncrementalHandleCreate");
    if (mh) CHECK(mfree(mh) == 0, "MesHandleFree");
    CHECK(mcreate(NULL, mes_alloc, mes_write, (void **)g_ro) != 0, "MesEncodeIncrementalHandleCreate RO out");
    RemoveVectoredExceptionHandler(veh);
}

/* ---- AV-02: CertSaveStore MEMORY ---- */
static void test_cert_save(void)
{
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore memory");
    if (!st) return;
    CRYPT_DATA_BLOB b = { 0, NULL };
    CHECK(CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &b, 0) && b.cbData > 0, "size query");
    DWORD need = b.cbData;
    static BYTE out[4096];
    b.cbData = sizeof out; b.pbData = g_na;
    CHECK(!CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &b, 0), "NA pbData");
    b.cbData = sizeof out; b.pbData = out;
    CHECK(CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &b, 0) && b.cbData == need, "save");
    /* pbData flips between a good buffer and an unmapped page (was: probe the one, memcpy into the other) */
    PtrFlip f = { 0, (void *volatile *)&b.pbData, out, g_na };
    HANDLE th = CreateThread(NULL, 0, ptr_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 20000; i++) {
        b.cbData = sizeof out;
        CertSaveStore(st, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, &b, 0);
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CertCloseStore(st, 0);
}

/* ---- AV-02: tab TCIF_PARAM ---- */
static void test_tab(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);
    HWND h = CreateWindowExA(0, WC_TABCONTROLA, "", WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "tab window");
    if (!h) return;
    CHECK(SendMessageA(h, TCM_SETITEMEXTRA, 32, 0), "TCM_SETITEMEXTRA");
    /* the 32 extra bytes run from lParam into the unmapped page: 8 readable */
    TCITEMA *ti = (TCITEMA *)(g_edge + 4096 - 8 - offsetof(TCITEMA, lParam));
    memset(ti, 0, offsetof(TCITEMA, lParam) + 8);
    ti->mask = TCIF_PARAM;
    CHECK(SendMessageA(h, TCM_INSERTITEMA, 0, (LPARAM)ti) == -1, "TCIF_PARAM past the readable bytes");
    ti->mask = 0;
    CHECK(SendMessageA(h, TCM_INSERTITEMA, 0, (LPARAM)ti) == 0, "no TCIF_PARAM inserts");
    /* mask gains TCIF_PARAM after the check (was: memcpy of the unreadable extra bytes) */
    IntFlip f = { 0, (volatile LONG *)&ti->mask, 0, TCIF_PARAM };
    HANDLE th = CreateThread(NULL, 0, int_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 5000; i++) {
        SendMessageA(h, TCM_INSERTITEMA, 0, (LPARAM)ti);
        if ((i & 63) == 63) SendMessageA(h, TCM_DELETEALLITEMS, 0, 0);
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    /* TCM_GETITEM / TCM_SETITEM: the same mask race (was: probe without TCIF_PARAM, memcpy with it) */
    SendMessageA(h, TCM_DELETEALLITEMS, 0, 0);
    ti->mask = 0;
    CHECK(SendMessageA(h, TCM_INSERTITEMA, 0, (LPARAM)ti) == 0, "item for get/set");
    ti->mask = TCIF_PARAM;
    CHECK(!SendMessageA(h, TCM_GETITEMA, 0, (LPARAM)ti) && !SendMessageA(h, TCM_SETITEMA, 0, (LPARAM)ti), "get/set past the readable bytes");
    f.stop = 0;
    th = CreateThread(NULL, 0, int_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 5000; i++) {
        SendMessageA(h, TCM_GETITEMA, 0, (LPARAM)ti);
        SendMessageA(h, TCM_SETITEMA, 0, (LPARAM)ti);
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    DestroyWindow(h);
}

/* ---- AV-02: IAMFilterData::CreateFilterData serializes the program's REGFILTER2 ---- */
typedef struct { const GUID *maj, *min; } T_PINTYPE;
typedef struct { DWORD dwFlags; UINT cInstances, nMediaTypes; const T_PINTYPE *lpMediaType; UINT nMediums; const void *lpMedium; const GUID *clsPinCategory; } T_PIN2;
typedef struct { DWORD dwVersion, dwMerit; ULONG cPins2; const T_PIN2 *rgPins2; } T_RF2;
static const GUID CLSID_FilterMapper2_ = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const GUID IID_IAMFilterData_ = { 0x97f7c4d4, 0x547b, 0x4a5f, { 0x83, 0x32, 0x53, 0x64, 0x30, 0xad, 0x2e, 0x4d } };
static void test_filter_data(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *fd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterMapper2_, NULL, CLSCTX_INPROC_SERVER, &IID_IAMFilterData_, &fd);
    CHECK(hr == S_OK && fd, "IAMFilterData 0x%lx", (unsigned long)hr);
    if (!fd) return;
    void **vt = *(void ***)fd;
    typedef HRESULT (WINAPI *pCreate)(void *, const T_RF2 *, BYTE **, ULONG *);
    typedef ULONG (WINAPI *pRel)(void *);
    pCreate create = (pCreate)vt[4];
    /* the media types end where the unmapped page begins */
    T_PINTYPE *types = (T_PINTYPE *)(g_edge2 + 4096 - sizeof(T_PINTYPE));
    types->maj = &GUID_NULL; types->min = &GUID_NULL;
    T_PIN2 pin = { 0, 1, 1, types, 0, NULL, NULL };
    T_RF2 rf = { 2, 0x200000, 1, &pin };
    BYTE *blob = NULL;
    ULONG cb = 0;
    CHECK(create(fd, &rf, &blob, &cb) == S_OK && blob && cb > 0, "CreateFilterData");
    CoTaskMemFree(blob);
    pin.lpMediaType = (const T_PINTYPE *)g_na;
    CHECK(create(fd, &rf, &blob, &cb) == E_POINTER, "CreateFilterData NA media types");
    pin.lpMediaType = types;
    rf.rgPins2 = (const T_PIN2 *)g_na;
    CHECK(create(fd, &rf, &blob, &cb) == E_POINTER, "CreateFilterData NA pins");
    rf.rgPins2 = &pin;
    CHECK(create(fd, (const T_RF2 *)g_na, &blob, &cb) == E_POINTER, "CreateFilterData NA REGFILTER2");
    /* nMediaTypes grows after the check (was: a loop past the probed types) */
    IntFlip f = { 0, (volatile LONG *)&pin.nMediaTypes, 1, 100000 };
    HANDLE th = CreateThread(NULL, 0, int_flip_proc, &f, 0, NULL);
    for (int i = 0; i < 5000; i++) {
        blob = NULL;
        hr = create(fd, &rf, &blob, &cb);
        CHECK(hr == S_OK || hr == E_POINTER, "CreateFilterData race 0x%lx", (unsigned long)hr);
        if (hr == S_OK) CoTaskMemFree(blob);
        if (hr != S_OK && hr != E_POINTER) break;
    }
    f.stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    ((pRel)vt[2])(fd);
}

/* ---- AV-09: GdipBitmap(Create)ApplyEffect ---- */
typedef struct { UINT32 v; void *cb; BOOL a, b; } GpSI;
static void test_gdip_effect(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    typedef int (WINAPI *pStartup)(ULONG_PTR *, const GpSI *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *pDispose)(void *);
    typedef int (WINAPI *pCreateFx)(GUID, void **);
    typedef int (WINAPI *pDeleteFx)(void *);
    typedef int (WINAPI *pSetFx)(void *, const void *, UINT);
    typedef int (WINAPI *pApply)(void *, void *, RECT *, BOOL, void **, INT *);
    typedef int (WINAPI *pCApply)(void **, INT, void *, RECT *, RECT *, void **, BOOL, void **, INT *);
    pStartup st = (pStartup)(void *)GetProcAddress(gp, "GdiplusStartup");
    pShutdown sd = (pShutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    pCreateBmp cb = (pCreateBmp)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pDispose disp = (pDispose)(void *)GetProcAddress(gp, "GdipDisposeImage");
    pCreateFx cfx = (pCreateFx)(void *)GetProcAddress(gp, "GdipCreateEffect");
    pDeleteFx dfx = (pDeleteFx)(void *)GetProcAddress(gp, "GdipDeleteEffect");
    pSetFx sfx = (pSetFx)(void *)GetProcAddress(gp, "GdipSetEffectParameters");
    pApply ap = (pApply)(void *)GetProcAddress(gp, "GdipBitmapApplyEffect");
    pCApply cap = (pCApply)(void *)GetProcAddress(gp, "GdipBitmapCreateApplyEffect");
    CHECK(st && sd && cb && disp && cfx && dfx && sfx && ap && cap, "gdiplus exports");
    if (!st || !sd || !cb || !disp || !cfx || !dfx || !sfx || !ap || !cap) return;
    ULONG_PTR tok = 0;
    GpSI si = { 1, NULL, FALSE, FALSE };
    CHECK(st(&tok, &si, NULL) == 0, "GdiplusStartup");
    static const GUID BlurGuid = { 0x633c80a4, 0x1843, 0x482b, { 0x9e, 0xf2, 0xbe, 0x28, 0x34, 0xc5, 0xfd, 0xd4 } };
    void *bmp = NULL, *fx = NULL, *out = NULL;
    CHECK(cb(8, 8, 0, 0x0026200A, NULL, &bmp) == 0 && bmp, "bitmap");
    CHECK(cfx(BlurGuid, &fx) == 0 && fx, "effect");
    struct { float r; BOOL expand; } prm = { 2.0f, FALSE };
    CHECK(sfx(fx, &prm, sizeof prm) == 0, "params");
    RECT roi = { 1, 1, 7, 7 };
    void *aux = (void *)1;
    INT auxsize = 5;
    CHECK(ap(bmp, fx, (RECT *)g_na, FALSE, NULL, NULL) == 2, "ApplyEffect NA roi");
    CHECK(ap(bmp, fx, &roi, FALSE, (void **)g_ro, NULL) == 2, "ApplyEffect RO aux");
    CHECK(ap(bmp, fx, &roi, FALSE, NULL, (INT *)g_na) == 2, "ApplyEffect NA auxsize");
    CHECK(ap(bmp, fx, (RECT *)g_na, FALSE, &aux, (INT *)g_ro) == 2 && aux == (void *)1, "ApplyEffect bad roi/auxsize leaves aux");
    CHECK(ap(bmp, fx, &roi, FALSE, &aux, &auxsize) == 0 && aux == NULL && auxsize == 0, "ApplyEffect");
    RECT orc = { 0 };
    CHECK(cap((void **)g_na, 1, fx, NULL, &orc, &out, FALSE, NULL, NULL) == 2, "CreateApplyEffect NA inputs");
    CHECK(cap(&bmp, 1, fx, (RECT *)g_na, &orc, &out, FALSE, NULL, NULL) == 2, "CreateApplyEffect NA roi");
    CHECK(cap(&bmp, 1, fx, NULL, (RECT *)g_ro, &out, FALSE, NULL, NULL) == 2, "CreateApplyEffect RO outrc");
    CHECK(cap(&bmp, 1, fx, NULL, &orc, &out, FALSE, (void **)g_ro, NULL) == 2, "CreateApplyEffect RO aux");
    CHECK(cap(&bmp, 1, fx, &roi, &orc, &out, FALSE, NULL, NULL) == 0 && out && orc.left == 1 && orc.right == 7 && orc.bottom == 7,
          "CreateApplyEffect");
    if (out) disp(out);
    dfx(fx);
    disp(bmp);
    sd(tok);
}

/* ---- AV-04/05 smoke ---- */
typedef LONG NTSTATUS_;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;
typedef struct {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    struct { HANDLE p, t; } ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;
typedef struct { PORT_MSG_ hdr; BYTE body[64]; } PORT_BUF_;
typedef NTSTATUS_ (WINAPI *fn_NtCreatePort)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtConnectPort)(HANDLE *, const US_ *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAcceptConnectPort)(HANDLE *, ULONG_PTR, PORT_MSG_ *, BOOLEAN, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCompleteConnectPort)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtRequestWaitReplyPort)(HANDLE, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReceivePort)(HANDLE, ULONG_PTR *, PORT_MSG_ *, PORT_MSG_ *);
static fn_NtListenPort pListen;
static fn_NtAcceptConnectPort pAccept;
static fn_NtCompleteConnectPort pComplete;
static fn_NtRequestWaitReplyPort pRequest;
typedef struct { HANDLE listen, comm; } AcceptArg;
static DWORD WINAPI accept_proc(void *p)
{
    AcceptArg *a = (AcceptArg *)p;
    PORT_BUF_ req;
    memset(&req, 0, sizeof req);
    if (pListen(a->listen, &req.hdr) || pAccept(&a->comm, 0, &req.hdr, TRUE, NULL, NULL) || pComplete(a->comm)) return 1;
    return 0;
}
typedef struct { HANDLE port; DWORD tag; NTSTATUS_ st; DWORD got; } ReqArg;
static DWORD WINAPI req_proc(void *p)
{
    ReqArg *a = (ReqArg *)p;
    PORT_BUF_ req, rep;
    memset(&req, 0, sizeof req);
    memset(&rep, 0, sizeof rep);
    req.hdr.u1.s1.DataLength = 4;
    req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(req.body, &a->tag, 4);
    a->st = pRequest(a->port, &req.hdr, &rep.hdr);
    memcpy(&a->got, rep.body, 4);
    return 0;
}
static void test_lpc(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreatePort pCreate = (fn_NtCreatePort)(void *)GetProcAddress(nt, "NtCreatePort");
    fn_NtConnectPort pConnect = (fn_NtConnectPort)(void *)GetProcAddress(nt, "NtConnectPort");
    fn_NtReplyPort pReply = (fn_NtReplyPort)(void *)GetProcAddress(nt, "NtReplyPort");
    fn_NtReplyWaitReceivePort pRecv = (fn_NtReplyWaitReceivePort)(void *)GetProcAddress(nt, "NtReplyWaitReceivePort");
    pListen = (fn_NtListenPort)(void *)GetProcAddress(nt, "NtListenPort");
    pAccept = (fn_NtAcceptConnectPort)(void *)GetProcAddress(nt, "NtAcceptConnectPort");
    pComplete = (fn_NtCompleteConnectPort)(void *)GetProcAddress(nt, "NtCompleteConnectPort");
    pRequest = (fn_NtRequestWaitReplyPort)(void *)GetProcAddress(nt, "NtRequestWaitReplyPort");
    CHECK(pCreate && pConnect && pReply && pRecv && pListen && pAccept && pComplete && pRequest, "LPC exports");
    if (!pCreate || !pConnect || !pReply || !pRecv || !pListen || !pAccept || !pComplete || !pRequest) return;
    WCHAR name[96];
    wsprintfW(name, L"\\BaseNamedObjects\\H50AvPort_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(lstrlenW(name) * 2), (USHORT)((lstrlenW(name) + 1) * 2), name };
    OA_ oa = { sizeof(OA_), NULL, &us, 0, NULL, NULL };
    HANDLE listen = NULL, port = NULL;
    NTSTATUS_ s = pCreate(&listen, &oa, 64, sizeof(PORT_BUF_), NULL);
    CHECK(s == 0 && listen, "NtCreatePort 0x%lx", (unsigned long)s);
    if (s || !listen) return;
    AcceptArg aa = { listen, NULL };
    HANDLE ath = CreateThread(NULL, 0, accept_proc, &aa, 0, NULL);
    SECURITY_QUALITY_OF_SERVICE q = { sizeof q, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    ULONG maxm = 0;
    s = pConnect(&port, &us, &q, NULL, NULL, &maxm, NULL, NULL);
    WaitForSingleObject(ath, 5000);
    CloseHandle(ath);
    CHECK(s == 0 && port && aa.comm, "NtConnectPort 0x%lx", (unsigned long)s);
    for (DWORD i = 0; s == 0 && port && aa.comm && i < 50; i++) {
        ReqArg ra = { port, 0x500 + i, -1, 0 };
        HANDLE th = CreateThread(NULL, 0, req_proc, &ra, 0, NULL);
        PORT_BUF_ rec;
        memset(&rec, 0, sizeof rec);
        ULONG_PTR ctx = 0;
        NTSTATUS_ rs = pRecv(listen, &ctx, NULL, &rec.hdr);
        DWORD tag = 0;
        memcpy(&tag, rec.body, 4);
        tag ^= 0xFFFF;
        memcpy(rec.body, &tag, 4);
        NTSTATUS_ ps = rs ? rs : pReply(aa.comm, &rec.hdr);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(rs == 0 && ps == 0 && ra.st == 0 && ra.got == ((0x500 + i) ^ 0xFFFF), "LPC round trip %lu: 0x%lx 0x%lx 0x%lx", (unsigned long)i,
              (unsigned long)rs, (unsigned long)ps, (unsigned long)ra.st);
    }
    if (port) CloseHandle(port);
    if (aa.comm) CloseHandle(aa.comm);
    CloseHandle(listen);
}

static void test_excl_bind(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET a = socket(AF_INET, SOCK_STREAM, 0), b = socket(AF_INET, SOCK_STREAM, 0);
    BOOL on = TRUE;
    setsockopt(a, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&on, sizeof on);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof sa;
    CHECK(bind(a, (struct sockaddr *)&sa, sizeof sa) == 0 && getsockname(a, (struct sockaddr *)&sa, &len) == 0, "exclusive bind");
    int r = bind(b, (struct sockaddr *)&sa, sizeof sa);
    int e = WSAGetLastError();
    CHECK(r == SOCKET_ERROR && (e == WSAEADDRINUSE || e == WSAEACCES), "second bind on an exclusive port: %d %d", r, e);
    closesocket(a);
    closesocket(b);
    WSACleanup();
}

static void test_mf_queue(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pCreateQ)(IMFMediaEventQueue **);
    pStartup st = (pStartup)(void *)GetProcAddress(mf, "MFStartup");
    pShutdown sd = (pShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    pCreateQ cq = (pCreateQ)(void *)GetProcAddress(mf, "MFCreateEventQueue");
    CHECK(st && sd && cq, "mfplat exports");
    if (!st || !sd || !cq) return;
    st(MF_VERSION, 0);
    IMFMediaEventQueue *q = NULL;
    CHECK(cq(&q) == S_OK && q, "MFCreateEventQueue");
    if (q) {
        for (int i = 0; i < 100; i++) CHECK(IMFMediaEventQueue_QueueEventParamVar(q, MEUnknown, &GUID_NULL, S_OK, NULL) == S_OK, "QueueEvent %d", i);
        int got = 0;
        IMFMediaEvent *ev = NULL;
        while (IMFMediaEventQueue_GetEvent(q, MF_EVENT_FLAG_NO_WAIT, &ev) == S_OK) { got++; IMFMediaEvent_Release(ev); }
        CHECK(got == 100, "GetEvent drained %d", got);
        IMFMediaEventQueue_Shutdown(q);
        IMFMediaEventQueue_Release(q);
    }
    sd();
}

static void test_multihash(void)
{
    typedef NTSTATUS_ (WINAPI *pCreateMH)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    pCreateMH cmh = (pCreateMH)(void *)GetProcAddress(GetModuleHandleA("bcrypt.dll"), "BCryptCreateMultiHash");
    CHECK(cmh != NULL, "BCryptCreateMultiHash export");
    BCRYPT_ALG_HANDLE alg = NULL;
    if (!cmh || BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_HASH_REUSABLE_FLAG)) { CHECK(0, "SHA256 provider"); return; }
    for (int i = 0; i < 50; i++) {
        BCRYPT_HASH_HANDLE h = NULL;
        NTSTATUS_ s = cmh(alg, &h, 4, NULL, 0, NULL, 0, 0);
        CHECK(s == 0 && h, "BCryptCreateMultiHash 0x%lx", (unsigned long)s);
        if (h) CHECK(BCryptDestroyHash(h) == 0, "destroy multihash");
    }
    CHECK(cmh(alg, (BCRYPT_HASH_HANDLE *)g_ro, 2, NULL, 0, NULL, 0, 0) != 0, "BCryptCreateMultiHash RO out");
    BCryptCloseAlgorithmProvider(alg, 0);
}

int main(void)
{
    DWORD old = 0;
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_edge = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_edge2 = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_na || !g_ro || !g_edge || !g_edge2 || !VirtualProtect(g_edge + 4096, 4096, PAGE_NOACCESS, &old) ||
        !VirtualProtect(g_edge2 + 4096, 4096, PAGE_NOACCESS, &old)) {
        fprintf(stderr, "TEST_H50_P0_AV1_2_1440 FAILED (setup)\n");
        return 1;
    }
    test_dpa_dsa();
    test_ndr();
    test_cert_save();
    test_tab();
    test_filter_data();
    test_gdip_effect();
    test_lpc();
    test_excl_bind();
    test_mf_queue();
    test_multihash();
    if (g_fail) {
        fprintf(stderr, "TEST_H50_P0_AV1_2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H50_P0_AV1_2_1440 OK\n");
    return 0;
}
