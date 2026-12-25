/*
 * Hunt-13 Wave 8B (OLE32 & OLEAut32):
 *   H13O-1  [P0] src/ole32_ext.cpp:     SNB_UserSize/SNB_UserMarshal probes & single-pass TOCTOU snapshot
 *   H13O-8  [P1] src/ole32_propset.cpp: PropSetStg probes, CallOut, slot probes, SEH unwind cleanup
 *   H13O-13 [P2] src/ole32_ext.cpp:     DataCache::Draw/SetAdvise, OleConvertIStorageToOLESTREAM, STGMEDIUM_UserUnmarshal unwind/probes
 *   H13O-15 [P2] src/ole32_ole1.cpp, ole32_ole.cpp, oleaut32.cpp, oleaut32_ext.cpp: SEH unwind cleanup across AppCall
 *   H13O-16 [P2] src/ole32_ext.cpp, ole32_ole1.cpp: tt_code_callable NX callback guards
 *   H13O-18 [P3] src/oleaut32_ext.cpp, oleaut32_typelib.cpp: CreateTypeInfoImpl probes & nothrow new
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oaidl.h>
#include <ocidl.h>
#include <propidl.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------ GUIDs */
static const GUID kCLSID_Null = { 0, 0, 0, { 0 } };
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_ILockBytes = { 0x0000000a, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IStorage = { 0x0000000b, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IStream = { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IMallocSpy = { 0x0000001d, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IAdviseSink = { 0x0000010f, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IViewObject = { 0x0000010d, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IOleCache = { 0x0000011e, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_ITypeInfo = { 0x00020401, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IRecordInfo = { 0x0000002f, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IPicture = { 0x7BF80980, 0xBF32, 0x101A, { 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB } };
static const GUID kFMTID_Summary = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };

/* ------------------------------------------------------------------ SEH catch helper */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_want = 0;
static volatile DWORD g_seh_got = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid && g_seh_want != 0) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (g_seh_want == 0xFFFFFFFFu || code == g_seh_want) {
            g_seh_got = code;
            g_seh_want = 0;
            longjmp(g_seh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define SEH_ARM(code) do { g_seh_got = 0; g_seh_tid = GetCurrentThreadId(); g_seh_want = (code); } while (0)
#define SEH_DISARM()  do { g_seh_want = 0; } while (0)

static void *g_noaccess = NULL;
static unsigned char *g_rw_data = NULL;

/* ------------------------------------------------------------------ Dynamic APIs */
typedef ULONG (WINAPI *pfn_SNB_UserSize)(ULONG *, ULONG, SNB *);
typedef unsigned char *(WINAPI *pfn_SNB_UserMarshal)(ULONG *, unsigned char *, SNB *);
typedef unsigned char *(WINAPI *pfn_SNB_UserUnmarshal)(ULONG *, unsigned char *, SNB *);
typedef void (WINAPI *pfn_SNB_UserFree)(ULONG *, SNB *);
typedef ULONG (WINAPI *pfn_STGMEDIUM_UserSize)(ULONG *, ULONG, STGMEDIUM *);
typedef unsigned char *(WINAPI *pfn_STGMEDIUM_UserMarshal)(ULONG *, unsigned char *, STGMEDIUM *);
typedef unsigned char *(WINAPI *pfn_STGMEDIUM_UserUnmarshal)(ULONG *, unsigned char *, STGMEDIUM *);
typedef void (WINAPI *pfn_STGMEDIUM_UserFree)(ULONG *, STGMEDIUM *);
typedef HRESULT (WINAPI *pfn_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_StgCreatePropSetStg)(IStorage *, DWORD, IPropertySetStorage **);
typedef HRESULT (WINAPI *pfn_StgOpenPropStg)(IUnknown *, const FMTID *, DWORD, DWORD, IPropertyStorage **);
typedef HRESULT (WINAPI *pfn_CreateDataCache)(IUnknown *, REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *pfn_OleConvertIStorageToOLESTREAM)(IStorage *, LPOLESTREAM);
typedef HRESULT (WINAPI *pfn_OleConvertOLESTREAMToIStorage)(LPOLESTREAM, IStorage *, const DVTARGETDEVICE *);
typedef HRESULT (WINAPI *pfn_OleConvertOLESTREAMToIStorageEx)(LPOLESTREAM, IStorage *, CLIPFORMAT *, LONG *, LONG *, DWORD *, STGMEDIUM *);
typedef HRESULT (WINAPI *pfn_ReadFmtUserTypeStg)(IStorage *, CLIPFORMAT *, LPOLESTR *);
typedef HRESULT (WINAPI *pfn_CoRegisterMallocSpy)(IMallocSpy *);
typedef HRESULT (WINAPI *pfn_CoRevokeMallocSpy)(void);
typedef BOOL (WINAPI *pfn_StgConvertPropertyToVariant)(const void *, USHORT, PROPVARIANT *, void *);
typedef HRESULT (WINAPI *pfn_OleSavePictureFile)(IDispatch *, BSTR);
typedef HRESULT (WINAPI *pfn_CreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
typedef HRESULT (WINAPI *pfn_VariantCopy)(VARIANT *, const VARIANT *);

static pfn_SNB_UserSize f_SNB_UserSize;
static pfn_SNB_UserMarshal f_SNB_UserMarshal;
static pfn_SNB_UserUnmarshal f_SNB_UserUnmarshal;
static pfn_SNB_UserFree f_SNB_UserFree;
static pfn_STGMEDIUM_UserSize f_STGMEDIUM_UserSize;
static pfn_STGMEDIUM_UserMarshal f_STGMEDIUM_UserMarshal;
static pfn_STGMEDIUM_UserUnmarshal f_STGMEDIUM_UserUnmarshal;
static pfn_STGMEDIUM_UserFree f_STGMEDIUM_UserFree;
static pfn_StgCreateDocfileOnILockBytes f_StgCreateDocfileOnILockBytes;
static pfn_StgCreatePropSetStg f_StgCreatePropSetStg;
static pfn_StgOpenPropStg f_StgOpenPropStg;
static pfn_CreateDataCache f_CreateDataCache;
static pfn_OleConvertIStorageToOLESTREAM f_OleConvertIStorageToOLESTREAM;
static pfn_OleConvertOLESTREAMToIStorage f_OleConvertOLESTREAMToIStorage;
static pfn_OleConvertOLESTREAMToIStorageEx f_OleConvertOLESTREAMToIStorageEx;
static pfn_ReadFmtUserTypeStg f_ReadFmtUserTypeStg;
static pfn_CoRegisterMallocSpy f_CoRegisterMallocSpy;
static pfn_CoRevokeMallocSpy f_CoRevokeMallocSpy;
static pfn_StgConvertPropertyToVariant f_StgConvertPropertyToVariant;
static pfn_OleSavePictureFile f_OleSavePictureFile;
static pfn_CreateTypeLib2 f_CreateTypeLib2;
static pfn_VariantCopy f_VariantCopy;

/* ================================================================== H13O-1: SNB_UserSize / SNB_UserMarshal */

typedef struct {
    volatile LONG stop;
    WCHAR buf[64];
} SnbRaceCtx;

static DWORD WINAPI snb_mutator_thread(LPVOID arg)
{
    SnbRaceCtx *c = (SnbRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->buf[2] = (i++ & 1) ? L'B' : 0;
    }
    return 0;
}

static void test_h13o_1_snb(void)
{
    ULONG flags = MAKELONG(MSHCTX_LOCAL, 0);
    unsigned char wire[512];

    /* Unmapped psnb -> RPC_X_BAD_STUB_DATA (1783) */
    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserSize(&flags, 0, (SNB *)g_noaccess);
        SEH_DISARM();
        CHECK(0, "H13O-1 SNB_UserSize unmapped psnb should raise");
    } else {
        CHECK(g_seh_got == 1783u, "H13O-1 SNB_UserSize unmapped psnb got 0x%lx", (unsigned long)g_seh_got);
    }

    SNB bad_arr = (SNB)g_noaccess;
    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserSize(&flags, 0, &bad_arr);
        SEH_DISARM();
        CHECK(0, "H13O-1 SNB_UserSize unmapped *psnb should raise");
    } else {
        CHECK(g_seh_got == 1783u, "H13O-1 SNB_UserSize unmapped *psnb got 0x%lx", (unsigned long)g_seh_got);
    }

    WCHAR *bad_str_arr[2] = { (WCHAR *)g_noaccess, NULL };
    SNB bad_str_snb = bad_str_arr;
    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserSize(&flags, 0, &bad_str_snb);
        SEH_DISARM();
        CHECK(0, "H13O-1 SNB_UserSize unmapped *p should raise");
    } else {
        CHECK(g_seh_got == 1783u, "H13O-1 SNB_UserSize unmapped *p got 0x%lx", (unsigned long)g_seh_got);
    }

    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserMarshal(&flags, wire, (SNB *)g_noaccess);
        SEH_DISARM();
        CHECK(0, "H13O-1 SNB_UserMarshal unmapped psnb should raise");
    } else {
        CHECK(g_seh_got == 1783u, "H13O-1 SNB_UserMarshal unmapped psnb got 0x%lx", (unsigned long)g_seh_got);
    }

    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserMarshal(&flags, wire, &bad_str_snb);
        SEH_DISARM();
        CHECK(0, "H13O-1 SNB_UserMarshal unmapped *p should raise");
    } else {
        CHECK(g_seh_got == 1783u, "H13O-1 SNB_UserMarshal unmapped *p got 0x%lx", (unsigned long)g_seh_got);
    }

    /* Round-trip valid SNB */
    WCHAR s1[] = L"Alpha";
    WCHAR s2[] = L"Beta";
    WCHAR *good_arr[3] = { s1, s2, NULL };
    SNB good_snb = good_arr;
    ULONG sz = f_SNB_UserSize(&flags, 0, &good_snb);
    CHECK(sz == 12 + (6 + 5) * 2, "H13O-1 valid SNB_UserSize=%lu", (unsigned long)sz);
    unsigned char *end = f_SNB_UserMarshal(&flags, wire, &good_snb);
    CHECK((ULONG)(end - wire) == sz, "H13O-1 valid SNB_UserMarshal len=%lu", (unsigned long)(end - wire));
    SNB out_snb = NULL;
    unsigned char *uend = f_SNB_UserUnmarshal(&flags, wire, &out_snb);
    CHECK(uend == end && out_snb && out_snb[0] && out_snb[1] && !out_snb[2] &&
          wcscmp(out_snb[0], L"Alpha") == 0 && wcscmp(out_snb[1], L"Beta") == 0,
          "H13O-1 valid SNB roundtrip");
    f_SNB_UserFree(&flags, &out_snb);
    CHECK(out_snb == NULL, "H13O-1 SNB_UserFree clears ptr");

    /* TOCTOU race: worker mutates string length concurrently during SNB_UserMarshal */
    SnbRaceCtx rc;
    memset(&rc, 0, sizeof(rc));
    for (int i = 0; i < 50; i++) rc.buf[i] = L'A';
    rc.buf[50] = 0;
    WCHAR *race_arr[2] = { rc.buf, NULL };
    SNB race_snb = race_arr;
    HANDLE th = CreateThread(NULL, 0, snb_mutator_thread, &rc, 0, NULL);
    CHECK(th != NULL, "H13O-1 race thread created");
    int mismatch = 0;
    if (th) {
        for (int iter = 0; iter < 6000; iter++) {
            memset(wire, 0xCC, sizeof(wire));
            unsigned char *e = f_SNB_UserMarshal(&flags, wire, &race_snb);
            DWORD hdr_chars = 0, hdr_cnt = 0, hdr_conf = 0;
            memcpy(&hdr_chars, wire + 0, 4);
            memcpy(&hdr_cnt, wire + 4, 4);
            memcpy(&hdr_conf, wire + 8, 4);
            ptrdiff_t written = e - wire;
            if (hdr_cnt != 1 || hdr_chars != hdr_conf || hdr_chars == 0 ||
                written != (ptrdiff_t)(12 + hdr_chars * 2)) {
                mismatch++;
                break;
            }
            const WCHAR *ws = (const WCHAR *)(wire + 12);
            if (ws[hdr_chars - 1] != 0) {
                mismatch++;
                break;
            }
            for (DWORD k = 0; k + 1 < hdr_chars; k++) {
                if (ws[k] == 0) { mismatch++; break; }
            }
            if (mismatch) break;
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(mismatch == 0, "H13O-1 SNB_UserMarshal TOCTOU mismatch=%d", mismatch);

    /* R1-1: SNB_UserMarshal honors USER_MARSHAL_CB::BufferEnd and frees snap before raise_rpc */
    {
        MIDL_STUB_MESSAGE stub;
        memset(&stub, 0, sizeof(stub));
        stub.BufferStart = wire;
        stub.BufferEnd = wire + 16; /* too small for "Alpha" (needs 12 + 12 = 24) */
        USER_MARSHAL_CB cb;
        memset(&cb, 0, sizeof(cb));
        cb.Flags = MAKELONG(MSHCTX_LOCAL, 0);
        cb.pStubMsg = &stub;
        cb.Signature = 0x55535243u;
        memset(wire, 0xAA, 64);
        SEH_ARM(0xFFFFFFFFu);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_SNB_UserMarshal(&cb.Flags, wire, &good_snb);
            SEH_DISARM();
            CHECK(0, "H13O-1 R1-1 SNB_UserMarshal BufferEnd overflow should raise");
        } else {
            CHECK(g_seh_got == 1783u && wire[16] == 0xAA,
                  "H13O-1 R1-1 SNB_UserMarshal BufferEnd got 0x%lx byte16=0x%02x",
                  (unsigned long)g_seh_got, wire[16]);
        }
        /* Second entry unmapped after first appended -> must raise 1783 without leaking snap */
        WCHAR *partial_arr[3] = { s1, (WCHAR *)g_noaccess, NULL };
        SNB partial_snb = partial_arr;
        SEH_ARM(0xFFFFFFFFu);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_SNB_UserMarshal(&flags, wire, &partial_snb);
            SEH_DISARM();
            CHECK(0, "H13O-1 R1-1 SNB_UserMarshal 2nd entry unmapped should raise");
        } else {
            CHECK(g_seh_got == 1783u, "H13O-1 R1-1 SNB_UserMarshal 2nd entry got 0x%lx", (unsigned long)g_seh_got);
        }
    }
}

/* ================================================================== H13O-8: PropSetStg */

typedef struct {
    ILockBytes iface;
    LONG refs;
    unsigned char *data;
    size_t len, cap;
    int writes_before_throw;
    DWORD throw_code;
} MockLockBytes;

static HRESULT WINAPI mlb_qi(ILockBytes *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_ILockBytes)) {
        *out = s;
        ILockBytes_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mlb_addref(ILockBytes *s) { return (ULONG)InterlockedIncrement(&((MockLockBytes *)s)->refs); }
static ULONG WINAPI mlb_release(ILockBytes *s) { return (ULONG)InterlockedDecrement(&((MockLockBytes *)s)->refs); }
static HRESULT WINAPI mlb_readat(ILockBytes *s, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *got)
{
    MockLockBytes *m = (MockLockBytes *)s;
    size_t o = (size_t)off.QuadPart;
    ULONG n = (o >= m->len) ? 0 : (ULONG)((m->len - o < cb) ? (m->len - o) : cb);
    if (n) memcpy(pv, m->data + o, n);
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI mlb_writeat(ILockBytes *s, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *put)
{
    MockLockBytes *m = (MockLockBytes *)s;
    if (m->throw_code && m->writes_before_throw >= 0) {
        if (m->writes_before_throw == 0) {
            DWORD c = m->throw_code;
            m->throw_code = 0;
            RaiseException(c, 0, 0, NULL);
        }
        m->writes_before_throw--;
    }
    size_t end = (size_t)off.QuadPart + cb;
    if (end > m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 4096;
        while (ncap < end) ncap *= 2;
        unsigned char *nd = (unsigned char *)realloc(m->data, ncap);
        if (!nd) return E_OUTOFMEMORY;
        memset(nd + m->cap, 0, ncap - m->cap);
        m->data = nd;
        m->cap = ncap;
    }
    if (cb) memcpy(m->data + (size_t)off.QuadPart, pv, cb);
    if (end > m->len) m->len = end;
    if (put) *put = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *s) { (void)s; return S_OK; }
static HRESULT WINAPI mlb_setsize(ILockBytes *s, ULARGE_INTEGER cb)
{
    MockLockBytes *m = (MockLockBytes *)s;
    size_t sz = (size_t)cb.QuadPart;
    if (sz > m->cap) {
        unsigned char *nd = (unsigned char *)realloc(m->data, sz);
        if (!nd) return E_OUTOFMEMORY;
        memset(nd + m->cap, 0, sz - m->cap);
        m->data = nd;
        m->cap = sz;
    }
    m->len = sz;
    return S_OK;
}
static HRESULT WINAPI mlb_lock(ILockBytes *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_unlock(ILockBytes *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mlb_stat(ILockBytes *s, STATSTG *st, DWORD f)
{
    MockLockBytes *m = (MockLockBytes *)s;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = m->len;
    return S_OK;
}
static ILockBytesVtbl g_mlb_vtbl = {
    mlb_qi, mlb_addref, mlb_release, mlb_readat, mlb_writeat, mlb_flush, mlb_setsize, mlb_lock, mlb_unlock, mlb_stat
};

static void test_h13o_8_propsetstg(void)
{
    MockLockBytes lb;
    memset(&lb, 0, sizeof(lb));
    lb.iface.lpVtbl = &g_mlb_vtbl;
    lb.refs = 1;
    lb.writes_before_throw = -1;

    IStorage *stg = NULL;
    HRESULT hr = f_StgCreateDocfileOnILockBytes(&lb.iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "H13O-8 StgCreateDocfileOnILockBytes hr=0x%lx", (unsigned long)hr);
    if (!stg) { free(lb.data); return; }

    IPropertySetStorage *pss = NULL;
    hr = f_StgCreatePropSetStg(stg, 0, &pss);
    CHECK(hr == S_OK && pss != NULL, "H13O-8 StgCreatePropSetStg hr=0x%lx", (unsigned long)hr);
    if (!pss) { IStorage_Release(stg); free(lb.data); return; }

    IPropertyStorage *ps = NULL;
    DWORD rw = STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    /* Unprobed input pointers on Create / Open / Delete / Enum */
    CHECK(IPropertySetStorage_Create(pss, (const FMTID *)g_noaccess, NULL, 0, rw, &ps) == E_POINTER,
          "H13O-8 Create bad pfmtid");
    CHECK(IPropertySetStorage_Create(pss, &kFMTID_Summary, (const CLSID *)g_noaccess, 0, rw, &ps) == E_POINTER,
          "H13O-8 Create bad clsid");
    CHECK(IPropertySetStorage_Create(pss, &kFMTID_Summary, NULL, 0, rw, (IPropertyStorage **)g_noaccess) == E_POINTER,
          "H13O-8 Create bad out");
    CHECK(IPropertySetStorage_Open(pss, (const FMTID *)g_noaccess, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps) == E_POINTER,
          "H13O-8 Open bad pfmtid");
    CHECK(IPropertySetStorage_Open(pss, &kFMTID_Summary, STGM_READ | STGM_SHARE_EXCLUSIVE, (IPropertyStorage **)g_noaccess) == E_POINTER,
          "H13O-8 Open bad out");
    CHECK(IPropertySetStorage_Delete(pss, (const FMTID *)g_noaccess) == E_POINTER,
          "H13O-8 Delete bad pfmtid");
    CHECK(IPropertySetStorage_Enum(pss, (IEnumSTATPROPSETSTG **)g_noaccess) == E_POINTER,
          "H13O-8 Enum bad out");

    /* SEH thrown inside ILockBytes::WriteAt during non-simple Create (holding sub & s): must not leak! */
    lb.writes_before_throw = 0;
    lb.throw_code = 0xE1300008u;
    SEH_ARM(0xE1300008u);
    if (setjmp(g_seh_jmp) == 0) {
        hr = IPropertySetStorage_Create(pss, &kFMTID_Summary, NULL, PROPSETFLAG_NONSIMPLE, rw, &ps);
        SEH_DISARM();
        if (ps) IPropertyStorage_Release(ps);
        CHECK(0, "H13O-8 Create NONSIMPLE expected SEH (got hr=0x%lx)", (unsigned long)hr);
    } else {
        CHECK(g_seh_got == 0xE1300008u, "H13O-8 caught SEH");
    }

    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);
    CHECK(lb.refs == 1, "H13O-8 MockLockBytes refs=%ld (leaked sub/s/PropStg on SEH)", (long)lb.refs);
    free(lb.data);
}

/* ================================================================== Shared Mock COM objects */

typedef struct {
    IUnknown iface;
    LONG refs;
    int *arm_on_qi;
} MockUnk;

static HRESULT WINAPI munk_qi(IUnknown *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown)) { *out = s; IUnknown_AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(IUnknown *s)
{
    MockUnk *u = (MockUnk *)s;
    if (u->arm_on_qi) { *u->arm_on_qi = 1; u->arm_on_qi = NULL; }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI munk_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockUnk *)s)->refs); }
static IUnknownVtbl g_munk_vtbl = { munk_qi, munk_addref, munk_release };

typedef struct {
    IAdviseSink iface;
    LONG refs;
    DWORD throw_view_change;
} MockSink;

static HRESULT WINAPI msink_qi(IAdviseSink *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IAdviseSink)) {
        *out = s; IAdviseSink_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msink_addref(IAdviseSink *s) { return (ULONG)InterlockedIncrement(&((MockSink *)s)->refs); }
static ULONG WINAPI msink_release(IAdviseSink *s) { return (ULONG)InterlockedDecrement(&((MockSink *)s)->refs); }
static void WINAPI msink_ondata(IAdviseSink *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; }
static void WINAPI msink_onview(IAdviseSink *s, DWORD a, LONG l)
{
    MockSink *ms = (MockSink *)s;
    (void)a; (void)l;
    if (ms->throw_view_change) RaiseException(ms->throw_view_change, 0, 0, NULL);
}
static void WINAPI msink_onrename(IAdviseSink *s, IMoniker *m) { (void)s; (void)m; }
static void WINAPI msink_onsave(IAdviseSink *s) { (void)s; }
static void WINAPI msink_onclose(IAdviseSink *s) { (void)s; }
static IAdviseSinkVtbl g_msink_vtbl = {
    msink_qi, msink_addref, msink_release, msink_ondata, msink_onview, msink_onrename, msink_onsave, msink_onclose
};

typedef struct {
    IStream iface;
    LONG refs;
    DWORD throw_read;
    DWORD size_bytes;
    int throw_release_at;
    DWORD throw_release_code;
} MockStream;

static HRESULT WINAPI mstm_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IStream)) {
        *out = s; IStream_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mstm_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((MockStream *)s)->refs); }
static ULONG WINAPI mstm_release(IStream *s)
{
    MockStream *ms = (MockStream *)s;
    LONG r = InterlockedDecrement(&ms->refs);
    if (ms->throw_release_code && ms->throw_release_at > 0) {
        ms->throw_release_at--;
        if (ms->throw_release_at == 0) {
            DWORD c = ms->throw_release_code;
            ms->throw_release_code = 0;
            RaiseException(c, 0, 0, NULL);
        }
    }
    return (ULONG)r;
}
static HRESULT WINAPI mstm_read(IStream *s, void *pv, ULONG cb, ULONG *got)
{
    MockStream *ms = (MockStream *)s;
    (void)pv; (void)cb; (void)got;
    if (ms->throw_read) RaiseException(ms->throw_read, 0, 0, NULL);
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI mstm_write(IStream *s, const void *pv, ULONG cb, ULONG *put)
{
    (void)s; (void)pv;
    if (put) *put = cb;
    return S_OK;
}
static HRESULT WINAPI mstm_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *p)
{
    (void)s; (void)m; (void)o;
    if (p) p->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI mstm_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI mstm_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mstm_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mstm_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI mstm_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mstm_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mstm_stat(IStream *s, STATSTG *st, DWORD f)
{
    MockStream *ms = (MockStream *)s;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ms->size_bytes;
    return S_OK;
}
static HRESULT WINAPI mstm_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }
static IStreamVtbl g_mstm_vtbl = {
    mstm_qi, mstm_addref, mstm_release, mstm_read, mstm_write, mstm_seek, mstm_setsize,
    mstm_copyto, mstm_commit, mstm_revert, mstm_lock, mstm_unlock, mstm_stat, mstm_clone
};

typedef struct {
    IStorage iface;
    LONG refs;
    MockStream *open_stream_ret;
} MockStorage;

static HRESULT WINAPI mstg_qi(IStorage *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IStorage)) {
        *out = s; IStorage_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mstg_addref(IStorage *s) { return (ULONG)InterlockedIncrement(&((MockStorage *)s)->refs); }
static ULONG WINAPI mstg_release(IStorage *s) { return (ULONG)InterlockedDecrement(&((MockStorage *)s)->refs); }
static HRESULT WINAPI mstg_createstm(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mstg_openstm(IStorage *s, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    MockStorage *ms = (MockStorage *)s;
    (void)n; (void)r1; (void)m; (void)r2;
    if (ms->open_stream_ret) {
        IStream_AddRef(&ms->open_stream_ret->iface);
        *o = &ms->open_stream_ret->iface;
        return S_OK;
    }
    *o = NULL;
    return STG_E_FILENOTFOUND;
}
static HRESULT WINAPI mstg_createstg(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mstg_openstg(IStorage *s, const OLECHAR *n, IStorage *p, DWORD m, SNB e, DWORD r, IStorage **o) { (void)s; (void)n; (void)p; (void)m; (void)e; (void)r; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mstg_copyto(IStorage *s, DWORD a, const IID *b, SNB c, IStorage *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mstg_move(IStorage *s, const OLECHAR *a, IStorage *b, const OLECHAR *c, DWORD d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mstg_commit(IStorage *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mstg_revert(IStorage *s) { (void)s; return S_OK; }
static HRESULT WINAPI mstg_enum(IStorage *s, DWORD a, void *b, DWORD c, IEnumSTATSTG **d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mstg_destroy(IStorage *s, const OLECHAR *n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI mstg_rename(IStorage *s, const OLECHAR *a, const OLECHAR *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mstg_times(IStorage *s, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)s; (void)n; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mstg_setcls(IStorage *s, REFCLSID c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mstg_setbits(IStorage *s, DWORD a, DWORD b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mstg_stat(IStorage *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STORAGE;
    return S_OK;
}
static IStorageVtbl g_mstg_vtbl = {
    mstg_qi, mstg_addref, mstg_release, mstg_createstm, mstg_openstm, mstg_createstg, mstg_openstg,
    mstg_copyto, mstg_move, mstg_commit, mstg_revert, mstg_enum, mstg_destroy, mstg_rename,
    mstg_times, mstg_setcls, mstg_setbits, mstg_stat
};

static DWORD WINAPI olestm_put_ok(LPOLESTREAM s, const void *buf, DWORD n) { (void)s; (void)buf; return n; }

/* ================================================================== H13O-13: ole32_ext unwinds & probes */

static BOOL WINAPI draw_throw_continue(ULONG_PTR p)
{
    RaiseException((DWORD)p, 0, 0, NULL);
    return TRUE;
}

static void test_h13o_13_ole32_ext(void)
{
    /* 1 & 2: DataCache::Draw + SetAdvise */
    IOleCache *cache = NULL;
    HRESULT hr = f_CreateDataCache(NULL, &kCLSID_Null, &kIID_IOleCache, (void **)&cache);
    CHECK(hr == S_OK && cache != NULL, "H13O-13 CreateDataCache hr=0x%lx", (unsigned long)hr);
    if (cache) {
        IDataObject *dobj = NULL;
        IViewObject *vobj = NULL;
        IOleCache_QueryInterface(cache, &kIID_IDataObject, (void **)&dobj);
        IOleCache_QueryInterface(cache, &kIID_IViewObject, (void **)&vobj);
        CHECK(dobj && vobj, "H13O-13 DataCache QI");
        if (dobj && vobj) {
            FORMATETC fe = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            DWORD conn = 0;
            CHECK(IOleCache_Cache(cache, &fe, 0, &conn) == S_OK, "H13O-13 Cache CF_DIB");

            HGLOBAL hdib = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPINFOHEADER) + 16);
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hdib);
            bih->biSize = sizeof(BITMAPINFOHEADER);
            bih->biWidth = 2; bih->biHeight = 2; bih->biPlanes = 1; bih->biBitCount = 32;
            GlobalUnlock(hdib);

            MockUnk med_unk = { { &g_munk_vtbl }, 2 }; /* 1 baseline + 1 adopted by SetData(fRelease=TRUE) */
            STGMEDIUM sm;
            memset(&sm, 0, sizeof(sm));
            sm.tymed = TYMED_HGLOBAL;
            sm.hGlobal = hdib;
            sm.pUnkForRelease = &med_unk.iface;
            CHECK(IDataObject_SetData(dobj, &fe, &sm, TRUE) == S_OK, "H13O-13 SetData");

            HDC hdc = CreateCompatibleDC(NULL);
            RECTL rc = { 0, 0, 2, 2 };
            /* Unmapped bounds -> E_INVALIDARG */
            CHECK(IViewObject_Draw(vobj, DVASPECT_CONTENT, -1, NULL, NULL, NULL, hdc, (const RECTL *)g_noaccess, NULL, NULL, 0) == E_INVALIDARG,
                  "H13O-13 Draw unmapped bounds");
            /* H13O-16: NX pfnContinue -> E_INVALIDARG */
            CHECK(IViewObject_Draw(vobj, DVASPECT_CONTENT, -1, NULL, NULL, NULL, hdc, &rc, NULL,
                                   (BOOL (WINAPI *)(ULONG_PTR))g_rw_data, 0) == E_INVALIDARG,
                  "H13O-16 Draw NX pfnContinue");
            /* Draw pfnContinue raises SEH -> MedBox must not leak */
            SEH_ARM(0xE1300013u);
            if (setjmp(g_seh_jmp) == 0) {
                IViewObject_Draw(vobj, DVASPECT_CONTENT, -1, NULL, NULL, NULL, hdc, &rc, NULL, draw_throw_continue, 0xE1300013u);
                SEH_DISARM();
                CHECK(0, "H13O-13 Draw expected SEH");
            } else {
                CHECK(g_seh_got == 0xE1300013u, "H13O-13 Draw caught SEH");
            }
            DeleteDC(hdc);

            /* SetAdvise with ADVF_PRIMEFIRST where OnViewChange raises SEH -> nb extra ref must not leak */
            MockSink sink = { { &g_msink_vtbl }, 1, 0xE1300014u };
            SEH_ARM(0xE1300014u);
            if (setjmp(g_seh_jmp) == 0) {
                IViewObject_SetAdvise(vobj, DVASPECT_CONTENT, ADVF_PRIMEFIRST, &sink.iface);
                SEH_DISARM();
                CHECK(0, "H13O-13 SetAdvise expected SEH");
            } else {
                CHECK(g_seh_got == 0xE1300014u, "H13O-13 SetAdvise caught SEH");
            }
            IViewObject_SetAdvise(vobj, DVASPECT_CONTENT, 0, NULL);
            CHECK(sink.refs == 1, "H13O-13 SetAdvise sink.refs=%ld (leaked nb ref)", (long)sink.refs);

            IViewObject_Release(vobj);
            IDataObject_Release(dobj);
            IOleCache_Release(cache);
            cache = NULL;
            CHECK(med_unk.refs == 1, "H13O-13 Draw MedBox leaked: med_unk.refs=%ld", (long)med_unk.refs);
        }
        if (cache) IOleCache_Release(cache);
    }

    /* 3: OleConvertIStorageToOLESTREAM SEH inside nat->Read leaks nat */
    {
        MockStream nat = { { &g_mstm_vtbl }, 1, 0xE1300015u, 64 };
        MockStorage stg = { { &g_mstg_vtbl }, 1, &nat };
        OLESTREAMVTBL osv = { NULL, olestm_put_ok };
        OLESTREAM os = { &osv };
        SEH_ARM(0xE1300015u);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_OleConvertIStorageToOLESTREAM(&stg.iface, &os);
            SEH_DISARM();
            CHECK(0, "H13O-13 OleConvertIStorageToOLESTREAM expected SEH");
        } else {
            CHECK(g_seh_got == 0xE1300015u, "H13O-13 OleConvertIStorageToOLESTREAM caught SEH");
        }
        CHECK(nat.refs == 1, "H13O-13 OleConvertIStorageToOLESTREAM leaked nat: refs=%ld", (long)nat.refs);
    }

    /* 4: STGMEDIUM_UserUnmarshal unmapped m + SEH on corrupt pUnkForRelease wire data */
    {
        ULONG flags = MAKELONG(MSHCTX_INPROC, 0);
        unsigned char buf[1024];
        memset(buf, 0, sizeof(buf));
        /* Minimal TYMED_NULL wire: tymed=0, has_unk=0 */
        SEH_ARM(0xFFFFFFFFu);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_STGMEDIUM_UserUnmarshal(&flags, buf, (STGMEDIUM *)g_noaccess);
            SEH_DISARM();
            CHECK(0, "H13O-13 STGMEDIUM_UserUnmarshal unmapped m should raise");
        } else {
            CHECK(g_seh_got == 1783u, "H13O-13 STGMEDIUM_UserUnmarshal unmapped m got 0x%lx", (unsigned long)g_seh_got);
        }

        /* Marshal a TYMED_ISTREAM with pUnkForRelease, then corrupt pUnkForRelease bytes to trigger RPC SEH */
        MockStream stm = { { &g_mstm_vtbl }, 1, 0, 0 };
        MockUnk unk = { { &g_munk_vtbl }, 1 };
        STGMEDIUM m_in;
        memset(&m_in, 0, sizeof(m_in));
        m_in.tymed = TYMED_ISTREAM;
        m_in.pstm = &stm.iface;
        m_in.pUnkForRelease = &unk.iface;

        STGMEDIUM m_no_unk = m_in;
        m_no_unk.pUnkForRelease = NULL;
        unsigned char tmpbuf[1024];
        memset(tmpbuf, 0, sizeof(tmpbuf));
        unsigned char *end_no_unk = f_STGMEDIUM_UserMarshal(&flags, tmpbuf, &m_no_unk);
        size_t stm_off = (size_t)(end_no_unk - tmpbuf);
        /* Clean up the extra marshal ref created by tmpbuf */
        STGMEDIUM m_drop;
        memset(&m_drop, 0, sizeof(m_drop));
        (void)f_STGMEDIUM_UserUnmarshal(&flags, tmpbuf, &m_drop);
        f_STGMEDIUM_UserFree(&flags, &m_drop);

        ULONG sz = f_STGMEDIUM_UserSize(&flags, 0, &m_in);
        CHECK(sz > stm_off && sz < sizeof(buf), "H13O-13 STGMEDIUM sizes %lu > %lu", (unsigned long)sz, (unsigned long)stm_off);
        if (sz > stm_off && sz < sizeof(buf)) {
            memset(buf, 0, sizeof(buf));
            unsigned char *end = f_STGMEDIUM_UserMarshal(&flags, buf, &m_in);
            CHECK((size_t)(end - buf) > stm_off + 8 && (size_t)(end - buf) <= sizeof(buf), "H13O-13 STGMEDIUM_UserMarshal");
            /* Corrupt pUnkForRelease WdtpInterfacePointer size != size2 at exact offset stm_off (4-byte aligned) */
            size_t p_off = (stm_off + 3u) & ~3u;
            DWORD s1 = 0x10u, s2 = 0x20u;
            memcpy(buf + p_off, &s1, 4);
            memcpy(buf + p_off + 4, &s2, 4);
            STGMEDIUM m_out;
            memset(&m_out, 0, sizeof(m_out));
            SEH_ARM(0xFFFFFFFFu);
            if (setjmp(g_seh_jmp) == 0) {
                (void)f_STGMEDIUM_UserUnmarshal(&flags, buf, &m_out);
                SEH_DISARM();
                f_STGMEDIUM_UserFree(&flags, &m_out);
                CHECK(0, "H13O-13 STGMEDIUM_UserUnmarshal corrupt pUnk should raise");
            } else {
                CHECK(g_seh_got == 1783u, "H13O-13 STGMEDIUM_UserUnmarshal corrupt pUnk code=0x%lx", (unsigned long)g_seh_got);
            }
            /* Marshal added +1 ref to stm (baseline 1 -> 2); unmarshal took it and UnwindUndo must release it back to 1 */
            CHECK(stm.refs == 1, "H13O-13 STGMEDIUM_UserUnmarshal leaked tmp.pstm: refs=%ld", (long)stm.refs);
        }

        /* R1-3: STGMEDIUM_UserUnmarshal(..., NULL) where pstm->Release throws SEH must still release pUnkForRelease */
        {
            MockStream stm_r = { { &g_mstm_vtbl }, 1, 0, 0, 0, 0 };
            MockUnk unk_r = { { &g_munk_vtbl }, 1, NULL };
            STGMEDIUM mr;
            memset(&mr, 0, sizeof(mr));
            mr.tymed = TYMED_ISTREAM;
            mr.pstm = &stm_r.iface;
            mr.pUnkForRelease = &unk_r.iface;
            memset(buf, 0, sizeof(buf));
            (void)f_STGMEDIUM_UserMarshal(&flags, buf, &mr);
            /* Arm pstm->Release() throw only after pUnkForRelease has been unmarshaled (via unk_r::QI) */
            stm_r.throw_release_code = 0xE1300023u;
            unk_r.arm_on_qi = &stm_r.throw_release_at;
            SEH_ARM(0xE1300023u);
            if (setjmp(g_seh_jmp) == 0) {
                (void)f_STGMEDIUM_UserUnmarshal(&flags, buf, NULL);
                SEH_DISARM();
                CHECK(0, "H13O-13 R1-3 STGMEDIUM_UserUnmarshal(NULL) expected SEH from pstm->Release");
            } else {
                CHECK(g_seh_got == 0xE1300023u, "H13O-13 R1-3 caught SEH");
            }
            CHECK(unk_r.refs == 1, "H13O-13 R1-3 STGMEDIUM_UserUnmarshal(NULL) leaked pUnkForRelease: refs=%ld", (long)unk_r.refs);
            CHECK(stm_r.refs == 1, "H13O-13 R1-3 STGMEDIUM_UserUnmarshal(NULL) stm_r refs=%ld", (long)stm_r.refs);
        }
    }

    /* R1-2: StgOpenPropStg(PROPSETFLAG_NONSIMPLE) where s->Release() throws SEH after new PropStg must release both h and PropStg */
    {
        MockStream contents_stm = { { &g_mstm_vtbl }, 1, 0, 0, 1, 0xE1300022u };
        MockStorage holder_stg = { { &g_mstg_vtbl }, 1, &contents_stm };
        IPropertyStorage *ps = (IPropertyStorage *)(uintptr_t)0x1234;
        SEH_ARM(0xE1300022u);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_StgOpenPropStg((IUnknown *)&holder_stg.iface, &kFMTID_Summary, PROPSETFLAG_NONSIMPLE, 0, &ps);
            SEH_DISARM();
            CHECK(0, "H13O-8 R1-2 StgOpenPropStg expected SEH from s->Release");
        } else {
            CHECK(g_seh_got == 0xE1300022u, "H13O-8 R1-2 caught SEH");
        }
        CHECK(ps == NULL, "H13O-8 R1-2 *out stayed NULL");
        CHECK(holder_stg.refs == 1, "H13O-8 R1-2 StgOpenPropStg leaked holder_stg/PropStg: refs=%ld", (long)holder_stg.refs);
        CHECK(contents_stm.refs == 1, "H13O-8 R1-2 StgOpenPropStg leaked contents_stm: refs=%ld", (long)contents_stm.refs);
    }
}

/* ================================================================== H13O-15: ole1 / ole / oleaut unwind leaks */

typedef struct {
    OLESTREAM base;
    const unsigned char *buf;
    DWORD len, pos;
    DWORD throw_at;
    DWORD throw_code;
} MockOleStream;

static DWORD WINAPI mos_get(LPOLESTREAM s, void *dst, DWORD n)
{
    MockOleStream *m = (MockOleStream *)s;
    if (m->throw_code && m->pos >= m->throw_at) {
        DWORD c = m->throw_code;
        m->throw_code = 0;
        RaiseException(c, 0, 0, NULL);
    }
    if (m->pos + n > m->len) return 0;
    memcpy(dst, m->buf + m->pos, n);
    m->pos += n;
    return n;
}

typedef struct {
    IMallocSpy iface;
    LONG refs;
    LONG alloc73;
    LONG free73;
    void *last73;
} Spy73;

static HRESULT WINAPI spy_qi(IMallocSpy *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IMallocSpy)) {
        *out = s; IMallocSpy_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *s) { return (ULONG)InterlockedIncrement(&((Spy73 *)s)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *s) { return (ULONG)InterlockedDecrement(&((Spy73 *)s)->refs); }
static SIZE_T WINAPI spy_prealloc(IMallocSpy *s, SIZE_T cb)
{
    if (cb == 73) InterlockedIncrement(&((Spy73 *)s)->alloc73);
    return cb;
}
static void *WINAPI spy_postalloc(IMallocSpy *s, void *p)
{
    Spy73 *sp = (Spy73 *)s;
    if (sp->alloc73 > sp->free73 && !sp->last73) sp->last73 = p;
    return p;
}
static void *WINAPI spy_prefree(IMallocSpy *s, void *p, BOOL spy)
{
    Spy73 *sp = (Spy73 *)s;
    (void)spy;
    if (p && p == sp->last73) {
        sp->last73 = NULL;
        InterlockedIncrement(&sp->free73);
    }
    return p;
}
static void WINAPI spy_postfree(IMallocSpy *s, BOOL spy) { (void)s; (void)spy; }
static SIZE_T WINAPI spy_prerealloc(IMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL spy) { (void)s; (void)spy; *np = p; return cb; }
static void *WINAPI spy_postrealloc(IMallocSpy *s, void *p, BOOL spy) { (void)s; (void)spy; return p; }
static void *WINAPI spy_pregetsize(IMallocSpy *s, void *p, BOOL spy) { (void)s; (void)spy; return p; }
static SIZE_T WINAPI spy_postgetsize(IMallocSpy *s, SIZE_T cb, BOOL spy) { (void)s; (void)spy; return cb; }
static void *WINAPI spy_predidalloc(IMallocSpy *s, void *p, BOOL spy) { (void)s; (void)spy; return p; }
static int WINAPI spy_postdidalloc(IMallocSpy *s, void *p, BOOL spy, int r) { (void)s; (void)p; (void)spy; return r; }
static void WINAPI spy_preheapmin(IMallocSpy *s) { (void)s; }
static void WINAPI spy_postheapmin(IMallocSpy *s) { (void)s; }
static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release, spy_prealloc, spy_postalloc, spy_prefree, spy_postfree,
    spy_prerealloc, spy_postrealloc, spy_pregetsize, spy_postgetsize, spy_predidalloc, spy_postdidalloc,
    spy_preheapmin, spy_postheapmin
};

typedef struct {
    IRecordInfo iface;
    LONG refs;
    DWORD throw_copy;
} MockRecInfo;

static HRESULT WINAPI mri_qi(IRecordInfo *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IRecordInfo)) {
        *out = s; IRecordInfo_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mri_addref(IRecordInfo *s) { return (ULONG)InterlockedIncrement(&((MockRecInfo *)s)->refs); }
static ULONG WINAPI mri_release(IRecordInfo *s) { return (ULONG)InterlockedDecrement(&((MockRecInfo *)s)->refs); }
static HRESULT WINAPI mri_init(IRecordInfo *s, PVOID p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI mri_clear(IRecordInfo *s, PVOID p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI mri_copy(IRecordInfo *s, PVOID a, PVOID b)
{
    MockRecInfo *m = (MockRecInfo *)s;
    (void)a; (void)b;
    if (m->throw_copy) RaiseException(m->throw_copy, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mri_getguid(IRecordInfo *s, GUID *g) { (void)s; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI mri_getname(IRecordInfo *s, BSTR *b) { (void)s; *b = NULL; return S_OK; }
static HRESULT WINAPI mri_getsize(IRecordInfo *s, ULONG *cb) { (void)s; *cb = 73; return S_OK; }
static HRESULT WINAPI mri_getti(IRecordInfo *s, ITypeInfo **t) { (void)s; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mri_getf(IRecordInfo *s, PVOID a, LPCOLESTR b, VARIANT *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mri_getfnc(IRecordInfo *s, PVOID a, LPCOLESTR b, VARIANT *c, PVOID *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mri_putf(IRecordInfo *s, ULONG a, PVOID b, LPCOLESTR c, VARIANT *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mri_putfnc(IRecordInfo *s, ULONG a, PVOID b, LPCOLESTR c, VARIANT *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mri_getfn(IRecordInfo *s, ULONG *a, BSTR *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static BOOL WINAPI mri_ismatch(IRecordInfo *s, IRecordInfo *o) { return s == o; }
static PVOID WINAPI mri_create(IRecordInfo *s) { (void)s; return NULL; }
static HRESULT WINAPI mri_createcopy(IRecordInfo *s, PVOID a, PVOID *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mri_destroy(IRecordInfo *s, PVOID a) { (void)s; (void)a; return S_OK; }
static IRecordInfoVtbl g_mri_vtbl = {
    mri_qi, mri_addref, mri_release, mri_init, mri_clear, mri_copy, mri_getguid, mri_getname,
    mri_getsize, mri_getti, mri_getf, mri_getfnc, mri_putf, mri_putfnc, mri_getfn, mri_ismatch,
    mri_create, mri_createcopy, mri_destroy
};

typedef struct {
    IPicture iface;
    LONG refs;
    DWORD throw_save;
} MockPic;

static HRESULT WINAPI mpic_qi(IPicture *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_IPicture) || IsEqualIID(iid, &kIID_IDispatch)) {
        *out = s; IPicture_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpic_addref(IPicture *s) { return (ULONG)InterlockedIncrement(&((MockPic *)s)->refs); }
static ULONG WINAPI mpic_release(IPicture *s) { return (ULONG)InterlockedDecrement(&((MockPic *)s)->refs); }
static HRESULT WINAPI mpic_stub1(IPicture *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mpic_stub2(IPicture *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mpic_render(IPicture *s, HDC a, LONG b, LONG c, LONG d, LONG e, OLE_XPOS_HIMETRIC f, OLE_YPOS_HIMETRIC g, OLE_XSIZE_HIMETRIC h, OLE_YSIZE_HIMETRIC i, LPCRECT j)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; return E_NOTIMPL; }
static HRESULT WINAPI mpic_sethpal(IPicture *s, OLE_HANDLE h) { (void)s; (void)h; return E_NOTIMPL; }
static HRESULT WINAPI mpic_sel(IPicture *s, HDC a, HDC *b, OLE_HANDLE *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mpic_putkeep(IPicture *s, BOOL k) { (void)s; (void)k; return E_NOTIMPL; }
static HRESULT WINAPI mpic_changed(IPicture *s) { (void)s; return S_OK; }
static HRESULT WINAPI mpic_saveasfile(IPicture *s, LPSTREAM stm, BOOL mem, LONG *sz)
{
    MockPic *m = (MockPic *)s;
    (void)stm; (void)mem; (void)sz;
    if (m->throw_save) RaiseException(m->throw_save, 0, 0, NULL);
    return E_FAIL;
}
static IPictureVtbl g_mpic_vtbl = {
    mpic_qi, mpic_addref, mpic_release,
    (HRESULT (WINAPI *)(IPicture *, OLE_HANDLE *))mpic_stub1,
    (HRESULT (WINAPI *)(IPicture *, OLE_HANDLE *))mpic_stub1,
    (HRESULT (WINAPI *)(IPicture *, SHORT *))mpic_stub1,
    (HRESULT (WINAPI *)(IPicture *, OLE_XSIZE_HIMETRIC *))mpic_stub1,
    (HRESULT (WINAPI *)(IPicture *, OLE_YSIZE_HIMETRIC *))mpic_stub1,
    mpic_render, mpic_sethpal,
    (HRESULT (WINAPI *)(IPicture *, HDC *))mpic_stub1,
    mpic_sel,
    (HRESULT (WINAPI *)(IPicture *, BOOL *))mpic_stub1,
    mpic_putkeep, mpic_changed, mpic_saveasfile,
    (HRESULT (WINAPI *)(IPicture *, DWORD *))mpic_stub1
};

typedef struct {
    ITypeInfo iface;
    LONG refs;
    DWORD throw_getattr;
} MockTypeInfo;

static HRESULT WINAPI mti_qi(ITypeInfo *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &kIID_IUnknown) || IsEqualIID(iid, &kIID_ITypeInfo)) {
        *out = s; ITypeInfo_AddRef(s); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(ITypeInfo *s) { return (ULONG)InterlockedIncrement(&((MockTypeInfo *)s)->refs); }
static ULONG WINAPI mti_release(ITypeInfo *s) { return (ULONG)InterlockedDecrement(&((MockTypeInfo *)s)->refs); }
static HRESULT WINAPI mti_getattr(ITypeInfo *s, TYPEATTR **pp)
{
    MockTypeInfo *m = (MockTypeInfo *)s;
    (void)pp;
    if (m->throw_getattr) RaiseException(m->throw_getattr, 0, 0, NULL);
    return E_NOTIMPL;
}
static HRESULT WINAPI mti_stub(ITypeInfo *s) { (void)s; return E_NOTIMPL; }
static void WINAPI mti_relattr(ITypeInfo *s, TYPEATTR *a) { (void)s; (void)a; }
static void WINAPI mti_relfunc(ITypeInfo *s, FUNCDESC *a) { (void)s; (void)a; }
static void WINAPI mti_relvar(ITypeInfo *s, VARDESC *a) { (void)s; (void)a; }
static ITypeInfoVtbl g_mti_vtbl = {
    mti_qi, mti_addref, mti_release, mti_getattr,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, mti_relattr, mti_relfunc, mti_relvar
};

static void put_u32(unsigned char *b, DWORD *pos, DWORD v) { memcpy(b + *pos, &v, 4); *pos += 4; }

static void test_h13o_15_unwinds(void)
{
    /* 1: ole32_ole1.cpp os_to_medium SEH while HGLOBAL locked */
    {
        unsigned char stream_bytes[128];
        DWORD p = 0;
        /* Embedded object: ver, fmt=2, clen=0, tlen=0, ilen=0, plen=0 */
        put_u32(stream_bytes, &p, 0x00000501u);
        put_u32(stream_bytes, &p, 2u);
        put_u32(stream_bytes, &p, 0u);
        put_u32(stream_bytes, &p, 0u);
        put_u32(stream_bytes, &p, 0u);
        put_u32(stream_bytes, &p, 0u);
        /* Presentation header: ver, format_id=1, cls="DIB" (len=4), w=1, h=1, size=64 */
        put_u32(stream_bytes, &p, 0x00000501u);
        put_u32(stream_bytes, &p, 1u);
        put_u32(stream_bytes, &p, 4u);
        memcpy(stream_bytes + p, "DIB", 4); p += 4;
        put_u32(stream_bytes, &p, 1u);
        put_u32(stream_bytes, &p, 1u);
        put_u32(stream_bytes, &p, 64u);
        DWORD throw_pos = p;

        OLESTREAMVTBL osv = { mos_get, olestm_put_ok };
        MockOleStream mos;
        memset(&mos, 0, sizeof(mos));
        mos.base.lpstbl = &osv;
        mos.buf = stream_bytes;
        mos.len = p;
        mos.throw_at = throw_pos;
        mos.throw_code = 0xE1300016u;

        MockStorage stg = { { &g_mstg_vtbl }, 1, NULL };
        CLIPFORMAT cf = 0; LONG w = 0, h = 0; DWORD sz = 0;
        STGMEDIUM med;
        memset(&med, 0, sizeof(med));
        SEH_ARM(0xE1300016u);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_OleConvertOLESTREAMToIStorageEx(&mos.base, &stg.iface, &cf, &w, &h, &sz, &med);
            SEH_DISARM();
            CHECK(0, "H13O-15 os_to_medium expected SEH");
        } else {
            CHECK(g_seh_got == 0xE1300016u, "H13O-15 os_to_medium caught SEH");
        }
    }

    /* 2: ole32_ole.cpp read_stream SEH leaks IStream */
    {
        MockStream compobj = { { &g_mstm_vtbl }, 1, 0xE1300017u, 32 };
        MockStorage stg = { { &g_mstg_vtbl }, 1, &compobj };
        CLIPFORMAT cf = 0;
        LPOLESTR ut = NULL;
        SEH_ARM(0xE1300017u);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_ReadFmtUserTypeStg(&stg.iface, &cf, &ut);
            SEH_DISARM();
            CHECK(0, "H13O-15 ReadFmtUserTypeStg expected SEH");
        } else {
            CHECK(g_seh_got == 0xE1300017u, "H13O-15 ReadFmtUserTypeStg caught SEH");
        }
        CHECK(compobj.refs == 1, "H13O-15 read_stream leaked IStream: refs=%ld", (long)compobj.refs);
    }

    /* 3: oleaut32.cpp record_copy SEH leaks CoTaskMemAlloc */
    {
        Spy73 spy = { { &g_spy_vtbl }, 1, 0, 0, NULL };
        HRESULT hr = f_CoRegisterMallocSpy(&spy.iface);
        CHECK(hr == S_OK, "H13O-15 CoRegisterMallocSpy hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            MockRecInfo mri = { { &g_mri_vtbl }, 1, 0xE1300018u };
            char dummy_rec[73] = { 0 };
            VARIANT src, dst;
            memset(&src, 0, sizeof(src));
            memset(&dst, 0, sizeof(dst));
            src.vt = VT_RECORD;
            src.pvRecord = dummy_rec;
            src.pRecInfo = &mri.iface;
            SEH_ARM(0xE1300018u);
            if (setjmp(g_seh_jmp) == 0) {
                (void)f_VariantCopy(&dst, &src);
                SEH_DISARM();
                CHECK(0, "H13O-15 record_copy expected SEH");
            } else {
                CHECK(g_seh_got == 0xE1300018u, "H13O-15 record_copy caught SEH");
            }
            CHECK(spy.alloc73 == 1 && spy.free73 == 1,
                  "H13O-15 record_copy CoTaskMem leak: alloc73=%ld free73=%ld", (long)spy.alloc73, (long)spy.free73);
            f_CoRevokeMallocSpy();
        }
    }

    /* 4: oleaut32_ext.cpp OleSavePictureFile SEH leaks IPicture */
    {
        MockPic pic = { { &g_mpic_vtbl }, 1, 0xE1300019u };
        WCHAR fname[] = L"Z:\\tmp\\unused_pic.bmp";
        SEH_ARM(0xE1300019u);
        if (setjmp(g_seh_jmp) == 0) {
            (void)f_OleSavePictureFile((IDispatch *)&pic.iface, fname);
            SEH_DISARM();
            CHECK(0, "H13O-15 OleSavePictureFile expected SEH");
        } else {
            CHECK(g_seh_got == 0xE1300019u, "H13O-15 OleSavePictureFile caught SEH");
        }
        CHECK(pic.refs == 1, "H13O-15 OleSavePictureFile leaked IPicture: refs=%ld", (long)pic.refs);
    }

    /* 5: oleaut32_ext.cpp CreateTypeInfoImpl::AddImplType SEH leaks base_ti */
    {
        ICreateTypeLib2 *ctl = NULL;
        HRESULT hr = f_CreateTypeLib2(SYS_WIN32, L"Z:\\tmp\\h13_w8b_dummy.tlb", &ctl);
        CHECK(hr == S_OK && ctl != NULL, "H13O-15 CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
        if (ctl) {
            ICreateTypeInfo *cti = NULL;
            hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IMyIface", TKIND_INTERFACE, &cti);
            CHECK(hr == S_OK && cti != NULL, "H13O-15 CreateTypeInfo hr=0x%lx", (unsigned long)hr);
            if (cti) {
                MockTypeInfo mti = { { &g_mti_vtbl }, 1, 0 };
                HREFTYPE href = 0;
                hr = ICreateTypeInfo_AddRefTypeInfo(cti, &mti.iface, &href);
                CHECK(hr == S_OK, "H13O-15 AddRefTypeInfo hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK) {
                    mti.throw_getattr = 0xE130001Au;
                    SEH_ARM(0xE130001Au);
                    if (setjmp(g_seh_jmp) == 0) {
                        (void)ICreateTypeInfo_AddImplType(cti, 0, href);
                        SEH_DISARM();
                        CHECK(0, "H13O-15 AddImplType expected SEH");
                    } else {
                        CHECK(g_seh_got == 0xE130001Au, "H13O-15 AddImplType caught SEH");
                    }
                }
                ICreateTypeInfo_Release(cti);
                ICreateTypeLib2_Release(ctl);
                ctl = NULL;
                CHECK(mti.refs == 1, "H13O-15 AddImplType leaked base_ti: refs=%ld", (long)mti.refs);
            }
            if (ctl) ICreateTypeLib2_Release(ctl);
        }
    }
}

/* ================================================================== H13O-16: NX callback probes */

typedef struct {
    void *vtbl;
} FakePma;

typedef struct {
    void *Allocate;
    void *Free;
} FakePmaVtbl;

static void test_h13o_16_nx_callbacks(void)
{
    MockStorage stg = { { &g_mstg_vtbl }, 1, NULL };

    /* 1: OleConvertIStorageToOLESTREAM NX Put */
    OLESTREAMVTBL osv_put = { NULL, (DWORD (WINAPI *)(LPOLESTREAM, const void *, DWORD))g_rw_data };
    OLESTREAM os_put = { &osv_put };
    CHECK(f_OleConvertIStorageToOLESTREAM(&stg.iface, &os_put) == E_INVALIDARG,
          "H13O-16 OleConvertIStorageToOLESTREAM NX Put");

    /* 2: OleConvertOLESTREAMToIStorage NX Get */
    OLESTREAMVTBL osv_get = { (DWORD (WINAPI *)(LPOLESTREAM, void *, DWORD))g_rw_data, NULL };
    OLESTREAM os_get = { &osv_get };
    CHECK(f_OleConvertOLESTREAMToIStorage(&os_get, &stg.iface, NULL) == E_INVALIDARG,
          "H13O-16 OleConvertOLESTREAMToIStorage NX Get");

    /* 3: OleConvertOLESTREAMToIStorageEx NX Get */
    CLIPFORMAT cf = 0; LONG w = 0, h = 0; DWORD sz = 0; STGMEDIUM med;
    memset(&med, 0, sizeof(med));
    CHECK(f_OleConvertOLESTREAMToIStorageEx(&os_get, &stg.iface, &cf, &w, &h, &sz, &med) == E_INVALIDARG,
          "H13O-16 OleConvertOLESTREAMToIStorageEx NX Get");

    /* 4: StgConvertPropertyToVariant NX PMemoryAllocator::Allocate (VT_CLSID = 72) */
    unsigned char spv[4 + 16];
    memset(spv, 0, sizeof(spv));
    DWORD vt_clsid = 72; /* VT_CLSID */
    memcpy(spv, &vt_clsid, 4);
    FakePmaVtbl pma_vtbl = { g_rw_data, g_rw_data };
    FakePma pma = { &pma_vtbl };
    PROPVARIANT pv;
    memset(&pv, 0, sizeof(pv));
    CHECK(f_StgConvertPropertyToVariant(spv, 1200, &pv, &pma) == FALSE,
          "H13O-16 StgConvertPropertyToVariant NX Allocate");

    /* 5: SNB_UserUnmarshal NX MIDL_STUB_MESSAGE::pfnAllocate */
    unsigned char wire[64];
    memset(wire, 0, sizeof(wire));
    DWORD cnt_char = 2, cnt_str = 1;
    memcpy(wire + 0, &cnt_char, 4);
    memcpy(wire + 4, &cnt_str, 4);
    memcpy(wire + 8, &cnt_char, 4);
    WCHAR ch = L'X', z = 0;
    memcpy(wire + 12, &ch, 2);
    memcpy(wire + 14, &z, 2);
    MIDL_STUB_MESSAGE stub;
    memset(&stub, 0, sizeof(stub));
    stub.BufferStart = wire;
    stub.BufferEnd = wire + sizeof(wire);
    stub.pfnAllocate = (void *(WINAPI *)(size_t))g_rw_data;
    stub.pfnFree = (void (WINAPI *)(void *))g_rw_data;
    USER_MARSHAL_CB cb;
    memset(&cb, 0, sizeof(cb));
    cb.Flags = MAKELONG(MSHCTX_LOCAL, 0);
    cb.pStubMsg = &stub;
    cb.Signature = 0x55535243u; /* 'USRC' */
    SNB out_snb = NULL;
    SEH_ARM(0xFFFFFFFFu);
    if (setjmp(g_seh_jmp) == 0) {
        (void)f_SNB_UserUnmarshal(&cb.Flags, wire, &out_snb);
        SEH_DISARM();
        CHECK(0, "H13O-16 SNB_UserUnmarshal NX pfnAllocate should raise OOM");
    } else {
        CHECK(g_seh_got == 14u /* RPC_S_OUT_OF_MEMORY */, "H13O-16 SNB_UserUnmarshal NX alloc code=0x%lx", (unsigned long)g_seh_got);
    }
}

/* ================================================================== H13O-18: CreateTypeInfoImpl probes */

static void test_h13o_18_typelib_probes(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = f_CreateTypeLib2(SYS_WIN32, L"Z:\\tmp\\h13_w8b_probes.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "H13O-18 CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (!ctl) return;

    /* 1: TKIND_ALIAS -> SetTypeDescAlias */
    ICreateTypeInfo *alias_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"MyAlias", TKIND_ALIAS, &alias_ti);
    CHECK(hr == S_OK && alias_ti != NULL, "H13O-18 CreateTypeInfo ALIAS");
    if (alias_ti) {
        CHECK(FAILED(ICreateTypeInfo_SetTypeDescAlias(alias_ti, (TYPEDESC *)g_noaccess)),
              "H13O-18 SetTypeDescAlias unmapped td");
        TYPEDESC ptr_bad;
        memset(&ptr_bad, 0, sizeof(ptr_bad));
        ptr_bad.vt = VT_PTR;
        ptr_bad.lptdesc = (TYPEDESC *)g_noaccess;
        CHECK(FAILED(ICreateTypeInfo_SetTypeDescAlias(alias_ti, &ptr_bad)),
              "H13O-18 SetTypeDescAlias VT_PTR unmapped lptdesc");
        TYPEDESC arr_bad;
        memset(&arr_bad, 0, sizeof(arr_bad));
        arr_bad.vt = VT_CARRAY;
        arr_bad.lpadesc = (ARRAYDESC *)g_noaccess;
        CHECK(FAILED(ICreateTypeInfo_SetTypeDescAlias(alias_ti, &arr_bad)),
              "H13O-18 SetTypeDescAlias VT_CARRAY unmapped lpadesc");
        ICreateTypeInfo_Release(alias_ti);
    }

    /* 2: TKIND_RECORD -> AddVarDesc */
    ICreateTypeInfo *rec_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"MyRec", TKIND_RECORD, &rec_ti);
    CHECK(hr == S_OK && rec_ti != NULL, "H13O-18 CreateTypeInfo RECORD");
    if (rec_ti) {
        CHECK(FAILED(ICreateTypeInfo_AddVarDesc(rec_ti, 0, (VARDESC *)g_noaccess)),
              "H13O-18 AddVarDesc unmapped vd");
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_PTR;
        vd.elemdescVar.tdesc.lptdesc = (TYPEDESC *)g_noaccess;
        CHECK(FAILED(ICreateTypeInfo_AddVarDesc(rec_ti, 0, &vd)),
              "H13O-18 AddVarDesc bad nested td");
        ICreateTypeInfo_Release(rec_ti);
    }

    /* 3: TKIND_INTERFACE -> SetFuncAndParamNames */
    ICreateTypeInfo *if_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"MyIface", TKIND_INTERFACE, &if_ti);
    CHECK(hr == S_OK && if_ti != NULL, "H13O-18 CreateTypeInfo INTERFACE");
    if (if_ti) {
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(if_ti, 0, &fd) == S_OK, "H13O-18 AddFuncDesc valid");
        CHECK(FAILED(ICreateTypeInfo_SetFuncAndParamNames(if_ti, 0, (LPOLESTR *)g_noaccess, 1)),
              "H13O-18 SetFuncAndParamNames unmapped array");
        LPOLESTR bad_names[1] = { (LPOLESTR)g_noaccess };
        CHECK(FAILED(ICreateTypeInfo_SetFuncAndParamNames(if_ti, 0, bad_names, 1)),
              "H13O-18 SetFuncAndParamNames unmapped elem");
        ICreateTypeInfo_Release(if_ti);
    }

    ICreateTypeLib2_Release(ctl);
}

int main(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE oleaut32 = LoadLibraryA("oleaut32.dll");
    if (!ole32 || !oleaut32) { fprintf(stderr, "LoadLibrary failed\n"); return 1; }

#define LOAD(m, n) do { f_##n = (pfn_##n)(void *)GetProcAddress(m, #n); if (!f_##n) { fprintf(stderr, "missing " #n "\n"); return 1; } } while (0)
    LOAD(ole32, SNB_UserSize);
    LOAD(ole32, SNB_UserMarshal);
    LOAD(ole32, SNB_UserUnmarshal);
    LOAD(ole32, SNB_UserFree);
    LOAD(ole32, STGMEDIUM_UserSize);
    LOAD(ole32, STGMEDIUM_UserMarshal);
    LOAD(ole32, STGMEDIUM_UserUnmarshal);
    LOAD(ole32, STGMEDIUM_UserFree);
    LOAD(ole32, StgCreateDocfileOnILockBytes);
    LOAD(ole32, StgCreatePropSetStg);
    LOAD(ole32, StgOpenPropStg);
    LOAD(ole32, CreateDataCache);
    LOAD(ole32, OleConvertIStorageToOLESTREAM);
    LOAD(ole32, OleConvertOLESTREAMToIStorage);
    LOAD(ole32, OleConvertOLESTREAMToIStorageEx);
    LOAD(ole32, ReadFmtUserTypeStg);
    LOAD(ole32, CoRegisterMallocSpy);
    LOAD(ole32, CoRevokeMallocSpy);
    LOAD(ole32, StgConvertPropertyToVariant);
    LOAD(oleaut32, OleSavePictureFile);
    LOAD(oleaut32, CreateTypeLib2);
    LOAD(oleaut32, VariantCopy);
#undef LOAD

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_rw_data = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memset(g_rw_data, 0xC3, 64);

    test_h13o_1_snb();
    test_h13o_8_propsetstg();
    test_h13o_13_ole32_ext();
    test_h13o_15_unwinds();
    test_h13o_16_nx_callbacks();
    test_h13o_18_typelib_probes();

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_rw_data, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H13_W8B_OLE_AUT_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H13_W8B_OLE_AUT_1440 FAILED (%d)\n", g_fails);
    return 1;
}
