/* COM marshalling (src/marshal.cpp, src/usrmarshal.cpp, src/rpcproxy.cpp): CoMarshalInterface and
 * friends with the standard and the free-threaded marshaller, CoGetMarshalSizeMax, CoGetPSClsid; the
 * wire marshallers (BSTR/VARIANT/LPSAFEARRAY, handles, HGLOBAL, HBITMAP, HPALETTE, CLIPFORMAT,
 * interface pointers) against the Windows wire layout; a MIDL-style proxy/stub DLL (tables written
 * here as dlldata.c/x_p.c would be) through NdrDllGetClassObject, stubs, proxies and registration.
 * Bad wire data raises continuable exceptions: a vectored handler records them and continues. */
#define COBJMACROS
#define USE_STUBLESS_PROXY
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <rpcproxy.h>

/* ole32 exports these; the SDK headers do not declare them */
ULONG __RPC_USER HPALETTE_UserSize(ULONG *, ULONG, HPALETTE *);
unsigned char *__RPC_USER HPALETTE_UserMarshal(ULONG *, unsigned char *, HPALETTE *);
unsigned char *__RPC_USER HPALETTE_UserUnmarshal(ULONG *, unsigned char *, HPALETTE *);
void __RPC_USER HPALETTE_UserFree(ULONG *, HPALETTE *);
ULONG __RPC_USER WdtpInterfacePointer_UserSize(ULONG *, ULONG, ULONG, IUnknown *, REFIID);
unsigned char *__RPC_USER WdtpInterfacePointer_UserMarshal(ULONG *, ULONG, unsigned char *, IUnknown *, REFIID);
unsigned char *__RPC_USER WdtpInterfacePointer_UserUnmarshal(ULONG *, unsigned char *, IUnknown **, REFIID);
void __RPC_USER WdtpInterfacePointer_UserFree(IUnknown *);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile DWORD raised;
static volatile int expecting;
static LONG WINAPI veh(EXCEPTION_POINTERS *ep)
{
    if (!expecting) return EXCEPTION_CONTINUE_SEARCH;
    raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;   /* RaiseException returns; the marshaller returns early */
}
#define EXPECT_RAISE(code, stmt) do { raised = 0; expecting = 1; stmt; expecting = 0; CHECK(raised == (DWORD)(code)); } while (0)

/* ------------------------------------------------------------------ a test object: ITest (IUnknown + Get) */
static const IID IID_ITest = { 0x5a5a0001, 0x1111, 0x2222, { 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };
typedef struct ITest ITest;
typedef struct { HRESULT (WINAPI *QueryInterface)(ITest *, REFIID, void **); ULONG (WINAPI *AddRef)(ITest *); ULONG (WINAPI *Release)(ITest *);
                 HRESULT (WINAPI *Get)(ITest *, LONG *); } ITestVtbl;
struct ITest { const ITestVtbl *lpVtbl; LONG refs; LONG value; IUnknown *ftm; };
static HRESULT WINAPI t_qi(ITest *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITest)) { *out = t; InterlockedIncrement(&t->refs); return S_OK; }
    if (t->ftm && IsEqualIID(iid, &IID_IMarshal)) return IUnknown_QueryInterface(t->ftm, iid, out);
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI t_addref(ITest *t) { return InterlockedIncrement(&t->refs); }
static ULONG WINAPI t_release(ITest *t) { return InterlockedDecrement(&t->refs); }   /* static objects */
static HRESULT WINAPI t_get(ITest *t, LONG *v) { *v = t->value; return S_OK; }
static const ITestVtbl test_vtbl = { t_qi, t_addref, t_release, t_get };

/* an application IStream on a fixed buffer that counts its calls: CoMarshalInterface must call it, not Titania's own stream */
typedef struct { IStream iface; BYTE data[512]; ULONG size, pos; int reads, writes, seeks; } app_stream;
static app_stream *as_impl(IStream *s) { return (app_stream *)s; }
static HRESULT WINAPI as_qi(IStream *s, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) { *out = s; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI as_addref(IStream *s) { (void)s; return 2; }
static ULONG WINAPI as_release(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI as_read(IStream *s, void *p, ULONG n, ULONG *got)
{
    app_stream *a = as_impl(s); a->reads++;
    ULONG k = a->pos + n <= a->size ? n : a->size - a->pos;
    memcpy(p, a->data + a->pos, k); a->pos += k;
    if (got) *got = k;
    return S_OK;
}
static HRESULT WINAPI as_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    app_stream *a = as_impl(s); a->writes++;
    if (a->pos + n > sizeof a->data) return STG_E_MEDIUMFULL;
    memcpy(a->data + a->pos, p, n); a->pos += n;
    if (a->pos > a->size) a->size = a->pos;
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI as_seek(IStream *s, LARGE_INTEGER off, DWORD origin, ULARGE_INTEGER *np)
{
    app_stream *a = as_impl(s); a->seeks++;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? a->pos : a->size;
    a->pos = (ULONG)(base + off.QuadPart);
    if (np) np->QuadPart = a->pos;
    return S_OK;
}
static HRESULT WINAPI as_notimpl(void) { return E_NOTIMPL; }
static IStreamVtbl as_vtbl = { as_qi, as_addref, as_release, as_read, as_write, as_seek, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl,
                               (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl };

static void rewind_stream(IStream *s) { LARGE_INTEGER z = { 0 }; IStream_Seek(s, z, STREAM_SEEK_SET, NULL); }

/* ------------------------------------------------------------------ CoMarshalInterface & co */
static void test_marshal(void)
{
    ITest obj = { &test_vtbl, 1, 42, NULL };
    IStream *st = NULL;
    void *out = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
    CHECK(CoMarshalInterface(NULL, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG);
    CHECK(CoMarshalInterface(st, &IID_ITest, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG);
    CHECK(CoMarshalInterface(st, &IID_IDispatch, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_NOINTERFACE);
    /* normal marshalling: an OBJREF of the standard marshaller, unmarshalled once */
    CHECK(CoMarshalInterface(st, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && obj.refs == 2);
    HGLOBAL hg; GetHGlobalFromStream(st, &hg);
    DWORD *objref = GlobalLock(hg);
    CHECK(objref[0] == 0x574f454d /* MEOW */ && objref[1] == 1 /* OBJREF_STANDARD */ && IsEqualIID((IID *)(objref + 2), &IID_ITest));
    CHECK(objref[6] == 0 /* SORF_NULL */ && objref[7] >= 1 /* cPublicRefs */);
    GlobalUnlock(hg);
    ULARGE_INTEGER end; LARGE_INTEGER z = { 0 };
    IStream_Seek(st, z, STREAM_SEEK_CUR, &end);
    ULONG max = 0;
    CHECK(CoGetMarshalSizeMax(&max, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && max >= end.QuadPart && max == 216);   /* Windows 11 26100 bound */
    CHECK(CoGetMarshalSizeMax(&max, &IID_ITest, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG);
    rewind_stream(st);
    CHECK(CoUnmarshalInterface(st, &IID_ITest, &out) == S_OK && out == &obj && obj.refs == 2);   /* the marshal's reference moved to out */
    IUnknown_Release((IUnknown *)out);
    rewind_stream(st);
    CHECK(CoUnmarshalInterface(st, &IID_ITest, &out) == CO_E_OBJNOTCONNECTED && !out);   /* normal data is consumed */
    /* table-strong: any number of times, until CoReleaseMarshalData */
    rewind_stream(st);
    CHECK(CoMarshalInterface(st, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK && obj.refs == 2);
    for (int i = 0; i < 2; i++) {
        rewind_stream(st);
        CHECK(CoUnmarshalInterface(st, &GUID_NULL, &out) == S_OK && out == &obj);   /* IID_NULL: the marshalled interface */
        IUnknown_Release((IUnknown *)out);
    }
    rewind_stream(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1);
    rewind_stream(st);
    CHECK(CoUnmarshalInterface(st, &IID_ITest, &out) == CO_E_OBJNOTREG);
    rewind_stream(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1);   /* Windows 11: stale data releases as a no-op */
    /* CoDisconnectObject drops table entries */
    rewind_stream(st);
    CHECK(CoMarshalInterface(st, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK && obj.refs == 2);
    CHECK(CoDisconnectObject((IUnknown *)&obj, 0) == S_OK && obj.refs == 1);
    CHECK(CoDisconnectObject(NULL, 0) == E_INVALIDARG);
    /* not an OBJREF / too short */
    IStream *junk;
    CreateStreamOnHGlobal(NULL, TRUE, &junk);
    CHECK(CoUnmarshalInterface(junk, &IID_ITest, &out) == STG_E_READFAULT);
    BYTE garbage[64] = { 1, 2, 3 };
    IStream_Write(junk, garbage, sizeof garbage, NULL);
    rewind_stream(junk);
    CHECK(CoUnmarshalInterface(junk, &IID_ITest, &out) == RPC_E_INVALID_OBJREF);
    IStream_Release(junk);
    CHECK(CoUnmarshalInterface(st, &IID_ITest, NULL) == E_INVALIDARG);
    /* regression: the marshal functions called Titania's own stream implementation on application streams
     * (IStream_ had internal linkage and one implementation, so GCC devirtualised the calls) */
    app_stream as;
    memset(&as, 0, sizeof as);
    as.iface.lpVtbl = &as_vtbl;
    CHECK(CoMarshalInterface(&as.iface, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK);
    CHECK(as.writes > 0 && as.size == 68 && ((DWORD *)as.data)[0] == 0x574f454d);
    as.pos = 0;
    CHECK(CoUnmarshalInterface(&as.iface, &IID_ITest, &out) == S_OK && out == &obj && as.reads > 0 && as.pos == 68);
    IUnknown_Release((IUnknown *)out);
    CHECK(obj.refs == 1);
    /* CoMarshalInterThreadInterfaceInStream / CoGetInterfaceAndReleaseStream */
    IStream *ts = NULL;
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_ITest, (IUnknown *)&obj, &ts) == S_OK && ts && obj.refs == 2);
    CHECK(CoGetInterfaceAndReleaseStream(ts, &IID_ITest, &out) == S_OK && out == &obj);
    IUnknown_Release((IUnknown *)out);
    CHECK(obj.refs == 1);
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_ITest, (IUnknown *)&obj, NULL) == E_INVALIDARG);
    /* CoGetStandardMarshal */
    IMarshal *m = NULL;
    CLSID cls;
    CHECK(CoGetStandardMarshal(&IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &m) == S_OK && m);
    CHECK(IMarshal_GetUnmarshalClass(m, &IID_ITest, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &cls) == S_OK && IsEqualCLSID(&cls, &CLSID_StdMarshal));
    IMarshal_Release(m);
    CHECK(CoGetStandardMarshal(&IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_INVALIDARG);
    IStream_Release(st);
    CHECK(obj.refs == 1);
}

static void test_ftm(void)
{
    ITest obj = { &test_vtbl, 1, 7, NULL };
    IUnknown *ftm = NULL;
    /* the SDK's CLSID_InProcFreeMarshaler; mingw's libuuid carries {0000001C-...} */
    static const CLSID clsid_ftm = { 0x0000033A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CHECK(CoCreateFreeThreadedMarshaler(NULL, NULL) == E_INVALIDARG);
    CHECK(CoCreateFreeThreadedMarshaler((IUnknown *)&obj, &ftm) == S_OK && ftm);
    obj.ftm = ftm;
    IMarshal *m = NULL;
    CHECK(IUnknown_QueryInterface(ftm, &IID_IMarshal, (void **)&m) == S_OK && obj.refs == 2);   /* IMarshal's IUnknown is the outer one */
    CLSID cls;
    CHECK(IMarshal_GetUnmarshalClass(m, &IID_ITest, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &cls) == S_OK && IsEqualCLSID(&cls, &clsid_ftm));
    /* other processes: Windows 11 names {00000359-...} (standard marshal data), not CLSID_StdMarshal */
    static const CLSID clsid_ftm_std = { 0x00000359, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CHECK(IMarshal_GetUnmarshalClass(m, &IID_ITest, &obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &cls) == S_OK && IsEqualCLSID(&cls, &clsid_ftm_std));
    DWORD size = 0;
    CHECK(IMarshal_GetMarshalSizeMax(m, &IID_ITest, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &size) == S_OK && size == 4 + 8 + 16);
    IMarshal_Release(m);
    CHECK(obj.refs == 1);
    /* the aggregating object marshals through its FTM: the pointer itself */
    IStream *st;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    CHECK(CoMarshalInterface(st, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && obj.refs == 2);
    HGLOBAL hg; GetHGlobalFromStream(st, &hg);
    BYTE *data = GlobalLock(hg);
    CLSID got; memcpy(&got, data + 24, sizeof got);
    void *ptr; memcpy(&ptr, data + 48 + 4, sizeof ptr);
    CHECK(IsEqualCLSID(&got, &clsid_ftm) && ptr == &obj);
    GlobalUnlock(hg);
    rewind_stream(st);
    void *out = NULL;
    CHECK(CoUnmarshalInterface(st, &IID_ITest, &out) == S_OK && out == &obj && obj.refs == 2);
    IUnknown_Release((IUnknown *)out);
    ULONG max;
    CHECK(CoGetMarshalSizeMax(&max, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && max == 88 + 4 + 8 + 16);
    /* table-weak FTM data holds no reference */
    rewind_stream(st);
    CHECK(CoMarshalInterface(st, &IID_ITest, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK) == S_OK && obj.refs == 1);
    rewind_stream(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1);
    IStream_Release(st);
    obj.ftm = NULL;
    CHECK(IUnknown_Release(ftm) == 0);
}

/* ------------------------------------------------------------------ BSTR / VARIANT / SAFEARRAY wire formats */
static ULONG flags_inproc = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
static ULONG flags_remote = MAKELONG(MSHCTX_DIFFERENTMACHINE, NDR_LOCAL_DATA_REPRESENTATION);
static ULONG flags_local = MAKELONG(MSHCTX_LOCAL, NDR_LOCAL_DATA_REPRESENTATION);
static BYTE wire[4096] __attribute__((aligned(8)));

static void test_bstr(void)
{
    BSTR b = SysAllocString(L"Hello"), back = NULL;
    CHECK(BSTR_UserSize(&flags_inproc, 0, &b) == 12 + 10);
    CHECK(BSTR_UserSize(&flags_inproc, 1, &b) == 4 + 12 + 10);   /* aligned to 4 */
    BYTE *end = BSTR_UserMarshal(&flags_inproc, wire, &b);
    DWORD *w = (DWORD *)wire;
    CHECK(end == wire + 22 && w[0] == 5 && w[1] == 10 && w[2] == 5 && !memcmp(w + 3, L"Hello", 10));
    CHECK(BSTR_UserUnmarshal(&flags_inproc, wire, &back) == end && back && !wcscmp(back, L"Hello") && SysStringLen(back) == 5);
    BSTR_UserFree(&flags_inproc, &back);
    CHECK(back == NULL);
    /* a null BSTR: byte length all ones */
    BSTR null = NULL;
    CHECK(BSTR_UserSize(&flags_inproc, 0, &null) == 12);
    BSTR_UserMarshal(&flags_inproc, wire, &null);
    CHECK(w[0] == 0 && w[1] == 0xFFFFFFFF && w[2] == 0);
    back = SysAllocString(L"old");
    CHECK(BSTR_UserUnmarshal(&flags_inproc, wire, &back) == wire + 12 && back == NULL);
    /* an empty BSTR is not null */
    BSTR empty = SysAllocString(L"");
    BSTR_UserMarshal(&flags_inproc, wire, &empty);
    CHECK(w[0] == 0 && w[1] == 0 && w[2] == 0);
    CHECK(BSTR_UserUnmarshal(&flags_inproc, wire, &back) == wire + 12 && back && SysStringLen(back) == 0);
    SysFreeString(back); back = NULL;
    /* an odd byte length survives */
    BSTR odd = SysAllocStringByteLen("abc", 3);
    CHECK(BSTR_UserSize(&flags_inproc, 0, &odd) == 12 + 4);
    BSTR_UserMarshal(&flags_inproc, wire, &odd);
    CHECK(w[0] == 2 && w[1] == 3 && w[2] == 2);
    CHECK(BSTR_UserUnmarshal(&flags_inproc, wire, &back) == wire + 16 && SysStringByteLen(back) == 3 && !memcmp(back, "abc", 3));
    SysFreeString(back); back = NULL;
    /* the two counts disagree */
    BSTR_UserMarshal(&flags_inproc, wire, &b);
    w[2] = 4;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, BSTR_UserUnmarshal(&flags_inproc, wire, &back));
    CHECK(back == NULL);
    SysFreeString(b); SysFreeString(empty); SysFreeString(odd);
}

static void test_variant(void)
{
    VARIANT v, back;
    DWORD *w = (DWORD *)wire;
    /* VT_I4: the 20-byte header, then the value aligned to 4 */
    VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = 0x12345678;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 24);
    CHECK(VARIANT_UserSize(&flags_inproc, 1, &v) == 8 + 24);   /* aligned to 8 */
    BYTE *end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 24 && w[0] == 3 /* clSize in 8-byte units */ && w[1] == 0 && *(USHORT *)(wire + 8) == VT_I4 && w[4] == VT_I4 && w[5] == 0x12345678);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_I4 && V_I4(&back) == 0x12345678);
    VARIANT_UserFree(&flags_inproc, &back);
    /* VT_R8: aligned to 8 */
    V_VT(&v) = VT_R8; V_R8(&v) = 2.5;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 32);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 32 && *(double *)(wire + 24) == 2.5);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_R8 && V_R8(&back) == 2.5);
    /* VT_BSTR: a referent ID, then the FLAGGED_WORD_BLOB */
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"Hello");
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 24 + 12 + 10);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 46 && w[0] == (46 + 7) / 8 && w[5] != 0 && w[6] == 5 && w[7] == 10);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_BSTR && !wcscmp(V_BSTR(&back), L"Hello"));
    VARIANT_UserFree(&flags_inproc, &back);
    VariantClear(&v);
    /* VT_I4 | VT_BYREF: the referent's size, then the value */
    LONG l = 99, *lp;
    V_VT(&v) = VT_I4 | VT_BYREF; V_I4REF(&v) = &l;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 28);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 28 && w[5] == 4 && w[6] == 99);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == (VT_I4 | VT_BYREF) && (lp = V_I4REF(&back)) && *lp == 99 && lp != &l);
    VARIANT_UserFree(&flags_inproc, &back);
    /* VT_VARIANT | VT_BYREF */
    VARIANT inner; VariantInit(&inner); V_VT(&inner) = VT_I2; V_I2(&inner) = -5;
    V_VT(&v) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&v) = &inner;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 32 + 22);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 54 && w[5] == sizeof(VARIANT) && w[6] == ('U' | 's' << 8 | 'e' << 16 | 'r' << 24));
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == (VT_VARIANT | VT_BYREF) && V_VT(V_VARIANTREF(&back)) == VT_I2 && V_I2(V_VARIANTREF(&back)) == -5);
    VARIANT_UserFree(&flags_inproc, &back);
    /* VT_DECIMAL */
    V_VT(&v) = VT_DECIMAL; V_DECIMAL(&v).scale = 2; V_DECIMAL(&v).Lo64 = 12345; V_DECIMAL(&v).Hi32 = 0; V_DECIMAL(&v).sign = 0;
    V_VT(&v) = VT_DECIMAL;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 40);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_DECIMAL && V_DECIMAL(&back).Lo64 == 12345 && V_DECIMAL(&back).scale == 2);
    /* VT_UNKNOWN: null, then an object (through CoMarshalInterface) */
    V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = NULL;
    CHECK(VARIANT_UserSize(&flags_inproc, 0, &v) == 24);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 24 && w[5] == 0);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_UNKNOWN && !V_UNKNOWN(&back));
    ITest obj = { &test_vtbl, 1, 3, NULL };
    V_UNKNOWN(&v) = (IUnknown *)&obj;
    ULONG sz = VARIANT_UserSize(&flags_inproc, 0, &v);
    CHECK(sz == 24 + 8 + 216);   /* Win11 26100 CoGetMarshalSizeMax(INPROC) = 216 */
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + 24 + 8 + 68 && end <= wire + sz && w[6] == 68 && w[7] == 68 && w[8] == 0x574f454d && obj.refs == 2);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == VT_UNKNOWN && V_UNKNOWN(&back) == (IUnknown *)&obj);
    VARIANT_UserFree(&flags_inproc, &back);
    CHECK(obj.refs == 1);
    /* a SAFEARRAY in a VARIANT */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3);
    for (LONG i = 0; i < 3; i++) ((LONG *)sa->pvData)[i] = 10 + i;
    V_VT(&v) = VT_ARRAY | VT_I4; V_ARRAY(&v) = sa;
    sz = VARIANT_UserSize(&flags_inproc, 0, &v);
    CHECK(sz == 24 + 56);
    end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
    CHECK(end == wire + sz && w[4] == VT_ARRAY);
    VariantInit(&back);
    CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &back) == end && V_VT(&back) == (VT_ARRAY | VT_I4) && V_ARRAY(&back)->rgsabound[0].cElements == 3 && ((LONG *)V_ARRAY(&back)->pvData)[2] == 12);
    VARIANT_UserFree(&flags_inproc, &back);
    SafeArrayDestroy(sa);
    /* failures (Titania's choice of codes: Windows raises for these too) */
    V_VT(&v) = VT_VOID;
    EXPECT_RAISE(DISP_E_BADVARTYPE, VARIANT_UserSize(&flags_inproc, 0, &v));
    V_VT(&v) = VT_I4; V_I4(&v) = 1;
    VARIANT_UserMarshal(&flags_inproc, wire, &v);
    w[4] = VT_I2;   /* the union arm disagrees with vt */
    VariantInit(&back);
    EXPECT_RAISE(RPC_S_INVALID_TAG, VARIANT_UserUnmarshal(&flags_inproc, wire, &back));
}

static void test_safearray(void)
{
    DWORD *w = (DWORD *)wire;
    /* a vector of three VT_I4 */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3), *back = NULL, *null = NULL;
    for (LONG i = 0; i < 3; i++) ((LONG *)sa->pvData)[i] = i * 100;
    CHECK(LPSAFEARRAY_UserSize(&flags_inproc, 0, &sa) == 56);
    BYTE *end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
    CHECK(end == wire + 56);
    CHECK(w[0] == 1 && w[1] == 1 && *(USHORT *)(wire + 8) == 1 && *(USHORT *)(wire + 10) == sa->fFeatures && w[3] == 4 && w[4] == (VT_I4 << 16));
    CHECK(w[5] == VT_I4 /* SF_I4 */ && w[6] == 3 && w[7] == 2 && w[8] == 3 && w[9] == 0 && w[10] == 3 && w[11] == 0 && w[12] == 100 && w[13] == 200);
    CHECK(LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back) == end && back && back->cDims == 1 && back->cbElements == 4 && ((LONG *)back->pvData)[2] == 200);
    VARTYPE vt;
    CHECK(SafeArrayGetVartype(back, &vt) == S_OK && vt == VT_I4);
    LPSAFEARRAY_UserFree(&flags_inproc, &back);
    CHECK(back == NULL);
    SafeArrayDestroy(sa);
    /* null */
    CHECK(LPSAFEARRAY_UserSize(&flags_inproc, 0, &null) == 4);
    end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &null);
    CHECK(end == wire + 4 && w[0] == 0);
    back = SafeArrayCreateVector(VT_I4, 0, 1);
    CHECK(LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back) == end && back == NULL);
    /* two dimensions: the bounds go first dimension first (storage keeps them last first) */
    SAFEARRAYBOUND b[2] = { { 2, 1 }, { 3, 5 } };
    sa = SafeArrayCreate(VT_I2, 2, b);
    LONG idx[2] = { 2, 7 }; SHORT val = 77;
    SafeArrayPutElement(sa, idx, &val);
    end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
    CHECK(w[8] == 2 && w[9] == 1 && w[10] == 3 && w[11] == 5);
    back = NULL;
    CHECK(LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back) == end && back && back->cDims == 2);
    LONG lb = 0;
    CHECK(SafeArrayGetLBound(back, 1, &lb) == S_OK && lb == 1 && SafeArrayGetLBound(back, 2, &lb) == S_OK && lb == 5);
    val = 0;
    CHECK(SafeArrayGetElement(back, idx, &val) == S_OK && val == 77);
    SafeArrayDestroy(back); SafeArrayDestroy(sa);
    /* BSTRs and VARIANTs */
    sa = SafeArrayCreateVector(VT_BSTR, 0, 2);
    ((BSTR *)sa->pvData)[0] = SysAllocString(L"one");
    ((BSTR *)sa->pvData)[1] = SysAllocString(L"two");
    ULONG sz = LPSAFEARRAY_UserSize(&flags_inproc, 0, &sa);
    end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
    CHECK(end == wire + sz && w[5] == VT_BSTR && w[3] == 4);
    back = NULL;
    CHECK(LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back) == end && !wcscmp(((BSTR *)back->pvData)[1], L"two") && back->cbElements == sizeof(BSTR));
    SafeArrayDestroy(back); SafeArrayDestroy(sa);
    sa = SafeArrayCreateVector(VT_VARIANT, 0, 2);
    V_VT((VARIANT *)sa->pvData) = VT_I4; V_I4((VARIANT *)sa->pvData) = 5;
    V_VT((VARIANT *)sa->pvData + 1) = VT_BSTR; V_BSTR((VARIANT *)sa->pvData + 1) = SysAllocString(L"x");
    sz = LPSAFEARRAY_UserSize(&flags_inproc, 0, &sa);
    end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
    CHECK(end == wire + sz && w[5] == VT_VARIANT && w[3] == 16);
    back = NULL;
    CHECK(LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back) == end && V_I4((VARIANT *)back->pvData) == 5 && !wcscmp(V_BSTR((VARIANT *)back->pvData + 1), L"x"));
    SafeArrayDestroy(back); SafeArrayDestroy(sa);
    /* the dimension counts disagree */
    sa = SafeArrayCreateVector(VT_I4, 0, 3);
    LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
    *(USHORT *)(wire + 8) = 2;
    back = NULL;
    EXPECT_RAISE(RPC_S_INVALID_BOUND, LPSAFEARRAY_UserUnmarshal(&flags_inproc, wire, &back));
    SafeArrayDestroy(sa);
}

/* ------------------------------------------------------------------ ole32 handles */
static void test_handles(void)
{
    DWORD *w = (DWORD *)wire;
    HWND hwnd = (HWND)(ULONG_PTR)0x12345, back = NULL;
    CHECK(HWND_UserSize(&flags_local, 0, &hwnd) == 8 && HWND_UserSize(&flags_local, 1, &hwnd) == 12);
    BYTE *end = HWND_UserMarshal(&flags_local, wire, &hwnd);
    CHECK(end == wire + 8 && w[0] == WDT_INPROC_CALL && w[1] == 0x12345);
    CHECK(HWND_UserUnmarshal(&flags_local, wire, &back) == end && back == hwnd);
    HWND_UserFree(&flags_local, &back);
    w[0] = WDT_REMOTE_CALL;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HWND_UserUnmarshal(&flags_local, wire, &back));
    EXPECT_RAISE(RPC_S_INVALID_TAG, HWND_UserSize(&flags_remote, 0, &hwnd));   /* a window handle means nothing on another machine */
    HMENU hm = (HMENU)(ULONG_PTR)0x777, hmb = NULL;
    HMENU_UserMarshal(&flags_local, wire, &hm);
    CHECK(HMENU_UserUnmarshal(&flags_local, wire, &hmb) == wire + 8 && hmb == hm);
    /* a negative handle value comes back sign-extended */
    HDC dc = (HDC)(LONG_PTR)-2, dcb = NULL;
    HDC_UserMarshal(&flags_local, wire, &dc);
    CHECK(HDC_UserUnmarshal(&flags_local, wire, &dcb) == wire + 8 && dcb == dc);

    /* CLIPFORMAT: Win11 26100 x64 adds +4 unused bytes to all CLIPFORMAT_UserSize results */
    CLIPFORMAT cf = CF_TEXT, cfb = 0;
    CHECK(CLIPFORMAT_UserSize(&flags_local, 0, &cf) == (sizeof(void *) == 8 ? 12u : 8u));
    end = CLIPFORMAT_UserMarshal(&flags_local, wire, &cf);
    CHECK(end == wire + 8 && w[0] == WDT_INPROC_CALL && w[1] == CF_TEXT);
    CHECK(CLIPFORMAT_UserUnmarshal(&flags_local, wire, &cfb) == end && cfb == CF_TEXT);
    CLIPFORMAT reg = (CLIPFORMAT)RegisterClipboardFormatW(L"Titania Marshal Format");
    ULONG cf_wire = 8 + 12 + (22 + 1) * 2;
    ULONG sz = CLIPFORMAT_UserSize(&flags_remote, 0, &reg);
    CHECK(sz == cf_wire + (sizeof(void *) == 8 ? 4 : 0));
    end = CLIPFORMAT_UserMarshal(&flags_remote, wire, &reg);
    CHECK(end == wire + cf_wire && w[0] == WDT_REMOTE_CALL && w[2] == 23 && w[3] == 0 && w[4] == 23 && !wcscmp((WCHAR *)(w + 5), L"Titania Marshal Format"));
    cfb = 0;
    CHECK(CLIPFORMAT_UserUnmarshal(&flags_remote, wire, &cfb) == end && cfb == reg);
    w[0] = 0x12345678;
    EXPECT_RAISE(RPC_S_INVALID_TAG, CLIPFORMAT_UserUnmarshal(&flags_remote, wire, &cfb));

    /* HGLOBAL: the handle in-process (8-byte aligned on x64 for WDT_INPROC64_CALL), the bytes otherwise */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 5), hgb = NULL;
    memcpy(GlobalLock(hg), "abcde", 5); GlobalUnlock(hg);
    ULONG hg_inproc_sz = sizeof(void *) == 8 ? 16 : 8;
    CHECK(HGLOBAL_UserSize(&flags_inproc, 0, &hg) == hg_inproc_sz);
    end = HGLOBAL_UserMarshal(&flags_inproc, wire, &hg);
    CHECK(end == wire + hg_inproc_sz && w[0] == (sizeof(void *) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL));
    CHECK(HGLOBAL_UserUnmarshal(&flags_inproc, wire, &hgb) == end && hgb == hg);
    HGLOBAL_UserFree(&flags_inproc, &hgb);
    CHECK(GlobalSize(hg) == 5);   /* in-process data is the caller's handle: not freed */
    CHECK(HGLOBAL_UserSize(&flags_local, 0, &hg) == 8 + sizeof(void *) + 12 + 5);
    end = HGLOBAL_UserMarshal(&flags_local, wire, &hg);
    CHECK(end == wire + 25 && w[0] == WDT_REMOTE_CALL && w[2] == 5 && w[3] == w[1] && w[4] == 5 && !memcmp(w + 5, "abcde", 5));
    hgb = NULL;
    CHECK(HGLOBAL_UserUnmarshal(&flags_local, wire, &hgb) == end && hgb && hgb != hg && GlobalSize(hgb) == 5 && !memcmp(GlobalLock(hgb), "abcde", 5));
    GlobalUnlock(hgb);
    HGLOBAL_UserFree(&flags_local, &hgb);
    w[4] = 6;   /* the two sizes disagree */
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HGLOBAL_UserUnmarshal(&flags_local, wire, &hgb));
    HGLOBAL nullg = NULL;
    CHECK(HGLOBAL_UserSize(&flags_local, 0, &nullg) == 8 + sizeof(void *));
    end = HGLOBAL_UserMarshal(&flags_local, wire, &nullg);
    hgb = (HGLOBAL)1;
    CHECK(HGLOBAL_UserUnmarshal(&flags_local, wire, &hgb) == end && hgb == NULL);
    GlobalFree(hg);

    /* HBITMAP: in-process a 32-bit handle (0xc bytes from offset 1, as Windows), else BITMAP + bits */
    BYTE bits[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    HBITMAP bmp = CreateBitmap(4, 4, 1, 1, bits), bmpb = NULL;
    CHECK(HBITMAP_UserSize(&flags_inproc, 1, &bmp) == 0xc);
    end = HBITMAP_UserMarshal(&flags_inproc, wire, &bmp);
    CHECK(end == wire + 8 && w[0] == WDT_INPROC_CALL && w[1] == (DWORD)(ULONG_PTR)bmp);
    CHECK(HBITMAP_UserUnmarshal(&flags_inproc, wire, &bmpb) == end && bmpb == bmp);
    LONG nbits = GetBitmapBits(bmp, 0, NULL);
    /* Win11 26100 (windows-26100-x86_64.tsv ole32:usrmarshal:1247): remote HBITMAP_UserSize adds 4 unused pad bytes */
    CHECK(HBITMAP_UserSize(&flags_local, 0, &bmp) == 16 + 20 + (ULONG)nbits);
    end = HBITMAP_UserMarshal(&flags_local, wire, &bmp);
    CHECK(w[0] == WDT_REMOTE_CALL && w[1] == (DWORD)(ULONG_PTR)bmp && w[2] == (DWORD)nbits);
    bmpb = NULL;
    CHECK(HBITMAP_UserUnmarshal(&flags_local, wire, &bmpb) == end && bmpb && bmpb != bmp);
    BYTE got[8] = { 0 };
    BITMAP bm;
    CHECK(GetObjectW(bmpb, sizeof bm, &bm) && bm.bmWidth == 4 && bm.bmHeight == 4 && GetBitmapBits(bmpb, nbits, got) == nbits && !memcmp(got, bits, (size_t)nbits));
    HBITMAP_UserFree(&flags_local, &bmpb);
    w[0] = 0;
    EXPECT_RAISE(RPC_S_INVALID_TAG, HBITMAP_UserUnmarshal(&flags_local, wire, &bmpb));
    DeleteObject(bmp);

    /* HPALETTE */
    struct { WORD ver, n; PALETTEENTRY e[2]; } lp = { 0x300, 2, { { 1, 2, 3, 0 }, { 4, 5, 6, 0 } } };
    HPALETTE pal = CreatePalette((LOGPALETTE *)&lp), palb = NULL;
    end = HPALETTE_UserMarshal(&flags_inproc, wire, &pal);
    CHECK(end == wire + 8 && HPALETTE_UserUnmarshal(&flags_inproc, wire, &palb) == end && palb == pal);
    CHECK(HPALETTE_UserSize(&flags_local, 0, &pal) == 8 + 8 + 8);
    end = HPALETTE_UserMarshal(&flags_local, wire, &pal);
    palb = NULL;
    PALETTEENTRY pe[2];
    CHECK(HPALETTE_UserUnmarshal(&flags_local, wire, &palb) == end && palb && palb != pal && GetPaletteEntries(palb, 0, 2, pe) == 2 && pe[1].peGreen == 5);
    HPALETTE_UserFree(&flags_local, &palb);
    w[0] = 7;
    EXPECT_RAISE(RPC_S_INVALID_TAG, HPALETTE_UserUnmarshal(&flags_local, wire, &palb));
    DeleteObject(pal);
}

/* ------------------------------------------------------------------ a proxy/stub DLL's tables (what MIDL emits) */
static const CLSID CLSID_TestPS = { 0x5a5a0002, 0x1111, 0x2222, { 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };
static LONG dispatched;
static void __RPC_STUB ITest_Get_Stub(IRpcStubBuffer *This, IRpcChannelBuffer *ch, PRPC_MESSAGE msg, DWORD *phase)
{
    (void)ch; (void)msg; (void)phase;
    ITest *obj = (ITest *)((CStdStubBuffer *)This)->pvServerObject;
    obj->lpVtbl->Get(obj, &dispatched);
}
static const PRPC_STUB_FUNCTION ITest_table[] = { ITest_Get_Stub };
static CStdPSFactoryBuffer gPFactory = { 0, 0, 0, 0 };
ULONG WINAPI CStdStubBuffer_Release(IRpcStubBuffer *This) { return NdrCStdStubBuffer_Release(This, (IPSFactoryBuffer *)&gPFactory); }
static CInterfaceStubVtbl ITest_StubVtbl = { { &IID_ITest, NULL, 4, &ITest_table[-3] }, { CStdStubBuffer_METHODS } };
static CINTERFACE_PROXY_VTABLE(4) ITest_ProxyVtbl = { { NULL, &IID_ITest }, { IUnknown_QueryInterface_Proxy, IUnknown_AddRef_Proxy, IUnknown_Release_Proxy, (void *)(LONG_PTR)-1 } };
static const CInterfaceProxyVtbl *const proxies[] = { (const CInterfaceProxyVtbl *)&ITest_ProxyVtbl, NULL };
static const CInterfaceStubVtbl *const stubs[] = { &ITest_StubVtbl, NULL };
static const PCInterfaceName names[] = { "ITest", NULL };
static int __stdcall lookup(const IID *iid, int *index) { if (IsEqualIID(iid, &IID_ITest)) { *index = 0; return 1; } return 0; }
static const ProxyFileInfo test_ProxyFileInfo = { (const PCInterfaceProxyVtblList *)proxies, (const PCInterfaceStubVtblList *)stubs, names, NULL, lookup, 1, 2, NULL, 0, 0, 0 };
static const ProxyFileInfo *file_list[] = { &test_ProxyFileInfo, NULL };

static void test_proxy_dll(void)
{
    IPSFactoryBuffer *f = NULL;
    CHECK(NdrDllGetClassObject(&CLSID_TestPS, &IID_IPSFactoryBuffer, (void **)&f, file_list, &CLSID_TestPS, &gPFactory) == S_OK && f);
    CHECK(gPFactory.lpVtbl && gPFactory.RefCount == 1 && NdrDllCanUnloadNow(&gPFactory) == S_FALSE);
    IUnknown *u = NULL;
    CHECK(NdrDllGetClassObject(&IID_ITest, &IID_IUnknown, (void **)&u, file_list, &CLSID_TestPS, &gPFactory) == S_OK && u == (IUnknown *)f);   /* an IID as the CLSID */
    IUnknown_Release(u);
    CHECK(NdrDllGetClassObject(&IID_IStream, &IID_IPSFactoryBuffer, (void **)&u, file_list, &CLSID_TestPS, &gPFactory) == CLASS_E_CLASSNOTAVAILABLE && !u);
    CHECK(NdrDllGetClassObject(&CLSID_TestPS, &IID_IClassFactory, (void **)&u, file_list, &CLSID_TestPS, &gPFactory) == E_NOINTERFACE);
    /* a stub */
    ITest obj = { &test_vtbl, 1, 1234, NULL };
    IRpcStubBuffer *stub = NULL;
    CHECK(IPSFactoryBuffer_CreateStub(f, &IID_IStream, (IUnknown *)&obj, &stub) == E_NOINTERFACE && !stub);
    CHECK(IPSFactoryBuffer_CreateStub(f, &IID_ITest, (IUnknown *)&obj, &stub) == S_OK && stub && obj.refs == 2 && gPFactory.RefCount == 2);
    CHECK(IRpcStubBuffer_CountRefs(stub) == 1);
    IRpcStubBuffer *s2 = IRpcStubBuffer_IsIIDSupported(stub, &IID_ITest);
    CHECK(s2 == stub && IRpcStubBuffer_CountRefs(stub) == 2);
    IRpcStubBuffer_Release(s2);
    CHECK(IRpcStubBuffer_IsIIDSupported(stub, &IID_IStream) == NULL);
    void *server = NULL;
    CHECK(IRpcStubBuffer_DebugServerQueryInterface(stub, &server) == S_OK && server == &obj);
    RPCOLEMESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.iMethod = 3;
    CHECK(IRpcStubBuffer_Invoke(stub, &msg, NULL) == S_OK && dispatched == 1234);
    msg.iMethod = 9;
    CHECK(IRpcStubBuffer_Invoke(stub, &msg, NULL) == HRESULT_FROM_WIN32(RPC_S_PROCNUM_OUT_OF_RANGE));
    IRpcStubBuffer_Disconnect(stub);
    CHECK(obj.refs == 1 && ((CStdStubBuffer *)stub)->pvServerObject == NULL);
    CHECK(IRpcStubBuffer_DebugServerQueryInterface(stub, &server) == CO_E_OBJNOTCONNECTED);
    CHECK(IRpcStubBuffer_Connect(stub, (IUnknown *)&obj) == S_OK && obj.refs == 2);
    ITest other = { &test_vtbl, 1, 5, NULL };
    CHECK(IRpcStubBuffer_Connect(stub, (IUnknown *)&other) == S_OK && obj.refs == 1 && other.refs == 2);   /* the old server is released */
    void *q = NULL;
    CHECK(IRpcStubBuffer_QueryInterface(stub, &IID_IRpcStubBuffer, &q) == S_OK && q == stub);
    IRpcStubBuffer_Release(stub);
    CHECK(IRpcStubBuffer_QueryInterface(stub, &IID_IStream, &q) == E_NOINTERFACE);
    /* Real Windows NdrCStdStubBuffer_Release does not call Disconnect (caller Disconnects first) */
    IRpcStubBuffer_Disconnect(stub);
    CHECK(other.refs == 1);
    CHECK(IRpcStubBuffer_Release(stub) == 0 && other.refs == 1 && gPFactory.RefCount == 1);
    /* a proxy whose stubless methods have no MIDL_STUBLESS_PROXY_INFO (nothing for the NDR engine to
     * interpret): they raise RPC_S_CANNOT_SUPPORT */
    IRpcProxyBuffer *pb = NULL;
    ITest *itf = NULL;
    CHECK(IPSFactoryBuffer_CreateProxy(f, NULL, &IID_IStream, &pb, (void **)&itf) == E_NOINTERFACE);
    CHECK(IPSFactoryBuffer_CreateProxy(f, NULL, &IID_ITest, &pb, (void **)&itf) == S_OK && pb && itf && gPFactory.RefCount == 2);
    ITest *again = NULL;
    CHECK(itf->lpVtbl->QueryInterface(itf, &IID_ITest, (void **)&again) == S_OK && again == itf);
    itf->lpVtbl->Release(again);
    IRpcProxyBuffer *pb2 = NULL;
    CHECK(itf->lpVtbl->QueryInterface(itf, &IID_IRpcProxyBuffer, (void **)&pb2) == S_OK && pb2 == pb);   /* the outer unknown answers */
    IRpcProxyBuffer_Release(pb2);
    CHECK(IRpcProxyBuffer_Connect(pb, NULL) == E_INVALIDARG);
    /* called without arguments: after the handler continues, a 32-bit stdcall callee that cannot know its
     * argument size would leave the stack unbalanced (real callers unwind through SEH instead) */
    EXPECT_RAISE(RPC_S_CANNOT_SUPPORT, ((void (WINAPI *)(void))itf->lpVtbl->Get)());
    itf->lpVtbl->Release(itf);
    CHECK(IRpcProxyBuffer_Release(pb) == 0 && gPFactory.RefCount == 1);
    IPSFactoryBuffer_Release(f);
    CHECK(NdrDllCanUnloadNow(&gPFactory) == S_OK);
    /* registration */
    CHECK(NdrDllRegisterProxy(NULL, file_list, &CLSID_TestPS) == E_HANDLE);
    CHECK(NdrDllRegisterProxy(GetModuleHandleW(NULL), file_list, &CLSID_TestPS) == S_OK);
    CLSID ps;
    CHECK(CoGetPSClsid(&IID_ITest, &ps) == S_OK && IsEqualCLSID(&ps, &CLSID_TestPS));
    WCHAR buf[MAX_PATH], exe[MAX_PATH];
    LONG len = sizeof buf;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"Interface\\{5A5A0001-1111-2222-3333-444455556666}", buf, &len) == 0 && !wcscmp(buf, L"ITest"));
    len = sizeof buf;
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"Interface\\{5A5A0001-1111-2222-3333-444455556666}\\NumMethods", buf, &len) == 0 && !wcscmp(buf, L"4"));
    len = sizeof buf;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(RegQueryValueW(HKEY_CLASSES_ROOT, L"CLSID\\{5A5A0002-1111-2222-3333-444455556666}\\InProcServer32", buf, &len) == 0 && !lstrcmpiW(buf, exe));
    CHECK(NdrDllUnregisterProxy(GetModuleHandleW(NULL), file_list, &CLSID_TestPS) == S_OK);
    CHECK(CoGetPSClsid(&IID_ITest, &ps) == REGDB_E_IIDNOTREG);
    CHECK(CoGetPSClsid(&IID_ITest, NULL) == E_INVALIDARG);
    /* a process-local registration wins */
    CHECK(CoRegisterPSClsid(&IID_ITest, &CLSID_TestPS) == S_OK && CoGetPSClsid(&IID_ITest, &ps) == S_OK && IsEqualCLSID(&ps, &CLSID_TestPS));
    /* NdrOleAllocate: CoTaskMem memory */
    void *p = NdrOleAllocate(32);
    CHECK(p != NULL);
    memset(p, 1, 32);
    p = CoTaskMemRealloc(p, 64);
    CHECK(p && ((BYTE *)p)[31] == 1);
    NdrOleFree(p);
    NdrOleFree(NULL);
    /* RpcRaiseException: a continuable exception with the status as its code. The SDK declares it noreturn,
     * so it is called through a pointer the compiler expects to return */
    void (WINAPI *rre)(RPC_STATUS) = (void (WINAPI *)(RPC_STATUS))GetProcAddress(LoadLibraryW(L"rpcrt4.dll"), "RpcRaiseException");
    CHECK(rre != NULL);
    if (rre) {
        EXPECT_RAISE(RPC_S_SERVER_UNAVAILABLE, rre(RPC_S_SERVER_UNAVAILABLE));
        EXPECT_RAISE(E_OUTOFMEMORY, rre(E_OUTOFMEMORY));
    }
}

/* CoAllowSetForegroundWindow takes the proxies of a program's proxy/stub DLL between two apartments (E_NOINTERFACE before:
 * their IUnknown methods are the DLL's import thunks, so neither the process's proxy list nor the vtable names Titania) */
static const IID iid_bsc = { 0x79eac9c1, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };   /* IBindStatusCallback */
static HRESULT WINAPI d_qi(ITest *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IDataObject) || IsEqualIID(iid, &iid_bsc)) { *out = t; InterlockedIncrement(&t->refs); return S_OK; }
    return t_qi(t, iid, out);
}
static const ITestVtbl data_vtbl = { d_qi, t_addref, t_release, t_get };
static const IID *const data_iid[2] = { &IID_IDataObject, &iid_bsc };
static IStream *data_stream[2];
static IPSFactoryBuffer *ps_factory;
static DWORD WINAPI ps_apartment(void *stream)
{
    IUnknown *u = NULL, *d = NULL;
    ITest *t = NULL;
    DWORD cookie = 0;
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    CHECK(CoRegisterClassObject(&CLSID_TestPS, (IUnknown *)ps_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie) == S_OK);
    CHECK(CoUnmarshalInterface((IStream *)stream, &IID_IUnknown, (void **)&u) == S_OK && u);
    if (u) {
        CHECK(IUnknown_QueryInterface(u, &IID_ITest, (void **)&t) == S_OK && t);
        CHECK(CoAllowSetForegroundWindow(u, NULL) == S_OK);
        if (t) {
            CHECK(t->lpVtbl != &test_vtbl && (void *)t->lpVtbl->QueryInterface == ITest_ProxyVtbl.Vtbl[0]);   /* the DLL's proxy, not the object */
            CHECK(CoAllowSetForegroundWindow((IUnknown *)t, NULL) == S_OK);
            t->lpVtbl->Release(t);
        }
        IUnknown_Release(u);
    }
    /* and Titania's own proxies for one interface */
    for (int i = 0; i < 2; i++) {
        CHECK(CoUnmarshalInterface(data_stream[i], data_iid[i], (void **)&d) == S_OK && d);
        if (!d) continue;
        CHECK(d->lpVtbl != (IUnknownVtbl *)&data_vtbl);
        CHECK(CoAllowSetForegroundWindow(d, NULL) == S_OK);
        IUnknown_Release(d);
        d = NULL;
    }
    CHECK(CoRevokeClassObject(cookie) == S_OK);
    CoUninitialize();
    return 0;
}
static void test_proxy_dll_apartments(void)
{
    ITest data = { &data_vtbl, 1, 5, NULL };
    ITest obj = { &test_vtbl, 1, 1234, NULL };
    IStream *st = NULL;
    CHECK(NdrDllGetClassObject(&CLSID_TestPS, &IID_IPSFactoryBuffer, (void **)&ps_factory, file_list, &CLSID_TestPS, &gPFactory) == S_OK && ps_factory);
    CHECK(CoRegisterPSClsid(&IID_ITest, &CLSID_TestPS) == S_OK);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK);
    rewind_stream(st);
    for (int i = 0; i < 2; i++) {
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &data_stream[i]) == S_OK && CoMarshalInterface(data_stream[i], data_iid[i], (IUnknown *)&data, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK);
        rewind_stream(data_stream[i]);
    }
    HANDLE th = CreateThread(NULL, 0, ps_apartment, st, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    IStream_Release(st);
    CHECK(CoAllowSetForegroundWindow((IUnknown *)&obj, NULL) == E_NOINTERFACE);   /* the object itself (Windows 11, comrt:1605) */
    IPSFactoryBuffer_Release(ps_factory);
    for (int i = 0; i < 2; i++) IStream_Release(data_stream[i]);
    CHECK(obj.refs == 1 && data.refs == 1);
}

/* the interface pointer marshallers on their own */
static void test_wdtp(void)
{
    ITest obj = { &test_vtbl, 1, 9, NULL };
    IUnknown *unk = (IUnknown *)&obj, *back = NULL;
    ULONG sz = WdtpInterfacePointer_UserSize(&flags_inproc, flags_inproc, 0, unk, &IID_ITest);
    CHECK(sz == 8 + 216);   /* Win11 26100 CoGetMarshalSizeMax(INPROC) = 216 */
    BYTE *end = WdtpInterfacePointer_UserMarshal(&flags_inproc, flags_inproc, wire, unk, &IID_ITest);
    CHECK(end == wire + 8 + 68 && end <= wire + sz && ((DWORD *)wire)[0] == 68 && ((DWORD *)wire)[1] == 68 && obj.refs == 2);
    CHECK(WdtpInterfacePointer_UserUnmarshal(&flags_inproc, wire, &back, &IID_ITest) == end && back == unk && obj.refs == 2);
    WdtpInterfacePointer_UserFree(back);
    CHECK(obj.refs == 1);
    ((DWORD *)wire)[1] = 3;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, WdtpInterfacePointer_UserUnmarshal(&flags_inproc, wire, &back, &IID_ITest));
}

static void test_usrmarshal_audit(void)
{
    DWORD *w = (DWORD *)wire;
    MIDL_STUB_MESSAGE sm;
    USER_MARSHAL_CB cb;
    memset(&sm, 0, sizeof sm);
    memset(&cb, 0, sizeof cb);
    cb.Flags = flags_inproc;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u; /* USER_MARSHAL_CB_SIGNATURE */

    /* BufferEnd enforcement on truncated BSTR / VARIANT / LPSAFEARRAY */
    {
        BSTR b = SysAllocString(L"Hello"), back = NULL;
        BSTR_UserMarshal(&flags_inproc, wire, &b);
        sm.BufferStart = wire; sm.BufferEnd = wire + 16;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, BSTR_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);
        SysFreeString(b);
    }
    {
        VARIANT v, back;
        VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = 0x12345678;
        VARIANT_UserMarshal(&flags_inproc, wire, &v);
        sm.BufferStart = wire; sm.BufferEnd = wire + 16;
        VariantInit(&back);
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserUnmarshal(&cb.Flags, wire, &back));
    }
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3), *back = NULL;
        LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        sm.BufferStart = wire; sm.BufferEnd = wire + 24;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);
        /* 2D SAFEARRAY with overflowing cell_count (0x40000000 * 4 wraps to 0) */
        SAFEARRAYBOUND b2[2] = { { 2, 0 }, { 2, 0 } };
        SAFEARRAY *sa2 = SafeArrayCreate(VT_I4, 2, b2);
        BYTE *end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa2);
        w[8] = 0x40000000u; w[10] = 4u;
        sm.BufferStart = wire; sm.BufferEnd = end;
        EXPECT_RAISE(RPC_S_INVALID_BOUND, LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);
        SafeArrayDestroy(sa2);
        SafeArrayDestroy(sa);
    }
    /* High #1: wire vt (locks >> 16) disagreeing with wire SfType must raise RPC_S_INVALID_TAG */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1), *back = NULL;
        BYTE *end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        /* forged locks = (VT_I1 << 16) with SfType = SF_VARIANT (would heap-overflow pvData) */
        w[4] = (DWORD)VT_I1 << 16;
        sm.BufferStart = wire; sm.BufferEnd = end;
        EXPECT_RAISE(RPC_S_INVALID_TAG, LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);
        SafeArrayDestroy(sa);

        /* forged locks = (VT_BSTR << 16) with SfType = SF_I4 (i386 BSTR type confusion) */
        sa = SafeArrayCreateVector(VT_I4, 0, 2);
        ((LONG *)sa->pvData)[0] = 0x11223344;
        ((LONG *)sa->pvData)[1] = 0x55667788;
        end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        w[4] = (DWORD)VT_BSTR << 16;
        sm.BufferStart = wire; sm.BufferEnd = end;
        EXPECT_RAISE(RPC_S_INVALID_TAG, LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);

        /* forged features = FADF_BSTR on a VT_I4 wire SAFEARRAY must not flip type flags */
        end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        *(USHORT *)(wire + 10) |= FADF_BSTR;
        sm.BufferStart = wire; sm.BufferEnd = end;
        CHECK(LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back) == end && back != NULL);
        if (back) {
            CHECK(!(back->fFeatures & FADF_BSTR));
            SafeArrayDestroy(back);
            back = NULL;
        }
        SafeArrayDestroy(sa);

        /* forged locks = (VT_I4 << 16) with SfType = SF_HAVEIID */
        sa = SafeArrayCreateVectorEx(VT_UNKNOWN, 0, 1, (void *)&IID_ITest);
        end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        w[4] = (DWORD)VT_I4 << 16;
        sm.BufferStart = wire; sm.BufferEnd = end;
        EXPECT_RAISE(RPC_S_INVALID_TAG, LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back));
        CHECK(back == NULL);
        SafeArrayDestroy(sa);
    }
    /* Win11 26100: VARIANT_UserUnmarshal with NULL VARIANT* returns wire unchanged without raising */
    {
        VARIANT v;
        VariantInit(&v); V_VT(&v) = VT_I4; V_I4(&v) = 7;
        BYTE *end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
        sm.BufferStart = wire; sm.BufferEnd = end;
        CHECK(VARIANT_UserUnmarshal(&cb.Flags, wire, NULL) == wire);
    }
    /* Low #10: SafeArrayCopyData must reject 3D descriptor whose cell product wraps mod 2^64 to 0 */
    {
        struct { SAFEARRAY sa; SAFEARRAYBOUND extra[2]; } bad_src, bad_dst;
        memset(&bad_src, 0, sizeof bad_src);
        bad_src.sa.cDims = 3;
        bad_src.sa.cbElements = 1;
        bad_src.sa.rgsabound[0].cElements = 0x10000000u;
        bad_src.sa.rgsabound[1].cElements = 0x10000000u;
        bad_src.sa.rgsabound[2].cElements = 0x10000000u;
        bad_dst = bad_src;
        CHECK(SafeArrayCopyData(&bad_src.sa, &bad_dst.sa) == E_INVALIDARG);
    }
    /* HBITMAP (remote): n < bmHeight * bmWidthBytes AND bmWidthBytes == 0 with non-zero bmWidth must raise RPC_X_BAD_STUB_DATA */
    {
        HBITMAP hb = NULL;
        memset(wire, 0, 64);
        w[0] = WDT_REMOTE_CALL;
        w[1] = 1; /* referent */
        w[2] = 4; /* cbSize */
        w[3] = 0; /* bmType */
        w[4] = 100; /* bmWidth */
        w[5] = 100; /* bmHeight */
        w[6] = 400; /* bmWidthBytes */
        *(WORD *)(wire + 28) = 1; /* bmPlanes */
        *(WORD *)(wire + 30) = 32; /* bmBitsPixel */
        cb.Flags = flags_remote;
        sm.BufferStart = wire; sm.BufferEnd = wire + 48;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserUnmarshal(&cb.Flags, wire, &hb));
        CHECK(hb == NULL);
        /* High #2: bmWidthBytes = 0, n = 0 with bmWidth = 10000, bmHeight = 1000, 32 bpp */
        w[2] = 0;     /* cbSize = 0 */
        w[4] = 10000; /* bmWidth */
        w[5] = 1000;  /* bmHeight */
        w[6] = 0;     /* forged bmWidthBytes = 0 */
        sm.BufferStart = wire; sm.BufferEnd = wire + 32;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserUnmarshal(&cb.Flags, wire, &hb));
        CHECK(hb == NULL);
    }
    /* HPALETTE (remote): huge palNumEntries overflow must raise RPC_X_BAD_STUB_DATA */
    {
        HPALETTE hp = NULL;
        memset(wire, 0, 32);
        w[0] = WDT_REMOTE_CALL;
        w[1] = 1; /* referent */
        w[2] = 0x40000001u; /* cEntries */
        *(WORD *)(wire + 12) = 0x0300; /* palVersion */
        *(WORD *)(wire + 14) = 1;
        cb.Flags = flags_remote;
        sm.BufferStart = wire; sm.BufferEnd = wire + 32;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HPALETTE_UserUnmarshal(&cb.Flags, wire, &hp));
        CHECK(hp == NULL);
    }
    cb.Flags = flags_inproc;

    /* VT_DECIMAL: unmarshaling must not clobber scale/sign/Hi32 (which share wReserved1..3) */
    {
        VARIANT v, back;
        VariantInit(&v);
        v.decVal.wReserved = VT_DECIMAL;
        v.decVal.scale = 4;
        v.decVal.sign = 0x80;
        v.decVal.Hi32 = 0x12345678u;
        v.decVal.Lo64 = 999999999ull;
        BYTE *end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
        /* zero wire header wReserved1..3 (bytes 10..15) as another marshaler would */
        memset(wire + 10, 0, 6);
        VariantInit(&back);
        sm.BufferStart = wire; sm.BufferEnd = end;
        CHECK(VARIANT_UserUnmarshal(&cb.Flags, wire, &back) == end);
        CHECK(V_VT(&back) == VT_DECIMAL && back.decVal.scale == 4 && back.decVal.sign == 0x80 &&
              back.decVal.Hi32 == 0x12345678u && back.decVal.Lo64 == 999999999ull);
    }

    /* VT_BYREF with NULL pointer must raise RPC_X_NULL_REF_POINTER */
    {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_I4 | VT_BYREF;
        V_I4REF(&v) = NULL;
        EXPECT_RAISE(RPC_X_NULL_REF_POINTER, VARIANT_UserSize(&flags_inproc, 0, &v));
        EXPECT_RAISE(RPC_X_NULL_REF_POINTER, VARIANT_UserMarshal(&flags_inproc, wire, &v));
    }

    /* VT_INT_PTR / VT_UINT_PTR SAFEARRAY element size matches sizeof(void *) (4 on i386, 8 on x64) */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_INT_PTR, 0, 2);
        CHECK(sa && sa->cbElements == sizeof(void *));
        struct { DWORD pre; INT_PTR val; DWORD post; } slot = { 0xCAFEBABEu, (INT_PTR)0x12345678, 0xDEADBEEFu };
        LONG idx = 0;
        CHECK(SafeArrayPutElement(sa, &idx, &slot.val) == S_OK);
        slot.val = 0;
        CHECK(SafeArrayGetElement(sa, &idx, &slot.val) == S_OK);
        CHECK(slot.pre == 0xCAFEBABEu && slot.post == 0xDEADBEEFu && slot.val == (INT_PTR)0x12345678);
        SafeArrayDestroy(sa);
    }

    /* SAFEARRAY with FADF_HAVEIID preserves FADF_HAVEIID, FADF_UNKNOWN, IID and element ownership */
    {
        ITest obj = { &test_vtbl, 1, 77, NULL };
        SAFEARRAY *sa = SafeArrayCreateVectorEx(VT_UNKNOWN, 0, 1, (void *)&IID_ITest), *back = NULL;
        CHECK(sa && (sa->fFeatures & FADF_HAVEIID) && (sa->fFeatures & FADF_UNKNOWN));
        LONG idx = 0;
        CHECK(SafeArrayPutElement(sa, &idx, (IUnknown *)&obj) == S_OK && obj.refs == 2);
        ULONG sz = LPSAFEARRAY_UserSize(&flags_inproc, 0, &sa);
        BYTE *end = LPSAFEARRAY_UserMarshal(&flags_inproc, wire, &sa);
        CHECK(end > wire && end <= wire + sz);
        sm.BufferStart = wire; sm.BufferEnd = end;
        CHECK(LPSAFEARRAY_UserUnmarshal(&cb.Flags, wire, &back) == end && back);
        if (back) {
            GUID got_iid = { 0 };
            VARTYPE got_vt = VT_EMPTY;
            CHECK((back->fFeatures & FADF_HAVEIID) && (back->fFeatures & FADF_UNKNOWN));
            CHECK(SafeArrayGetIID(back, &got_iid) == S_OK && IsEqualIID(&got_iid, &IID_ITest));
            CHECK(SafeArrayGetVartype(back, &got_vt) == S_OK && got_vt == VT_UNKNOWN);
            IUnknown *el = NULL;
            CHECK(SafeArrayGetElement(back, &idx, &el) == S_OK && el == (IUnknown *)&obj);
            if (el) IUnknown_Release(el);
            SafeArrayDestroy(back);
        }
        SafeArrayDestroy(sa);
        CHECK(obj.refs == 1);
    }

    /* Fuzz regressions: NULL wire buffer raises RPC_X_BAD_STUB_DATA (no NULL deref) */
    {
        BSTR b = NULL;
        VARIANT v; VariantInit(&v);
        SAFEARRAY *sa = NULL;
        HGLOBAL hg = NULL;
        HBITMAP hb = NULL;
        HPALETTE hp = NULL;
        sm.BufferStart = NULL; sm.BufferEnd = NULL;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, BSTR_UserUnmarshal(&cb.Flags, NULL, &b));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserUnmarshal(&cb.Flags, NULL, &v));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, LPSAFEARRAY_UserUnmarshal(&cb.Flags, NULL, &sa));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HGLOBAL_UserUnmarshal(&cb.Flags, NULL, &hg));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserUnmarshal(&cb.Flags, NULL, &hb));
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HPALETTE_UserUnmarshal(&cb.Flags, NULL, &hp));
    }

    /* Fuzz regressions: HGLOBAL/HBITMAP/HPALETTE context tag must match MSHCTX (no remote handle forge or inproc leak) */
    {
        HGLOBAL hg = NULL;
        HBITMAP hb = NULL;
        HPALETTE hp = NULL;
        /* WDT_REMOTE_CALL under MSHCTX_INPROC must raise RPC_S_INVALID_TAG */
        w[0] = WDT_REMOTE_CALL; w[1] = 1; w[2] = 0; w[3] = 1; w[4] = 0;
        cb.Flags = flags_inproc;
        sm.BufferStart = wire; sm.BufferEnd = wire + 64;
        EXPECT_RAISE(RPC_S_INVALID_TAG, HGLOBAL_UserUnmarshal(&cb.Flags, wire, &hg));
        CHECK(hg == NULL);
        EXPECT_RAISE(RPC_S_INVALID_TAG, HBITMAP_UserUnmarshal(&cb.Flags, wire, &hb));
        CHECK(hb == NULL);
        EXPECT_RAISE(RPC_S_INVALID_TAG, HPALETTE_UserUnmarshal(&cb.Flags, wire, &hp));
        CHECK(hp == NULL);

        /* WDT_INPROC(_64)_CALL under MSHCTX_LOCAL must raise RPC_S_INVALID_TAG */
        cb.Flags = flags_local;
        w[0] = sizeof(void *) == 8 ? WDT_INPROC64_CALL : WDT_INPROC_CALL;
        w[1] = 0x12345678; w[2] = 0;
        EXPECT_RAISE(RPC_S_INVALID_TAG, HGLOBAL_UserUnmarshal(&cb.Flags, wire, &hg));
        CHECK(hg == NULL);
        w[0] = WDT_INPROC_CALL;
        EXPECT_RAISE(RPC_S_INVALID_TAG, HBITMAP_UserUnmarshal(&cb.Flags, wire, &hb));
        CHECK(hb == NULL);
        EXPECT_RAISE(RPC_S_INVALID_TAG, HPALETTE_UserUnmarshal(&cb.Flags, wire, &hp));
        CHECK(hp == NULL);
    }
}

/* Regression tests for Topic 401:
 *  - RPC/NDR RaiseException boundary containment (usrmarshal + NDRCContextBinding)
 *  - Reentrant IStream / COM AddRef / Release inside marshal.cpp (no table_lock deadlock) */
typedef struct {
    IUnknown iface;
    LONG refs;
    LONG reenter_on_addref;
    LONG reenter_on_release;
    LONG worker_ok;
    IUnknown *peer;
} reent_obj;

static DWORD WINAPI marshal_worker(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    IStream *st = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &st) != S_OK) return 1;
    HRESULT hr = CoMarshalInterface(st, &IID_IUnknown, u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    if (hr != S_OK) { IStream_Release(st); return 2; }
    rewind_stream(st);
    IUnknown *out = NULL;
    hr = CoUnmarshalInterface(st, &IID_IUnknown, (void **)&out);
    IStream_Release(st);
    if (hr != S_OK || !out) return 3;
    IUnknown_Release(out);
    return 0;
}

static HRESULT WINAPI ro_qi(IUnknown *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITest)) { IUnknown_AddRef(This); *out = This; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ro_addref(IUnknown *This)
{
    reent_obj *o = (reent_obj *)This;
    LONG r = InterlockedIncrement(&o->refs);
    if (InterlockedExchange(&o->reenter_on_addref, 0)) {
        /* Run CoMarshalInterface/CoUnmarshalInterface on ANOTHER thread while inside AddRef() */
        HANDLE th = CreateThread(NULL, 0, marshal_worker, o->peer, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CloseHandle(th);
            if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&o->worker_ok);
        }
    }
    return (ULONG)r;
}
static ULONG WINAPI ro_release(IUnknown *This)
{
    reent_obj *o = (reent_obj *)This;
    LONG r = InterlockedDecrement(&o->refs);
    if (InterlockedExchange(&o->reenter_on_release, 0)) {
        HANDLE th = CreateThread(NULL, 0, marshal_worker, o->peer, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CloseHandle(th);
            if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&o->worker_ok);
        }
    }
    return (ULONG)r;
}
static IUnknownVtbl ro_vtbl = { ro_qi, ro_addref, ro_release };

typedef struct {
    IStream iface;
    BYTE data[512];
    ULONG size, pos;
    LONG reenter_read, reenter_write;
    LONG worker_ok;
    IUnknown *peer;
} reent_stream;

static HRESULT WINAPI rs_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IStream *s) { (void)s; return 2; }
static ULONG WINAPI rs_release(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI rs_read(IStream *s, void *p, ULONG n, ULONG *got)
{
    reent_stream *a = (reent_stream *)s;
    if (InterlockedExchange(&a->reenter_read, 0)) {
        HANDLE th = CreateThread(NULL, 0, marshal_worker, a->peer, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CloseHandle(th);
            if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&a->worker_ok);
        }
    }
    ULONG k = a->pos < a->size ? a->size - a->pos : 0;
    if (k > n) k = n;
    memcpy(p, a->data + a->pos, k); a->pos += k;
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI rs_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    reent_stream *a = (reent_stream *)s;
    if (InterlockedExchange(&a->reenter_write, 0)) {
        HANDLE th = CreateThread(NULL, 0, marshal_worker, a->peer, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CloseHandle(th);
            if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&a->worker_ok);
        }
    }
    if (a->pos + n > sizeof a->data) return STG_E_MEDIUMFULL;
    memcpy(a->data + a->pos, p, n); a->pos += n;
    if (a->pos > a->size) a->size = a->pos;
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI rs_seek(IStream *s, LARGE_INTEGER off, DWORD origin, ULARGE_INTEGER *np)
{
    reent_stream *a = (reent_stream *)s;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG)a->pos : (LONGLONG)a->size;
    if (base + off.QuadPart < 0) return STG_E_INVALIDFUNCTION;
    a->pos = (ULONG)(base + off.QuadPart);
    if (np) np->QuadPart = a->pos;
    return S_OK;
}
static IStreamVtbl rs_vtbl = { rs_qi, rs_addref, rs_release, rs_read, rs_write, rs_seek, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl,
                               (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl, (void *)as_notimpl };

static void test_seh_and_reentrant_locks(void)
{
    /* 1. NDRCContextBinding on NULL/invalid context raises RPC_X_SS_CONTEXT_MISMATCH at C boundary */
    void *(WINAPI *cctx_bind)(void *) = (void *(WINAPI *)(void *))GetProcAddress(LoadLibraryW(L"rpcrt4.dll"), "NDRCContextBinding");
    CHECK(cctx_bind != NULL);
    if (cctx_bind) {
        EXPECT_RAISE(RPC_X_SS_CONTEXT_MISMATCH, (void)cctx_bind(NULL));
        EXPECT_RAISE(RPC_X_SS_CONTEXT_MISMATCH, (void)cctx_bind((void *)(ULONG_PTR)0x12345));
    }

    /* 2. usrmarshal deferred raise: remote CLIPFORMAT invalid name & ULONG size overflow */
    {
        unsigned char wire[128];
        DWORD *w = (DWORD *)wire;
        MIDL_STUB_MESSAGE sm;
        USER_MARSHAL_CB cb;
        memset(&sm, 0, sizeof sm);
        memset(&cb, 0, sizeof cb);
        sm.BufferStart = wire; sm.BufferEnd = wire + sizeof wire;
        cb.Flags = flags_remote; cb.pStubMsg = &sm; cb.Signature = 0x55535243;
        CLIPFORMAT cf = 0;
        /* remote CLIPFORMAT missing NUL terminator */
        memset(wire, 0, sizeof wire);
        w[0] = WDT_REMOTE_CALL; w[1] = 1; w[2] = 4; w[3] = 0; w[4] = 4;
        WCHAR nonul[4] = { 'A', 'B', 'C', 'D' };
        memcpy(wire + 20, nonul, sizeof nonul);
        EXPECT_RAISE(RPC_S_INVALID_BOUND, CLIPFORMAT_UserUnmarshal(&cb.Flags, wire, &cf));

        /* ULONG size overflow caught cleanly at boundary */
        BSTR b = SysAllocString(L"hello");
        EXPECT_RAISE(RPC_S_INVALID_BOUND, BSTR_UserSize(&flags_inproc, 0xFFFFFFFCu, &b));
        SysFreeString(b);
    }

    /* 3. Reentrant COM AddRef / Release / IStream::Read / IStream::Write inside marshal.cpp (no deadlock) */
    {
        ITest peer = { &test_vtbl, 1, 77, NULL };
        reent_obj ro = { { &ro_vtbl }, 1, 0, 0, 0, (IUnknown *)&peer };
        reent_stream rs;
        memset(&rs, 0, sizeof rs);
        rs.iface.lpVtbl = &rs_vtbl;
        rs.peer = (IUnknown *)&peer;
        rs.reenter_write = 1;
        rs.reenter_read = 1;

        CHECK(CoMarshalInterface(&rs.iface, &IID_IUnknown, &ro.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK);
        CHECK(rs.worker_ok == 1);

        /* Unmarshal TABLESTRONG triggers unlocked AddRef() on ro */
        ro.reenter_on_addref = 1;
        rewind_stream(&rs.iface);
        IUnknown *u = NULL;
        CHECK(CoUnmarshalInterface(&rs.iface, &IID_IUnknown, (void **)&u) == S_OK && u == &ro.iface);
        CHECK(rs.worker_ok == 2);
        CHECK(ro.worker_ok == 1);
        IUnknown_Release(u);

        /* CoReleaseMarshalData triggers unlocked Release() on ro */
        ro.reenter_on_release = 1;
        rewind_stream(&rs.iface);
        CHECK(CoReleaseMarshalData(&rs.iface) == S_OK);
        CHECK(ro.worker_ok == 2);
        CHECK(ro.refs == 1);

        /* CoDisconnectObject on TABLESTRONG triggers unlocked Release() on ro */
        memset(&rs, 0, sizeof rs);
        rs.iface.lpVtbl = &rs_vtbl;
        CHECK(CoMarshalInterface(&rs.iface, &IID_IUnknown, &ro.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK);
        ro.reenter_on_release = 1;
        CHECK(CoDisconnectObject(&ro.iface, 0) == S_OK);
        CHECK(ro.worker_ok == 3);
        CHECK(ro.refs == 1);
    }
}

int main(void)
{
    AddVectoredExceptionHandler(1, veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_marshal();
    test_ftm();
    test_bstr();
    test_variant();
    test_safearray();
    test_handles();
    test_wdtp();
    test_proxy_dll();
    test_proxy_dll_apartments();
    test_usrmarshal_audit();
    test_seh_and_reentrant_locks();
    CoUninitialize();
    if (!fails) printf("MARSHAL OK\n");
    return fails;
}
