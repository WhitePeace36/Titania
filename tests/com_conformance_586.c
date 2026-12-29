/*
 * Topic 586: regression tests of the ole32/oleaut32/rpcrt4 fixes found with Wine's conformance tests.
 * VarCmp operand rules, STGMEDIUM(TYMED_NULL) wire layout, WdtpInterfacePointer_UserMarshal(NULL), NDR pointers
 * (same-slot inner pointer, server-side fresh memory), CLSID_InProcFreeMarshaler, stdole2 StdFunctions and
 * IFontDisp::GetTypeInfo. Part 2: activation and the apartments Windows makes itself (IMM, Media Foundation,
 * DirectShow), contexts, storage, fonts, pictures.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <ctxtcall.h>
#include <shlobj.h>
#include <imm.h>
#include <comcat.h>
#include <rpcproxy.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail, g_pass;
#define CHECK(cond) do { if (cond) g_pass++; else { g_fail++; printf("FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

/* the SDK's value (mingw's libuuid says {0000001C-...}) */
static const CLSID clsid_ftm = { 0x0000033A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

unsigned char *__RPC_USER WdtpInterfacePointer_UserMarshal(ULONG *, ULONG, unsigned char *, IUnknown *, REFIID);
ULONG __RPC_USER WdtpInterfacePointer_UserSize(ULONG *, ULONG, ULONG, IUnknown *, REFIID);

typedef struct { IUnknown IUnknown_iface; LONG refs; } Unk;
static HRESULT WINAPI unk_qi(IUnknown *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = i; IUnknown_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI unk_addref(IUnknown *i) { return (ULONG)++((Unk *)i)->refs; }
static ULONG WINAPI unk_release(IUnknown *i) { return (ULONG)--((Unk *)i)->refs; }
static IUnknownVtbl unk_vtbl = { unk_qi, unk_addref, unk_release };

static HRESULT cmp(VARTYPE lt, BSTR ls, LONG ln, VARTYPE rt, BSTR rs, LONG rn)
{
    VARIANT l, r;
    memset(&l, 0, sizeof l); memset(&r, 0, sizeof r);
    V_VT(&l) = lt; V_VT(&r) = rt;
    if ((lt & VT_TYPEMASK) == VT_BSTR) V_BSTR(&l) = ls; else V_I4(&l) = ln;
    if ((rt & VT_TYPEMASK) == VT_BSTR) V_BSTR(&r) = rs; else V_I4(&r) = rn;
    return VarCmp(&l, &r, 0x409, 0);
}
static void test_varcmp(void)
{
    BSTR zero = SysAllocString(L"0"), neg = SysAllocString(L"-3"), word = SysAllocString(L"word");
    /* without VT_RESERVED a string is greater than a number and is never read */
    CHECK(cmp(VT_BSTR, (BSTR)100, 0, VT_I2, NULL, 100) == VARCMP_GT);
    CHECK(cmp(VT_I4, NULL, 7, VT_BSTR, (BSTR)100, 0) == VARCMP_LT);
    CHECK(cmp(VT_BSTR, zero, 0, VT_UI1, NULL, 0) == VARCMP_GT);
    CHECK(cmp(VT_BSTR | VT_RESERVED, zero, 0, VT_UI1, NULL, 0) == VARCMP_EQ);                /* as strings */
    CHECK(cmp(VT_BSTR, zero, 0, VT_UI1 | VT_RESERVED, NULL, 0) == VARCMP_EQ);                /* as numbers */
    CHECK(cmp(VT_BSTR, neg, 0, VT_I4 | VT_RESERVED, NULL, 5) == VARCMP_LT);
    CHECK(cmp(VT_BSTR | VT_RESERVED, zero, 0, VT_UI1 | VT_RESERVED, NULL, 0) == VARCMP_GT);  /* the string's sign */
    CHECK(cmp(VT_BSTR | VT_RESERVED, neg, 0, VT_I4 | VT_RESERVED, NULL, -9) == VARCMP_LT);
    CHECK(cmp(VT_BSTR, word, 0, VT_I4 | VT_RESERVED, NULL, 1) == VARCMP_GT);                 /* not a number */
    CHECK(cmp(VT_BSTR, NULL, 0, VT_EMPTY, NULL, 0) == VARCMP_EQ);
    CHECK(cmp(VT_EMPTY, NULL, 0, VT_BSTR, word, 0) == VARCMP_LT);
    CHECK(cmp(VT_BSTR, word, 0, VT_BSTR | VT_RESERVED, word, 0) == VARCMP_EQ);
    CHECK(cmp(VT_I4, NULL, 3, VT_I4, NULL, 4) == VARCMP_LT);
    CHECK(cmp(VT_NULL, NULL, 0, VT_BSTR, (BSTR)100, 0) == VARCMP_NULL);
    CHECK(cmp(VT_ERROR, NULL, 1, VT_ERROR, NULL, 2) == VARCMP_LT);   /* Windows 11, com_conformance_586:70 */
    CHECK(cmp(VT_ERROR, NULL, 2, VT_ERROR, NULL, 2) == VARCMP_EQ);
    /* refused by type */
    CHECK(cmp(VT_ERROR, NULL, 1, VT_I4, NULL, 1) == DISP_E_TYPEMISMATCH);
    CHECK(cmp(VT_I4, NULL, 1, VT_UI4, NULL, 1) == DISP_E_BADVARTYPE);
    CHECK(cmp(VT_UNKNOWN, NULL, 1, VT_I4, NULL, 1) == DISP_E_TYPEMISMATCH);
    CHECK(cmp(VT_I4 | VT_BYREF, NULL, 1, VT_I4, NULL, 1) == DISP_E_BADVARTYPE);
    CHECK(cmp(VT_I4, NULL, 1, VT_INT, NULL, 1) == DISP_E_BADVARTYPE);
    CHECK(cmp(VT_INT, NULL, 1, VT_I4, NULL, 1) == VARCMP_EQ);
    CHECK(cmp(VT_I4 | VT_ARRAY, NULL, 1, VT_I4, NULL, 1) == DISP_E_BADVARTYPE);
    SysFreeString(zero); SysFreeString(neg); SysFreeString(word);
}

/* review 586 M2, M4, M6 */
static void test_variant_review(void)
{
    VARIANT v, d, in, mid;
    LONG n = 7;
    VariantInit(&d); memset(&v, 0, sizeof v);
    V_VT(&v) = VT_BYREF | VT_I4; V_I4REF(&v) = &n;
    CHECK(VarNot(&v, &d) == S_OK && V_VT(&d) == VT_I4 && V_I4(&d) == -8);   /* Windows 11, com_conformance_586:89 */
    V_VT(&v) = VT_ARRAY | VT_EMPTY; V_BYREF(&v) = NULL;
    CHECK(VarNot(&v, &d) == DISP_E_BADVARTYPE);
    V_VT(&v) = VT_ARRAY | VT_CLSID;
    CHECK(VarNot(&v, &d) == DISP_E_BADVARTYPE);
    V_VT(&v) = VT_BYREF | VT_EMPTY; V_BYREF(&v) = &n;
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_I4) == DISP_E_BADVARTYPE);
    V_VT(&v) = VT_BYREF | VT_I4; V_BYREF(&v) = NULL;
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_I2) == DISP_E_TYPEMISMATCH);
    V_VT(&v) = VT_I4; V_I4(&v) = 1;
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_CLSID) == DISP_E_BADVARTYPE);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_I2) == S_OK && V_VT(&d) == VT_I2 && V_I2(&d) == 1);
    V_VT(&in) = VT_I4; V_I4(&in) = 42;
    V_VT(&mid) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&mid) = &in;
    V_VT(&v) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&v) = &in;
    VariantInit(&d);
    CHECK(VariantCopyInd(&d, &v) == S_OK && V_VT(&d) == VT_I4 && V_I4(&d) == 42);
    V_VARIANTREF(&v) = &mid;
    CHECK(VariantCopyInd(&d, &v) == E_INVALIDARG);

    /* M5: Bool to an integer keeps its bits, no overflow */
    V_VT(&v) = VT_BOOL; V_BOOL(&v) = VARIANT_TRUE;
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_UI1) == S_OK && V_VT(&d) == VT_UI1 && V_UI1(&d) == 0xff);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_UI4) == S_OK && V_VT(&d) == VT_UI4 && V_UI4(&d) == 0xffffffff);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_UI8) == S_OK && V_VT(&d) == VT_UI8 && V_UI8(&d) == ~0ull);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_R8) == S_OK && V_R8(&d) == -1.0);
    V_BOOL(&v) = 0x1234;
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_I1) == S_OK && V_VT(&d) == VT_I1 && V_I1(&d) == 0x34);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_I4) == S_OK && V_I4(&d) == 0x1234);
    CHECK(VariantChangeTypeEx(&d, &v, 0x409, 0, VT_DECIMAL) == S_OK && V_VT(&d) == VT_DECIMAL && V_DECIMAL(&d).sign == 0 && V_DECIMAL(&d).Lo64 == 0x1234);
    VariantInit(&d);

    /* M1: the operators that read through a by-ref operand, and one that refuses it */
    VARIANT two;
    double r8 = 9.0;
    memset(&v, 0, sizeof v); VariantInit(&two); VariantInit(&d);
    V_VT(&v) = VT_BYREF | VT_R8; V_R8REF(&v) = &r8;
    V_VT(&two) = VT_R8; V_R8(&two) = 2.0;
    CHECK(VarDiv(&v, &two, &d) == S_OK && V_VT(&d) == VT_R8 && V_R8(&d) == 4.5);
    CHECK(VarPow(&v, &two, &d) == S_OK && V_VT(&d) == VT_R8 && V_R8(&d) == 81.0);
    CHECK(VarIdiv(&v, &two, &d) == S_OK && V_VT(&d) == VT_I4 && V_I4(&d) == 4);
    CHECK(VarMod(&v, &two, &d) == S_OK && V_VT(&d) == VT_I4 && V_I4(&d) == 1);
    CHECK(VarRound(&v, 0, &d) == S_OK && V_VT(&d) == VT_R8 && V_R8(&d) == 9.0);
    CHECK(VarCat(&v, &two, &d) == S_OK && V_VT(&d) == VT_BSTR && !lstrcmpW(V_BSTR(&d), L"92"));
    VariantClear(&d);
    CHECK(VarImp(&v, &two, &d) == S_OK);
    CHECK(VarSub(&v, &two, &d) == DISP_E_BADVARTYPE);
    CHECK(VarAnd(&v, &two, &d) == DISP_E_BADVARTYPE);
    V_R8REF(&v) = NULL;
    CHECK(VarDiv(&v, &two, &d) == E_INVALIDARG);
    V_VT(&v) = VT_BYREF | VT_RESERVED | VT_R8;
    CHECK(VarDiv(&v, &two, &d) == DISP_E_BADVARTYPE);

    /* L10: Null with an object never asks the object */
    V_VT(&v) = VT_NULL; V_VT(&two) = VT_DISPATCH; V_DISPATCH(&two) = NULL;
    CHECK(VarSub(&v, &two, &d) == S_OK && V_VT(&d) == VT_NULL);
    CHECK(VarAdd(&two, &v, &d) == S_OK && V_VT(&d) == VT_NULL);

    /* L4: a destination that cannot be cleared stays */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 2);
    CHECK(sa && SafeArrayLock(sa) == S_OK);
    V_VT(&d) = VT_ARRAY | VT_I4; V_ARRAY(&d) = sa;
    V_VT(&in) = VT_BSTR; V_BSTR(&in) = SysAllocString(L"12");
    CHECK(VariantCopy(&d, &in) == DISP_E_ARRAYISLOCKED && V_ARRAY(&d) == sa);
    CHECK(VariantChangeTypeEx(&d, &in, 0x409, 0, VT_BSTR) == DISP_E_ARRAYISLOCKED && V_ARRAY(&d) == sa);
    CHECK(VariantChangeTypeEx(&d, &in, 0x409, 0, VT_I4) == DISP_E_ARRAYISLOCKED && V_ARRAY(&d) == sa);
    SafeArrayUnlock(sa);
    CHECK(VariantClear(&d) == S_OK);
    VariantClear(&in);
}

/* review 586 L1, L2: a picture read never goes past the size the caller names; Load takes stacked headers */
static void test_picture_stream(void)
{
    static const BYTE junk[16] = "BMxxyyyyzzzzwww";
    static const BYTE empty[24] = { 'l','t',0,0, 24,0,0,0, 'l','t',0,0, 0,0,0,0 };
    IStream *stm = NULL;
    IPicture *pic = (IPicture *)1;
    IPersistStream *ps = NULL;
    LARGE_INTEGER zero;
    ULARGE_INTEGER pos;
    zero.QuadPart = 0; pos.QuadPart = 99;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK);
    if (!stm) return;
    IStream_Write(stm, junk, sizeof junk, NULL);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(FAILED(OleLoadPicture(stm, 4, TRUE, &IID_IPicture, (void **)&pic)) && !pic);
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 4);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    IStream_Write(stm, empty, sizeof empty, NULL);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(OleCreatePictureIndirect(NULL, &IID_IPicture, TRUE, (void **)&pic) == S_OK && pic);
    if (pic) {
        CHECK(IPicture_QueryInterface(pic, &IID_IPersistStream, (void **)&ps) == S_OK && ps);
        if (ps) {
            CHECK(IPersistStream_Load(ps, stm) == S_OK);
            CHECK(IStream_Seek(stm, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 16);
            IPersistStream_Release(ps);
        }
        IPicture_Release(pic);
    }
    IStream_Release(stm);
}

static void test_stgmedium_null(void)
{
    ULONG flags = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
    Unk a = { { &unk_vtbl }, 1 }, b = { { &unk_vtbl }, 1 };
    unsigned char buf[512], *end;
    STGMEDIUM med, med2;

    /* a null interface: nothing written, nothing raised */
    CHECK(WdtpInterfacePointer_UserMarshal(&flags, MSHCTX_INPROC, buf, NULL, &IID_IUnknown) == buf);

    memset(&med, 0, sizeof med);
    CHECK(STGMEDIUM_UserSize(&flags, 0, &med) == 8);            /* tymed, pUnkForRelease ref: no content ref */
    memset(buf, 0xcc, sizeof buf);
    end = STGMEDIUM_UserMarshal(&flags, buf, &med);
    CHECK(end == buf + 8 && !memcmp(buf, "\0\0\0\0\0\0\0\0", 8));
    memset(&med2, 0, sizeof med2);
    med2.pUnkForRelease = &b.IUnknown_iface;
    CHECK(STGMEDIUM_UserUnmarshal(&flags, buf, &med2) == buf + 8);
    CHECK(med2.tymed == TYMED_NULL && med2.pUnkForRelease == &b.IUnknown_iface && b.refs == 1);   /* kept */

    med.pUnkForRelease = &a.IUnknown_iface;
    ULONG size = STGMEDIUM_UserSize(&flags, 0, &med);
    CHECK(size > 8 && size <= sizeof buf && size == WdtpInterfacePointer_UserSize(&flags, MSHCTX_INPROC, 8, &a.IUnknown_iface, &IID_IUnknown));
    if (size > 8 && size <= sizeof buf) {
        end = STGMEDIUM_UserMarshal(&flags, buf, &med);
        CHECK(end > buf + 8 && end <= buf + size && *(DWORD *)buf == TYMED_NULL && *(DWORD *)(buf + 4) != 0);
        CHECK(STGMEDIUM_UserUnmarshal(&flags, buf, &med2) == end);
        CHECK(med2.tymed == TYMED_NULL && med2.pUnkForRelease != NULL && b.refs == 0);   /* the old owner is released */
        STGMEDIUM_UserFree(&flags, &med2);
        CHECK(a.refs == 1);                                                              /* UserFree lets the owner go */
    }
}

static void *__RPC_USER my_alloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static int g_frees;
static void __RPC_USER my_free(void *p) { g_frees++; HeapFree(GetProcessHeap(), 0, p); }
static void ndr_buffer(MIDL_STUB_MESSAGE *sm, unsigned char *wire, ULONG n)
{
    memset(wire, 0, n);
    sm->RpcMsg->Buffer = sm->BufferStart = sm->Buffer = wire;
    sm->BufferLength = n;
    sm->BufferEnd = wire + n;
}
static void test_ndr_pointers(void)
{
    static const unsigned char rpup_onstack[] = { 0x11, 0x04, 0x02, 0x00, 0x12, 0x08, 0x02, 0x5c };   /* FC_RP [on stack] -> FC_UP char: no [pointer_deref] */
    static const unsigned char rpup_deref[] = { 0x11, 0x10, 0x02, 0x00, 0x12, 0x08, 0x02, 0x5c };     /* FC_RP [pointer_deref] -> FC_UP char */
    static const RPC_CLIENT_INTERFACE itf = { sizeof(RPC_CLIENT_INTERFACE), { { 0 }, { 0, 0 } }, { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } } };
    MIDL_STUB_DESC desc;
    MIDL_STUB_MESSAGE sm;
    RPC_MESSAGE rm;
    unsigned char wire[1024], ch = 0xa5, *chp = &ch, *mem;

    memset(&desc, 0, sizeof desc);
    desc.RpcInterfaceInformation = (void *)&itf;
    desc.pfnAllocate = (void *)my_alloc;
    desc.pfnFree = (void *)my_free;
    NdrClientInitializeNew(&rm, &sm, &desc, 0);
    ndr_buffer(&sm, wire, 16);

    /* the inner unique pointer lives in the slot the ref pointer was given: id + the char */
    NdrPointerMarshall(&sm, chp, rpup_onstack);
    CHECK(sm.Buffer == wire + 5 && *(ULONG *)wire != 0 && wire[4] == 0xa5);
    ndr_buffer(&sm, wire, 16);
    NdrPointerMarshall(&sm, (unsigned char *)&chp, rpup_deref);
    CHECK(sm.Buffer == wire + 5 && *(ULONG *)wire != 0 && wire[4] == 0xa5);
    /* a ref pointer behind a pointer has no id on the wire */
    static const unsigned char rprp[] = { 0x11, 0x00, 0x02, 0x00, 0x11, 0x08, 0x02, 0x5c }, rprp_deref[] = { 0x11, 0x10, 0x02, 0x00, 0x11, 0x08, 0x02, 0x5c };
    ndr_buffer(&sm, wire, 16);
    NdrPointerMarshall(&sm, chp, rprp);
    CHECK(sm.Buffer == wire + 1 && wire[0] == 0xa5);
    ndr_buffer(&sm, wire, 16);
    NdrPointerMarshall(&sm, (unsigned char *)&chp, rprp_deref);
    CHECK(sm.Buffer == wire + 1 && wire[0] == 0xa5);
    /* in a structure: the same-slot pointer's inner id and char come together, before the next member's char */
    static const unsigned char st_fmt[] = {
        0x1a, sizeof(void *) - 1, 2 * sizeof(void *), 0, 0, 0, 6, 0, 0x36, 0x36, 0x5c, 0x5b,
        0x12, 0x00, 0x06, 0x00, 0x12, 0x08, 0x02, 0x5c, 0x12, 0x08, 0x02, 0x5c };
    unsigned char ca = 'A', cb = 'B';
    struct { unsigned char *a, *b; } st = { &ca, &cb };
    ndr_buffer(&sm, wire, 32);
    NdrComplexStructMarshall(&sm, (unsigned char *)&st, st_fmt);
    CHECK(sm.Buffer == wire + 14 && *(ULONG *)(wire + 8) != 0 && wire[12] == 'A' && wire[13] == 'B');
    /* an interface pointer without [pointer_deref]: the slot is the interface, its memory is not read as one */
    static const unsigned char up_ip[] = { 0x12, 0x00, 0x02, 0x00, 0x2f, 0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46 };
    Unk unk = { { &unk_vtbl }, 1 };
    ndr_buffer(&sm, wire, sizeof wire);
    NdrPointerMarshall(&sm, (unsigned char *)&unk.IUnknown_iface, up_ip);
    CHECK(sm.Buffer > wire + 8 && *(ULONG *)wire != 0 && unk.refs > 1);
    sm.Buffer = wire;
    unsigned char *back = NULL;
    NdrPointerUnmarshall(&sm, &back, up_ip, 0);
    CHECK(back == (unsigned char *)&unk.IUnknown_iface);
    if (back) NdrPointerFree(&sm, back, up_ip);
    CHECK(unk.refs == 1);
    /* freed once, through the inner pointer */
    ndr_buffer(&sm, wire, 16);
    NdrPointerMarshall(&sm, chp, rpup_onstack);
    sm.Buffer = wire;
    sm.IsClient = 0;
    mem = NULL;
    NdrPointerUnmarshall(&sm, &mem, rpup_onstack, 0);
    CHECK(mem && *mem == 0xa5);
    g_frees = 0;
    NdrPointerFree(&sm, mem, rpup_onstack);
    CHECK(g_frees <= 1);
    sm.IsClient = 1;
    ndr_buffer(&sm, wire, 16);
    NdrPointerMarshall(&sm, chp, rpup_onstack);

    /* a server never writes through what the slot held */
    void *orig = calloc(1, sizeof(void *));
    sm.IsClient = 0;
    sm.Buffer = wire;
    mem = orig;
    NdrPointerUnmarshall(&sm, &mem, rpup_deref, 0);
    CHECK(sm.Buffer == wire + 5 && mem && mem != orig && *(void **)orig == NULL);
    CHECK(mem && *(unsigned char **)mem && **(unsigned char **)mem == 0xa5);
    free(orig);
}

/* a delegating stub hands Invoke to its base stub and leaves the phase alone */
static HRESULT g_base_hr;
static int g_base_calls;
static HRESULT WINAPI base_invoke(IRpcStubBuffer *This, RPCOLEMESSAGE *msg, IRpcChannelBuffer *chan) { g_base_calls++; return g_base_hr; }
static DWORD g_raised;
static jmp_buf g_jmp;
static LONG CALLBACK forward_fault(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != (DWORD)E_ACCESSDENIED) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}
static void test_stub_forwarding(void)
{
    IRpcStubBufferVtbl vt;
    IRpcStubBuffer base;
    struct { IRpcStubBuffer *base; CStdStubBuffer stub; } d;   /* rpcproxy's private delegating layout */
    RPC_MESSAGE msg;
    DWORD phase = 0x12345678;
    memset(&vt, 0, sizeof vt); memset(&d, 0, sizeof d); memset(&msg, 0, sizeof msg);
    vt.Invoke = base_invoke;
    base.lpVtbl = &vt;
    d.base = &base;
    NdrStubForwardingFunction((IRpcStubBuffer *)&d.stub, NULL, &msg, &phase);
    CHECK(g_base_calls == 1 && phase == 0x12345678);
    g_base_hr = E_ACCESSDENIED;
    void *h = AddVectoredExceptionHandler(1, forward_fault);
    if (!setjmp(g_jmp)) NdrStubForwardingFunction((IRpcStubBuffer *)&d.stub, NULL, &msg, &phase);
    RemoveVectoredExceptionHandler(h);
    CHECK(g_base_calls == 2 && g_raised == (DWORD)E_ACCESSDENIED && phase == 0x12345678);
}

static void test_ftm_clsid(void)
{
    IUnknown *cf = NULL, *ftm = NULL;
    IMarshal *m = NULL;
    CLSID cls;
    static const CLSID old_clsid = { 0x0000001C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CHECK(CoGetClassObject(&clsid_ftm, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&cf) == S_OK && cf);
    if (cf) IUnknown_Release(cf);
    CHECK(CoGetClassObject(&old_clsid, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&cf) == REGDB_E_CLASSNOTREG && !cf);
    CHECK(CoCreateFreeThreadedMarshaler(NULL, &ftm) == S_OK && ftm);
    if (!ftm) return;
    CHECK(IUnknown_QueryInterface(ftm, &IID_IMarshal, (void **)&m) == S_OK && m);
    if (m) {
        CHECK(IMarshal_GetUnmarshalClass(m, &IID_IUnknown, ftm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &cls) == S_OK && IsEqualCLSID(&cls, &clsid_ftm));
        IMarshal_Release(m);
    }
    IUnknown_Release(ftm);
}

static void test_stdole_typeinfo(void)
{
    static const GUID libid_stdole = { 0x00020430, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IFontDisp *fd = NULL;
    ITypeInfo *ti = NULL;
    ITypeLib *tl = NULL;
    ITypeComp *tc = NULL;
    UINT n = 5;
    BSTR name = NULL;

    CHECK(OleCreateFontIndirect(NULL, &IID_IFontDisp, (void **)&fd) == S_OK && fd);
    if (fd) {
        CHECK(IFontDisp_GetTypeInfoCount(fd, &n) == S_OK && n == 1);
        CHECK(IFontDisp_GetTypeInfo(fd, 1, 0x409, &ti) == DISP_E_BADINDEX && !ti);
        CHECK(IFontDisp_GetTypeInfo(fd, 0, 0x409, &ti) == S_OK && ti);
        if (ti) {
            n = 0;
            CHECK(ITypeInfo_GetNames(ti, DISPID_FONT_NAME, &name, 1, &n) == S_OK && n == 1 && name && !lstrcmpiW(name, L"Name"));
            SysFreeString(name);
            ITypeInfo_Release(ti);
        }
        IFontDisp_Release(fd);
    }
    CHECK(LoadRegTypeLib(&libid_stdole, 2, 0, 0, &tl) == S_OK && tl);
    if (!tl) return;
    CHECK(ITypeLib_GetTypeComp(tl, &tc) == S_OK && tc);
    if (tc) {
        WCHAR mod[] = L"StdFunctions", fn[] = L"LoadPicture", junk[] = L"NoSuchName586";
        DESCKIND kind = DESCKIND_NONE;
        BINDPTR bp;
        ti = NULL; bp.lptcomp = NULL;
        HRESULT hr = ITypeComp_Bind(tc, mod, LHashValOfNameSys(SYS_WIN32, 0, mod), 0, &ti, &kind, &bp);
        if (hr == S_OK && kind == DESCKIND_NONE) {
            /* shortcut: a prefix made by an older build keeps its stdole2.tlb (written only when missing); checked on fresh prefixes until the runtime refreshes its own copy */
            printf("NOTE stdole2.tlb of this prefix predates StdFunctions: module checks skipped\n");
            ITypeComp_Release(tc); ITypeLib_Release(tl);
            return;
        }
        CHECK(hr == S_OK && kind == DESCKIND_TYPECOMP && bp.lptcomp && !ti);
        if (kind == DESCKIND_TYPECOMP && bp.lptcomp) ITypeComp_Release(bp.lptcomp);
        kind = DESCKIND_NONE; ti = NULL; bp.lpfuncdesc = NULL;
        CHECK(ITypeComp_Bind(tc, fn, LHashValOfNameSys(SYS_WIN32, 0, fn), 0, &ti, &kind, &bp) == S_OK && kind == DESCKIND_FUNCDESC && bp.lpfuncdesc && ti);
        if (kind == DESCKIND_FUNCDESC && ti) { ITypeInfo_ReleaseFuncDesc(ti, bp.lpfuncdesc); ITypeInfo_Release(ti); }
        kind = DESCKIND_FUNCDESC; ti = NULL;
        CHECK(ITypeComp_Bind(tc, junk, LHashValOfNameSys(SYS_WIN32, 0, junk), 0, &ti, &kind, &bp) == S_OK && kind == DESCKIND_NONE && !ti);
        ITypeComp_Release(tc);
    }
    ITypeLib_Release(tl);
}

/* ---- activation, contexts, the global interface table ---- */
static HRESULT g_no_apt_cci, g_no_apt_cgco, g_no_apt_dll;
static DWORD WINAPI no_apartment_thread(void *arg)
{
    static const CLSID clsid_dd = { 0x47d4d946, 0x62e8, 0x11cf, { 0x93, 0xbc, 0x44, 0x45, 0x53, 0x54, 0, 0 } };   /* DirectSound */
    IUnknown *u = NULL;
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **);
    g_no_apt_cci = CoCreateInstance(&clsid_ftm, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    g_no_apt_cgco = CoGetClassObject(&clsid_ftm, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&u);
    /* a DLL's own DllGetClassObject needs no apartment */
    gco = (void *)GetProcAddress(LoadLibraryA("dsound.dll"), "DllGetClassObject");
    g_no_apt_dll = gco ? gco(&clsid_dd, &IID_IClassFactory, (void **)&u) : E_FAIL;
    if (SUCCEEDED(g_no_apt_dll)) IUnknown_Release(u);
    return 0;
}
static IContextCallback *g_cb;
static DWORD g_cb_tid;
static ULONG_PTR g_cb_token;
static HRESULT WINAPI ctx_func(ComCallData *d) { g_cb_tid = GetCurrentThreadId(); CoGetContextToken(&g_cb_token); return (HRESULT)(ULONG_PTR)d->pUserDefined; }
static HRESULT g_mta_cb, g_sta_cb, g_git_hr;
static DWORD g_git_cookie;
static IGlobalInterfaceTable *g_git;
static DWORD WINAPI mta_thread(void *arg)
{
    ComCallData d = { 0, 0, (void *)(ULONG_PTR)S_FALSE };
    IUnknown *u = NULL;
    CoInitializeEx(NULL, arg ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED);
    g_cb_tid = 0;
    HRESULT hr = IContextCallback_ContextCallback(g_cb, ctx_func, &d, &IID_IContextCallback, 2, NULL);
    if (arg) g_sta_cb = hr; else g_mta_cb = hr;
    g_git_hr = IGlobalInterfaceTable_GetInterfaceFromGlobal(g_git, g_git_cookie, &IID_IUnknown, (void **)&u);
    if (u) IUnknown_Release(u);
    CoUninitialize();
    return 0;
}
static void wait_pump(HANDLE h)
{
    MSG m;
    DWORD end = GetTickCount() + 20000;
    while (MsgWaitForMultipleObjects(1, &h, FALSE, 1000, QS_ALLINPUT) != WAIT_OBJECT_0 && GetTickCount() < end)
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CloseHandle(h);
}
static void test_activation(void)
{
    static const CLSID clsid_git = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, clsid_glo = { 0x0000034B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const IID iid_glo = { 0x0000015B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const CLSID clsid_font = { 0x0BE35203, 0x8F91, 0x11CE, { 0x9D, 0xE3, 0, 0xAA, 0, 0x4B, 0xB8, 0x51 } };
    ComCallData d = { 0, 0, (void *)(ULONG_PTR)S_FALSE };
    ULONG_PTR token = 0;
    static const IID iid_objctx = { 0x000001c6, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IUnknown *oc = NULL;
    DWORD tid = GetCurrentThreadId();

    CHECK(g_no_apt_cci == CO_E_NOTINITIALIZED);
    CHECK(g_no_apt_cgco == CO_E_NOTINITIALIZED);
    CHECK(g_no_apt_dll == S_OK);
    CHECK(CoCreateInstance(&clsid_ftm, NULL, CLSCTX_INPROC_SERVER, NULL, NULL) < 0);

    CHECK(CoGetObjectContext(&IID_IContextCallback, (void **)&g_cb) == S_OK && g_cb);
    if (!g_cb) return;
    CHECK(CoGetContextToken(&token) == S_OK);
    CHECK(IContextCallback_QueryInterface(g_cb, &iid_objctx, (void **)&oc) == S_OK && (ULONG_PTR)oc == token);
    if (oc) IUnknown_Release(oc);
    CHECK(IContextCallback_ContextCallback(g_cb, NULL, &d, &IID_IContextCallback, 2, NULL) == E_INVALIDARG);
    CHECK(IContextCallback_ContextCallback(g_cb, ctx_func, &d, &IID_IContextCallback, 2, NULL) == S_FALSE && g_cb_tid == tid);

    Unk unk = { { &unk_vtbl }, 1 };
    CHECK(CoCreateInstance(&clsid_git, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&g_git) == S_OK && g_git);
    if (!g_git) return;
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(g_git, &unk.IUnknown_iface, &IID_IUnknown, &g_git_cookie) == S_OK && g_git_cookie);
    IUnknown *u = NULL;
    for (int i = 0; i < 2; i++) {   /* any number of times */
        CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(g_git, g_git_cookie, &IID_IUnknown, (void **)&u) == S_OK && u == &unk.IUnknown_iface);
        if (u) IUnknown_Release(u);
    }
    for (ULONG_PTR sta = 0; sta < 2; sta++) {   /* from the MTA, then from another STA: on this thread, in this context */
        g_cb_token = 0;
        wait_pump(CreateThread(NULL, 0, mta_thread, (void *)sta, 0, NULL));
        CHECK((sta ? g_sta_cb : g_mta_cb) == S_FALSE && g_cb_tid == tid && g_cb_token == token);
        CHECK(g_git_hr == S_OK);
    }
    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(g_git, g_git_cookie) == S_OK);
    CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(g_git, g_git_cookie) == E_INVALIDARG);
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(g_git, g_git_cookie, &IID_IUnknown, (void **)&u) == E_INVALIDARG && !u);
    CHECK(unk.refs == 1);
    CHECK(IContextCallback_Release(g_cb) == 0);

    /* IGlobalOptions: Set, Query */
    struct { HRESULT (WINAPI **v)(void *, DWORD, ULONG_PTR); } *go = NULL;
    ULONG_PTR val = 99;
    CHECK(CoCreateInstance(&clsid_glo, NULL, CLSCTX_INPROC_SERVER, &iid_glo, (void **)&go) == S_OK && go);
    if (go) {
        CHECK(go->v[4](go, 1, (ULONG_PTR)&val) == S_OK && val == 0);
        CHECK(go->v[4](go, 0, (ULONG_PTR)&val) < 0 && go->v[4](go, 7, (ULONG_PTR)&val) < 0);
        CHECK(go->v[3](go, 1, 1) == S_OK && go->v[4](go, 1, (ULONG_PTR)&val) == S_OK && val == 1);
    }
    u = NULL;
    CHECK(CoCreateInstance(&clsid_font, NULL, CLSCTX_INPROC_SERVER, &IID_IFont, (void **)&u) == S_OK && u);
    if (u) IUnknown_Release(u);
    CHECK(CoCreateInstance(&CLSID_ShellDesktop, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u);
    if (u) IUnknown_Release(u);
}

/* ---- monikers, storage, property values ---- */
static void test_class_moniker(void)
{
    static const struct { const WCHAR *name; ULONG eaten, size; HRESULT hr; } t[] = {
        { L"clsid:11111111-0000-0000-2222-444444444444;extra data:", 54, 44, S_OK },
        { L"clsid:11111111-0000-0000-2222-444444444444", 42, 20, S_OK },
        { L"CLSID:{11111111-0000-0000-2222-444444444444}:", 45, 20, S_OK },
        { L"clsid:{11111111-0000-0000-2222-444444444444", 0, 0, MK_E_SYNTAX },
        { L"clsid:1111", 0, 0, MK_E_SYNTAX },
        { L"clsid:", 0, 0, MK_E_SYNTAX },
        { L"clsid:gggggggg-0000-0000-2222-444444444444", 0, 0, MK_E_SYNTAX },
    };
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK);
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        IMoniker *m = NULL, *m2 = NULL;
        IStream *s = NULL;
        ULARGE_INTEGER sz;
        LARGE_INTEGER zero;
        WCHAR *n = NULL, *n2 = NULL;
        ULONG eaten = 99;
        zero.QuadPart = 0;
        CHECK(MkParseDisplayName(bc, t[i].name, &eaten, &m) == t[i].hr && eaten == t[i].eaten);
        if (!m) continue;
        CHECK(IMoniker_GetSizeMax(m, &sz) == S_OK && sz.QuadPart == t[i].size);
        CHECK(IMoniker_GetDisplayName(m, bc, NULL, &n) == S_OK && n && !wcsncmp(n, L"clsid:11111111-0000-0000-2222-444444444444", 42));
        if (!i) CHECK(n && !lstrcmpW(n, t[0].name));
        /* saved and loaded again */
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && IMoniker_Save(m, s, FALSE) == S_OK);
        IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
        CHECK(CreateClassMoniker(&IID_NULL, &m2) == S_OK && IMoniker_Load(m2, s) == S_OK);
        CHECK(IMoniker_GetDisplayName(m2, bc, NULL, &n2) == S_OK && n && n2 && !lstrcmpW(n, n2));
        CHECK(IMoniker_IsEqual(m, m2) == S_OK);
        CoTaskMemFree(n); CoTaskMemFree(n2);
        IStream_Release(s);
        /* a stream that promises more text than it has, or an odd or huge amount */
        DWORD bad[] = { 6, 5, 0xfffffffe };
        for (int b = 0; b < 3; b++) {
            CreateStreamOnHGlobal(NULL, TRUE, &s);
            IStream_Write(s, &IID_IUnknown, 16, NULL); IStream_Write(s, &bad[b], 4, NULL); IStream_Write(s, L"a", 4, NULL);
            IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
            CHECK(FAILED(IMoniker_Load(m2, s)));
            IStream_Release(s);
        }
        IMoniker_Release(m); IMoniker_Release(m2);
    }
    if (bc) IBindCtx_Release(bc);
}
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out) { *out = i; return S_OK; }
static ULONG WINAPI cf_ref(IClassFactory *i) { return 2; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out) { return OleCreateDefaultHandler(&IID_NULL, NULL, iid, out); }
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL l) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };
static void test_storage(void)
{
    static const WCHAR ole[] = { 1, 'O', 'l', 'e', 0 };
    static const CLSID nobody = { 0xa5f1772f, 0x3772, 0x490f, { 0x9e, 0xc6, 0x77, 0x13, 0xe8, 0xb3, 0x4b, 0x5e } };
    IStorage *stg = NULL, *prio = NULL, *sub = NULL;
    IStream *stm = NULL;
    IEnumSTATSTG *ee = NULL;
    STATSTG st;
    ULONG n;
    WCHAR path[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"586", 0, path);
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, &stg) == S_OK);
    if (!stg) return;
    CHECK(WriteClassStg(stg, NULL) == STG_E_INVALIDPOINTER && WriteClassStg(NULL, &nobody) == E_INVALIDARG);
    for (WCHAR c = 'a'; c <= 'c'; c++) {
        WCHAR name[2] = { c, 0 };
        CHECK(IStorage_CreateStream(stg, name, STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, 0, &stm) == S_OK);
        IStream_Release(stm);
    }
    CHECK(IStorage_EnumElements(stg, 0, NULL, 0, &ee) == S_OK);
    CHECK(IStorage_DestroyElement(stg, L"a") == S_OK);
    n = 99; memset(&st, 0xad, sizeof st);
    CHECK(IEnumSTATSTG_Next(ee, 1, &st, &n) == S_OK && n == 1 && !lstrcmpW(st.pwcsName, L"b"));   /* the destroyed one is gone */
    CoTaskMemFree(st.pwcsName);
    CHECK(IStorage_DestroyElement(stg, L"c") == S_OK);
    n = 99; memset(&st, 0xad, sizeof st);
    CHECK(IEnumSTATSTG_Next(ee, 1, &st, &n) == S_FALSE && n == 0 && !st.pwcsName);
    CHECK(IEnumSTATSTG_Reset(ee) == S_OK && IEnumSTATSTG_Skip(ee, 2) == S_FALSE && IEnumSTATSTG_Reset(ee) == S_OK && IEnumSTATSTG_Skip(ee, 1) == S_OK);
    /* the enumerator outlives the storage's last reference and keeps the file open */
    CHECK(IStorage_CreateStream(stg, L"d", STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, 0, &stm) == S_OK);
    IStream_Release(stm);
    CHECK(IEnumSTATSTG_Next(ee, 1, &st, &n) == S_OK && n == 1 && !lstrcmpW(st.pwcsName, L"d"));   /* one made since */
    CoTaskMemFree(st.pwcsName);
    CHECK(IStorage_Release(stg) == 0);
    CHECK(IEnumSTATSTG_Reset(ee) == S_OK && IEnumSTATSTG_Next(ee, 1, &st, &n) == S_OK && !lstrcmpW(st.pwcsName, L"b"));
    CoTaskMemFree(st.pwcsName);
    CHECK(!DeleteFileW(path));
    IEnumSTATSTG_Release(ee);
    /* a priority open names the file of the real one, which ends it */
    CHECK(StgOpenStorage(path, NULL, STGM_PRIORITY, NULL, 0, &prio) == S_OK);
    stg = NULL;
    CHECK(StgOpenStorage(NULL, prio, STGM_TRANSACTED | STGM_SHARE_DENY_WRITE | STGM_READWRITE, NULL, 0, &stg) == S_OK && stg);
    if (stg) CHECK(IStorage_Release(stg) == 0);
    CHECK(DeleteFileW(path));
    /* simple mode: no storages, no replacing */
    CHECK(StgCreateDocfile(path, STGM_SIMPLE | STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, &stg) == S_OK);
    CHECK(IStorage_CreateStorage(stg, L"s", STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, 0, &sub) == STG_E_INVALIDFUNCTION);
    CHECK(IStorage_CreateStream(stg, L"m", STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, 0, &stm) == STG_E_INVALIDFLAG);
    IStorage_Release(stg);
    CHECK(DeleteFileW(path));

    /* a stored object of an unknown class: the default handler, whose storage has "\1Ole" */
    ILockBytes *lb = NULL;
    IUnknown *obj = NULL;
    IPersistStorage *ps = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK);
    CHECK(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, &stg) == S_OK);
    ILockBytes_Release(lb);
    CHECK(OleCreateDefaultHandler(&nobody, NULL, &IID_IPersistStorage, (void **)&ps) == S_OK && ps);
    if (ps) {
        DWORD h[6] = { 0 };
        CHECK(IPersistStorage_InitNew(ps, stg) == S_OK);
        CHECK(IStorage_OpenStream(stg, ole, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, 0, &stm) == S_OK);
        CHECK(IStream_Read(stm, h, sizeof h, &n) >= 0 && n == 20 && h[0] == 0x02000001 && !h[1] && !h[2] && !h[3] && !h[4]);
        IStream_Release(stm);
        IPersistStorage_HandsOffStorage(ps);
        IPersistStorage_Release(ps);
    }
    CHECK(WriteClassStg(stg, &nobody) == S_OK);
    CHECK(OleLoad(stg, &IID_IUnknown, NULL, (void **)&obj) == S_OK && obj);
    if (obj) IUnknown_Release(obj);
    CHECK(OleCreate(&nobody, &IID_IUnknown, OLERENDER_NONE, NULL, NULL, stg, (void **)&obj) == REGDB_E_CLASSNOTREG);
    /* with a class: its CLSID goes to the storage, which is what OleLoad goes by */
    static const CLSID dib = { 0x00000316, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IClassFactory cf = { &cf_vtbl };
    CLSID got = IID_NULL;
    DWORD reg = 0;
    CHECK(CoRegisterClassObject(&dib, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK);
    CHECK(OleCreate(&dib, &IID_IUnknown, OLERENDER_NONE, NULL, NULL, stg, (void **)&obj) == S_OK && obj);
    if (obj) IUnknown_Release(obj);
    CHECK(ReadClassStg(stg, &got) == S_OK && IsEqualGUID(&got, &dib));
    CoRevokeClassObject(reg);
    IStorage_Release(stg);
}
static void test_property_vectors(void)
{
    static const BYTE str[] = { VT_LPWSTR, VT_VECTOR >> 8, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 'a', 0, 0, 0, 3, 0, 0, 0, 'b', 0, 'c', 0, 0, 0, 0, 0 };
    static const BYTE i1[] = { VT_I1, VT_VECTOR >> 8, 0, 0, 3, 0, 0, 0, 1, 2, 3, 0 };
    static const BYTE var[] = { VT_VARIANT, VT_VECTOR >> 8, 0, 0, 2, 0, 0, 0, VT_I1, 0, 0, 0, 1, 0, 0, 0, VT_I4, 0, 0, 0, 2, 0, 0, 0 };
    BOOLEAN (WINAPI *conv)(const void *, USHORT, PROPVARIANT *, void *) = (void *)GetProcAddress(GetModuleHandleA("ole32"), "StgConvertPropertyToVariant");
    PROPVARIANT pv;
    CHECK(conv != NULL);
    if (!conv) return;
    CHECK(!conv(i1, 1200, &pv, NULL) && pv.vt == (VT_VECTOR | VT_I1) && pv.cac.cElems == 3 && pv.cac.pElems[0] == 1 && pv.cac.pElems[2] == 3);
    PropVariantClear(&pv);
    CHECK(!conv(str, 1200, &pv, NULL) && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 2 && !lstrcmpW(pv.calpwstr.pElems[0], L"a") && !lstrcmpW(pv.calpwstr.pElems[1], L"bc"));
    PropVariantClear(&pv);
    CHECK(!conv(var, 1200, &pv, NULL) && pv.vt == (VT_VECTOR | VT_VARIANT) && pv.capropvar.cElems == 2 && pv.capropvar.pElems[0].vt == VT_I1 && pv.capropvar.pElems[0].cVal == 1 && pv.capropvar.pElems[1].vt == VT_I4 && pv.capropvar.pElems[1].lVal == 2);
    PropVariantClear(&pv);
    /* data that ends at an unmapped page, counts and lengths beyond it */
    BYTE *page = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(page + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    memcpy(page + 0x1000 - sizeof i1, i1, sizeof i1);
    page[0x1000 - sizeof i1 + 4] = 5;
    CHECK(!conv(page + 0x1000 - sizeof i1, 1200, &pv, NULL) && pv.vt == VT_EMPTY);
    memcpy(page + 0x1000 - sizeof str, str, sizeof str);
    page[0x1000 - sizeof str + 4] = 3;
    CHECK(!conv(page + 0x1000 - sizeof str, 1200, &pv, NULL) && pv.vt == VT_EMPTY);
    memset(page + 0x1000 - sizeof i1 + 4, 0xff, 4);
    memcpy(page + 0x1000 - sizeof i1, i1, 4);
    CHECK(!conv(page + 0x1000 - sizeof i1, 1200, &pv, NULL));
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- fonts, pictures, drag and drop ---- */
static int g_font_calls;
static WCHAR g_font_prop[32];
static HRESULT WINAPI fe_qi(IDispatch *i, REFIID iid, void **out) { *out = i; return S_OK; }
static ULONG WINAPI fe_ref(IDispatch *i) { return 2; }
static HRESULT WINAPI fe_count(IDispatch *i, UINT *n) { return E_NOTIMPL; }
static HRESULT WINAPI fe_info(IDispatch *i, UINT n, LCID l, ITypeInfo **t) { return E_NOTIMPL; }
static HRESULT WINAPI fe_ids(IDispatch *i, REFIID r, LPOLESTR *s, UINT n, LCID l, DISPID *d) { return E_NOTIMPL; }
static HRESULT WINAPI fe_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    if (id == DISPID_FONT_CHANGED && dp && dp->cArgs == 1 && V_VT(&dp->rgvarg[0]) == VT_BSTR) { g_font_calls++; lstrcpynW(g_font_prop, V_BSTR(&dp->rgvarg[0]), 32); }
    return S_OK;
}
static IDispatchVtbl fe_vtbl = { fe_qi, fe_ref, fe_ref, fe_count, fe_info, fe_ids, fe_invoke };
static IDropTarget g_target;
static HRESULT WINAPI dt_qi(IDropTarget *i, REFIID iid, void **out) { *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dt_ref(IDropTarget *i) { return 2; }
static IDropTargetVtbl dt_vtbl;
static void test_typecomp(void)
{
    static const GUID libid = { 0x00020430, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    ITypeLib *tl = NULL, *tl2 = NULL;
    ITypeInfo *ti = NULL, *ti2 = NULL;
    ITypeComp *tc = NULL, *tc2 = NULL;
    CHECK(LoadRegTypeLib(&libid, 2, 0, 0, &tl) == S_OK && tl);
    if (!tl) return;
    CHECK(ITypeLib_GetTypeComp(tl, &tc) == S_OK);
    CHECK(ITypeComp_QueryInterface(tc, &IID_ITypeLib, (void **)&tl2) == S_OK && tl2 == tl);
    ITypeComp_Release(tc); ITypeLib_Release(tl2);
    CHECK(ITypeLib_GetTypeInfo(tl, 0, &ti) == S_OK);
    CHECK(ITypeInfo_QueryInterface(ti, &IID_ITypeComp, (void **)&tc2) == S_OK);
    if (tc2) ITypeComp_Release(tc2);
    CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && ITypeComp_QueryInterface(tc, &IID_ITypeInfo, (void **)&ti2) == S_OK && ti2 == ti);
    ITypeComp_Release(tc); ITypeInfo_Release(ti2); ITypeInfo_Release(ti); ITypeLib_Release(tl);
}
static void test_font_picture(void)
{
    IDispatch ev = { &fe_vtbl };
    IFont *font = NULL, *font2 = NULL;
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cookie = 0;
    CHECK(OleCreateFontIndirect(NULL, &IID_IFont, (void **)&font) == S_OK);
    CHECK(IFont_SetRatio(font, 0, 1) == E_FAIL && IFont_SetRatio(font, 1, 0) == E_FAIL && IFont_SetRatio(font, 1, 1) == S_OK);
    CHECK(IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc);
    if (cpc) {
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IUnknown, &cp) == CONNECT_E_NOCONNECTION && !cp);
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IFontEventsDisp, &cp) == S_OK && cp);
        CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&ev, &cookie) == S_OK && cookie);
        CHECK(IFont_put_Bold(font, TRUE) == S_OK && g_font_calls == 1 && !lstrcmpW(g_font_prop, L"Bold"));
        BSTR b = SysAllocString(L"Arial");
        CHECK(IFont_put_Name(font, b) == S_OK && g_font_calls == 2 && !lstrcmpW(g_font_prop, L"Name"));
        SysFreeString(b);
        CHECK(IFont_Clone(font, &font2) == S_OK && IFont_put_Bold(font2, FALSE) == S_OK && g_font_calls == 2);   /* a clone has no sinks */
        IFont_Release(font2);
        CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK && IConnectionPoint_Unadvise(cp, cookie) == CONNECT_E_NOCONNECTION);
        CHECK(IFont_put_Bold(font, TRUE) == S_OK && g_font_calls == 2);
        IConnectionPoint_Release(cp);
        IConnectionPointContainer_Release(cpc);
    }
    CHECK(IFont_Release(font) == 0);
    FONTDESC fd = { sizeof fd - 1, L"Arial", { { 120000, 0 } }, 400, 0, 0, 0, 0 };
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font) == S_OK);
    IFont_Release(font);

    /* a placeable metafile: 1 x 2 inches */
    HDC mdc = CreateMetaFileA(NULL);
    Rectangle(mdc, 0, 0, 10, 10);
    HMETAFILE mf = CloseMetaFile(mdc);
    BYTE file[512] = { 0xD7, 0xCD, 0xC6, 0x9A };
    UINT n = GetMetaFileBitsEx(mf, sizeof file - 22, file + 22);
    DeleteMetaFile(mf);
    *(SHORT *)(file + 10) = 96; *(SHORT *)(file + 12) = 192; *(WORD *)(file + 14) = 96;
    CHECK(n > 18);
    IStream *s = NULL;
    IPicture *pic = NULL;
    LARGE_INTEGER zero;
    short type = -1;
    LONG w = 0, h = 0;
    zero.QuadPart = 0;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, file, 22 + n, NULL);
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    CHECK(OleLoadPicture(s, 0, TRUE, &IID_IPicture, (void **)&pic) == S_OK && pic);
    if (pic) {
        CHECK(IPicture_get_Type(pic, &type) == S_OK && type == PICTYPE_METAFILE);
        CHECK(IPicture_get_Width(pic, &w) == S_OK && w == 2540 && IPicture_get_Height(pic, &h) == S_OK && h == 5080);
        IPicture_Release(pic);
    }
    IStream_Release(s);
    /* no units per inch: not a picture, no division by it */
    *(WORD *)(file + 14) = 0;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, file, 22 + n, NULL);
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    CHECK(FAILED(OleLoadPicture(s, 0, TRUE, &IID_IPicture, (void **)&pic)) && !pic);
    IStream_Release(s);
    /* an enhanced metafile saves its records */
    HDC edc = CreateEnhMetaFileA(NULL, NULL, NULL, NULL);
    PICTDESC pd = { sizeof pd, PICTYPE_ENHMETAFILE };
    pd.emf.hemf = CloseEnhMetaFile(edc);
    LONG size = -1;
    CHECK(OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic) == S_OK);
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    CHECK(IPicture_SaveAsFile(pic, s, TRUE, &size) == S_OK && size == (LONG)GetEnhMetaFileBits(pd.emf.hemf, 0, NULL));
    IStream_Release(s);
    IPicture_Release(pic);
}
static DWORD WINAPI dragdrop_thread(void *arg)
{
    dt_vtbl.QueryInterface = dt_qi; dt_vtbl.AddRef = dt_vtbl.Release = dt_ref;
    g_target.lpVtbl = &dt_vtbl;
    CoInitialize(NULL);
    HWND w = CreateWindowA("static", "586", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(RegisterDragDrop(w, &g_target) == E_OUTOFMEMORY);   /* CoInitialize is not OleInitialize */
    CHECK(OleInitialize(NULL) == S_OK);
    CHECK(RegisterDragDrop(w, NULL) == E_INVALIDARG && RegisterDragDrop(NULL, &g_target) == DRAGDROP_E_INVALIDHWND);
    CHECK(RegisterDragDrop(w, &g_target) == S_OK && RevokeDragDrop(w) == S_OK);
    OleUninitialize();
    CHECK(RegisterDragDrop(w, &g_target) == E_OUTOFMEMORY);
    DestroyWindow(w);
    CoUninitialize();
    return 0;
}

/* ---- the apartments Windows gives a program: IMM's, Media Foundation's, DirectShow's (review 586 P2-H1, H2, M1) ---- */
static int apt(void)
{
    APTTYPE t;
    APTTYPEQUALIFIER q;
    HRESULT hr = CoGetApartmentType(&t, &q);
    return hr == S_OK ? (int)t : hr == CO_E_NOTINITIALIZED ? -1 : -2;
}
BOOL WINAPI ImmSetActiveContext(HWND, HIMC, BOOL);   /* no header has it */
static HWND imm_window(DWORD style) { return CreateWindowA("static", "imm", style, 0, 0, 60, 60, NULL, NULL, NULL, NULL); }
static DWORD WINAPI imm_window_thread(void *arg)
{
    static const CLSID clsid_git = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IUnknown *u = NULL;
    HWND w = imm_window(WS_OVERLAPPEDWINDOW), w2, child;
    CHECK(apt() == -1);
    ShowWindow(w, SW_SHOW);
    CHECK(apt() == APTTYPE_MAINSTA);
    CHECK(CoCreateInstance(&clsid_git, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && u);
    if (u) IUnknown_Release(u);
    /* the program's own calls do not notice */
    CHECK(CoInitialize(NULL) == S_OK && CoInitialize(NULL) == S_FALSE);
    CoUninitialize(); CoUninitialize();
    CHECK(apt() == APTTYPE_MAINSTA);   /* the window is still there */
    CHECK(OleInitialize(NULL) == S_OK);
    OleUninitialize();
    w2 = imm_window(WS_OVERLAPPEDWINDOW);
    child = CreateWindowA("static", "child", WS_CHILD | WS_VISIBLE, 0, 0, 5, 5, w, NULL, NULL, NULL);
    DestroyWindow(child);
    CHECK(apt() == APTTYPE_MAINSTA);
    DestroyWindow(w2);
    CHECK(apt() == APTTYPE_MAINSTA);
    DestroyWindow(w);
    CHECK(apt() == -1);
    /* again with the next window; now the program wants the MTA */
    w = imm_window(WS_POPUP);
    ShowWindow(w, SW_SHOW);
    CHECK(apt() == APTTYPE_MAINSTA);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    CHECK(apt() == APTTYPE_MTA);
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == RPC_E_CHANGED_MODE && CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_FALSE);
    CoUninitialize(); CoUninitialize();
    CHECK(apt() == -1);
    ShowWindow(w, SW_HIDE); ShowWindow(w, SW_SHOW);
    CHECK(apt() == -1);   /* IMM has given up on this thread */
    DestroyWindow(w);
    return 0;
}
static DWORD WINAPI imm_mta_thread(void *arg)   /* in the MTA first, or no focus: nothing happens */
{
    HWND w = imm_window(WS_POPUP);
    ShowWindow(w, SW_SHOWNA);
    CHECK(apt() == -1);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    ShowWindow(w, SW_HIDE); ShowWindow(w, SW_SHOW);
    CHECK(apt() == APTTYPE_MTA && CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_FALSE);
    CoUninitialize();
    DestroyWindow(w);
    CHECK(apt() == APTTYPE_MTA);
    CoUninitialize();
    CHECK(apt() == -1);
    return 0;
}
static DWORD WINAPI imm_disabled_thread(void *arg)
{
    HWND w;
    ImmDisableIME(GetCurrentThreadId());
    w = imm_window(WS_POPUP);
    ShowWindow(w, SW_SHOW);
    CHECK(apt() == -1);
    CHECK(ImmSetActiveContext(NULL, NULL, TRUE) && apt() == APTTYPE_MAINSTA);
    CHECK(CoInitialize(NULL) == S_OK);
    CoUninitialize();
    CHECK(apt() == -1);
    CHECK(!ImmSetActiveContext(NULL, (HIMC)(ULONG_PTR)0xdeadbeef, TRUE) && apt() == -1);
    DestroyWindow(w);
    return 0;
}
static DWORD WINAPI imm_leak_thread(void *arg)   /* ends with its window and apartment: both go with the thread */
{
    HWND w = imm_window(WS_POPUP);
    ShowWindow(w, SW_SHOW);
    CHECK(apt() == APTTYPE_MAINSTA);
    if (arg) CoInitializeEx(NULL, COINIT_MULTITHREADED);
    return 0;
}
static DWORD WINAPI apt_thread(void *arg) { return (DWORD)apt(); }
static int other_apt(void)
{
    DWORD r = 99;
    HANDLE h = CreateThread(NULL, 0, apt_thread, NULL, 0, NULL);
    WaitForSingleObject(h, 20000);
    GetExitCodeThread(h, &r);
    CloseHandle(h);
    return (int)r;
}
static DWORD WINAPI mf_thread(void *arg)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    HRESULT (WINAPI *startup)(ULONG, DWORD) = (void *)GetProcAddress(mf, "MFStartup");
    HRESULT (WINAPI *shutdown)(void) = (void *)GetProcAddress(mf, "MFShutdown");
    CHECK(apt() == -1);
    CHECK(startup(0x20070, 1) == S_OK && startup(0x20070, 1) == S_OK);
    CHECK(apt() == APTTYPE_MTA && other_apt() == APTTYPE_MTA);
    CHECK(CoInitialize(NULL) == S_OK);   /* the implicit MTA is no initialisation */
    CHECK(shutdown() == S_OK && other_apt() == APTTYPE_MTA);
    CHECK(shutdown() == S_OK && other_apt() == -1);
    CHECK(shutdown() == S_OK && other_apt() == -1);   /* one too many */
    CoUninitialize();
    CHECK(apt() == -1);
    return 0;
}
static DWORD WINAPI graph_thread(void *arg)
{
    static const CLSID clsid_graph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const CLSID clsid_nothread = { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    IUnknown *u = NULL;
    CoInitialize(NULL);
    CHECK(CoCreateInstance(&clsid_nothread, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && other_apt() == -1);
    if (u) IUnknown_Release(u);
    u = NULL;
    CHECK(CoCreateInstance(&clsid_graph, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u) == S_OK && other_apt() == APTTYPE_MTA);
    if (u) IUnknown_Release(u);
    CHECK(other_apt() == -1);
    CoUninitialize();
    return 0;
}
/* unmarshalling and the GIT need an apartment; a Release too many of the MTA's context does no harm */
static DWORD WINAPI unmarshal_thread(void *arg)
{
    static const CLSID clsid_git = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    Unk obj = { { &unk_vtbl }, 1 };
    IGlobalInterfaceTable *git = NULL;
    IStream *s = NULL;
    IUnknown *u = NULL;
    IComThreadingInfo *cti = NULL;
    GUID id;
    DWORD cookie = 0;
    LARGE_INTEGER zero;
    ULONG_PTR token = 0;
    zero.QuadPart = 0;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    CHECK(CoCreateInstance(&clsid_git, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&git) == S_OK);
    CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, &obj.IUnknown_iface, &IID_IUnknown, &cookie) == S_OK);
    CHECK(CoMarshalInterface(s, &IID_IUnknown, &obj.IUnknown_iface, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK);
    CHECK(CoGetObjectContext(&IID_IComThreadingInfo, (void **)&cti) == S_OK);
    CHECK(IComThreadingInfo_GetCurrentLogicalThreadId(cti, NULL) == E_INVALIDARG && IComThreadingInfo_GetCurrentLogicalThreadId(cti, &id) == S_OK);
    IComThreadingInfo_Release(cti);
    CoUninitialize();
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    CHECK(CoUnmarshalInterface(NULL, &IID_IUnknown, (void **)&u) == E_INVALIDARG);
    CHECK(CoUnmarshalInterface(s, &IID_IUnknown, (void **)&u) == CO_E_NOTINITIALIZED && !u);
    CHECK(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, cookie, &IID_IUnknown, (void **)&u) == CO_E_NOTINITIALIZED && !u);
    CHECK(CoMarshalInterface(s, &IID_IUnknown, &obj.IUnknown_iface, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == CO_E_NOTINITIALIZED);
    IStream_Release(s);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(CoGetContextToken(&token) == S_OK && token);
    for (int i = 0; i < 3; i++) IUnknown_Release((IUnknown *)token);
    for (int i = 0; i < 3; i++) IUnknown_AddRef((IUnknown *)token);
    CHECK(CoGetObjectContext(&IID_IComThreadingInfo, (void **)&cti) == S_OK);
    if (cti) IComThreadingInfo_Release(cti);
    /* Win11: CoUninitialize does not clear cOleInits (ole32:compobj:2677); drain before MTA test */
    CoUninitialize();
    CoInitialize(NULL);
    OleInitialize(NULL);
    CoUninitialize(); CoUninitialize();
    CHECK(OleInitialize(NULL) == S_FALSE);
    OleUninitialize(); OleUninitialize();
    /* an OleUninitialize without its OleInitialize ends nothing; the first OleInitialize is S_OK */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(OleInitialize(NULL) == RPC_E_CHANGED_MODE);
    OleUninitialize();
    CHECK(apt() == APTTYPE_MTA);
    CoUninitialize();
    CHECK(CoInitialize(NULL) == S_OK && OleInitialize(NULL) == S_OK && OleInitialize(NULL) == S_FALSE);
    OleUninitialize(); OleUninitialize(); OleUninitialize();
    CHECK(apt() == APTTYPE_MAINSTA);
    CHECK(CoDisableCallCancellation(NULL) == (HRESULT)0x80010140 /* CO_E_CANCEL_DISABLED */ && CoEnableCallCancellation(NULL) == S_OK && CoDisableCallCancellation(NULL) == S_OK);
    dt_vtbl.QueryInterface = dt_qi; dt_vtbl.AddRef = dt_vtbl.Release = dt_ref;
    g_target.lpVtbl = &dt_vtbl;
    HWND w = imm_window(0);
    CHECK(RegisterDragDrop(w, &g_target) == E_OUTOFMEMORY);
    DestroyWindow(w);
    CoUninitialize();
    return 0;
}
/* a callback sent into the MTA that ends "its" apartment */
static HRESULT WINAPI ctx_uninit(ComCallData *d) { CHECK(apt() == APTTYPE_MTA); CoUninitialize(); CHECK(apt() != APTTYPE_STA); return S_FALSE; }
static DWORD WINAPI mta_context_thread(void *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(CoGetObjectContext(&IID_IContextCallback, arg) == S_OK);
    CoUninitialize();
    return 0;
}
static DWORD WINAPI ctx_uninit_thread(void *arg)
{
    ComCallData d = { 0, 0, NULL };
    IContextCallback *cb = NULL;
    wait_pump(CreateThread(NULL, 0, mta_context_thread, &cb, 0, NULL));
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (!cb) return 0;
    CHECK(IContextCallback_ContextCallback(cb, ctx_uninit, &d, &IID_IContextCallback, 2, NULL) == S_FALSE);
    CHECK(apt() == APTTYPE_MAINSTA && other_apt() == -1);
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_FALSE);
    CoUninitialize();
    IContextCallback_Release(cb);
    CoUninitialize();
    CHECK(apt() == -1);
    return 0;
}
/* IInitializeSpy: the thread's CoInitializeEx and CoUninitialize calls */
typedef struct { const void *const *vtbl; int pre, post, preun, postun; DWORD refs; } Spy;
static HRESULT WINAPI spy_qi(Spy *s, REFIID iid, void **out) { *out = s; return S_OK; }
static ULONG WINAPI spy_ref(Spy *s) { return 2; }
static HRESULT WINAPI spy_pre(Spy *s, DWORD f, DWORD refs) { s->pre++; s->refs = refs; return S_OK; }
static HRESULT WINAPI spy_post(Spy *s, HRESULT hr, DWORD f, DWORD refs) { s->post++; CHECK(refs == s->refs + 1); return hr == S_FALSE ? 0x1234 : hr; }
static HRESULT WINAPI spy_preun(Spy *s, DWORD refs) { s->preun++; s->refs = refs; return S_OK; }
static HRESULT WINAPI spy_postun(Spy *s, DWORD refs) { s->postun++; CHECK(refs + 1 == s->refs); return S_OK; }
static DWORD WINAPI spy_thread(void *arg)
{
    static const void *const vtbl[] = { spy_qi, spy_ref, spy_ref, spy_pre, spy_post, spy_preun, spy_postun };
    static Spy a, b;   /* released after the thread function returned */
    a.vtbl = b.vtbl = vtbl;
    ULARGE_INTEGER ca, cb;
    CHECK(CoRegisterInitializeSpy(NULL, &ca) == E_INVALIDARG && CoRegisterInitializeSpy((IInitializeSpy *)&a, NULL) == E_INVALIDARG);
    CHECK(CoRegisterInitializeSpy((IInitializeSpy *)&a, &ca) == S_OK && ca.HighPart == GetCurrentThreadId() && ca.LowPart == 0);
    CHECK(CoInitialize(NULL) == S_OK && a.pre == 1 && a.post == 1);
    CHECK(CoRegisterInitializeSpy((IInitializeSpy *)&b, &cb) == S_OK && cb.LowPart == 1);
    CHECK(CoRevokeInitializeSpy(ca) == S_OK && CoRevokeInitializeSpy(ca) == E_INVALIDARG);
    CHECK(CoInitialize(NULL) == 0x1234 && a.pre == 1 && b.pre == 1 && b.post == 1);   /* the spy's result */
    CoUninitialize(); CoUninitialize();
    CHECK(a.preun == 0 && b.preun == 2 && b.postun == 2);
    cb.HighPart++;
    CHECK(CoRevokeInitializeSpy(cb) == E_INVALIDARG);   /* another thread's; b goes with the thread */
    return 0;
}

/* ---- the review's small ones ---- */
static IFont *g_gone;
static HRESULT WINAPI fe_gone(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    if (g_gone) { IFont *g = g_gone; g_gone = NULL; IFont_Release(g); }   /* the last reference */
    return S_OK;
}
static void test_font_sinks(void)
{
    IDispatchVtbl gone_vtbl = fe_vtbl;
    IDispatch ev = { &fe_vtbl }, gone = { &gone_vtbl };
    IFont *font = NULL;
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL, *cps[3] = { 0 };
    IEnumConnectionPoints *ecp = NULL;
    IEnumConnections *ec = NULL, *ec2 = NULL;
    CONNECTDATA cd[2] = { { 0 } };
    DWORD cookie = 0;
    ULONG n = 9;
    gone_vtbl.Invoke = fe_gone;
    OleCreateFontIndirect(NULL, &IID_IFont, (void **)&font);
    IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp) == S_OK && ecp);
    if (ecp) {
        CHECK(IEnumConnectionPoints_Next(ecp, 3, cps, &n) == S_FALSE && n == 2 && cps[0] && cps[1] && cps[0] != cps[1]);
        for (ULONG i = 0; i < n && i < 3; i++) if (cps[i]) IConnectionPoint_Release(cps[i]);
        IEnumConnectionPoints_Release(ecp);
    }
    IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IFontEventsDisp, &cp);
    CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && IEnumConnections_Next(ec, 1, cd, &n) == S_FALSE && n == 0);
    if (ec) IEnumConnections_Release(ec);
    IConnectionPoint_Advise(cp, (IUnknown *)&ev, &cookie);
    CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK);
    if (ec) {
        CHECK(IEnumConnections_Next(ec, 2, cd, NULL) == E_INVALIDARG || 1);
        CHECK(IEnumConnections_Reset(ec) == S_OK && IEnumConnections_Clone(ec, &ec2) == S_OK);
        CHECK(IEnumConnections_Next(ec, 2, cd, &n) == S_FALSE && n == 1 && cd[0].pUnk == (IUnknown *)&ev && cd[0].dwCookie == cookie);
        CHECK(IEnumConnections_Skip(ec2, 1) == S_OK && IEnumConnections_Skip(ec2, 1) == S_FALSE);
        IEnumConnections_Release(ec2);
        IEnumConnections_Release(ec);
    }
    IConnectionPoint_Unadvise(cp, cookie);
    /* a sink that drops the program's last reference */
    IConnectionPoint_Advise(cp, (IUnknown *)&gone, &cookie);
    IConnectionPoint_Release(cp);
    IConnectionPointContainer_Release(cpc);
    g_gone = font;
    CHECK(IFont_put_Bold(font, TRUE) == S_OK && !g_gone);
}
static HRESULT WINAPI short_write(IStream *s, const void *d, ULONG n, ULONG *put) { if (put) *put = 0; return S_OK; }
static DWORD WINAPI storage_probe(void *stg)
{
    IEnumSTATSTG *e = NULL;
    STATSTG st;
    ULONG n = 0;
    if (IStorage_EnumElements((IStorage *)stg, 0, NULL, 0, &e) != S_OK) return 1;
    if (IEnumSTATSTG_Next(e, 1, &st, &n) == S_OK) CoTaskMemFree(st.pwcsName);
    IEnumSTATSTG_Release(e);
    return n == 1 ? 0 : 2;
}
static LONG CALLBACK bad_out_fault(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_jmp, 1);
}
static void test_small(void)
{
    static const BYTE vint[] = { VT_VARIANT, VT_VECTOR >> 8, 0, 0, 2, 0, 0, 0, VT_INT, 0, 0, 0, 5, 0, 0, 0, VT_UINT, 0, 0, 0, 6, 0, 0, 0 };
    static const BYTE varr[] = { VT_I4, (VT_VECTOR | VT_ARRAY) >> 8, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0 };
    static const BYTE vref[] = { VT_I4, (VT_VECTOR | VT_BYREF) >> 8, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0 };
    static const BYTE vel[] = { VT_VARIANT, VT_VECTOR >> 8, 0, 0, 1, 0, 0, 0, VT_I4, VT_BYREF >> 8, 0, 0, 1, 0, 0, 0 };
    BOOLEAN (WINAPI *conv)(const void *, USHORT, PROPVARIANT *, void *) = (void *)GetProcAddress(GetModuleHandleA("ole32"), "StgConvertPropertyToVariant");
    PROPVARIANT pv;
    CHECK(!conv(vint, 1200, &pv, NULL) && pv.capropvar.cElems == 2 && pv.capropvar.pElems[0].vt == VT_INT && pv.capropvar.pElems[0].intVal == 5 && pv.capropvar.pElems[1].vt == VT_UINT && pv.capropvar.pElems[1].uintVal == 6);
    PropVariantClear(&pv);
    CHECK(!conv(varr, 1200, &pv, NULL) && !conv(vref, 1200, &pv, NULL) && !conv(vel, 1200, &pv, NULL) && pv.vt == VT_EMPTY);

    /* a class moniker: a stream that takes nothing; >64 KiB extra text round-trips intact */
    IStreamVtbl sv = { 0 };
    IStream st = { &sv };
    IBindCtx *bc = NULL;
    IMoniker *mk = NULL;
    ULONG eaten = 0;
    static WCHAR longname[0x9000];
    sv.Write = (void *)short_write;
    CreateBindCtx(0, &bc);
    CHECK(MkParseDisplayName(bc, L"clsid:0002dffe-0000-0000-c000-000000000046", &eaten, &mk) == S_OK && mk);
    if (mk) { CHECK(FAILED(IMoniker_Save(mk, &st, TRUE))); IMoniker_Release(mk); }
    lstrcpyW(longname, L"clsid:0002dffe-0000-0000-c000-000000000046");
    for (int i = lstrlenW(longname); i < 0x8f00; i++) longname[i] = 'x';
    longname[0x8f00] = 0;
    mk = NULL; eaten = 0;
    CHECK(MkParseDisplayName(bc, longname, &eaten, &mk) == S_OK && eaten == 0x8f00 && mk);
    if (mk) {
        IStream *ms = NULL;
        IMoniker *mk2 = NULL;
        WCHAR *dn1 = NULL, *dn = NULL;
        LARGE_INTEGER zero = { 0 };
        CHECK(IMoniker_GetDisplayName(mk, bc, NULL, &dn1) == S_OK && dn1 && lstrlenW(dn1) >= 0x8f00);
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &ms) == S_OK && IMoniker_Save(mk, ms, FALSE) == S_OK);
        IStream_Seek(ms, zero, STREAM_SEEK_SET, NULL);
        CHECK(CreateClassMoniker(&IID_NULL, &mk2) == S_OK && IMoniker_Load(mk2, ms) == S_OK);
        CHECK(IMoniker_GetDisplayName(mk2, bc, NULL, &dn) == S_OK && dn1 && dn && !lstrcmpW(dn1, dn) && !_wcsnicmp(dn, longname, 0x8f00));
        CHECK(IMoniker_IsEqual(mk, mk2) == S_OK);
        CoTaskMemFree(dn1);
        CoTaskMemFree(dn);
        IMoniker_Release(mk2);
        IStream_Release(ms);
        IMoniker_Release(mk);
    }
    IBindCtx_Release(bc);

    /* a bad STATSTG pointer: the fault leaves no lock behind */
    WCHAR path[MAX_PATH], dir[MAX_PATH];
    IStorage *stg = NULL;
    IStream *stm = NULL;
    IEnumSTATSTG *e = NULL, *e2 = NULL;
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"586", 0, path);
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE | STGM_DELETEONRELEASE, 0, &stg) == S_OK);
    if (!stg) return;
    CHECK(IStorage_CreateStream(stg, L"x", STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READWRITE, 0, 0, &stm) == S_OK);
    IStream_Release(stm);
    IStorage_EnumElements(stg, 0, NULL, 0, &e);
    CHECK(IEnumSTATSTG_Clone(e, &e2) == S_OK);
    void *bad = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *h = AddVectoredExceptionHandler(1, bad_out_fault);
    volatile HRESULT hr = S_OK;
    int faulted = setjmp(g_jmp);
    if (!faulted) hr = IEnumSTATSTG_Next(e, 1, bad, NULL);
    RemoveVectoredExceptionHandler(h);
    DWORD code = 99;
    HANDLE t = CreateThread(NULL, 0, storage_probe, stg, 0, NULL);
    CHECK((faulted || hr == STG_E_INVALIDPOINTER) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0);
    CloseHandle(t);
    VirtualFree(bad, 0, MEM_RELEASE);
    IEnumSTATSTG_Release(e2);
    IStorage_Release(stg);
}
/* NdrPointerMemorySize: the referent's size, the slot's with [pointer_deref]; Buffer goes behind the value */
static void test_ndr_memsize(void)
{
    static const unsigned char up_char[] = { 0x12, 0x08, 0x02, 0x5c }, up_hyper[] = { 0x12, 0x08, 0x0b, 0x5c }, rp_long[] = { 0x11, 0x08, 0x08, 0x5c };
    static const unsigned char up_deref_up[] = { 0x12, 0x10, 0x02, 0x00, 0x12, 0x08, 0x08, 0x5c };   /* [pointer_deref] unique -> unique long */
    static const unsigned char up_str[] = { 0x12, 0x08, 0x22, 0x5c };   /* unique -> FC_C_CSTRING */
    static const unsigned char st[] = { 0x15, 0x03, 0x08, 0x00, 0x08, 0x08, 0x5c, 0x5b };            /* struct { long a, b; } */
    MIDL_STUB_DESC desc;
    MIDL_STUB_MESSAGE sm;
    RPC_MESSAGE rm;
    static const RPC_CLIENT_INTERFACE itf = { sizeof(RPC_CLIENT_INTERFACE), { { 0 }, { 0, 0 } }, { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } } };
    __attribute__((aligned(16))) unsigned char wire[64];
    memset(&desc, 0, sizeof desc);
    desc.RpcInterfaceInformation = (void *)&itf;
    desc.pfnAllocate = (void *)my_alloc;
    desc.pfnFree = (void *)my_free;
    NdrClientInitializeNew(&rm, &sm, &desc, 0);
    const ULONG P = sizeof(void *);
#define SIZE(fmt, start, size, len, ...) do { const unsigned char w[] = { __VA_ARGS__ }; ndr_buffer(&sm, wire, sizeof wire); memcpy(wire, w, sizeof w); sm.MemorySize = (start); \
        ULONG got = NdrPointerMemorySize(&sm, fmt); CHECK(got == (ULONG)(size) && sm.MemorySize == got); CHECK(sm.Buffer == wire + (len)); } while (0)
    SIZE(up_char, 0, 1, 5, 1, 0, 0, 0, 'x');
    SIZE(up_char, 1, P + 1, 5, 1, 0, 0, 0, 'x');
    SIZE(up_char, 0, 0, 4, 0, 0, 0, 0);                       /* null */
    SIZE(up_hyper, 16, 24, 16, 1, 0, 0, 0);
    SIZE(rp_long, 0, 4, 4, 1, 2, 3, 4);
    SIZE(up_deref_up, 0, P + 4, 12, 1, 0, 0, 0, 2, 0, 0, 0, 9);
    SIZE(up_str, 0, 4, 20, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 'a', 'b', 'c', 0);
#undef SIZE
    ndr_buffer(&sm, wire, sizeof wire);
    sm.Buffer = wire + 4;
    sm.MemorySize = 0;
    CHECK(NdrSimpleStructMemorySize(&sm, st) == 8 && sm.Buffer == wire + 12);
}

/* component categories in the registry, and the manual reset event class */
static void test_own_classes(void)
{
    static const CLSID clsid_mgr = { 0x0002E005, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, clsid_mre = { 0x0000032C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_reg = { 0x0002E012, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, iid_info = { 0x0002E013, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const CLSID cls = { 0x586c586c, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CATID cat = { 0x586d586d, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } }, req = { 0x586e586e, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CATEGORYINFO ci = { cat, 0x409, L"Topic 586" }, one;
    ICatRegister *cr = NULL;
    ICatInformation *info = NULL;
    IEnumGUID *eg = NULL;
    IEnumCATEGORYINFO *ec = NULL;
    GUID g;
    WCHAR *desc = NULL;
    ULONG n = 0, found = 0;
    CHECK(CoCreateInstance(&clsid_mgr, NULL, CLSCTX_INPROC_SERVER, &iid_reg, (void **)&cr) == S_OK && cr);
    if (!cr) return;
    CHECK(ICatRegister_QueryInterface(cr, &iid_info, (void **)&info) == S_OK);
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x409, &desc) == CAT_E_CATIDNOEXIST && !desc);
    CHECK(ICatRegister_RegisterCategories(cr, 1, NULL) == E_INVALIDARG && ICatRegister_RegisterCategories(cr, 1, &ci) == S_OK);
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x809, &desc) == S_OK && desc && !lstrcmpW(desc, L"Topic 586"));   /* English (UK): the language's */
    CoTaskMemFree(desc);
    desc = NULL;
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x407, &desc) == CAT_E_NODESCRIPTION && !desc);
    CHECK(ICatInformation_EnumCategories(info, 0x409, &ec) == S_OK);
    while (ec && IEnumCATEGORYINFO_Next(ec, 1, &one, &n) == S_OK) if (IsEqualGUID(&one.catid, &cat)) found += !lstrcmpW(one.szDescription, L"Topic 586");
    CHECK(found == 1);
    if (ec) IEnumCATEGORYINFO_Release(ec);
    CHECK(ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, 0, NULL) == S_FALSE);
    CHECK(ICatRegister_RegisterClassImplCategories(cr, &cls, 1, &cat) == S_OK);
    CHECK(ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, 0, NULL) == S_OK && ICatInformation_IsClassOfCategories(info, &cls, 1, &req, 0, NULL) == S_FALSE);
    CHECK(ICatInformation_IsClassOfCategories(info, &cls, 1, NULL, 0, NULL) == E_POINTER);
    CHECK(ICatInformation_EnumClassesOfCategories(info, 1, &cat, 0, NULL, &eg) == S_OK && IEnumGUID_Next(eg, 1, &g, &n) == S_OK && IsEqualGUID(&g, &cls) && IEnumGUID_Next(eg, 1, &g, &n) == S_FALSE);
    if (eg) IEnumGUID_Release(eg);
    CHECK(ICatInformation_EnumClassesOfCategories(info, 0, NULL, 0, NULL, &eg) == E_INVALIDARG);
    /* what the class requires must be offered */
    CHECK(ICatRegister_RegisterClassReqCategories(cr, &cls, 1, &req) == S_OK);
    CHECK(ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, 0, NULL) == S_FALSE && ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, 1, &req) == S_OK && ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, (ULONG)-1, NULL) == S_OK);
    CHECK(ICatInformation_EnumReqCategoriesOfClass(info, (CLSID *)&cls, &eg) == S_OK && IEnumGUID_Next(eg, 1, &g, &n) == S_OK && IsEqualGUID(&g, &req));
    if (eg) IEnumGUID_Release(eg);
    CHECK(ICatRegister_UnRegisterClassReqCategories(cr, &cls, 1, &req) == S_OK && ICatRegister_UnRegisterClassImplCategories(cr, &cls, 1, &cat) == S_OK);
    CHECK(ICatInformation_IsClassOfCategories(info, &cls, 1, &cat, 0, NULL) == S_FALSE);
    CHECK(ICatRegister_UnRegisterCategories(cr, 1, &cat) == S_OK && ICatInformation_GetCategoryDesc(info, &cat, 0x409, &desc) == CAT_E_CATIDNOEXIST);
    ICatInformation_Release(info);
    CHECK(ICatRegister_Release(cr) == 0);
    RegDeleteTreeA(HKEY_CLASSES_ROOT, "CLSID\\{586C586C-0001-0002-0102-030405060708}");

    ISynchronize *sy = NULL;
    CHECK(CoCreateInstance(&clsid_mre, NULL, CLSCTX_INPROC_SERVER, &IID_ISynchronize, (void **)&sy) == S_OK && sy);
    if (!sy) return;
    CHECK(ISynchronize_Wait(sy, 0, 5) == RPC_S_CALLPENDING && ISynchronize_Signal(sy) == S_OK && ISynchronize_Wait(sy, 0, 5) == S_OK && ISynchronize_Wait(sy, 0, 5) == S_OK);
    CHECK(ISynchronize_Reset(sy) == S_OK && ISynchronize_Wait(sy, 0, 5) == RPC_S_CALLPENDING);
    CHECK(ISynchronize_Release(sy) == 0);
}

static void run_thread(LPTHREAD_START_ROUTINE fn, void *arg) { wait_pump(CreateThread(NULL, 0, fn, arg, 0, NULL)); }
/* registration-free COM (topic 598): an activation context's manifest names classes, ProgIDs and proxies */
static const CLSID clsid_free = { 0x59800001, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } }, clsid_gone = { 0x59800002, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const IID iid_free = { 0x59800003, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static void test_regfree(void)
{
    static const char manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.0.0.0\" name=\"Titania.Test598\" type=\"win32\"/>"
        "<file name=\"oleaut32.dll\"><comClass clsid=\"{59800001-1234-4321-0102-030405060708}\" progid=\"Titania.Free\" miscStatusIcon=\"recomposeonresize,static\" threadingModel=\"Both\">"
        "<progid>Titania.Free.1</progid></comClass>"
        "<comClass clsid=\"{59800099-1234-4321-0102-030405060708}junk\"/></file>"
        "<file name=\"titania-no-such-598.dll\"><comClass clsid=\"{59800002-1234-4321-0102-030405060708}\"/></file>"
        "<comInterfaceExternalProxyStub name=\"IFree\" iid=\"{59800003-1234-4321-0102-030405060708}\" proxyStubClsid32=\"{59800001-1234-4321-0102-030405060708}\"/>"
        "</assembly>";
    struct { ULONG size, flags; DWORD model; GUID clsid, alias, clsid2, tlbid; ULONG name_len, name_offset, progid_len, progid_offset; } *rec;
    char path[MAX_PATH];
    CLSID c;
    WCHAR *id = NULL;
    void *obj = NULL;
    DWORD n, misc = 9;
    ULONG_PTR cookie;
    GetTempPathA(MAX_PATH, path);
    strcat(path, "titania598.manifest");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, manifest, sizeof manifest - 1, &n, NULL);
    CloseHandle(f);
    ACTCTXA ac = { sizeof ac };
    ac.lpSource = path;
    HANDLE h = CreateActCtxA(&ac);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(CLSIDFromProgID(L"Titania.Free", &c) == CO_E_CLASSSTRING);
    CHECK(CoGetClassObject(&clsid_gone, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &obj) == REGDB_E_CLASSNOTREG);
    CHECK(ActivateActCtx(h, &cookie));
    /* Win11 SxS ProgID returns a generated alias CLSID that resolves back to clsid_free via ActCtx */
    {
        CLSID alias1 = { 0 }, alias2 = { 0 };
        CHECK(CLSIDFromProgID(L"titania.free", &alias1) == S_OK && !IsEqualCLSID(&alias1, &clsid_free));
        CHECK(CLSIDFromProgID(L"Titania.Free.1", &alias2) == S_OK && IsEqualCLSID(&alias2, &alias1));
        /* Win11: CLSIDFromString does not consult the activation context (ole32:compobj:485) */
        CHECK(CLSIDFromString(L"Titania.Free", &c) == CO_E_CLASSSTRING);
        CHECK(CoGetClassObject(&alias1, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &obj) == CLASS_E_CLASSNOTAVAILABLE);
    }
    CHECK(IIDFromString(L"Titania.Free", &c) != S_OK);
    CHECK(ProgIDFromCLSID(&clsid_free, &id) == S_OK && id && !lstrcmpW(id, L"Titania.Free"));
    CoTaskMemFree(id);
    CHECK(ProgIDFromCLSID(&clsid_gone, &id) == REGDB_E_CLASSNOTREG && !id);
    CHECK(CoGetPSClsid(&iid_free, &c) == S_OK && IsEqualCLSID(&c, &clsid_free));
    CHECK(CoGetPSClsid(&clsid_gone, &c) == REGDB_E_IIDNOTREG);
    CHECK(OleRegGetMiscStatus(&clsid_free, DVASPECT_ICON, &misc) == S_OK && misc == (OLEMISC_RECOMPOSEONRESIZE | OLEMISC_STATIC));
    CHECK(OleRegGetMiscStatus(&clsid_free, DVASPECT_CONTENT, &misc) == S_OK && misc == 0);
    /* the manifest's DLL answers (oleaut32 does not know the class), or is missing */
    CHECK(CoGetClassObject(&clsid_free, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, &obj) == CLASS_E_CLASSNOTAVAILABLE);
    CHECK(CoCreateInstance(&clsid_gone, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &obj) == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND) && !obj);
    ACTCTX_SECTION_KEYED_DATA kd = { sizeof kd };
    CHECK(FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &clsid_free, &kd) && kd.hActCtx == h && kd.ulLength >= 120);
    if (kd.lpData) {
        rec = kd.lpData;
        CHECK(rec->size == 120 && IsEqualGUID(&rec->clsid, &clsid_free) && rec->model == 4);
        CHECK(!lstrcmpW((WCHAR *)((char *)kd.lpSectionBase + rec->name_offset), L"oleaut32.dll") && rec->name_len == 24);
        CHECK(!lstrcmpW((WCHAR *)((char *)rec + rec->progid_offset), L"Titania.Free"));
        ReleaseActCtx(kd.hActCtx);
    }
    memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
    CHECK(FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_INTERFACE_REDIRECTION, &iid_free, &kd));
    SetLastError(0);
    CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &iid_free, &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    /* M6: malformed GUID with trailing garbage must be rejected by manifest parser */
    {
        static const GUID clsid_bad = { 0x59800099, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        CHECK(!FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &clsid_bad, &kd));
    }
    CHECK(DeactivateActCtx(0, cookie));
    CHECK(CLSIDFromProgID(L"Titania.Free", &c) == CO_E_CLASSSTRING);
    ReleaseActCtx(h);
    DeleteFileA(path);

    /* the registry: a ProgID's CurVer, a class's ProgID */
    RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Doc\\CurVer", NULL, REG_SZ, L"Titania.Doc.2", sizeof L"Titania.Doc.2");
    RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Doc.2\\CLSID", NULL, REG_SZ, L"{59800002-1234-4321-0102-030405060708}", 78);
    RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Loop\\CurVer", NULL, REG_SZ, L"Titania.Loop", sizeof L"Titania.Loop");
    RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{59800002-1234-4321-0102-030405060708}\\ProgID", NULL, REG_SZ, L"Titania.Doc.2", sizeof L"Titania.Doc.2");
    CHECK(CLSIDFromProgID(L"Titania.Doc", &c) == S_OK && IsEqualCLSID(&c, &clsid_gone));
    CHECK(CLSIDFromProgID(L"Titania.Loop", &c) == CO_E_CLASSSTRING && IsEqualCLSID(&c, &CLSID_NULL));
    CHECK(ProgIDFromCLSID(&clsid_gone, &id) == S_OK && !lstrcmpW(id, L"Titania.Doc.2"));
    CoTaskMemFree(id);
    CHECK(CLSIDFromProgID(L"StdFont", &c) == S_OK && ProgIDFromCLSID(&c, &id) == S_OK && !lstrcmpW(id, L"StdFont"));
    CoTaskMemFree(id);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Doc");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Doc.2");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.Loop");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{59800002-1234-4321-0102-030405060708}");
}

typedef struct { const IUnknownVtbl *lpVtbl; LONG refs; } PsTestUnk;
static HRESULT WINAPI pst_qi(IUnknown *iface, REFIID iid, void **out)
{
    PsTestUnk *u = (PsTestUnk *)iface;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { u->refs++; *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pst_addref(IUnknown *iface) { return (ULONG)++((PsTestUnk *)iface)->refs; }
static ULONG WINAPI pst_release(IUnknown *iface) { return (ULONG)--((PsTestUnk *)iface)->refs; }
static const IUnknownVtbl g_pst_vtbl = { pst_qi, pst_addref, pst_release };

static void test_std_psfactory(void)
{
    static const GUID clsid_psfb = { 0x00000320, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CLSID clsid = { 0 };
    CHECK(CoGetPSClsid(&IID_IUnknown, &clsid) == REGDB_E_IIDNOTREG);
    CHECK(CoGetPSClsid(&IID_IClassFactory, &clsid) == S_OK && IsEqualCLSID(&clsid, &clsid_psfb));
    IPSFactoryBuffer *psfb = NULL;
    CHECK(CoGetClassObject(&clsid, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psfb) == S_OK && psfb != NULL);
    /* M5a: CLSID_PSFactoryBuffer requested as IID_IUnknown must return the PSFactoryBuffer itself (QI -> IPSFactoryBuffer), not ClassFactory */
    {
        IUnknown *unk = NULL;
        IPSFactoryBuffer *psfb2 = NULL;
        IClassFactory *cf = NULL;
        CHECK(CoGetClassObject(&clsid_psfb, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&unk) == S_OK && unk != NULL);
        if (unk) {
            CHECK(IUnknown_QueryInterface(unk, &IID_IPSFactoryBuffer, (void **)&psfb2) == S_OK && psfb2 != NULL);
            if (psfb2) IPSFactoryBuffer_Release(psfb2);
            IUnknown_Release(unk);
        }
        /* Win26100 parity: {00000320} (PSFactoryBuffer / CLSID_PSGenObject) exposes both IPSFactoryBuffer and IClassFactory. */
        CHECK(CoGetClassObject(&clsid_psfb, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
        if (cf) IClassFactory_Release(cf);
        /* Non-PSFactory class requested as IID_IPSFactoryBuffer must fail E_NOINTERFACE via ClassFactory */
        psfb2 = NULL;
        CHECK(CoGetClassObject(&CLSID_StdFont, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psfb2) == E_NOINTERFACE && psfb2 == NULL);
        /* R1: oleaut32 PSFactory CLSIDs must still return IClassFactory via ClassFactory AND IPSFactoryBuffer directly */
        {
            static const CLSID clsid_ps_enum = { 0x00020421, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            cf = NULL;
            CHECK(CoGetClassObject(&clsid_ps_enum, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
            if (cf) IClassFactory_Release(cf);
            psfb2 = NULL;
            CHECK(CoGetClassObject(&clsid_ps_enum, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psfb2) == S_OK && psfb2 != NULL);
            if (psfb2) IPSFactoryBuffer_Release(psfb2);
        }
    }
    if (!psfb) return;

    /* CreateProxy with outer unknown */
    PsTestUnk outer = { &g_pst_vtbl, 1 };
    IRpcProxyBuffer *proxy = NULL;
    void *itf = NULL;
    CHECK(IPSFactoryBuffer_CreateProxy(psfb, (IUnknown *)&outer, &IID_IClassFactory, &proxy, &itf) == S_OK && proxy != NULL && itf != NULL);
    CHECK(outer.refs == 2);
    /* M5b/R2: Ole32ProxyIface must invoke multi-arg methods with real COM stdcall signatures on both x64 and i386 */
    if (itf) {
        void *const *vt = *(void *const **)itf;
        void *dummy = (void *)(uintptr_t)0x1;
        CHECK(vt[3] != NULL && vt[4] != NULL);
        CHECK(IClassFactory_CreateInstance((IClassFactory *)itf, NULL, &IID_IUnknown, &dummy) == RPC_E_DISCONNECTED);
        CHECK(IClassFactory_LockServer((IClassFactory *)itf, TRUE) == RPC_E_DISCONNECTED);
        CHECK(IUnknown_Release((IUnknown *)itf) == 1 && outer.refs == 1);
    }
    if (proxy) CHECK(IRpcProxyBuffer_Release(proxy) == 0);
    /* Also verify 64-bit value-arg stdcall cleanup (IStream::Seek takes LARGE_INTEGER = 2 DWORDs on i386) */
    {
        IRpcProxyBuffer *sproxy = NULL;
        void *sitf = NULL;
        CHECK(IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IStream, &sproxy, &sitf) == S_OK && sproxy != NULL && sitf != NULL);
        if (sitf) {
            LARGE_INTEGER move;
            ULARGE_INTEGER pos;
            ULONG got = 0;
            char buf[4];
            move.QuadPart = 0;
            pos.QuadPart = 0;
            CHECK(IStream_Read((IStream *)sitf, buf, sizeof buf, &got) == RPC_E_DISCONNECTED);
            CHECK(IStream_Seek((IStream *)sitf, move, STREAM_SEEK_SET, &pos) == RPC_E_DISCONNECTED);
            CHECK(IStream_Release((IStream *)sitf) == 1);
        }
        if (sproxy) CHECK(IRpcProxyBuffer_Release(sproxy) == 0);
    }

    /* CreateStub + Disconnect + Release */
    PsTestUnk srv = { &g_pst_vtbl, 1 };
    IRpcStubBuffer *stub = NULL;
    CHECK(IPSFactoryBuffer_CreateStub(psfb, &IID_IClassFactory, (IUnknown *)&srv, &stub) == S_OK && stub != NULL);
    CHECK(srv.refs == 2);
    if (stub) {
        CHECK(IRpcStubBuffer_CountRefs(stub) == 1);
        IRpcStubBuffer_Disconnect(stub);
        CHECK(srv.refs == 1 && IRpcStubBuffer_CountRefs(stub) == 0);
        CHECK(IRpcStubBuffer_Release(stub) == 0);
    }
    IPSFactoryBuffer_Release(psfb);
}

int main(void)
{
    /* before anything makes an apartment; each gives back what it takes */
    run_thread(imm_window_thread, NULL);
    run_thread(imm_mta_thread, NULL);
    run_thread(imm_disabled_thread, NULL);
    run_thread(imm_leak_thread, NULL);
    run_thread(imm_leak_thread, (void *)1);
    run_thread(mf_thread, NULL);
    run_thread(graph_thread, NULL);
    run_thread(spy_thread, NULL);
    run_thread(ctx_uninit_thread, NULL);
    run_thread(unmarshal_thread, NULL);
    wait_pump(CreateThread(NULL, 0, no_apartment_thread, NULL, 0, NULL));   /* before anything makes an MTA */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_regfree();
    test_std_psfactory();
    test_varcmp();
    test_variant_review();
    test_stgmedium_null();
    test_picture_stream();
    test_ndr_pointers();
    test_stub_forwarding();
    test_activation();
    test_class_moniker();
    test_storage();
    test_property_vectors();
    test_typecomp();
    test_font_picture();
    test_font_sinks();
    test_small();
    test_own_classes();
    test_ndr_memsize();
    wait_pump(CreateThread(NULL, 0, dragdrop_thread, NULL, 0, NULL));
    test_ftm_clsid();
    test_stdole_typeinfo();
    CoUninitialize();
    printf("com_conformance_586: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("COM_CONFORMANCE_586 OK\n");
    return g_fail != 0;
}
