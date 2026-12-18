/* Regression tests for Topic 457 (Whole-Codebase Sibling Sweep #3):
 *  - H1: Guest-implemented IGetFrame & IAVIStream/IAVIEditStream passed to avifil32 exports
 *        (proves GCC -O2 does not devirtualize calls into Titania's internal classes)
 *  - H5: 32-bit HMENU & HACCEL handle tables + UserMarshal round-trips on x86_64/i386
 *  - H6: HBITMAP Windows userBITMAP wire format (inner 4-byte cbSize) + GDI error checks
 *  - H7: UserMarshal NULL guards, safearray_size_d NULL pvData, BufferEnd write enforcement,
 *        and uncapped unmarshal allocation rejection
 *  - H8/L2: VARIANT_User* VT_BYREF stack-pointer safety, overwrite cleanup, wire field
 *           validation, deterministic ref_id (no host ptr leak), zero-filled alignment pad
 *  - H9: RPC_X_NO_MEMORY == ERROR_OUTOFMEMORY (14, not 1764)
 *  - M2/M3/M4/M5: HGLOBAL 8-byte WDT_INPROC64_CALL alignment + UserFree nulling,
 *                 HPALETTE UserFree nulling, locked SAFEARRAY handling, *64 NDR64 exports
 *  - H10/H11: WASAPI/MMDevice CoTaskMemAlloc allocator parity (IMalloc::GetSize + CoTaskMemFree)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcndr.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <functiondiscoverykeys_devpkey.h>

ULONG __RPC_USER HPALETTE_UserSize(ULONG *, ULONG, HPALETTE *);
unsigned char *__RPC_USER HPALETTE_UserMarshal(ULONG *, unsigned char *, HPALETTE *);
unsigned char *__RPC_USER HPALETTE_UserUnmarshal(ULONG *, unsigned char *, HPALETTE *);
void __RPC_USER HPALETTE_UserFree(ULONG *, HPALETTE *);
unsigned char *__RPC_USER WdtpInterfacePointer_UserUnmarshal(ULONG *, unsigned char *, IUnknown **, REFIID);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static volatile DWORD g_raised;
static volatile int g_expecting;
static LONG WINAPI veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#define EXPECT_RAISE(code, stmt) do { g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; CHECK(g_raised == (DWORD)(code)); } while (0)

/* ================================================================== H1: avifil32 guest COM vtables */

static const GUID IID_IAVIStream_t     = { 0x00020021, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IGetFrame_t      = { 0x00020023, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IAVIEditStream_t = { 0x00020024, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

typedef struct GuestGetFrame GuestGetFrame;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestGetFrame *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestGetFrame *);
    ULONG   (WINAPI *Release)(GuestGetFrame *);
    void   *(WINAPI *GetFrame)(GuestGetFrame *, LONG lPos);
    HRESULT (WINAPI *Begin)(GuestGetFrame *, LONG, LONG, LONG);
    HRESULT (WINAPI *End)(GuestGetFrame *);
    HRESULT (WINAPI *SetFormat)(GuestGetFrame *, void *, void *, int, int, int, int);
} GuestGetFrameVtbl;
struct GuestGetFrame {
    const GuestGetFrameVtbl *lpVtbl;
    LONG refs;
    LONG last_pos;
    int  calls;
};

static char g_frame_sentinel[64];

static HRESULT WINAPI gf_qi(GuestGetFrame *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IGetFrame_t)) { *out = s; s->refs++; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gf_addref(GuestGetFrame *s) { return (ULONG)++s->refs; }
static ULONG WINAPI gf_release(GuestGetFrame *s) { return (ULONG)--s->refs; }
static void *WINAPI gf_getframe(GuestGetFrame *s, LONG lPos)
{
    s->calls++;
    s->last_pos = lPos;
    return g_frame_sentinel + (lPos & 15);
}
static HRESULT WINAPI gf_begin(GuestGetFrame *s, LONG a, LONG b, LONG c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI gf_end(GuestGetFrame *s) { (void)s; return S_OK; }
static HRESULT WINAPI gf_setfmt(GuestGetFrame *s, void *a, void *b, int c, int d, int e, int f)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return S_OK; }
static const GuestGetFrameVtbl g_gf_vtbl = { gf_qi, gf_addref, gf_release, gf_getframe, gf_begin, gf_end, gf_setfmt };

typedef struct GuestEditStream GuestEditStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestEditStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestEditStream *);
    ULONG   (WINAPI *Release)(GuestEditStream *);
    HRESULT (WINAPI *Cut)(GuestEditStream *, LONG *, LONG *, void **);
    HRESULT (WINAPI *Copy)(GuestEditStream *, LONG *, LONG *, void **);
    HRESULT (WINAPI *Paste)(GuestEditStream *, LONG *, LONG *, void *, LONG, LONG);
    HRESULT (WINAPI *Clone)(GuestEditStream *, void **);
    HRESULT (WINAPI *SetInfo)(GuestEditStream *, AVISTREAMINFOW_T *, LONG);
} GuestEditVtbl;
struct GuestEditStream {
    const GuestEditVtbl *lpVtbl;
    LONG refs;
    int clone_calls, cut_calls, copy_calls, paste_calls, setinfo_calls;
    LONG last_start, last_len;
};

static HRESULT WINAPI ge_qi(GuestEditStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAVIStream_t) || IsEqualIID(iid, &IID_IAVIEditStream_t)) {
        *out = s; s->refs++; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ge_addref(GuestEditStream *s) { return (ULONG)++s->refs; }
static ULONG WINAPI ge_release(GuestEditStream *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI ge_cut(GuestEditStream *s, LONG *st, LONG *len, void **res)
{ s->cut_calls++; s->last_start = st ? *st : -1; s->last_len = len ? *len : -1; if (res) *res = (void *)(uintptr_t)0x1111; return 0x00001231; }
static HRESULT WINAPI ge_copy(GuestEditStream *s, LONG *st, LONG *len, void **res)
{ s->copy_calls++; s->last_start = st ? *st : -1; s->last_len = len ? *len : -1; if (res) *res = (void *)(uintptr_t)0x2222; return 0x00001232; }
static HRESULT WINAPI ge_paste(GuestEditStream *s, LONG *pos, LONG *len, void *src, LONG a, LONG b)
{ (void)src; (void)a; (void)b; s->paste_calls++; s->last_start = pos ? *pos : -1; s->last_len = len ? *len : -1; return 0x00001233; }
static HRESULT WINAPI ge_clone(GuestEditStream *s, void **res)
{ s->clone_calls++; if (res) *res = (void *)(uintptr_t)0x3333; return 0x00001234; }
static HRESULT WINAPI ge_setinfo(GuestEditStream *s, AVISTREAMINFOW_T *info, LONG cb)
{ s->setinfo_calls++; s->last_len = cb; (void)info; return 0x00001235; }
static const GuestEditVtbl g_ge_vtbl = { ge_qi, ge_addref, ge_release, ge_cut, ge_copy, ge_paste, ge_clone, ge_setinfo };

static void test_h1_avifil32_devirt(void)
{
    HMODULE mod = LoadLibraryA("avifil32.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    void *(WINAPI *pAVIStreamGetFrame)(void *, LONG) = (void *)GetProcAddress(mod, "AVIStreamGetFrame");
    HRESULT (WINAPI *pEditStreamClone)(void *, void **) = (void *)GetProcAddress(mod, "EditStreamClone");
    HRESULT (WINAPI *pEditStreamCut)(void *, LONG *, LONG *, void **) = (void *)GetProcAddress(mod, "EditStreamCut");
    HRESULT (WINAPI *pEditStreamCopy)(void *, LONG *, LONG *, void **) = (void *)GetProcAddress(mod, "EditStreamCopy");
    HRESULT (WINAPI *pEditStreamPaste)(void *, LONG *, LONG *, void *, LONG, LONG) = (void *)GetProcAddress(mod, "EditStreamPaste");
    HRESULT (WINAPI *pEditStreamSetInfoW)(void *, AVISTREAMINFOW_T *, LONG) = (void *)GetProcAddress(mod, "EditStreamSetInfoW");
    CHECK(pAVIStreamGetFrame && pEditStreamClone && pEditStreamCut && pEditStreamCopy && pEditStreamPaste && pEditStreamSetInfoW);

    GuestGetFrame gf = { &g_gf_vtbl, 1, -1, 0 };
    void *fp = pAVIStreamGetFrame(&gf, 7);
    CHECK(gf.calls == 1 && gf.last_pos == 7 && fp == g_frame_sentinel + 7);

    GuestEditStream ge = { &g_ge_vtbl, 1, 0, 0, 0, 0, 0, -1, -1 };
    void *out = NULL;
    LONG st = 10, len = 20;
    CHECK(pEditStreamClone(&ge, &out) == 0x00001234 && ge.clone_calls == 1 && out == (void *)(uintptr_t)0x3333);
    CHECK(pEditStreamCut(&ge, &st, &len, &out) == 0x00001231 && ge.cut_calls == 1 && ge.last_start == 10 && ge.last_len == 20 && out == (void *)(uintptr_t)0x1111);
    CHECK(pEditStreamCopy(&ge, &st, &len, &out) == 0x00001232 && ge.copy_calls == 1 && out == (void *)(uintptr_t)0x2222);
    CHECK(pEditStreamPaste(&ge, &st, &len, &ge, 0, 5) == 0x00001233 && ge.paste_calls == 1);
    AVISTREAMINFOW_T info;
    memset(&info, 0, sizeof info);
    CHECK(pEditStreamSetInfoW(&ge, &info, (LONG)sizeof info) == 0x00001235 && ge.setinfo_calls == 1 && ge.last_len == (LONG)sizeof info);
    CHECK(ge.refs == 1);

    FreeLibrary(mod);
}

/* ================================================================== H5-H9, M2-M5, L2: UserMarshal & Handles */

static ULONG g_flags_inproc = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
static ULONG g_flags_local  = MAKELONG(MSHCTX_LOCAL, NDR_LOCAL_DATA_REPRESENTATION);
static BYTE  g_wire[4096] __attribute__((aligned(8)));

static void test_h5_hmenu_haccel(void)
{
    HMENU hm = CreateMenu();
    CHECK(hm != NULL && IsMenu(hm));
    CHECK((ULONG_PTR)hm <= 0x7FFFFFFFu);
    CHECK((HMENU)(LONG_PTR)(LONG)(LONG_PTR)hm == hm);
    CHECK(AppendMenuW(hm, MF_STRING, 1001, L"File"));
    HMENU sub = CreatePopupMenu();
    CHECK(sub != NULL && (ULONG_PTR)sub <= 0x7FFFFFFFu);
    CHECK(AppendMenuW(hm, MF_POPUP, (UINT_PTR)sub, L"Sub"));
    CHECK(GetSubMenu(hm, 1) == sub);

    HMENU hm_back = NULL;
    CHECK(HMENU_UserSize(&g_flags_local, 0, &hm) == 8);
    BYTE *end = HMENU_UserMarshal(&g_flags_local, g_wire, &hm);
    CHECK(end == g_wire + 8);
    CHECK(HMENU_UserUnmarshal(&g_flags_local, g_wire, &hm_back) == end);
    CHECK(hm_back == hm && IsMenu(hm_back) && GetMenuItemCount(hm_back) == 2 && GetSubMenu(hm_back, 1) == sub);
    CHECK(DestroyMenu(hm));
    CHECK(!IsMenu(hm) && !IsMenu(sub));

    /* Generation bump: newly created menu must not alias destroyed handle */
    HMENU hm2 = CreateMenu();
    CHECK(hm2 != NULL && hm2 != hm && (ULONG_PTR)hm2 <= 0x7FFFFFFFu);
    CHECK(!IsMenu(hm));
    CHECK(DestroyMenu(hm2));
    CHECK(!DestroyMenu(hm2));

    /* a cycle is refused; destroying a menu takes its submenus along */
    HMENU cyc_a = CreatePopupMenu(), cyc_b = CreatePopupMenu();
    CHECK(cyc_a && cyc_b);
    CHECK(AppendMenuW(cyc_a, MF_POPUP, (UINT_PTR)cyc_b, L"B"));
    CHECK(!AppendMenuW(cyc_b, MF_POPUP, (UINT_PTR)cyc_a, L"A"));   /* Windows refuses a cycle (Wine user32:menu test_menu_circref) */
    CHECK(DestroyMenu(cyc_a));
    CHECK(!IsMenu(cyc_a) && !IsMenu(cyc_b));
    CHECK(!DestroyMenu(cyc_a) && !DestroyMenu(cyc_b));

    ACCEL acc[2] = { { FVIRTKEY | FCONTROL, 'S', 42 }, { FVIRTKEY | FALT, 'Q', 99 } };
    HACCEL ha = CreateAcceleratorTableW(acc, 2);
    CHECK(ha != NULL && (ULONG_PTR)ha <= 0x7FFFFFFFu);
    CHECK((HACCEL)(LONG_PTR)(LONG)(LONG_PTR)ha == ha);
    HACCEL ha_back = NULL;
    CHECK(HACCEL_UserSize(&g_flags_local, 0, &ha) == 8);
    end = HACCEL_UserMarshal(&g_flags_local, g_wire, &ha);
    CHECK(end == g_wire + 8);
    CHECK(HACCEL_UserUnmarshal(&g_flags_local, g_wire, &ha_back) == end && ha_back == ha);
    ACCEL out_acc[2];
    memset(out_acc, 0, sizeof out_acc);
    CHECK(CopyAcceleratorTableW(ha_back, out_acc, 2) == 2 && out_acc[0].cmd == 42 && out_acc[1].cmd == 99);
    CHECK(DestroyAcceleratorTable(ha));
    CHECK(CopyAcceleratorTableW(ha, out_acc, 2) == 0);
}

static void test_h6_h7_h8_h9_m2_m5_usrmarshal(void)
{
    DWORD *w = (DWORD *)g_wire;

    /* H6: HBITMAP userBITMAP wire layout (32 + nbits, no duplicate cbSize) + validation + UserFree nulling */
    BYTE bits[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    HBITMAP bmp = CreateBitmap(4, 4, 1, 1, bits);
    CHECK(bmp != NULL);
    LONG nbits = GetBitmapBits(bmp, 0, NULL);
    CHECK(nbits == 8);
    /* Win11 26100 (windows-26100-x86_64.tsv ole32:usrmarshal:1247): +4 unused userBITMAP pad bytes */
    CHECK(HBITMAP_UserSize(&g_flags_local, 0, &bmp) == 36u + (ULONG)nbits);
    BYTE *end = HBITMAP_UserMarshal(&g_flags_local, g_wire, &bmp);
    CHECK(end == g_wire + 32 + nbits);
    CHECK(w[0] == WDT_REMOTE_CALL && w[2] == (DWORD)nbits);
    HBITMAP bmpb = NULL;
    CHECK(HBITMAP_UserUnmarshal(&g_flags_local, g_wire, &bmpb) == end && bmpb != NULL && bmpb != bmp);
    /* Truncated cbSize (< required bitmap bytes) -> RPC_X_BAD_STUB_DATA */
    w[2] = (DWORD)nbits - 1;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserUnmarshal(&g_flags_local, g_wire, &bmpb));
    HBITMAP_UserFree(&g_flags_local, &bmpb);
    CHECK(bmpb == NULL);
    /* Invalid HBITMAP handle fails UserSize / UserMarshal */
    HBITMAP bad_bmp = (HBITMAP)(uintptr_t)0xDEADBEEF;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserSize(&g_flags_local, 0, &bad_bmp));
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HBITMAP_UserMarshal(&g_flags_local, g_wire, &bad_bmp));
    DeleteObject(bmp);

    /* Win11 26100: BSTR/LPSAFEARRAY UserSize/UserMarshal return start/buf on NULL object pointer; UserUnmarshal raises. */
    CHECK(BSTR_UserSize(&g_flags_inproc, 0, NULL) == 0);
    CHECK(BSTR_UserMarshal(&g_flags_inproc, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, BSTR_UserUnmarshal(&g_flags_inproc, g_wire, NULL));
    CHECK(LPSAFEARRAY_UserSize(&g_flags_inproc, 0, NULL) == 0);
    CHECK(LPSAFEARRAY_UserMarshal(&g_flags_inproc, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, LPSAFEARRAY_UserUnmarshal(&g_flags_inproc, g_wire, NULL));
    /* Win11 26100: handle UserSize/UserMarshal return start/buf on NULL object pointer; UserUnmarshal raises. */
    CHECK(HGLOBAL_UserSize(&g_flags_inproc, 0, NULL) == 0);
    CHECK(HGLOBAL_UserMarshal(&g_flags_inproc, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, HGLOBAL_UserUnmarshal(&g_flags_inproc, g_wire, NULL));
    CHECK(HBITMAP_UserSize(&g_flags_inproc, 0, NULL) == 0);
    CHECK(HBITMAP_UserMarshal(&g_flags_inproc, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, HBITMAP_UserUnmarshal(&g_flags_inproc, g_wire, NULL));
    CHECK(HPALETTE_UserSize(&g_flags_inproc, 0, NULL) == 0);
    CHECK(HPALETTE_UserMarshal(&g_flags_inproc, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, HPALETTE_UserUnmarshal(&g_flags_inproc, g_wire, NULL));
    CHECK(HWND_UserSize(&g_flags_local, 0, NULL) == 0);
    CHECK(HWND_UserMarshal(&g_flags_local, g_wire, NULL) == g_wire);
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, HWND_UserUnmarshal(&g_flags_local, g_wire, NULL));
    EXPECT_RAISE(RPC_X_NULL_REF_POINTER, WdtpInterfacePointer_UserUnmarshal(&g_flags_inproc, g_wire, NULL, &IID_IUnknown));
    /* UserFree with NULL pointer must be a safe no-op */
    BSTR_UserFree(&g_flags_inproc, NULL);
    LPSAFEARRAY_UserFree(&g_flags_inproc, NULL);
    HGLOBAL_UserFree(&g_flags_local, NULL);
    HBITMAP_UserFree(&g_flags_local, NULL);
    HPALETTE_UserFree(&g_flags_local, NULL);

    /* H7: safearray_size_d with NULL pvData and cells > 0 must not segfault */
    SAFEARRAY *sa_nodata = NULL;
    CHECK(SafeArrayAllocDescriptor(1, &sa_nodata) == S_OK && sa_nodata != NULL);
    sa_nodata->cbElements = sizeof(BSTR);
    sa_nodata->fFeatures = FADF_BSTR;
    sa_nodata->rgsabound[0].cElements = 4;
    sa_nodata->rgsabound[0].lLbound = 0;
    sa_nodata->pvData = NULL;
    ULONG sz_nd = LPSAFEARRAY_UserSize(&g_flags_inproc, 0, &sa_nodata);
    CHECK(sz_nd > 0);
    end = LPSAFEARRAY_UserMarshal(&g_flags_inproc, g_wire, &sa_nodata);
    CHECK(end == g_wire + sz_nd);
    SafeArrayDestroyDescriptor(sa_nodata);

    /* H7: BufferEnd enforcement on *_UserMarshal (must raise without overwriting canary!) */
    BYTE small_buf[32] __attribute__((aligned(8)));
    memset(small_buf, 0xCC, sizeof small_buf);
    MIDL_STUB_MESSAGE sm;
    memset(&sm, 0, sizeof sm);
    sm.BufferStart = small_buf;
    sm.BufferEnd = small_buf + 8;   /* too small for a 22-byte BSTR or 24-byte VARIANT */
    USER_MARSHAL_CB umcb;
    memset(&umcb, 0, sizeof umcb);
    umcb.Flags = g_flags_inproc;
    umcb.pStubMsg = &sm;
    umcb.Signature = 0x55535243u; /* USER_MARSHAL_CB_SIGNATURE ('USRC') */
    BSTR b = SysAllocString(L"Hello");
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, BSTR_UserMarshal(&umcb.Flags, small_buf, &b));
    CHECK(small_buf[8] == 0xCC && small_buf[15] == 0xCC);
    VARIANT v4;
    VariantInit(&v4); V_VT(&v4) = VT_I4; V_I4(&v4) = 123;
    memset(small_buf, 0xCC, sizeof small_buf);
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserMarshal(&umcb.Flags, small_buf, &v4));
    CHECK(small_buf[8] == 0xCC && small_buf[23] == 0xCC);
    SysFreeString(b);

    /* H7: Uncapped allocation rejection when w.end == NULL (huge 1.5 GiB wire HGLOBAL) */
    w[0] = WDT_REMOTE_CALL;
    w[1] = 0x72657355u;
    w[2] = 0x60000000u;
    w[3] = 0x72657355u;
    w[4] = 0x60000000u;
    HGLOBAL hg_huge = NULL;
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, HGLOBAL_UserUnmarshal(&g_flags_local, g_wire, &hg_huge));
    CHECK(hg_huge == NULL);

    /* H8 + L2: VARIANT zero-padded alignment, deterministic ref_id, caller-stack VT_BYREF safety, bad wire headers */
    memset(g_wire, 0xAA, 64);
    VARIANT vr8;
    VariantInit(&vr8); V_VT(&vr8) = VT_R8; V_R8(&vr8) = 3.25;
    end = VARIANT_UserMarshal(&g_flags_inproc, g_wire, &vr8);
    /* Win11 26100 (windows-26100-x86_64.tsv oleaut32:usrmarshal:1122/1592; 7ebf4fb10): alignment padding is zero-filled */
    CHECK(end == g_wire + 32 && g_wire[20] == 0x00 && g_wire[21] == 0x00 && g_wire[22] == 0x00 && g_wire[23] == 0x00);

    VARIANT vb;
    VariantInit(&vb); V_VT(&vb) = VT_BSTR; V_BSTR(&vb) = SysAllocString(L"Hi");
    end = VARIANT_UserMarshal(&g_flags_inproc, g_wire, &vb);
    CHECK(w[5] == 0x72657355u);   /* deterministic referent ID, no raw host pointer bits */
    VariantClear(&vb);

    /* Caller-owned stack VT_BYREF: UserUnmarshal updates in-place; UserFree must NOT free stack memory */
    LONG src_val = 777;
    VARIANT vref_src;
    VariantInit(&vref_src); V_VT(&vref_src) = VT_I4 | VT_BYREF; V_I4REF(&vref_src) = &src_val;
    end = VARIANT_UserMarshal(&g_flags_inproc, g_wire, &vref_src);
    LONG stack_dst = 111;
    VARIANT vref_dst;
    VariantInit(&vref_dst); V_VT(&vref_dst) = VT_I4 | VT_BYREF; V_I4REF(&vref_dst) = &stack_dst;
    CHECK(VARIANT_UserUnmarshal(&g_flags_inproc, g_wire, &vref_dst) == end);
    CHECK(V_VT(&vref_dst) == (VT_I4 | VT_BYREF) && V_I4REF(&vref_dst) == &stack_dst && stack_dst == 777);
    VARIANT_UserFree(&g_flags_inproc, &vref_dst);
    CHECK(V_VT(&vref_dst) == VT_EMPTY && stack_dst == 777);

    /* Unmarshaler-allocated VT_BYREF overwritten with different vt frees prior byref cleanly */
    VARIANT vref_heap;
    VariantInit(&vref_heap);
    CHECK(VARIANT_UserUnmarshal(&g_flags_inproc, g_wire, &vref_heap) == end);
    CHECK(V_VT(&vref_heap) == (VT_I4 | VT_BYREF) && V_I4REF(&vref_heap) && *V_I4REF(&vref_heap) == 777);
    end = VARIANT_UserMarshal(&g_flags_inproc, g_wire, &v4);
    CHECK(VARIANT_UserUnmarshal(&g_flags_inproc, g_wire, &vref_heap) == end && V_VT(&vref_heap) == VT_I4 && V_I4(&vref_heap) == 123);
    VARIANT_UserFree(&g_flags_inproc, &vref_heap);

    /* Bad cl_size and bad byref_sz rejected */
    VARIANT_UserMarshal(&g_flags_inproc, g_wire, &vref_src);
    w[0] = 1;   /* cl_size < 3 */
    VARIANT vbad; VariantInit(&vbad);
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserUnmarshal(&g_flags_inproc, g_wire, &vbad));
    VARIANT_UserMarshal(&g_flags_inproc, g_wire, &vref_src);
    w[5] = 99;  /* bad byref_sz */
    EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserUnmarshal(&g_flags_inproc, g_wire, &vbad));

    /* H9: RPC_X_NO_MEMORY == 14 (ERROR_OUTOFMEMORY), NOT 1764 (RPC_S_CANNOT_SUPPORT) */
    HBITMAP bmp2 = CreateBitmap(4, 4, 1, 1, bits);
    CHECK(bmp2 != NULL);
    HBITMAP_UserMarshal(&g_flags_local, g_wire, &bmp2);
    /* 1x1, bmWidthBytes 8, bmBitsPixel 33 (upper 16 bits of w[7], bmPlanes = 1): passes wire bounds, fails
       CreateBitmapIndirect -> RPC_X_NO_MEMORY (Windows rounds 2..32 bpp up and only rejects > 32:
       Wine gdi32 bitmap.c test_CreateBitmap) */
    w[4] = 1; w[5] = 1; w[6] = 8;
    w[7] = (33u << 16) | 1u;
    HBITMAP bmp_oom = NULL;
    EXPECT_RAISE(ERROR_OUTOFMEMORY, HBITMAP_UserUnmarshal(&g_flags_local, g_wire, &bmp_oom));
    CHECK(bmp_oom == NULL);
    DeleteObject(bmp2);

    /* M2: HGLOBAL WDT_INPROC64_CALL 8-byte alignment + UserFree nulling */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 4);
    CHECK(hg != NULL);
    memset(g_wire, 0xEE, 32);
    ULONG expect_hg_sz = sizeof(void *) == 8 ? 16u : 8u;
    CHECK(HGLOBAL_UserSize(&g_flags_inproc, 0, &hg) == expect_hg_sz);
    end = HGLOBAL_UserMarshal(&g_flags_inproc, g_wire, &hg);
    CHECK(end == g_wire + expect_hg_sz);
    /* Win11 26100 (windows-26100-x86_64.tsv oleaut32:usrmarshal:1122; 7ebf4fb10): INPROC64 alignment padding is zero-filled */
    if (sizeof(void *) == 8) CHECK(g_wire[4] == 0x00 && g_wire[5] == 0x00 && g_wire[6] == 0x00 && g_wire[7] == 0x00);
    HGLOBAL hgb = NULL;
    CHECK(HGLOBAL_UserUnmarshal(&g_flags_inproc, g_wire, &hgb) == end && hgb == hg);
    end = HGLOBAL_UserMarshal(&g_flags_local, g_wire, &hg);
    hgb = NULL;
    CHECK(HGLOBAL_UserUnmarshal(&g_flags_local, g_wire, &hgb) == end && hgb != NULL && hgb != hg);
    HGLOBAL_UserFree(&g_flags_local, &hgb);
    CHECK(hgb == NULL);
    GlobalFree(hg);

    /* M3: HPALETTE UserFree nulls *h */
    struct { WORD ver, n; PALETTEENTRY e[1]; } lp = { 0x300, 1, { { 10, 20, 30, 0 } } };
    HPALETTE pal = CreatePalette((LOGPALETTE *)&lp), palb = NULL;
    CHECK(pal != NULL);
    end = HPALETTE_UserMarshal(&g_flags_local, g_wire, &pal);
    CHECK(HPALETTE_UserUnmarshal(&g_flags_local, g_wire, &palb) == end && palb != NULL && palb != pal);
    HPALETTE_UserFree(&g_flags_local, &palb);
    CHECK(palb == NULL);
    DeleteObject(pal);

    /* M4: Locked SAFEARRAY raises DISP_E_ARRAYISLOCKED on Unmarshal and is not nulled on UserFree */
    SAFEARRAY *sa_lk = SafeArrayCreateVector(VT_I4, 0, 2);
    CHECK(sa_lk != NULL && SafeArrayLock(sa_lk) == S_OK);
    SAFEARRAY *sa_null = NULL;
    LPSAFEARRAY_UserMarshal(&g_flags_inproc, g_wire, &sa_null);
    EXPECT_RAISE(DISP_E_ARRAYISLOCKED, LPSAFEARRAY_UserUnmarshal(&g_flags_inproc, g_wire, &sa_lk));
    CHECK(sa_lk != NULL);
    LPSAFEARRAY_UserFree(&g_flags_inproc, &sa_lk);
    CHECK(sa_lk != NULL);
    CHECK(SafeArrayUnlock(sa_lk) == S_OK);
    LPSAFEARRAY_UserFree(&g_flags_inproc, &sa_lk);
    CHECK(sa_lk == NULL);

    /* M5: NDR64 *64 exports present in oleaut32 and ole32 and functional */
    HMODULE oleaut = GetModuleHandleA("oleaut32.dll");
    HMODULE ole32  = GetModuleHandleA("ole32.dll");
    CHECK(oleaut && ole32);
    static const char *const oa64[] = {
        "BSTR_UserSize64", "BSTR_UserMarshal64", "BSTR_UserUnmarshal64", "BSTR_UserFree64",
        "VARIANT_UserSize64", "VARIANT_UserMarshal64", "VARIANT_UserUnmarshal64", "VARIANT_UserFree64",
        "LPSAFEARRAY_UserSize64", "LPSAFEARRAY_UserMarshal64", "LPSAFEARRAY_UserUnmarshal64", "LPSAFEARRAY_UserFree64",
    };
    for (size_t i = 0; i < sizeof oa64 / sizeof *oa64; i++) CHECK(GetProcAddress(oleaut, oa64[i]) != NULL);
    static const char *const o32_64[] = {
        "HWND_UserSize64", "HMENU_UserMarshal64", "HACCEL_UserUnmarshal64", "HBRUSH_UserFree64",
        "HDC_UserSize64", "HICON_UserMarshal64", "CLIPFORMAT_UserUnmarshal64", "HGLOBAL_UserSize64",
        "HBITMAP_UserMarshal64", "HPALETTE_UserUnmarshal64",
        "WdtpInterfacePointer_UserSize64", "WdtpInterfacePointer_UserMarshal64",
        "WdtpInterfacePointer_UserUnmarshal64", "WdtpInterfacePointer_UserFree64",
    };
    for (size_t i = 0; i < sizeof o32_64 / sizeof *o32_64; i++) CHECK(GetProcAddress(ole32, o32_64[i]) != NULL);
    ULONG (WINAPI *pBstrSz64)(ULONG *, ULONG, BSTR *) = (void *)GetProcAddress(oleaut, "BSTR_UserSize64");
    BYTE *(WINAPI *pBstrM64)(ULONG *, BYTE *, BSTR *) = (void *)GetProcAddress(oleaut, "BSTR_UserMarshal64");
    BYTE *(WINAPI *pBstrU64)(ULONG *, BYTE *, BSTR *) = (void *)GetProcAddress(oleaut, "BSTR_UserUnmarshal64");
    void  (WINAPI *pBstrF64)(ULONG *, BSTR *) = (void *)GetProcAddress(oleaut, "BSTR_UserFree64");
    if (pBstrSz64 && pBstrM64 && pBstrU64 && pBstrF64) {
        BSTR s64 = SysAllocString(L"NDR64"), r64 = NULL;
        CHECK(pBstrSz64(&g_flags_inproc, 0, &s64) == 22);
        BYTE *e64 = pBstrM64(&g_flags_inproc, g_wire, &s64);
        CHECK(pBstrU64(&g_flags_inproc, g_wire, &r64) == e64 && r64 && !wcscmp(r64, L"NDR64"));
        pBstrF64(&g_flags_inproc, &r64);
        CHECK(r64 == NULL);
        SysFreeString(s64);
    }
}

/* ================================================================== H10 + H11: WASAPI CoTaskMemAlloc parity */

static void test_h10_h11_wasapi_cotaskmem(void)
{
    IMalloc *mal = NULL;
    CHECK(CoGetMalloc(1, &mal) == S_OK && mal != NULL);
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL);
    if (!en) { if (mal) IMalloc_Release(mal); return; }

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (hr == S_OK && dev) {
        LPWSTR id = NULL;
        CHECK(IMMDevice_GetId(dev, &id) == S_OK && id != NULL);
        if (id) {
            SIZE_T sz = IMalloc_GetSize(mal, id);
            CHECK(sz != (SIZE_T)-1 && sz >= (wcslen(id) + 1) * sizeof(WCHAR));
            CoTaskMemFree(id);
        }

        IPropertyStore *ps = NULL;
        CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps) == S_OK && ps != NULL);
        if (ps) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, &pv) == S_OK);
            CHECK(pv.vt == VT_LPWSTR && pv.pwszVal != NULL);
            if (pv.vt == VT_LPWSTR && pv.pwszVal) {
                SIZE_T sz = IMalloc_GetSize(mal, pv.pwszVal);
                CHECK(sz != (SIZE_T)-1 && sz >= (wcslen(pv.pwszVal) + 1) * sizeof(WCHAR));
            }
            CHECK(PropVariantClear(&pv) == S_OK);

            PropVariantInit(&pv);
            CHECK(IPropertyStore_GetValue(ps, &PKEY_AudioEngine_DeviceFormat, &pv) == S_OK);
            CHECK(pv.vt == VT_BLOB && pv.blob.cbSize == sizeof(WAVEFORMATEXTENSIBLE) && pv.blob.pBlobData != NULL);
            if (pv.vt == VT_BLOB && pv.blob.pBlobData) {
                CHECK(IMalloc_GetSize(mal, pv.blob.pBlobData) == sizeof(WAVEFORMATEXTENSIBLE));
            }
            CHECK(PropVariantClear(&pv) == S_OK);
            IPropertyStore_Release(ps);
        }

        IAudioClient *ac = NULL;
        CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac != NULL);
        if (ac) {
            WAVEFORMATEX *wf = NULL;
            CHECK(IAudioClient_GetMixFormat(ac, &wf) == S_OK && wf != NULL);
            if (wf) {
                CHECK(IMalloc_GetSize(mal, wf) == sizeof(WAVEFORMATEXTENSIBLE));
                CoTaskMemFree(wf);
            }
            IAudioClient_Release(ac);
        }

        IAudioSessionManager2 *sm = NULL;
        if (IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm) {
            IAudioSessionControl *sc = NULL;
            if (IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc) {
                IAudioSessionControl2 *sc2 = NULL;
                if (IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2) == S_OK && sc2) {
                    LPWSTR sid = NULL, siid = NULL;
                    CHECK(IAudioSessionControl2_GetSessionIdentifier(sc2, &sid) == S_OK && sid != NULL);
                    if (sid) {
                        CHECK(IMalloc_GetSize(mal, sid) != (SIZE_T)-1);
                        CoTaskMemFree(sid);
                    }
                    CHECK(IAudioSessionControl2_GetSessionInstanceIdentifier(sc2, &siid) == S_OK && siid != NULL);
                    if (siid) {
                        CHECK(IMalloc_GetSize(mal, siid) != (SIZE_T)-1);
                        CoTaskMemFree(siid);
                    }
                    IAudioSessionControl2_Release(sc2);
                }
                IAudioSessionControl_Release(sc);
            }
            IAudioSessionManager2_Release(sm);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
    if (mal) IMalloc_Release(mal);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_h1_avifil32_devirt();
    test_h5_hmenu_haccel();
    test_h6_h7_h8_h9_m2_m5_usrmarshal();
    test_h10_h11_wasapi_cotaskmem();
    CoUninitialize();
    RemoveVectoredExceptionHandler(vh);
    if (fails) { printf("SIBLING_COM_IPA_457 FAIL (%d)\n", fails); return 1; }
    printf("SIBLING_COM_IPA_457 OK\n");
    return 0;
}
