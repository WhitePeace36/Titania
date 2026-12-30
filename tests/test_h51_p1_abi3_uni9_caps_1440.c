/*
 * Focused regression test for Bug Hunt 51 (w1440-h51-p1-abi3-uni9-caps):
 *   1. H51-ABI-03: WmiExecuteMethodW callback buffer staged < 2 GiB on i386
 *   2. H51-ABI-03: IMFSourceResolver::CreateObjectFromByteStream IMFAttributes::GetString buffer staged < 2 GiB on i386
 *   3. H51-UNI-07: MXXMLWriter / MXXMLWriter60 XML escaping via tt_xml_escape_append_*
 *   4. H51-UNI-07/09: WMI IWbemContext::SetValue deep (>8) VT_VARIANT|VT_BYREF chain & cycle rejection + BSTR names
 *   5. TimedText sibling catch: delete_timed_text_state releases IMFTimedTextNotify cleanly outside ~TimedText()
 *   6. H51-UNI-09: __unDName deep (>32/64) template/pointer demangling + malformed input termination
 *   7. H51-UNI-09: CryptMsgOpenToDecode/CryptMsgUpdate deep (>32) BER constructed OCTET STRING nesting
 *   8. H51-UNI-09: CryptAcquireContextA/W uncapped (>512 / >4096) provider & container strings
 *   9. H51-UNI-09: SHInvokePrinterCommandA/W uncapped (>1024 / >4096) printer & buf2 strings
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <wbemcli.h>
#include <evntrace.h>
#include <wmistr.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. H51-ABI-03: WmiExecuteMethodW < 2 GiB callback staging ---- */
static const GUID kTestWmiGuid = { 0x51a30001, 0x1440, 0x4b51, { 0x8a, 0x11, 0x00, 0x11, 0x22, 0x33, 0x44, 0x51 } };
static volatile int g_wmi_cb_called;
static volatile uintptr_t g_wmi_cb_buf_addr;
static volatile ULONG g_wmi_cb_method_id;

static ULONG WINAPI test_wmi_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *buf_sz, PVOID buf)
{
    (void)ctx;
    if (code == WMI_EXECUTE_METHOD) {
        g_wmi_cb_called++;
        g_wmi_cb_buf_addr = (uintptr_t)buf;
        if (buf && buf_sz && *buf_sz >= sizeof(WNODE_METHOD_ITEM)) {
            WNODE_METHOD_ITEM *mi = (WNODE_METHOD_ITEM *)buf;
            g_wmi_cb_method_id = mi->MethodId;
            if (mi->DataBlockOffset + 4 <= *buf_sz) {
                DWORD *data = (DWORD *)((BYTE *)buf + mi->DataBlockOffset);
                *data = (*data) ^ 0x5A5A5A5Au;
                mi->SizeDataBlock = 4;
                return ERROR_SUCCESS;
            }
        }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static void test_etw_wmi_exec_staging(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL);
    typedef ULONG (WINAPI *open_blk_t)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *close_blk_t)(HANDLE);
    typedef ULONG (WINAPI *exec_w_t)(HANDLE, LPCWSTR, ULONG, ULONG, PVOID, ULONG *, PVOID);
    open_blk_t pOpen = (open_blk_t)(void *)GetProcAddress(adv, "WmiOpenBlock");
    close_blk_t pClose = (close_blk_t)(void *)GetProcAddress(adv, "WmiCloseBlock");
    exec_w_t pExec = (exec_w_t)(void *)GetProcAddress(adv, "WmiExecuteMethodW");
    CHECK(pOpen && pClose && pExec);
    if (!pOpen || !pClose || !pExec) return;

    TRACE_GUID_REGISTRATION reg = { &kTestWmiGuid, NULL };
    TRACEHANDLE th = 0;
    ULONG st = RegisterTraceGuidsW(test_wmi_cb, NULL, &kTestWmiGuid, 1, &reg, NULL, NULL, &th);
    CHECK(st == ERROR_SUCCESS && th != 0);
    if (st != ERROR_SUCCESS) return;

    HANDLE blk = NULL;
    GUID g = kTestWmiGuid;
    st = pOpen(&g, 0x0008 /* WMIGUID_EXECUTE */, &blk);
    CHECK(st == ERROR_SUCCESS && blk != NULL);
    if (st == ERROR_SUCCESS && blk) {
        DWORD in_val = 0x12345678u;
        DWORD out_val = 0;
        ULONG out_sz = sizeof(out_val);
        g_wmi_cb_called = 0;
        g_wmi_cb_buf_addr = 0;
        g_wmi_cb_method_id = 0;
        st = pExec(blk, L"Inst0", 77, sizeof(in_val), &in_val, &out_sz, &out_val);
        CHECK(st == ERROR_SUCCESS);
        CHECK(g_wmi_cb_called == 1);
        CHECK(g_wmi_cb_method_id == 77);
        CHECK(out_sz == 4 && out_val == (0x12345678u ^ 0x5A5A5A5Au));
        CHECK(g_wmi_cb_buf_addr != 0);
#if !defined(__x86_64__)
        CHECK(g_wmi_cb_buf_addr < 0x80000000u);
#endif
        pClose(blk);
    }
    UnregisterTraceGuids(th);
}

/* ---- 2. H51-ABI-03: IMFSourceResolver::CreateObjectFromByteStream IMFAttributes::GetString < 2 GiB ---- */
typedef struct GuestBsAttr {
    IMFByteStream bs;
    IMFAttributes attr;
    LONG refs;
    int get_str_called;
    uintptr_t get_str_buf_addr;
} GuestBsAttr;

static GuestBsAttr *from_bs(IMFByteStream *p) { return (GuestBsAttr *)p; }
static GuestBsAttr *from_attr(IMFAttributes *p) { return (GuestBsAttr *)((BYTE *)p - offsetof(GuestBsAttr, attr)); }

static HRESULT WINAPI gbs_qi(IMFByteStream *p, REFIID iid, void **out)
{
    GuestBsAttr *s = from_bs(p);
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFByteStream)) {
        InterlockedIncrement(&s->refs); *out = &s->bs; return S_OK;
    }
    if (IsEqualGUID(iid, &IID_IMFAttributes)) {
        InterlockedIncrement(&s->refs); *out = &s->attr; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gbs_ar(IMFByteStream *p) { return (ULONG)InterlockedIncrement(&from_bs(p)->refs); }
static ULONG WINAPI gbs_rl(IMFByteStream *p) { return (ULONG)InterlockedDecrement(&from_bs(p)->refs); }
static HRESULT WINAPI gbs_caps(IMFByteStream *p, DWORD *c) { (void)p; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI gbs_len(IMFByteStream *p, QWORD *l) { (void)p; *l = 0; return S_OK; }
static HRESULT WINAPI gbs_setlen(IMFByteStream *p, QWORD l) { (void)p; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gbs_pos(IMFByteStream *p, QWORD *pos) { (void)p; *pos = 0; return S_OK; }
static HRESULT WINAPI gbs_setpos(IMFByteStream *p, QWORD pos) { (void)p; (void)pos; return S_OK; }
static HRESULT WINAPI gbs_eos(IMFByteStream *p, BOOL *eos) { (void)p; *eos = TRUE; return S_OK; }
static HRESULT WINAPI gbs_read(IMFByteStream *p, BYTE *b, ULONG cb, ULONG *got) { (void)p; (void)b; (void)cb; *got = 0; return S_OK; }
static HRESULT WINAPI gbs_bread(IMFByteStream *p, BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)p; (void)b; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI gbs_eread(IMFByteStream *p, IMFAsyncResult *r, ULONG *got) { (void)p; (void)r; *got = 0; return E_NOTIMPL; }
static HRESULT WINAPI gbs_write(IMFByteStream *p, const BYTE *b, ULONG cb, ULONG *w) { (void)p; (void)b; (void)cb; *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI gbs_bwrite(IMFByteStream *p, const BYTE *b, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)p; (void)b; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI gbs_ewrite(IMFByteStream *p, IMFAsyncResult *r, ULONG *w) { (void)p; (void)r; *w = 0; return E_NOTIMPL; }
static HRESULT WINAPI gbs_seek(IMFByteStream *p, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG d, DWORD f, QWORD *pos) { (void)p; (void)o; (void)d; (void)f; *pos = 0; return S_OK; }
static HRESULT WINAPI gbs_flush(IMFByteStream *p) { (void)p; return S_OK; }
static HRESULT WINAPI gbs_close(IMFByteStream *p) { (void)p; return S_OK; }

static IMFByteStreamVtbl g_bs_vtbl = {
    gbs_qi, gbs_ar, gbs_rl, gbs_caps, gbs_len, gbs_setlen, gbs_pos, gbs_setpos, gbs_eos,
    gbs_read, gbs_bread, gbs_eread, gbs_write, gbs_bwrite, gbs_ewrite, gbs_seek, gbs_flush, gbs_close
};

static HRESULT WINAPI gattr_qi(IMFAttributes *p, REFIID iid, void **out) { return gbs_qi(&from_attr(p)->bs, iid, out); }
static ULONG WINAPI gattr_ar(IMFAttributes *p) { return gbs_ar(&from_attr(p)->bs); }
static ULONG WINAPI gattr_rl(IMFAttributes *p) { return gbs_rl(&from_attr(p)->bs); }
static HRESULT WINAPI gattr_ni1(IMFAttributes *p, REFGUID k, PROPVARIANT *v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni2(IMFAttributes *p, REFGUID k, MF_ATTRIBUTE_TYPE *t) { (void)p; (void)k; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni3(IMFAttributes *p, REFGUID k, REFPROPVARIANT v, BOOL *r) { (void)p; (void)k; (void)v; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni4(IMFAttributes *p, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *r) { (void)p; (void)o; (void)t; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni5(IMFAttributes *p, REFGUID k, UINT32 *v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni6(IMFAttributes *p, REFGUID k, UINT64 *v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni7(IMFAttributes *p, REFGUID k, double *v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni8(IMFAttributes *p, REFGUID k, GUID *v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_get_strlen(IMFAttributes *p, REFGUID k, UINT32 *len)
{
    (void)p; (void)k;
    *len = 9; /* L"video/mp4" */
    return S_OK;
}
static HRESULT WINAPI gattr_get_str(IMFAttributes *p, REFGUID k, LPWSTR val, UINT32 cap, UINT32 *len)
{
    (void)k;
    GuestBsAttr *s = from_attr(p);
    s->get_str_called++;
    s->get_str_buf_addr = (uintptr_t)val;
    if (val && cap >= 10) {
        memcpy(val, L"video/mp4", 10 * sizeof(WCHAR));
        if (len) *len = 9;
        return S_OK;
    }
    return E_INVALIDARG;
}
static HRESULT WINAPI gattr_ni9(IMFAttributes *p, REFGUID k, LPWSTR *v, UINT32 *l) { (void)p; (void)k; (void)v; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni10(IMFAttributes *p, REFGUID k, UINT32 *l) { (void)p; (void)k; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni11(IMFAttributes *p, REFGUID k, UINT8 *b, UINT32 c, UINT32 *l) { (void)p; (void)k; (void)b; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni12(IMFAttributes *p, REFGUID k, UINT8 **b, UINT32 *l) { (void)p; (void)k; (void)b; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni13(IMFAttributes *p, REFGUID k, REFIID r, LPVOID *o) { (void)p; (void)k; (void)r; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni14(IMFAttributes *p, REFGUID k, REFPROPVARIANT v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni15(IMFAttributes *p, REFGUID k) { (void)p; (void)k; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni16(IMFAttributes *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni17(IMFAttributes *p, REFGUID k, UINT32 v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni18(IMFAttributes *p, REFGUID k, UINT64 v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni19(IMFAttributes *p, REFGUID k, double v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni20(IMFAttributes *p, REFGUID k, REFGUID v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni21(IMFAttributes *p, REFGUID k, LPCWSTR v) { (void)p; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni22(IMFAttributes *p, REFGUID k, const UINT8 *b, UINT32 c) { (void)p; (void)k; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni23(IMFAttributes *p, REFGUID k, IUnknown *u) { (void)p; (void)k; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni24(IMFAttributes *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni25(IMFAttributes *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni26(IMFAttributes *p, UINT32 *c) { (void)p; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni27(IMFAttributes *p, UINT32 i, GUID *k, PROPVARIANT *v) { (void)p; (void)i; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI gattr_ni28(IMFAttributes *p, IMFAttributes *d) { (void)p; (void)d; return E_NOTIMPL; }

static IMFAttributesVtbl g_attr_vtbl = {
    gattr_qi, gattr_ar, gattr_rl, gattr_ni1, gattr_ni2, gattr_ni3, gattr_ni4,
    gattr_ni5, gattr_ni6, gattr_ni7, gattr_ni8, gattr_get_strlen, gattr_get_str,
    gattr_ni9, gattr_ni10, gattr_ni11, gattr_ni12, gattr_ni13, gattr_ni14,
    gattr_ni15, gattr_ni16, gattr_ni17, gattr_ni18, gattr_ni19, gattr_ni20,
    gattr_ni21, gattr_ni22, gattr_ni23, gattr_ni24, gattr_ni25, gattr_ni26,
    gattr_ni27, gattr_ni28
};

static void test_mfsource_getstring_staging(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL);
    if (!mfp) return;
    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    typedef HRESULT (WINAPI *mf_res_t)(IMFSourceResolver **);
    mf_start_t pStart = (mf_start_t)(void *)GetProcAddress(mfp, "MFStartup");
    mf_shut_t pShut = (mf_shut_t)(void *)GetProcAddress(mfp, "MFShutdown");
    mf_res_t pRes = (mf_res_t)(void *)GetProcAddress(mfp, "MFCreateSourceResolver");
    CHECK(pStart && pShut && pRes);
    if (!pStart || !pShut || !pRes) return;

    CHECK(SUCCEEDED(pStart(MF_VERSION, 0)));
    IMFSourceResolver *res = NULL;
    CHECK(SUCCEEDED(pRes(&res)) && res != NULL);
    if (res) {
        GuestBsAttr g = { { &g_bs_vtbl }, { &g_attr_vtbl }, 1, 0, 0 };
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *obj = NULL;
        (void)IMFSourceResolver_CreateObjectFromByteStream(res, &g.bs, L"test.mp4", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj);
        if (obj) IUnknown_Release(obj);
        CHECK(g.get_str_called >= 1);
        CHECK(g.get_str_buf_addr != 0);
#if !defined(__x86_64__)
        CHECK(g.get_str_buf_addr < 0x80000000u);
#endif
        CHECK(g.refs == 1);
        IMFSourceResolver_Release(res);
    }
    pShut();
}

/* ---- 3. H51-UNI-07: MXXMLWriter / MXXMLWriter60 XML escaping ---- */
static const GUID T_IID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8, 0xA4, 0x2B, 0xF7, 0xD0, 0x11, 0x2C, 0x44 } };
static const GUID T_IID_ISAXXMLReader      = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02 } };
static const GUID T_IID_IMXWriter          = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94, 0xE1, 0x6E, 0x72, 0x4A, 0x46, 0xF9, 0x8D } };
static const GUID T_CLSID_MXXMLWriter60    = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID T_CLSID_SAXXMLReader60   = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };

typedef struct T_SAXReader T_SAXReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_SAXReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_SAXReader *);
    ULONG   (WINAPI *Release)(T_SAXReader *);
    HRESULT (WINAPI *getFeature)(T_SAXReader *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(T_SAXReader *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(T_SAXReader *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(T_SAXReader *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(T_SAXReader *, void **);
    HRESULT (WINAPI *putEntityResolver)(T_SAXReader *, void *);
    HRESULT (WINAPI *getContentHandler)(T_SAXReader *, void **);
    HRESULT (WINAPI *putContentHandler)(T_SAXReader *, void *);
    HRESULT (WINAPI *getDTDHandler)(T_SAXReader *, void **);
    HRESULT (WINAPI *putDTDHandler)(T_SAXReader *, void *);
    HRESULT (WINAPI *getErrorHandler)(T_SAXReader *, void **);
    HRESULT (WINAPI *putErrorHandler)(T_SAXReader *, void *);
    HRESULT (WINAPI *getBaseURL)(T_SAXReader *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(T_SAXReader *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(T_SAXReader *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(T_SAXReader *, const WCHAR *);
    HRESULT (WINAPI *parse)(T_SAXReader *, VARIANT);
    HRESULT (WINAPI *parseURL)(T_SAXReader *, const WCHAR *);
} T_SAXReaderVtbl;
struct T_SAXReader { const T_SAXReaderVtbl *lpVtbl; };

typedef struct T_MXWriter T_MXWriter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_MXWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_MXWriter *);
    ULONG   (WINAPI *Release)(T_MXWriter *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_MXWriter *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_MXWriter *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_MXWriter *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_MXWriter *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(T_MXWriter *, VARIANT);
    HRESULT (WINAPI *get_output)(T_MXWriter *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(T_MXWriter *, BSTR);
    HRESULT (WINAPI *get_encoding)(T_MXWriter *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(T_MXWriter *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(T_MXWriter *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(T_MXWriter *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(T_MXWriter *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_standalone)(T_MXWriter *, VARIANT_BOOL);
    HRESULT (WINAPI *get_standalone)(T_MXWriter *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_omitXMLDeclaration)(T_MXWriter *, VARIANT_BOOL);
    HRESULT (WINAPI *get_omitXMLDeclaration)(T_MXWriter *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_version)(T_MXWriter *, BSTR);
    HRESULT (WINAPI *get_version)(T_MXWriter *, BSTR *);
    HRESULT (WINAPI *put_disableOutputEscaping)(T_MXWriter *, VARIANT_BOOL);
    HRESULT (WINAPI *get_disableOutputEscaping)(T_MXWriter *, VARIANT_BOOL *);
    HRESULT (WINAPI *flush)(T_MXWriter *);
} T_MXWriterVtbl;
struct T_MXWriter { const T_MXWriterVtbl *lpVtbl; };

static const GUID T_IID_IMXAttributes      = { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E, 0xD8, 0x77, 0xAB, 0x1C, 0x5E, 0x72, 0x62 } };
static const GUID T_IID_ISAXAttributes     = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91, 0xEA, 0x44, 0x66, 0xCE, 0x2F, 0x25, 0xC9 } };
static const GUID T_CLSID_SAXAttributes60  = { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };

typedef struct T_MXAttrs T_MXAttrs;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_MXAttrs *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_MXAttrs *);
    ULONG   (WINAPI *Release)(T_MXAttrs *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_MXAttrs *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_MXAttrs *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_MXAttrs *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_MXAttrs *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(T_MXAttrs *, BSTR, BSTR, BSTR, BSTR, BSTR);
} T_MXAttrsVtbl;
struct T_MXAttrs { const T_MXAttrsVtbl *lpVtbl; };

typedef struct T_SAXCH T_SAXCH;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_SAXCH *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_SAXCH *);
    ULONG   (WINAPI *Release)(T_SAXCH *);
    HRESULT (WINAPI *putDocumentLocator)(T_SAXCH *, IUnknown *);
    HRESULT (WINAPI *startDocument)(T_SAXCH *);
    HRESULT (WINAPI *endDocument)(T_SAXCH *);
    HRESULT (WINAPI *startPrefixMapping)(T_SAXCH *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(T_SAXCH *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(T_SAXCH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, IUnknown *);
    HRESULT (WINAPI *endElement)(T_SAXCH *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(T_SAXCH *, const WCHAR *, int);
} T_SAXCHVtbl;
struct T_SAXCH { const T_SAXCHVtbl *lpVtbl; };

static void test_mxxmlwriter_escaping(void)
{
    T_MXWriter *wtr = NULL;
    T_MXAttrs *atts = NULL;
    CHECK(CoCreateInstance(&T_CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMXWriter, (void **)&wtr) == S_OK && wtr);
    CHECK(CoCreateInstance(&T_CLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMXAttributes, (void **)&atts) == S_OK && atts);
    if (wtr && atts) {
        CHECK(wtr->lpVtbl->put_omitXMLDeclaration(wtr, VARIANT_TRUE) == S_OK);
        T_SAXCH *ch = NULL;
        IUnknown *sax_atts = NULL;
        CHECK(wtr->lpVtbl->QueryInterface(wtr, &T_IID_ISAXContentHandler, (void **)&ch) == S_OK && ch);
        CHECK(atts->lpVtbl->QueryInterface(atts, &T_IID_ISAXAttributes, (void **)&sax_atts) == S_OK && sax_atts);
        if (ch && sax_atts) {
            BSTR b_empty = SysAllocString(L"");
            BSTR b_a = SysAllocString(L"a");
            BSTR b_cdata = SysAllocString(L"CDATA");
            BSTR b_val = SysAllocString(L"x&<>\"'\t\r\n\ny");
            CHECK(atts->lpVtbl->addAttribute(atts, b_empty, b_a, b_a, b_cdata, b_val) == S_OK);
            CHECK(ch->lpVtbl->startDocument(ch) == S_OK);
            CHECK(ch->lpVtbl->startElement(ch, L"", 0, L"r", 1, L"r", 1, sax_atts) == S_OK);
            const WCHAR *txt = L"p & <q>\nline2";
            CHECK(ch->lpVtbl->characters(ch, txt, (int)wcslen(txt)) == S_OK);
            CHECK(ch->lpVtbl->endElement(ch, L"", 0, L"r", 1, L"r", 1) == S_OK);
            CHECK(ch->lpVtbl->endDocument(ch) == S_OK);
            VARIANT out; VariantInit(&out);
            CHECK(wtr->lpVtbl->get_output(wtr, &out) == S_OK && out.vt == VT_BSTR && out.bstrVal);
            if (out.vt == VT_BSTR && out.bstrVal) {
                CHECK(wcsstr(out.bstrVal, L"a=\"x&amp;&lt;&gt;&quot;'&#x9;&#xA;&#xA;y\"") != NULL);
                CHECK(wcsstr(out.bstrVal, L"p &amp; &lt;q&gt;\r\nline2") != NULL);
            }
            VariantClear(&out);
            SysFreeString(b_empty); SysFreeString(b_a); SysFreeString(b_cdata); SysFreeString(b_val);
        }
        if (sax_atts) IUnknown_Release(sax_atts);
        if (ch) ch->lpVtbl->Release(ch);
    }
    if (atts) atts->lpVtbl->Release(atts);
    if (wtr) wtr->lpVtbl->Release(wtr);
}

/* ---- 4. H51-UNI-07 / H51-UNI-09: WMI IWbemContext deep (>8) BYREF chain & cycle rejection ---- */
static const CLSID T_CLSID_WbemContext = { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };

static void test_wmi_byref_chain_and_cycle(void)
{
    IWbemContext *ctx = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL);
    if (!ctx) return;

    /* 20-level VT_VARIANT|VT_BYREF chain (exceeds old cap of 8) */
    VARIANT chain[21];
    VariantInit(&chain[20]);
    chain[20].vt = VT_I4;
    chain[20].lVal = 0x51C0DE;
    for (int i = 19; i >= 0; i--) {
        VariantInit(&chain[i]);
        chain[i].vt = VT_VARIANT | VT_BYREF;
        chain[i].pvarVal = &chain[i + 1];
    }
    hr = IWbemContext_SetValue(ctx, L"DeepKey", 0, &chain[0]);
    CHECK(hr == S_OK);
    VARIANT got; VariantInit(&got);
    hr = IWbemContext_GetValue(ctx, L"DeepKey", 0, &got);
    CHECK(hr == S_OK && got.vt == VT_I4 && got.lVal == 0x51C0DE);
    VariantClear(&got);

    /* 2-node cycle must be rejected cleanly without hanging */
    VARIANT cyc[2];
    VariantInit(&cyc[0]); VariantInit(&cyc[1]);
    cyc[0].vt = VT_VARIANT | VT_BYREF; cyc[0].pvarVal = &cyc[1];
    cyc[1].vt = VT_VARIANT | VT_BYREF; cyc[1].pvarVal = &cyc[0];
    hr = IWbemContext_SetValue(ctx, L"CycKey", 0, &cyc[0]);
    CHECK(FAILED(hr));

    /* BSTR array via tt_alloc_bstr */
    SAFEARRAY *names = NULL;
    hr = IWbemContext_GetNames(ctx, 0, &names);
    CHECK(hr == S_OK && names != NULL);
    if (names) SafeArrayDestroy(names);

    IWbemContext_Release(ctx);
}

/* ---- 5. TimedText sibling catch: delete_timed_text_state detaches & releases notify outside ~TimedText() ---- */
static const GUID T_CLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID T_IID_IMFTimedText                = { 0x1f2a94c9, 0xa3df, 0x430d, { 0x9d, 0x0f, 0xac, 0xd8, 0x5d, 0xdc, 0x29, 0xaf } };
static const GUID T_IID_IMFTimedTextNotify          = { 0xdf6b87b6, 0xce12, 0x45db, { 0xab, 0xa7, 0x43, 0x2f, 0xe0, 0x54, 0xe5, 0x7d } };

typedef struct T_TTNotify T_TTNotify;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTNotify *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_TTNotify *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_TTNotify *);
    void    (STDMETHODCALLTYPE *TrackAdded)(T_TTNotify *, DWORD);
    void    (STDMETHODCALLTYPE *TrackRemoved)(T_TTNotify *, DWORD);
    void    (STDMETHODCALLTYPE *TrackSelected)(T_TTNotify *, DWORD, BOOL);
    void    (STDMETHODCALLTYPE *TrackReadyStateChanged)(T_TTNotify *, DWORD);
    void    (STDMETHODCALLTYPE *Error)(T_TTNotify *, DWORD, HRESULT, DWORD);
    void    (STDMETHODCALLTYPE *Cue)(T_TTNotify *, DWORD, double, void *);
    void    (STDMETHODCALLTYPE *Reset)(T_TTNotify *);
} T_TTNotifyVtbl;
struct T_TTNotify { T_TTNotifyVtbl *lpVtbl; LONG refs; };

static HRESULT WINAPI ttn_qi(T_TTNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMFTimedTextNotify)) {
        InterlockedIncrement(&i->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ttn_ar(T_TTNotify *i) { return (ULONG)InterlockedIncrement(&i->refs); }
static ULONG WINAPI ttn_rl(T_TTNotify *i) { return (ULONG)InterlockedDecrement(&i->refs); }
static void WINAPI ttn_v1(T_TTNotify *i, DWORD a) { (void)i; (void)a; }
static void WINAPI ttn_v2(T_TTNotify *i, DWORD a, BOOL b) { (void)i; (void)a; (void)b; }
static void WINAPI ttn_v3(T_TTNotify *i, DWORD a, HRESULT b, DWORD c) { (void)i; (void)a; (void)b; (void)c; }
static void WINAPI ttn_v4(T_TTNotify *i, DWORD a, double b, void *c) { (void)i; (void)a; (void)b; (void)c; }
static void WINAPI ttn_v5(T_TTNotify *i) { (void)i; }
static T_TTNotifyVtbl g_ttn_vtbl = { ttn_qi, ttn_ar, ttn_rl, ttn_v1, ttn_v1, ttn_v2, ttn_v1, ttn_v3, ttn_v4, ttn_v5 };

typedef struct T_TimedText T_TimedText;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TimedText *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_TimedText *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_TimedText *);
    HRESULT (STDMETHODCALLTYPE *RegisterNotifications)(T_TimedText *, T_TTNotify *);
} T_TimedTextVtbl;
struct T_TimedText { T_TimedTextVtbl *lpVtbl; };

typedef struct GuestMeNotify {
    IMFMediaEngineNotify iface;
    LONG refs;
} GuestMeNotify;
static HRESULT WINAPI men_qi(IMFMediaEngineNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((GuestMeNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI men_ar(IMFMediaEngineNotify *i) { return (ULONG)InterlockedIncrement(&((GuestMeNotify *)i)->refs); }
static ULONG WINAPI men_rl(IMFMediaEngineNotify *i) { return (ULONG)InterlockedDecrement(&((GuestMeNotify *)i)->refs); }
static HRESULT WINAPI men_ev(IMFMediaEngineNotify *i, DWORD e, DWORD_PTR p1, DWORD p2) { (void)i; (void)e; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_ar, men_rl, men_ev };

static void test_timed_text_notify_teardown(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    if (!mfp) return;
    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    typedef HRESULT (WINAPI *mf_attr_t)(IMFAttributes **, UINT32);
    mf_start_t pStart = (mf_start_t)(void *)GetProcAddress(mfp, "MFStartup");
    mf_shut_t pShut = (mf_shut_t)(void *)GetProcAddress(mfp, "MFShutdown");
    mf_attr_t pAttr = (mf_attr_t)(void *)GetProcAddress(mfp, "MFCreateAttributes");
    if (!pStart || !pShut || !pAttr) return;

    CHECK(SUCCEEDED(pStart(MF_VERSION, 0)));
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL);
    if (cf) {
        IMFAttributes *attrs = NULL;
        GuestMeNotify men = { { &g_men_vtbl }, 1 };
        CHECK(SUCCEEDED(pAttr(&attrs, 1)) && attrs);
        if (attrs) {
            CHECK(SUCCEEDED(IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&men.iface)));
            IMFMediaEngine *me = NULL;
            hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, attrs, &me);
            CHECK(SUCCEEDED(hr) && me != NULL);
            if (me) {
                T_TimedText *tt = NULL;
                hr = IMFMediaEngine_QueryInterface(me, &T_IID_IMFTimedText, (void **)&tt);
                CHECK(SUCCEEDED(hr) && tt != NULL);
                if (tt) {
                    T_TTNotify notify = { &g_ttn_vtbl, 1 };
                    CHECK(SUCCEEDED(tt->lpVtbl->RegisterNotifications(tt, &notify)));
                    CHECK(notify.refs >= 2);
                    tt->lpVtbl->Release(tt);
                    IMFMediaEngine_Shutdown(me);
                    IMFMediaEngine_Release(me);
                    me = NULL;
                    /* delete_timed_text_state must have detached & released notify cleanly */
                    CHECK(notify.refs == 1);
                }
                if (me) {
                    IMFMediaEngine_Shutdown(me);
                    IMFMediaEngine_Release(me);
                }
            }
            IMFAttributes_Release(attrs);
        }
        IMFMediaEngineClassFactory_Release(cf);
    }
    pShut();
}

/* ---- 6. H51-UNI-09: __unDName deep (>32/64) template/pointer demangling ---- */
static void *__cdecl test_und_alloc(size_t n) { return malloc(n); }
static void __cdecl test_und_free(void *p) { free(p); }

static void test_vcruntime_undname_deep(void)
{
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    if (!crt) crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL);
    if (!crt) return;
    typedef char *(__cdecl *undname_t)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned short);
    undname_t pUnd = (undname_t)(void *)GetProcAddress(crt, "__unDName");
    CHECK(pUnd != NULL);
    if (!pUnd) return;

    /* 50-level nested template: ?f@@YAXU?$T@U?$T@...@H@@@Z (exceeds old cap 32) */
    char sym[1024];
    char *p = sym;
    p += sprintf(p, "?f@@YAX");
    for (int i = 0; i < 45; i++) p += sprintf(p, "U?$T@");
    *p++ = 'H';
    for (int i = 0; i < 45; i++) { *p++ = '@'; *p++ = '@'; }
    p += sprintf(p, "@Z");
    *p = 0;
    char *out = pUnd(NULL, sym, 0, test_und_alloc, test_und_free, 0);
    CHECK(out != NULL);
    if (out) {
        CHECK(strcmp(out, sym) != 0);
        CHECK(strstr(out, "struct T<") != NULL && strstr(out, "int") != NULL);
        free(out);
    }

    /* 75-level pointer chain: ?g@@YAXPA...H@Z (exceeds old cap 64) */
    p = sym;
    p += sprintf(p, "?g@@YAX");
    for (int i = 0; i < 75; i++) { *p++ = 'P'; *p++ = 'A'; }
    p += sprintf(p, "H@Z");
    *p = 0;
    out = pUnd(NULL, sym, 0, test_und_alloc, test_und_free, 0);
    CHECK(out != NULL);
    if (out) {
        CHECK(strcmp(out, sym) != 0);
        CHECK(strstr(out, "int *") != NULL);
        free(out);
    }

    /* Malformed inputs must terminate cleanly */
    const char *bad[] = { "?$A@", "??", "?$A@PA", "?f@@YAX?$", ".?AV?$T@" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char *r = pUnd(NULL, bad[i], 0, test_und_alloc, test_und_free, 0);
        if (r) free(r);
    }
}

/* ---- 7. H51-UNI-09: CryptMsg deep (>32) constructed OCTET STRING nesting ---- */
static void test_crypt_cmsg_deep_nesting(void)
{
    /* PKCS#7 ContentInfo (indefinite) { OID 1.2.840.113549.1.7.1, [0] EXPLICIT (indef) { 40x 0x24 0x80 { 0x04 0x05 "HELLO" } 40x 0x00 0x00 } } */
    static const BYTE oid_data[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
    const int depth = 40;
    BYTE ber[512];
    size_t n = 0;
    ber[n++] = 0x30; ber[n++] = 0x80; /* SEQUENCE indef */
    memcpy(ber + n, oid_data, sizeof(oid_data)); n += sizeof(oid_data);
    ber[n++] = 0xA0; ber[n++] = 0x80; /* [0] EXPLICIT indef */
    for (int i = 0; i < depth; i++) { ber[n++] = 0x24; ber[n++] = 0x80; }
    ber[n++] = 0x04; ber[n++] = 0x05;
    memcpy(ber + n, "HELLO", 5); n += 5;
    for (int i = 0; i < depth; i++) { ber[n++] = 0x00; ber[n++] = 0x00; }
    ber[n++] = 0x00; ber[n++] = 0x00; /* close [0] */
    ber[n++] = 0x00; ber[n++] = 0x00; /* close SEQUENCE */

    HCRYPTMSG hmsg = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    CHECK(hmsg != NULL);
    if (!hmsg) return;
    CHECK(CryptMsgUpdate(hmsg, ber, (DWORD)n, TRUE));
    DWORD cb = 0;
    CHECK(CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, NULL, &cb) && cb == 5);
    BYTE out[16] = { 0 };
    if (cb == 5) {
        CHECK(CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, out, &cb) && cb == 5);
        CHECK(memcmp(out, "HELLO", 5) == 0);
    }
    CryptMsgClose(hmsg);
}

/* ---- 8. H51-UNI-09: CryptAcquireContextA/W uncapped (>512 / >4096) strings ---- */
static void test_crypto_capi_uncapped_strings(void)
{
    WCHAR long_prov_w[1024];
    char long_prov_a[1024];
    for (int i = 0; i < 1020; i++) { long_prov_w[i] = L'P'; long_prov_a[i] = 'P'; }
    long_prov_w[1020] = 0; long_prov_a[1020] = 0;

    HCRYPTPROV hp = 0;
    SetLastError(0);
    CHECK(!CryptAcquireContextW(&hp, NULL, long_prov_w, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(GetLastError() == (DWORD)NTE_KEYSET_NOT_DEF);

    SetLastError(0);
    CHECK(!CryptAcquireContextA(&hp, NULL, long_prov_a, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(GetLastError() == (DWORD)NTE_KEYSET_NOT_DEF);

    WCHAR *long_cont_w = (WCHAR *)malloc(5000 * sizeof(WCHAR));
    char *long_cont_a = (char *)malloc(5000);
    CHECK(long_cont_w && long_cont_a);
    if (long_cont_w && long_cont_a) {
        for (int i = 0; i < 4990; i++) { long_cont_w[i] = L'C'; long_cont_a[i] = 'C'; }
        long_cont_w[4990] = 0; long_cont_a[4990] = 0;

        SetLastError(0);
        CHECK(!CryptAcquireContextW(&hp, long_cont_w, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
        CHECK(GetLastError() == (DWORD)NTE_BAD_FLAGS);

        SetLastError(0);
        CHECK(!CryptAcquireContextA(&hp, long_cont_a, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
        CHECK(GetLastError() == (DWORD)NTE_BAD_FLAGS);
    }
    free(long_cont_w);
    free(long_cont_a);
}

/* ---- 9. H51-UNI-09: SHInvokePrinterCommandA/W uncapped (>1024 / >4096) strings ---- */
static void test_shell32_printer_uncapped_strings(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL);
    if (!sh) return;
    typedef BOOL (WINAPI *prn_w_t)(HWND, UINT, LPCWSTR, LPCWSTR, BOOL);
    typedef BOOL (WINAPI *prn_a_t)(HWND, UINT, LPCSTR, LPCSTR, BOOL);
    prn_w_t pW = (prn_w_t)(void *)GetProcAddress(sh, "SHInvokePrinterCommandW");
    prn_a_t pA = (prn_a_t)(void *)GetProcAddress(sh, "SHInvokePrinterCommandA");
    CHECK(pW && pA);
    if (!pW || !pA) return;

    WCHAR *p1w = (WCHAR *)malloc(1600 * sizeof(WCHAR));
    WCHAR *p2w = (WCHAR *)malloc(5000 * sizeof(WCHAR));
    char *p1a = (char *)malloc(1600);
    char *p2a = (char *)malloc(5000);
    CHECK(p1w && p2w && p1a && p2a);
    if (p1w && p2w && p1a && p2a) {
        for (int i = 0; i < 1500; i++) { p1w[i] = L'X'; p1a[i] = 'X'; }
        p1w[1500] = 0; p1a[1500] = 0;
        for (int i = 0; i < 4800; i++) { p2w[i] = L'Y'; p2a[i] = 'Y'; }
        p2w[4800] = 0; p2a[4800] = 0;

        SetLastError(0);
        CHECK(!pW(NULL, 1 /* PRINTACTION_PROPERTIES */, p1w, p2w, FALSE));
        CHECK(GetLastError() != ERROR_INVALID_PARAMETER);

        SetLastError(0);
        CHECK(!pA(NULL, 1 /* PRINTACTION_PROPERTIES */, p1a, p2a, FALSE));
        CHECK(GetLastError() != ERROR_INVALID_PARAMETER);
    }
    free(p1w); free(p2w); free(p1a); free(p2a);
}

/* ---- 10. H51-UNI-09: DComp deep (3,000-level) animated TransformGroup Commit() + Release() ---- */
static const GUID T_IID_IDCompositionDevice = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

typedef struct T_DCompAnim T_DCompAnim;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DCompAnim *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompAnim *);
    ULONG   (WINAPI *Release)(T_DCompAnim *);
    HRESULT (WINAPI *Reset)(T_DCompAnim *);
    HRESULT (WINAPI *SetAbsoluteBeginTime)(T_DCompAnim *, LONGLONG);
    HRESULT (WINAPI *AddCubic)(T_DCompAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddSinusoidal)(T_DCompAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddRepeat)(T_DCompAnim *, double, double);
    HRESULT (WINAPI *End)(T_DCompAnim *, double, float);
} T_DCompAnimVtbl;
struct T_DCompAnim { const T_DCompAnimVtbl *lpVtbl; };

typedef struct T_DCompTranslate T_DCompTranslate;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DCompTranslate *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompTranslate *);
    ULONG   (WINAPI *Release)(T_DCompTranslate *);
    HRESULT (WINAPI *SetOffsetXA)(T_DCompTranslate *, void *);
    HRESULT (WINAPI *SetOffsetX)(T_DCompTranslate *, float);
    HRESULT (WINAPI *SetOffsetYA)(T_DCompTranslate *, void *);
    HRESULT (WINAPI *SetOffsetY)(T_DCompTranslate *, float);
} T_DCompTranslateVtbl;
struct T_DCompTranslate { const T_DCompTranslateVtbl *lpVtbl; };

typedef struct T_DCompVisual T_DCompVisual;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DCompVisual *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompVisual *);
    ULONG   (WINAPI *Release)(T_DCompVisual *);
    HRESULT (WINAPI *SetOffsetXA)(T_DCompVisual *, void *);
    HRESULT (WINAPI *SetOffsetX)(T_DCompVisual *, float);
    HRESULT (WINAPI *SetOffsetYA)(T_DCompVisual *, void *);
    HRESULT (WINAPI *SetOffsetY)(T_DCompVisual *, float);
    HRESULT (WINAPI *SetTransformO)(T_DCompVisual *, IUnknown *);
} T_DCompVisualVtbl;
struct T_DCompVisual { const T_DCompVisualVtbl *lpVtbl; };

typedef struct T_DCompTarget T_DCompTarget;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DCompTarget *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompTarget *);
    ULONG   (WINAPI *Release)(T_DCompTarget *);
    HRESULT (WINAPI *SetRoot)(T_DCompTarget *, T_DCompVisual *);
} T_DCompTargetVtbl;
struct T_DCompTarget { const T_DCompTargetVtbl *lpVtbl; };

typedef struct T_DCompDev T_DCompDev;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DCompDev *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DCompDev *);
    ULONG   (WINAPI *Release)(T_DCompDev *);
    HRESULT (WINAPI *Commit)(T_DCompDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(T_DCompDev *);
    HRESULT (WINAPI *GetFrameStatistics)(T_DCompDev *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(T_DCompDev *, HWND, BOOL, T_DCompTarget **);
    HRESULT (WINAPI *CreateVisual)(T_DCompDev *, T_DCompVisual **);
    void    *CreateSurface;
    void    *CreateVirtualSurface;
    void    *CreateSurfaceFromHandle;
    void    *CreateSurfaceFromHwnd;
    HRESULT (WINAPI *CreateTranslateTransform)(T_DCompDev *, T_DCompTranslate **);
    void    *CreateScaleTransform;
    void    *CreateRotateTransform;
    void    *CreateSkewTransform;
    void    *CreateMatrixTransform;
    HRESULT (WINAPI *CreateTransformGroup)(T_DCompDev *, IUnknown **, UINT, IUnknown **);
    void    *CreateTranslateTransform3D;
    void    *CreateScaleTransform3D;
    void    *CreateRotateTransform3D;
    void    *CreateMatrixTransform3D;
    void    *CreateTransform3DGroup;
    void    *CreateEffectGroup;
    void    *CreateRectangleClip;
    HRESULT (WINAPI *CreateAnimation)(T_DCompDev *, T_DCompAnim **);
} T_DCompDevVtbl;
struct T_DCompDev { const T_DCompDevVtbl *lpVtbl; };

static void test_dcomp_deep_animated_transform_group(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL);
    if (!dc) return;
    typedef HRESULT (WINAPI *create_dev_t)(void *, REFIID, void **);
    create_dev_t pCreate = (create_dev_t)(void *)GetProcAddress(dc, "DCompositionCreateDevice");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    T_DCompDev *dev = NULL;
    HRESULT hr = pCreate(NULL, &T_IID_IDCompositionDevice, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev != NULL);
    if (!dev) return;

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"dcomp_deep", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL);
    T_DCompTarget *tgt = NULL;
    T_DCompVisual *vis = NULL;
    T_DCompAnim *anim = NULL;
    T_DCompTranslate *leaf = NULL;
    if (hwnd) CHECK(SUCCEEDED(dev->lpVtbl->CreateTargetForHwnd(dev, hwnd, TRUE, &tgt)) && tgt);
    CHECK(SUCCEEDED(dev->lpVtbl->CreateVisual(dev, &vis)) && vis);
    CHECK(SUCCEEDED(dev->lpVtbl->CreateAnimation(dev, &anim)) && anim);
    CHECK(SUCCEEDED(dev->lpVtbl->CreateTranslateTransform(dev, &leaf)) && leaf);

    if (tgt && vis && anim && leaf) {
        CHECK(SUCCEEDED(anim->lpVtbl->AddCubic(anim, 0.0, 0.0f, 10.0f, 0.0f, 0.0f)));
        CHECK(SUCCEEDED(anim->lpVtbl->End(anim, 1.0, 10.0f)));
        CHECK(SUCCEEDED(leaf->lpVtbl->SetOffsetXA(leaf, anim)));

        /* Build a 3,000-deep nested TransformGroup chain around the animated leaf:
         * exceeds old 256 cap AND overflows a 1 MiB thread stack if matrix()/freeze()/destroy() recurse. */
        IUnknown *cur = (IUnknown *)leaf;
        IUnknown_AddRef(cur);
        for (int i = 0; i < 3000; i++) {
            IUnknown *next = NULL;
            IUnknown *arr[1] = { cur };
            hr = dev->lpVtbl->CreateTransformGroup(dev, arr, 1, &next);
            if (FAILED(hr) || !next) {
                CHECK(SUCCEEDED(hr) && next != NULL);
                break;
            }
            IUnknown_Release(cur);
            cur = next;
        }
        CHECK(SUCCEEDED(vis->lpVtbl->SetTransformO(vis, cur)));
        CHECK(SUCCEEDED(tgt->lpVtbl->SetRoot(tgt, vis)));
        CHECK(SUCCEEDED(dev->lpVtbl->Commit(dev)));

        /* Detach and release: triggers iterative XObj::destroy() over the entire 3,000-deep chain */
        CHECK(SUCCEEDED(vis->lpVtbl->SetTransformO(vis, NULL)));
        CHECK(SUCCEEDED(tgt->lpVtbl->SetRoot(tgt, NULL)));
        CHECK(SUCCEEDED(dev->lpVtbl->Commit(dev)));
        IUnknown_Release(cur);
    }

    if (leaf) leaf->lpVtbl->Release(leaf);
    if (anim) anim->lpVtbl->Release(anim);
    if (vis) vis->lpVtbl->Release(vis);
    if (tgt) tgt->lpVtbl->Release(tgt);
    dev->lpVtbl->Release(dev);
    if (hwnd) DestroyWindow(hwnd);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    test_etw_wmi_exec_staging();
    test_mfsource_getstring_staging();
    test_mxxmlwriter_escaping();
    test_wmi_byref_chain_and_cycle();
    test_timed_text_notify_teardown();
    test_vcruntime_undname_deep();
    test_crypt_cmsg_deep_nesting();
    test_crypto_capi_uncapped_strings();
    test_shell32_printer_uncapped_strings();
    test_dcomp_deep_animated_transform_group();
    CoUninitialize();
    if (fails) {
        printf("TEST_H51_P1_ABI3_UNI9_CAPS_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H51_P1_ABI3_UNI9_CAPS_1440 OK\n");
    return 0;
}
