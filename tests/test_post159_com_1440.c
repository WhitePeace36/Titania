/*
 * Regression test for Post-159 unlocked COM/Web/MF sibling fixes:
 *  1. MF-ATTR-GETUNKNOWN-P4 (src/mf_attr.h):
 *     tt_mfattr::Attributes::GetUnknown stack-stages IID so host .rodata IIDs
 *     (e.g. mfsession IMFTopoLoader::Load -> Node::GetUnknown) never leak into
 *     guest IUnknown::QueryInterface, and invalid IID refs return E_POINTER.
 *  2. SIB-UNCAP-EXACT-RESERVE (src/p4_com_classes.cpp):
 *     ADOStream::Write, ADOStream::WriteText, SpObjectTokenEnumBuilder::AddTokens,
 *     and SpStream::Write grow geometrically (O(N) rather than O(N^2)) across
 *     repeated appends while preserving exact data integrity.
 *  3. SIB-STR-RESERVE-2X (src/p4_com_classes.cpp & src/p2_web_ext.cpp):
 *     safe_read_wstr, safe_read_astr, read_src_wstr (WSTR/BSTR/STR/BYTES),
 *     read_guest_wstr_web, read_guest_astr_web, acp_to_u16_web, and
 *     bcp47_read_hstr handle >64 KiB strings, reused-buffer growth, and
 *     faulting guest pointers cleanly without aborting or crashing.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s\n", __LINE__, #c); \
        g_fails++; \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

DEF_GUID(CLSID_ADOStream_,              0x00000566, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID__Stream_,                  0x00000565, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_OLEDB_CONVERSIONLIB_,    0xC8B522D1, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDataConvert_,             0x0C733A8D, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_SpObjectTokenEnum_,      0x3918D75F, 0x0ACB, 0x41F2, 0xB7, 0x33, 0x92, 0xAA, 0x15, 0xBC, 0xEC, 0xF6);
DEF_GUID(IID_ISpObjectTokenEnumBuilder_,0x06B64F9F, 0x7FDA, 0x11D2, 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(CLSID_SpStream_,               0x715D9C59, 0x4442, 0x11D2, 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
DEF_GUID(IID_ISpStream_,                0x12E3CCA9, 0x7518, 0x44C5, 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E);

DEF_GUID(kTestAttrKey,                  0x14401590, 0x1111, 0x4222, 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99);
DEF_GUID(kMissingAttrKey,               0x14401591, 0x1111, 0x4222, 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99);
DEF_GUID(kStaticGuestIid,               0x14401592, 0x2222, 0x4333, 0x84, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA);

/* ================================================================== 1. MF-ATTR-GETUNKNOWN-P4 */

static int is_on_current_stack(const void *p)
{
    volatile char local = 0;
    MEMORY_BASIC_INFORMATION stk, mbi;
    if (!p) return 0;
    if (!VirtualQuery((const void *)&local, &stk, sizeof(stk))) return 0;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT && mbi.AllocationBase == stk.AllocationBase;
}

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    GUID expected_iid;
    int qi_calls;
    int riid_matched;
    int riid_on_stack;
    const void *last_riid_ptr;
} ProbeUnk;

static HRESULT WINAPI probe_unk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    ProbeUnk *u = (ProbeUnk *)iface;
    if (ppv) *ppv = NULL;
    u->qi_calls++;
    u->last_riid_ptr = riid;
    u->riid_on_stack = is_on_current_stack(riid);
    if (riid && memcmp(riid, &u->expected_iid, sizeof(GUID)) == 0)
        u->riid_matched = 1;
    return E_NOINTERFACE;
}

static ULONG WINAPI probe_unk_addref(IUnknown *iface)
{
    ProbeUnk *u = (ProbeUnk *)iface;
    return (ULONG)InterlockedIncrement(&u->refs);
}

static ULONG WINAPI probe_unk_release(IUnknown *iface)
{
    ProbeUnk *u = (ProbeUnk *)iface;
    return (ULONG)InterlockedDecrement(&u->refs);
}

static const IUnknownVtbl kProbeUnkVtbl = {
    probe_unk_qi, probe_unk_addref, probe_unk_release
};

static void test_mf_attr_getunknown(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL);
    if (!hmfplat || !hmf) return;

    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateAttributes)(IMFAttributes **, UINT32);
    typedef HRESULT (WINAPI *pMFCreateTopology)(IMFTopology **);
    typedef HRESULT (WINAPI *pMFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
    typedef HRESULT (WINAPI *pMFCreateTopoLoader)(IMFTopoLoader **);

    pMFStartup fnStartup = (pMFStartup)GetProcAddress(hmfplat, "MFStartup");
    pMFShutdown fnShutdown = (pMFShutdown)GetProcAddress(hmfplat, "MFShutdown");
    pMFCreateAttributes fnCreateAttrs = (pMFCreateAttributes)GetProcAddress(hmfplat, "MFCreateAttributes");
    pMFCreateTopology fnCreateTopo = (pMFCreateTopology)GetProcAddress(hmf, "MFCreateTopology");
    pMFCreateTopologyNode fnCreateNode = (pMFCreateTopologyNode)GetProcAddress(hmf, "MFCreateTopologyNode");
    pMFCreateTopoLoader fnCreateLoader = (pMFCreateTopoLoader)GetProcAddress(hmf, "MFCreateTopoLoader");
    CHECK(fnStartup && fnShutdown && fnCreateAttrs && fnCreateTopo && fnCreateNode && fnCreateLoader);
    if (!fnStartup || !fnShutdown || !fnCreateAttrs || !fnCreateTopo || !fnCreateNode || !fnCreateLoader)
        return;

    CHECK(fnStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK);

    /* 1a. Host .rodata caller path: IMFTopoLoader::Load -> Node::GetUnknown -> Attributes::GetUnknown */
    IMFTopology *topo = NULL, *full = NULL;
    IMFTopologyNode *src = NULL;
    IMFTopoLoader *loader = NULL;
    CHECK(fnCreateTopo(&topo) == S_OK);
    CHECK(fnCreateNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src) == S_OK);
    CHECK(fnCreateLoader(&loader) == S_OK);
    if (topo && src && loader) {
        ProbeUnk unk = { &kProbeUnkVtbl, 1, IID_IMFPresentationDescriptor, 0, 0, 0, NULL };
        CHECK(IMFTopologyNode_SetUnknown(src, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)&unk) == S_OK);
        CHECK(IMFTopology_AddNode(topo, src) == S_OK);
        HRESULT hr = IMFTopoLoader_Load(loader, topo, &full, NULL);
        CHECK(hr == MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR && full == NULL);
        CHECK(unk.qi_calls == 1);
        CHECK(unk.riid_matched == 1);
        CHECK(unk.riid_on_stack == 1);
        IMFTopologyNode_DeleteAllItems(src);
        CHECK(unk.refs == 1);
    }
    if (loader) IMFTopoLoader_Release(loader);
    if (src) IMFTopologyNode_Release(src);
    if (topo) IMFTopology_Release(topo);

    /* 1b. Direct IMFAttributes::GetUnknown stack-staging + invalid IID probe */
    IMFAttributes *attrs = NULL;
    CHECK(fnCreateAttrs(&attrs, 2) == S_OK);
    if (attrs) {
        ProbeUnk unk2 = { &kProbeUnkVtbl, 1, kStaticGuestIid, 0, 0, 0, NULL };
        void *out = (void *)(uintptr_t)0xDEAD;
        CHECK(IMFAttributes_SetUnknown(attrs, &kTestAttrKey, (IUnknown *)&unk2) == S_OK);
        CHECK(IMFAttributes_GetUnknown(attrs, &kTestAttrKey, &kStaticGuestIid, &out) == E_NOINTERFACE);
        CHECK(out == NULL);
        CHECK(unk2.qi_calls == 1);
        CHECK(unk2.riid_matched == 1);
        CHECK(unk2.last_riid_ptr != &kStaticGuestIid);
        CHECK(unk2.riid_on_stack == 1);

        /* Invalid IID pointer must return E_POINTER without faulting */
        out = (void *)(uintptr_t)0xBEEF;
        CHECK(IMFAttributes_GetUnknown(attrs, &kTestAttrKey, (const GUID *)(uintptr_t)0x1000, &out) == E_POINTER);
        CHECK(out == NULL);
        /* Missing key precedence preserved even with bad IID */
        CHECK(IMFAttributes_GetUnknown(attrs, &kMissingAttrKey, (const GUID *)(uintptr_t)0x1000, &out) == MF_E_ATTRIBUTENOTFOUND);
        IMFAttributes_Release(attrs);
        CHECK(unk2.refs == 1);
    }

    fnShutdown();
}

/* ================================================================== 2. p4_com_classes O(N) appends & string probes */

typedef struct T_ADOStream T_ADOStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOStream *);
    ULONG   (WINAPI *Release)(T_ADOStream *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOStream *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOStream *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOStream *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOStream *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Size)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(T_ADOStream *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Type)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_State)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *get_Mode)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Mode)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_Charset)(T_ADOStream *, BSTR *);
    HRESULT (WINAPI *put_Charset)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *Read)(T_ADOStream *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(T_ADOStream *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(T_ADOStream *);
    HRESULT (WINAPI *SkipLine)(T_ADOStream *);
    HRESULT (WINAPI *Write)(T_ADOStream *, VARIANT);
    HRESULT (WINAPI *SetEOS)(T_ADOStream *);
    HRESULT (WINAPI *CopyTo)(T_ADOStream *, T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *Flush)(T_ADOStream *);
    HRESULT (WINAPI *SaveToFile)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *LoadFromFile)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *ReadText)(T_ADOStream *, LONG, BSTR *);
    HRESULT (WINAPI *WriteText)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *Cancel)(T_ADOStream *);
} T_ADOStreamVtbl;
struct T_ADOStream { const T_ADOStreamVtbl *lpVtbl; };

typedef struct T_DataConvert T_DataConvert;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_DataConvert *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_DataConvert *);
    ULONG   (WINAPI *Release)(T_DataConvert *);
    HRESULT (WINAPI *DataConvert)(T_DataConvert *, WORD, WORD, ULONG_PTR, ULONG_PTR *, void *, void *,
                                  ULONG_PTR, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(T_DataConvert *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(T_DataConvert *, WORD, WORD, ULONG_PTR *, ULONG_PTR *, void *);
} T_DataConvertVtbl;
struct T_DataConvert { const T_DataConvertVtbl *lpVtbl; };

typedef struct T_SpTokEnum T_SpTokEnum;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_SpTokEnum *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_SpTokEnum *);
    ULONG   (WINAPI *Release)(T_SpTokEnum *);
    HRESULT (WINAPI *Next)(T_SpTokEnum *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(T_SpTokEnum *, ULONG);
    HRESULT (WINAPI *Reset)(T_SpTokEnum *);
    HRESULT (WINAPI *Clone)(T_SpTokEnum *, void **);
    HRESULT (WINAPI *Item)(T_SpTokEnum *, ULONG, void **);
    HRESULT (WINAPI *GetCount)(T_SpTokEnum *, ULONG *);
    HRESULT (WINAPI *SetAttribs)(T_SpTokEnum *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokens)(T_SpTokEnum *, ULONG, void **);
    HRESULT (WINAPI *AddTokensFromDataKey)(T_SpTokEnum *, void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *AddTokensFromTokenEnum)(T_SpTokEnum *, void *);
    HRESULT (WINAPI *Sort)(T_SpTokEnum *, const WCHAR *);
} T_SpTokEnumVtbl;
struct T_SpTokEnum { const T_SpTokEnumVtbl *lpVtbl; };

typedef struct T_SpStream T_SpStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_SpStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_SpStream *);
    ULONG   (WINAPI *Release)(T_SpStream *);
    HRESULT (WINAPI *Read)(T_SpStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(T_SpStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(T_SpStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(T_SpStream *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(T_SpStream *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(T_SpStream *, DWORD);
    HRESULT (WINAPI *Revert)(T_SpStream *);
    HRESULT (WINAPI *LockRegion)(T_SpStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(T_SpStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(T_SpStream *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(T_SpStream *, void **);
    HRESULT (WINAPI *GetFormat)(T_SpStream *, GUID *, void **);
    HRESULT (WINAPI *SetBaseStream)(T_SpStream *, void *, const GUID *, const void *);
    HRESULT (WINAPI *GetBaseStream)(T_SpStream *, void **);
    HRESULT (WINAPI *BindToFile)(T_SpStream *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);
    HRESULT (WINAPI *Close)(T_SpStream *);
} T_SpStreamVtbl;
struct T_SpStream { const T_SpStreamVtbl *lpVtbl; };

static void test_p4_com_appends_and_strings(void)
{
    /* 2a. ADOStream::Write repeated binary appends (SIB-UNCAP-EXACT-RESERVE :9505) */
    T_ADOStream *stm = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&stm) == S_OK);
    if (stm) {
        VARIANT empty;
        VariantInit(&empty);
        CHECK(stm->lpVtbl->put_Type(stm, 1) == S_OK);
        CHECK(stm->lpVtbl->Open(stm, empty, 0, 0, NULL, NULL) == S_OK);

        const int chunks = 2000;
        const int chunk_sz = 512;
        SAFEARRAY *psa = SafeArrayCreateVector(VT_UI1, 0, (ULONG)chunk_sz);
        CHECK(psa != NULL);
        if (psa) {
            VARIANT wb;
            VariantInit(&wb);
            wb.vt = VT_ARRAY | VT_UI1;
            wb.parray = psa;
            int ok = 1;
            for (int c = 0; c < chunks; c++) {
                BYTE *p = NULL;
                if (SafeArrayAccessData(psa, (void **)&p) != S_OK) { ok = 0; break; }
                for (int j = 0; j < chunk_sz; j++) p[j] = (BYTE)((c + j) & 0xFF);
                SafeArrayUnaccessData(psa);
                if (stm->lpVtbl->Write(stm, wb) != S_OK) { ok = 0; break; }
            }
            CHECK(ok);
            SafeArrayDestroy(psa);
        }
        LONG_PTR sz = 0;
        CHECK(stm->lpVtbl->get_Size(stm, &sz) == S_OK && sz == (LONG_PTR)(chunks * chunk_sz));
        CHECK(stm->lpVtbl->put_Position(stm, 0) == S_OK);
        VARIANT rb;
        VariantInit(&rb);
        CHECK(stm->lpVtbl->Read(stm, -1, &rb) == S_OK && rb.vt == (VT_ARRAY | VT_UI1) && rb.parray != NULL);
        if (rb.vt == (VT_ARRAY | VT_UI1) && rb.parray) {
            BYTE *rp = NULL;
            CHECK(SafeArrayAccessData(rb.parray, (void **)&rp) == S_OK);
            int match = 1;
            for (int c = 0; c < chunks && match; c++) {
                for (int j = 0; j < chunk_sz; j++) {
                    if (rp[c * chunk_sz + j] != (BYTE)((c + j) & 0xFF)) { match = 0; break; }
                }
            }
            CHECK(match);
            SafeArrayUnaccessData(rb.parray);
        }
        VariantClear(&rb);
        stm->lpVtbl->Release(stm);
    }

    /* 2b. ADOStream::WriteText repeated text appends (SIB-UNCAP-EXACT-RESERVE :9821) + safe_read_wstr */
    stm = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&stm) == S_OK);
    if (stm) {
        VARIANT empty;
        VariantInit(&empty);
        BSTR cs = SysAllocString(L"utf-8");
        CHECK(stm->lpVtbl->put_Type(stm, 2) == S_OK);
        CHECK(stm->lpVtbl->put_Charset(stm, cs) == S_OK);
        /* Faulting pointer into safe_read_wstr must fail cleanly with E_INVALIDARG */
        CHECK(stm->lpVtbl->put_Charset(stm, (BSTR)(uintptr_t)0x1000) == E_INVALIDARG);
        SysFreeString(cs);
        CHECK(stm->lpVtbl->Open(stm, empty, 0, 0, NULL, NULL) == S_OK);

        const int tchunks = 2000;
        const int tlen = 256;
        WCHAR piece[256];
        for (int i = 0; i < tlen; i++) piece[i] = (WCHAR)('A' + (i % 26));
        BSTR bpiece = SysAllocStringLen(piece, tlen);
        CHECK(bpiece != NULL);
        if (bpiece) {
            int ok = 1;
            for (int c = 0; c < tchunks; c++) {
                if (stm->lpVtbl->WriteText(stm, bpiece, 0) != S_OK) { ok = 0; break; }
            }
            CHECK(ok);
            SysFreeString(bpiece);
        }
        LONG_PTR sz = 0;
        CHECK(stm->lpVtbl->get_Size(stm, &sz) == S_OK && sz == (LONG_PTR)(tchunks * tlen));
        CHECK(stm->lpVtbl->put_Position(stm, 0) == S_OK);
        BSTR out_txt = NULL;
        CHECK(stm->lpVtbl->ReadText(stm, -1, &out_txt) == S_OK && out_txt != NULL);
        if (out_txt) {
            CHECK(SysStringLen(out_txt) == (UINT)(tchunks * tlen));
            CHECK(memcmp(out_txt, piece, tlen * sizeof(WCHAR)) == 0);
            CHECK(memcmp(out_txt + (tchunks - 1) * tlen, piece, tlen * sizeof(WCHAR)) == 0);
            SysFreeString(out_txt);
        }
        stm->lpVtbl->Release(stm);
    }

    /* 2c. SpObjectTokenEnumBuilder::AddTokens repeated appends (SIB-UNCAP-EXACT-RESERVE :16457) */
    T_SpTokEnum *eb = NULL;
    CHECK(CoCreateInstance(&CLSID_SpObjectTokenEnum_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_ISpObjectTokenEnumBuilder_, (void **)&eb) == S_OK);
    if (eb) {
        ProbeUnk tok = { &kProbeUnkVtbl, 1, kStaticGuestIid, 0, 0, 0, NULL };
        void *ptok = &tok;
        CHECK(eb->lpVtbl->SetAttribs(eb, NULL, NULL) == S_OK);
        const ULONG ntok = 2000;
        int ok = 1;
        for (ULONG i = 0; i < ntok; i++) {
            if (eb->lpVtbl->AddTokens(eb, 1, &ptok) != S_OK) { ok = 0; break; }
        }
        CHECK(ok);
        ULONG cnt = 0;
        CHECK(eb->lpVtbl->GetCount(eb, &cnt) == S_OK && cnt == ntok);
        CHECK(tok.refs == (LONG)(ntok + 1));
        eb->lpVtbl->Release(eb);
        CHECK(tok.refs == 1);
    }

    /* 2d. SpStream::Write repeated appends (SIB-UNCAP-EXACT-RESERVE :17933) */
    T_SpStream *sp = NULL;
    CHECK(CoCreateInstance(&CLSID_SpStream_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_, (void **)&sp) == S_OK);
    if (sp) {
        CHECK(sp->lpVtbl->BindToFile(sp, L"mem_post159.wav", 0, NULL, NULL, 0) == S_OK);
        const int chunks = 2000;
        const int chunk_sz = 512;
        BYTE wbuf[512];
        int ok = 1;
        for (int c = 0; c < chunks; c++) {
            for (int j = 0; j < chunk_sz; j++) wbuf[j] = (BYTE)((c * 3 + j) & 0xFF);
            ULONG wr = 0;
            if (sp->lpVtbl->Write(sp, wbuf, (ULONG)chunk_sz, &wr) != S_OK || wr != (ULONG)chunk_sz) {
                ok = 0; break;
            }
        }
        CHECK(ok);
        STATSTG st;
        memset(&st, 0, sizeof(st));
        CHECK(sp->lpVtbl->Stat(sp, &st, 1) == S_OK && st.cbSize.QuadPart == (ULONGLONG)(chunks * chunk_sz));
        LARGE_INTEGER zero; zero.QuadPart = 0;
        ULARGE_INTEGER np; np.QuadPart = 999;
        CHECK(sp->lpVtbl->Seek(sp, zero, 0, &np) == S_OK && np.QuadPart == 0);
        BYTE *rbuf = (BYTE *)malloc((size_t)(chunks * chunk_sz));
        CHECK(rbuf != NULL);
        if (rbuf) {
            ULONG rd = 0;
            CHECK(sp->lpVtbl->Read(sp, rbuf, (ULONG)(chunks * chunk_sz), &rd) == S_OK && rd == (ULONG)(chunks * chunk_sz));
            int match = 1;
            for (int c = 0; c < chunks && match; c++) {
                for (int j = 0; j < chunk_sz; j++) {
                    if (rbuf[c * chunk_sz + j] != (BYTE)((c * 3 + j) & 0xFF)) { match = 0; break; }
                }
            }
            CHECK(match);
            free(rbuf);
        }
        sp->lpVtbl->Release(sp);
    }

    /* 2e. OLEDB_CONVERSIONLIBRARY read_src_wstr / format_src_wstr (SIB-STR-RESERVE-2X :10766-10882) */
    T_DataConvert *dc = NULL;
    CHECK(CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIB_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IDataConvert_, (void **)&dc) == S_OK);
    if (dc) {
        const size_t nch = 40000; /* 80 KiB UTF-16 */
        WCHAR *src_w = (WCHAR *)malloc((nch + 1) * sizeof(WCHAR));
        WCHAR *dst_w = (WCHAR *)malloc((nch + 1) * sizeof(WCHAR));
        char *src_a = (char *)malloc(70001);
        WCHAR *dst_aw = (WCHAR *)malloc(70001 * sizeof(WCHAR));
        CHECK(src_w && dst_w && src_a && dst_aw);
        if (src_w && dst_w && src_a && dst_aw) {
            for (size_t i = 0; i < nch; i++) src_w[i] = (WCHAR)('a' + (i % 26));
            src_w[nch] = 0;
            ULONG_PTR dlen = 0;
            DWORD dstat = 99;
            CHECK(dc->lpVtbl->DataConvert(dc, 130 /* WSTR */, 130 /* WSTR */, (ULONG_PTR)(nch * 2),
                                          &dlen, src_w, dst_w, (ULONG_PTR)((nch + 1) * 2), 0, &dstat, 0, 0, 0) == S_OK);
            CHECK(dstat == 0 && dlen == (ULONG_PTR)(nch * 2) && memcmp(src_w, dst_w, nch * 2) == 0);

            /* BSTR -> WSTR */
            BSTR bsrc = SysAllocStringLen(src_w, (UINT)nch);
            CHECK(bsrc != NULL);
            if (bsrc) {
                memset(dst_w, 0, (nch + 1) * sizeof(WCHAR));
                dlen = 0; dstat = 99;
                CHECK(dc->lpVtbl->DataConvert(dc, 8 /* BSTR */, 130 /* WSTR */, sizeof(BSTR),
                                              &dlen, &bsrc, dst_w, (ULONG_PTR)((nch + 1) * 2), 0, &dstat, 0, 0, 0) == S_OK);
                CHECK(dstat == 0 && dlen == (ULONG_PTR)(nch * 2) && memcmp(src_w, dst_w, nch * 2) == 0);
                SysFreeString(bsrc);
            }

            /* STR -> WSTR (>64 KiB) */
            for (size_t i = 0; i < 70000; i++) src_a[i] = (char)('0' + (i % 10));
            src_a[70000] = 0;
            dlen = 0; dstat = 99;
            CHECK(dc->lpVtbl->DataConvert(dc, 129 /* STR */, 130 /* WSTR */, 70000,
                                          &dlen, src_a, dst_aw, 70001 * sizeof(WCHAR), 0, &dstat, 0, 0, 0) == S_OK);
            CHECK(dstat == 0 && dlen == 70000 * sizeof(WCHAR) && dst_aw[0] == L'0' && dst_aw[69999] == L'9');

            /* BYTES -> WSTR hex */
            BYTE raw[16] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };
            WCHAR hex_out[64] = { 0 };
            dlen = 0; dstat = 99;
            CHECK(dc->lpVtbl->DataConvert(dc, 128 /* BYTES */, 130 /* WSTR */, sizeof(raw),
                                          &dlen, raw, hex_out, sizeof(hex_out), 0, &dstat, 0, 0, 0) == S_OK);
            CHECK(dstat == 0 && dlen == 32 * sizeof(WCHAR) &&
                  wcscmp(hex_out, L"0123456789ABCDEFFEDCBA9876543210") == 0);

            /* STR -> STR (>64 KiB + invalid pointer) */
            char *dst_a = (char *)malloc(70001);
            CHECK(dst_a != NULL);
            if (dst_a) {
                memset(dst_a, 0, 70001);
                dlen = 0; dstat = 99;
                CHECK(dc->lpVtbl->DataConvert(dc, 129 /* STR */, 129 /* STR */, 70000,
                                              &dlen, src_a, dst_a, 70001, 0, &dstat, 0, 0, 0) == S_OK);
                CHECK(dstat == 0 && dlen == 70000 && memcmp(src_a, dst_a, 70000) == 0 && dst_a[70000] == 0);
                CHECK(dc->lpVtbl->DataConvert(dc, 129, 129, 16, &dlen, (void *)(uintptr_t)0x1000,
                                              dst_a, 64, 0, &dstat, 0, 0, 0) == E_INVALIDARG);

                /* WSTR -> STR (>64 KiB) */
                memset(dst_a, 0, 70001);
                dlen = 0; dstat = 99;
                CHECK(dc->lpVtbl->DataConvert(dc, 130 /* WSTR */, 129 /* STR */, (ULONG_PTR)(nch * 2),
                                              &dlen, src_w, dst_a, 70001, 0, &dstat, 0, 0, 0) == S_OK);
                CHECK(dstat == 0 && dlen == (ULONG_PTR)nch && dst_a[0] == 'a' && dst_a[nch - 1] == (char)('a' + ((nch - 1) % 26)));
                free(dst_a);
            }

            /* Invalid pointers fail cleanly with E_INVALIDARG */
            CHECK(dc->lpVtbl->DataConvert(dc, 130, 130, 16, &dlen, (void *)(uintptr_t)0x1000,
                                          dst_w, 64, 0, &dstat, 0, 0, 0) == E_INVALIDARG);
            CHECK(dc->lpVtbl->DataConvert(dc, 129, 130, 16, &dlen, (void *)(uintptr_t)0x1000,
                                          dst_w, 64, 0, &dstat, 0, 0, 0) == E_INVALIDARG);
        }
        free(src_w); free(dst_w); free(src_a); free(dst_aw);
        dc->lpVtbl->Release(dc);
    }
}

/* ================================================================== 3. p2_web_ext string paths (SIB-STR-RESERVE-2X) */

typedef struct { void *pdata; void *ndata; } NPP_t_;
typedef struct {
    uint16_t size;
    uint16_t version;
    int16_t (__cdecl *newp)(char *, NPP_t_ *, uint16_t, int16_t, char **, char **, void *);
    int16_t (__cdecl *destroy)(NPP_t_ *, void **);
    void *rest[16];
} NPPluginFuncs_;

static void test_p2_web_ext_strings(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    HMODULE hbcp = LoadLibraryA("bcp47langs.dll");
    HMODULE hiert = LoadLibraryA("iertutil.dll");
    HMODULE hnp = LoadLibraryA("npmshtml.dll");
    CHECK(hcb && hbcp && hiert && hnp);
    if (!hcb || !hbcp || !hiert || !hnp) return;

    typedef HRESULT (WINAPI *pWinCreateStr)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *pWinDeleteStr)(void *);
    typedef const WCHAR *(WINAPI *pWinGetRaw)(void *, UINT32 *);
    typedef HRESULT (WINAPI *pMuiForm)(void *, WCHAR, void **);
    typedef HRESULT (WINAPI *pResolveLangs)(void *, void *, WCHAR, void **);
    typedef HRESULT (WINAPI *pFontFallback)(const WCHAR *, SIZE_T, WCHAR *, SIZE_T *);
    typedef HRESULT (WINAPI *pCreateUriMb)(const char *, DWORD, DWORD, DWORD, DWORD_PTR, void **);
    typedef int16_t (WINAPI *pNpGetEntryPoints)(NPPluginFuncs_ *);

    pWinCreateStr fnCreateStr = (pWinCreateStr)GetProcAddress(hcb, "WindowsCreateString");
    pWinDeleteStr fnDeleteStr = (pWinDeleteStr)GetProcAddress(hcb, "WindowsDeleteString");
    pWinGetRaw fnGetRaw = (pWinGetRaw)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    pMuiForm fnMui = (pMuiForm)GetProcAddress(hbcp, "LanguageListAsMuiForm");
    pResolveLangs fnResolve = (pResolveLangs)GetProcAddress(hbcp, "ResolveLanguages");
    pFontFallback fnFallback = (pFontFallback)GetProcAddress(hbcp, "GetFontFallbackLanguageList");
    pCreateUriMb fnCreateUriMb = (pCreateUriMb)GetProcAddress(hiert, "CreateUriFromMultiByteString");
    pNpGetEntryPoints fnNpEntry = (pNpGetEntryPoints)GetProcAddress(hnp, "NP_GetEntryPoints");
    CHECK(fnCreateStr && fnDeleteStr && fnGetRaw && fnMui && fnResolve && fnFallback && fnCreateUriMb && fnNpEntry);
    if (!fnCreateStr || !fnDeleteStr || !fnGetRaw || !fnMui || !fnResolve || !fnFallback || !fnCreateUriMb || !fnNpEntry)
        return;

    /* 3a. bcp47_read_hstr with >64 KiB HSTRINGs + invalid HSTRING pointer */
    const UINT32 hlen = 40000; /* 80 KiB */
    WCHAR *wbig = (WCHAR *)malloc((hlen + 1) * sizeof(WCHAR));
    CHECK(wbig != NULL);
    if (wbig) {
        for (UINT32 i = 0; i < hlen; i++) wbig[i] = (i % 6 == 5) ? L';' : (WCHAR)(L'a' + (i % 26));
        wbig[hlen] = 0;
        void *hs = NULL, *hout = NULL;
        CHECK(fnCreateStr(wbig, hlen, &hs) == S_OK && hs != NULL);
        if (hs) {
            CHECK(fnMui(hs, L';', &hout) == S_OK && hout != NULL);
            if (hout) {
                UINT32 olen = 0;
                const WCHAR *op = fnGetRaw(hout, &olen);
                CHECK(olen == hlen && op && memcmp(op, wbig, hlen * sizeof(WCHAR)) == 0);
                fnDeleteStr(hout);
            }
            hout = NULL;
            CHECK(fnResolve(hs, NULL, L';', &hout) == S_OK && hout != NULL);
            if (hout) {
                UINT32 olen = 0;
                const WCHAR *op = fnGetRaw(hout, &olen);
                CHECK(olen == hlen && op && memcmp(op, wbig, hlen * sizeof(WCHAR)) == 0);
                fnDeleteStr(hout);
            }
            fnDeleteStr(hs);
        }
        /* Invalid HSTRING pointer fails cleanly */
        hout = NULL;
        CHECK(fnMui((void *)(uintptr_t)0x1000, L';', &hout) == E_INVALIDARG);
        free(wbig);
    }

    /* 3b. read_guest_wstr_web via GetFontFallbackLanguageList */
    WCHAR fb[64] = { 0 };
    SIZE_T req = 0;
    CHECK(fnFallback(L"fr-FR", 64, fb, &req) == S_OK && wcscmp(fb, L"fr-FR;en-US") == 0);
    CHECK(fnFallback((const WCHAR *)(uintptr_t)0x1000, 64, fb, &req) == E_INVALIDARG);

    /* 3c. read_guest_astr_web + acp_to_u16_web via CreateUriFromMultiByteString (>64 KiB URI + bad ptr) */
    const size_t ulen = 70000;
    char *big_uri = (char *)malloc(ulen + 32);
    CHECK(big_uri != NULL);
    if (big_uri) {
        memcpy(big_uri, "https://example.com/", 20);
        for (size_t i = 0; i < ulen; i++) big_uri[20 + i] = (char)('a' + (i % 26));
        big_uri[20 + ulen] = 0;
        IUnknown *uri = NULL;
        CHECK(fnCreateUriMb(big_uri, 0, 0, 0, 0, (void **)&uri) == S_OK && uri != NULL);
        if (uri) IUnknown_Release(uri);
        uri = NULL;
        CHECK(fnCreateUriMb((const char *)(uintptr_t)0x1000, 0, 0, 0, 0, (void **)&uri) == E_INVALIDARG);
        free(big_uri);
    }

    /* 3d. read_guest_astr_web via npmshtml NP_GetEntryPoints -> newp (>64 KiB MIME) */
    NPPluginFuncs_ funcs;
    memset(&funcs, 0, sizeof(funcs));
    funcs.size = sizeof(funcs);
    CHECK(fnNpEntry(&funcs) == 0 && funcs.newp != NULL && funcs.destroy != NULL);
    if (funcs.newp && funcs.destroy) {
        char *mime = (char *)malloc(70001);
        CHECK(mime != NULL);
        if (mime) {
            memcpy(mime, "text/", 5);
            memset(mime + 5, 'x', 69995);
            mime[70000] = 0;
            NPP_t_ inst = { NULL, NULL };
            CHECK(funcs.newp(mime, &inst, 1, 0, NULL, NULL, NULL) == 0 && inst.pdata != NULL);
            CHECK(funcs.destroy(&inst, NULL) == 0 && inst.pdata == NULL);
            free(mime);
        }
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_mf_attr_getunknown();
    test_p4_com_appends_and_strings();
    test_p2_web_ext_strings();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_POST159_COM_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_POST159_COM_1440 OK\n");
    return 0;
}
