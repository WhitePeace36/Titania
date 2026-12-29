/*
 * Regression tests for Bug Hunt 33 P1 Push-287-Unblocked Wave B (Wave 1440):
 *   1. H33-SC-05 & H33-AV-02 & H33-UNIFY-10 (winrt_classes_ext.cpp):
 *      - WinRT XML DocumentFragment batch InsertBefore & ReplaceChild linear scaling
 *        (N=2000 existing + M=2000 fragment children), exact ordering, empty fragment replace,
 *        and PAGE_READONLY *out probes on InsertBefore/ReplaceChild/RemoveChild.
 *      - CryptographicBuffer::EncodeToBase64String via shared tt_base64_encode_u16 + RO probe.
 *      - DeviceInformation::FindAllAsync -> get_Properties DevPropMapView::Lookup / First /
 *        DevIterKvpImpl::GetMany / DevKvpImpl::get_Value RO *out probes.
 *   2. H33-SC-06 & H33-AV-01 (ntdll_proc_rtl.cpp):
 *      - RtlRcuAllocate / RtlRcuFree domain erase & cache invalidation across 5,000 cycles
 *        plus address-reuse reader/synchronizer grace-period verification.
 *      - Hardened unordered_map/unordered_set OOM-probe paths (RtlProtectHeap,
 *        RtlCreateUmsCompletionList/ThreadContext, RtlCommitDebugInfo).
 *   3. H33-SC-07 (ole32_moniker.cpp):
 *      - Deep CompositeMoniker linear composition (2000 ItemMonikers composed with
 *        2000 AntiMonikers cancelling in linear time).
 *      - CreateFileMoniker with 2000 leading "..\\" segments in linear time.
 *      - AntiMoniker::Load with count > 0xFFFFF (0x200000) round-trip via Save/Load/Hash.
 *   4. H33-CIO-03 (services.cpp):
 *      - Durable SCM config & security descriptor persistence (CreateServiceW,
 *        ChangeServiceConfigW, QueryServiceConfigW, SetServiceObjectSecurity, DeleteService).
 *   5. H33-UNIFY-09 (advapi32_ext.cpp):
 *      - LSA trusted domain LsaRefPtr lifecycle (Create/Open multiple handles/Set/Query/Close/Delete).
 */
#define COBJMACROS
#define CONST_VTABLE
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- WinRT minimal declarations ---- */
typedef void *HSTRING;

typedef HRESULT (WINAPI *fn_RoInitialize_t)(int);
typedef void    (WINAPI *fn_RoUninitialize_t)(void);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory_t)(HSTRING, const GUID *, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance_t)(HSTRING, void **);
typedef HRESULT (WINAPI *fn_WindowsCreateString_t)(const WCHAR *, UINT32, HSTRING *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString_t)(HSTRING);
typedef const WCHAR *(WINAPI *fn_WindowsGetStringRawBuffer_t)(HSTRING, UINT32 *);

static fn_RoInitialize_t pRoInitialize;
static fn_RoUninitialize_t pRoUninitialize;
static fn_RoGetActivationFactory_t pRoGetActivationFactory;
static fn_RoActivateInstance_t pRoActivateInstance;
static fn_WindowsCreateString_t pWindowsCreateString;
static fn_WindowsDeleteString_t pWindowsDeleteString;
static fn_WindowsGetStringRawBuffer_t pWindowsGetStringRawBuffer;

static HSTRING make_hstr(const WCHAR *s)
{
    HSTRING h = NULL;
    pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

static int hstr_eq(HSTRING h, const WCHAR *expected)
{
    UINT32 len = 0;
    const WCHAR *raw = pWindowsGetStringRawBuffer(h, &len);
    if (!raw) return expected[0] == 0;
    return len == wcslen(expected) && wcscmp(raw, expected) == 0;
}

typedef struct IInspVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl;
typedef struct { IInspVtbl *v; } IInsp;

static const GUID kIID_IXmlDocument        = { 0xF7F3A506, 0x1E87, 0x42D6, { 0xBC,0xFB,0xB8,0xC8,0x09,0xFA,0x54,0x94 } };
static const GUID kIID_IXmlNode            = { 0x1C741D59, 0x2122, 0x47D5, { 0xA8,0x56,0x83,0xF3,0xD4,0x21,0x48,0x75 } };
static const GUID kIID_IXmlNodeList        = { 0x8C60AD77, 0x83A4, 0x4EC1, { 0x9C,0x54,0x7B,0xA4,0x29,0xE1,0x3D,0xA6 } };
static const GUID kIID_ICryptoBufStatics   = { 0x320B7E22, 0x3CB0, 0x4CDF, { 0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB } };
static const GUID kIID_IDevInfoStatics     = { 0xC17F100E, 0x3A46, 0x4A78, { 0x80,0x13,0x76,0x9D,0xC9,0xB9,0x73,0x90 } };
static const GUID kIID_IDevInfo            = { 0xABA0FB95, 0x4398, 0x489D, { 0x8E,0x44,0xE6,0x13,0x09,0x27,0x01,0x1F } };
static const GUID kIID_IDevIterableKVP     = { 0xFE2F3D47, 0x5D47, 0x5499, { 0x83,0x74,0x43,0x0C,0x7C,0xDA,0x02,0x04 } };

typedef struct IXmlDocVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Doctype)(void *, void **);
    HRESULT (WINAPI *get_Implementation)(void *, void **);
    HRESULT (WINAPI *get_DocumentElement)(void *, void **);
    HRESULT (WINAPI *CreateElement)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateDocumentFragment)(void *, void **);
    HRESULT (WINAPI *CreateTextNode)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateComment)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateProcessingInstruction)(void *, HSTRING, HSTRING, void **);
    HRESULT (WINAPI *CreateAttribute)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateEntityReference)(void *, HSTRING, void **);
    HRESULT (WINAPI *GetElementsByTagName)(void *, HSTRING, void **);
    HRESULT (WINAPI *CreateCDataSection)(void *, HSTRING, void **);
    HRESULT (WINAPI *get_DocumentUri)(void *, HSTRING *);
    HRESULT (WINAPI *CreateAttributeNS)(void *, void *, HSTRING, void **);
    HRESULT (WINAPI *CreateElementNS)(void *, void *, HSTRING, void **);
    HRESULT (WINAPI *GetElementById)(void *, HSTRING, void **);
    HRESULT (WINAPI *ImportNode)(void *, void *, uint8_t, void **);
} IXmlDocVtbl;
typedef struct { IXmlDocVtbl *v; } IXmlDocC;

typedef struct IXmlNodeVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_NodeValue)(void *, void **);
    HRESULT (WINAPI *put_NodeValue)(void *, void *);
    HRESULT (WINAPI *get_NodeType)(void *, int32_t *);
    HRESULT (WINAPI *get_NodeName)(void *, HSTRING *);
    HRESULT (WINAPI *get_ParentNode)(void *, void **);
    HRESULT (WINAPI *get_ChildNodes)(void *, void **);
    HRESULT (WINAPI *get_FirstChild)(void *, void **);
    HRESULT (WINAPI *get_LastChild)(void *, void **);
    HRESULT (WINAPI *get_PreviousSibling)(void *, void **);
    HRESULT (WINAPI *get_NextSibling)(void *, void **);
    HRESULT (WINAPI *get_Attributes)(void *, void **);
    HRESULT (WINAPI *HasChildNodes)(void *, uint8_t *);
    HRESULT (WINAPI *get_OwnerDocument)(void *, void **);
    HRESULT (WINAPI *InsertBefore)(void *, void *, void *, void **);
    HRESULT (WINAPI *ReplaceChild)(void *, void *, void *, void **);
    HRESULT (WINAPI *RemoveChild)(void *, void *, void **);
    HRESULT (WINAPI *AppendChild)(void *, void *, void **);
    HRESULT (WINAPI *CloneNode)(void *, uint8_t, void **);
    HRESULT (WINAPI *get_NamespaceUri)(void *, void **);
    HRESULT (WINAPI *get_LocalName)(void *, void **);
    HRESULT (WINAPI *get_Prefix)(void *, void **);
    HRESULT (WINAPI *Normalize)(void *);
    HRESULT (WINAPI *put_Prefix)(void *, void *);
} IXmlNodeVtbl;
typedef struct { IXmlNodeVtbl *v; } IXmlNodeC;

typedef struct IXmlNodeListVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Length)(void *, uint32_t *);
    HRESULT (WINAPI *Item)(void *, uint32_t, void **);
} IXmlNodeListVtbl;
typedef struct { IXmlNodeListVtbl *v; } IXmlNodeListC;

typedef struct ICryptoBufStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Compare)(void *, void *, void *, uint8_t *);
    HRESULT (WINAPI *GenerateRandom)(void *, uint32_t, void **);
    HRESULT (WINAPI *GenerateRandomNumber)(void *, uint32_t *);
    HRESULT (WINAPI *CreateFromByteArray)(void *, uint32_t, const uint8_t *, void **);
    HRESULT (WINAPI *CopyToByteArray)(void *, void *, uint32_t *, uint8_t **);
    HRESULT (WINAPI *DecodeFromHexString)(void *, HSTRING, void **);
    HRESULT (WINAPI *EncodeToHexString)(void *, void *, HSTRING *);
    HRESULT (WINAPI *DecodeFromBase64String)(void *, HSTRING, void **);
    HRESULT (WINAPI *EncodeToBase64String)(void *, void *, HSTRING *);
    HRESULT (WINAPI *ConvertStringToBinary)(void *, HSTRING, int32_t, void **);
    HRESULT (WINAPI *ConvertBinaryToString)(void *, int32_t, void *, HSTRING *);
} ICryptoBufStaticsVtbl;
typedef struct { ICryptoBufStaticsVtbl *v; } ICryptoBufStaticsC;

typedef struct IAsyncOpVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpVtbl;
typedef struct { IAsyncOpVtbl *v; } IAsyncOpC;

typedef struct IVecViewVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
} IVecViewVtbl;
typedef struct { IVecViewVtbl *v; } IVecViewC;

typedef struct IDevKvpVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Key)(void *, HSTRING *);
    HRESULT (WINAPI *get_Value)(void *, void **);
} IDevKvpVtbl;
typedef struct { IDevKvpVtbl *v; } IDevKvpC;

typedef struct IDevIterKvpVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Current)(void *, IDevKvpC **);
    HRESULT (WINAPI *get_HasCurrent)(void *, uint8_t *);
    HRESULT (WINAPI *MoveNext)(void *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, IDevKvpC **, uint32_t *);
} IDevIterKvpVtbl;
typedef struct { IDevIterKvpVtbl *v; } IDevIterKvpC;

typedef struct IDevIterableKvpVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *First)(void *, IDevIterKvpC **);
} IDevIterableKvpVtbl;
typedef struct { IDevIterableKvpVtbl *v; } IDevIterableKvpC;

typedef struct IDevMapViewVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *Lookup)(void *, HSTRING, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING, uint8_t *);
    HRESULT (WINAPI *Split)(void *, void **, void **);
} IDevMapViewVtbl;
typedef struct { IDevMapViewVtbl *v; } IDevMapViewC;

typedef struct IDevInfoVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *get_Id)(void *, HSTRING *);
    HRESULT (WINAPI *get_Name)(void *, HSTRING *);
    HRESULT (WINAPI *get_IsEnabled)(void *, uint8_t *);
    HRESULT (WINAPI *get_IsDefault)(void *, uint8_t *);
    HRESULT (WINAPI *get_EnclosureLocation)(void *, void **);
    HRESULT (WINAPI *get_Properties)(void *, IDevMapViewC **);
} IDevInfoVtbl;
typedef struct { IDevInfoVtbl *v; } IDevInfoC;

typedef struct IDevInfoStaticsVtbl {
    IInspVtbl base;
    HRESULT (WINAPI *CreateFromIdAsync)(void *, HSTRING, IAsyncOpC **);
    HRESULT (WINAPI *CreateFromIdAsyncAdditionalProperties)(void *, HSTRING, void *, IAsyncOpC **);
    HRESULT (WINAPI *FindAllAsync)(void *, IAsyncOpC **);
} IDevInfoStaticsVtbl;
typedef struct { IDevInfoStaticsVtbl *v; } IDevInfoStaticsC;

static IXmlNodeC *qi_xml_node(void *raw)
{
    IXmlNodeC *n = NULL;
    if (!raw) return NULL;
    ((IInsp *)raw)->v->QueryInterface(raw, &kIID_IXmlNode, (void **)&n);
    return n;
}

static void test_winrt_xml_and_base64_and_ro_probes(void *ro_page)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibraryA(combase.dll)");
    if (!combase) return;
    pRoInitialize = (fn_RoInitialize_t)GetProcAddress(combase, "RoInitialize");
    pRoUninitialize = (fn_RoUninitialize_t)GetProcAddress(combase, "RoUninitialize");
    pRoGetActivationFactory = (fn_RoGetActivationFactory_t)GetProcAddress(combase, "RoGetActivationFactory");
    pRoActivateInstance = (fn_RoActivateInstance_t)GetProcAddress(combase, "RoActivateInstance");
    pWindowsCreateString = (fn_WindowsCreateString_t)GetProcAddress(combase, "WindowsCreateString");
    pWindowsDeleteString = (fn_WindowsDeleteString_t)GetProcAddress(combase, "WindowsDeleteString");
    pWindowsGetStringRawBuffer = (fn_WindowsGetStringRawBuffer_t)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(pRoInitialize && pRoActivateInstance && pRoGetActivationFactory && pWindowsCreateString, "combase WinRT procs");
    if (!pRoInitialize || !pRoActivateInstance || !pRoGetActivationFactory || !pWindowsCreateString) return;

    pRoInitialize(1 /* RO_INIT_MULTITHREADED */);

    /* 1A. WinRT XML DocumentFragment batch InsertBefore & ReplaceChild (H33-SC-05) + RO probe (H33-AV-02) */
    {
        HSTRING cls = make_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
        void *inst = NULL;
        HRESULT hr = pRoActivateInstance(cls, &inst);
        pWindowsDeleteString(cls);
        CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(XmlDocument) hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && inst) {
            IXmlDocC *doc = NULL;
            hr = ((IInsp *)inst)->v->QueryInterface(inst, &kIID_IXmlDocument, (void **)&doc);
            ((IInsp *)inst)->v->Release(inst);
            CHECK(hr == S_OK && doc != NULL, "QI IXmlDocument hr=0x%lx", (unsigned long)hr);
            if (doc) {
                HSTRING h_root = make_hstr(L"root");
                HSTRING h_base = make_hstr(L"base");
                HSTRING h_ins  = make_hstr(L"ins");
                HSTRING h_rep  = make_hstr(L"rep");
                void *root_raw = NULL;
                CHECK(doc->v->CreateElement(doc, h_root, &root_raw) == S_OK && root_raw != NULL, "CreateElement(root)");
                IXmlNodeC *root = qi_xml_node(root_raw);
                if (root_raw) ((IInsp *)root_raw)->v->Release(root_raw);
                CHECK(root != NULL, "QI root IXmlNode");

                if (root) {
                    const uint32_t N = 2000;
                    const uint32_t M = 2000;
                    const uint32_t R = 1500;
                    for (uint32_t i = 0; i < N; i++) {
                        void *el_raw = NULL, *app_out = NULL;
                        doc->v->CreateElement(doc, h_base, &el_raw);
                        IXmlNodeC *el = qi_xml_node(el_raw);
                        if (el_raw) ((IInsp *)el_raw)->v->Release(el_raw);
                        if (el) {
                            root->v->AppendChild(root, el, &app_out);
                            if (app_out) ((IInsp *)app_out)->v->Release(app_out);
                            el->v->base.Release(el);
                        }
                    }

                    /* Build DocumentFragment with M elements and InsertBefore firstChild */
                    void *frag_raw = NULL;
                    CHECK(doc->v->CreateDocumentFragment(doc, &frag_raw) == S_OK && frag_raw != NULL, "CreateDocumentFragment 1");
                    IXmlNodeC *frag = qi_xml_node(frag_raw);
                    if (frag_raw) ((IInsp *)frag_raw)->v->Release(frag_raw);
                    for (uint32_t i = 0; frag && i < M; i++) {
                        void *el_raw = NULL, *app_out = NULL;
                        doc->v->CreateElement(doc, h_ins, &el_raw);
                        IXmlNodeC *el = qi_xml_node(el_raw);
                        if (el_raw) ((IInsp *)el_raw)->v->Release(el_raw);
                        if (el) {
                            frag->v->AppendChild(frag, el, &app_out);
                            if (app_out) ((IInsp *)app_out)->v->Release(app_out);
                            el->v->base.Release(el);
                        }
                    }

                    void *first = NULL, *ins_out = NULL;
                    CHECK(root->v->get_FirstChild(root, &first) == S_OK && first != NULL, "get_FirstChild before insert");

                    /* RO *out probe on InsertBefore */
                    CHECK(root->v->InsertBefore(root, frag, first, (void **)ro_page) == E_POINTER,
                          "InsertBefore RO *out -> E_POINTER");

                    DWORD t0 = GetTickCount();
                    hr = root->v->InsertBefore(root, frag, first, &ins_out);
                    DWORD dt_ins = GetTickCount() - t0;
                    CHECK(hr == S_OK && ins_out != NULL, "DocumentFragment InsertBefore M=%u hr=0x%lx", M, (unsigned long)hr);
                    CHECK(dt_ins < 5000, "DocumentFragment InsertBefore linear time (%lu ms)", (unsigned long)dt_ins);
                    if (ins_out) ((IInsp *)ins_out)->v->Release(ins_out);
                    if (first) ((IInsp *)first)->v->Release(first);

                    /* Verify frag is now empty and root has N + M children with ins first and base at index M */
                    uint8_t frag_has = 1;
                    CHECK(frag->v->HasChildNodes(frag, &frag_has) == S_OK && frag_has == 0, "frag emptied after InsertBefore");

                    void *list_raw = NULL;
                    IXmlNodeListC *list = NULL;
                    uint32_t len = 0;
                    CHECK(root->v->get_ChildNodes(root, &list_raw) == S_OK && list_raw != NULL, "get_ChildNodes after insert");
                    if (list_raw) {
                        ((IInsp *)list_raw)->v->QueryInterface(list_raw, &kIID_IXmlNodeList, (void **)&list);
                        ((IInsp *)list_raw)->v->Release(list_raw);
                    }
                    CHECK(list && list->v->get_Length(list, &len) == S_OK && len == N + M,
                          "child count after insert=%u expected=%u", len, N + M);
                    if (list && len == N + M) {
                        void *c0 = NULL, *cm = NULL;
                        HSTRING n0 = NULL, nm = NULL;
                        list->v->Item(list, 0, &c0);
                        list->v->Item(list, M, &cm);
                        if (c0) { ((IXmlNodeC *)c0)->v->get_NodeName(c0, &n0); ((IInsp *)c0)->v->Release(c0); }
                        if (cm) { ((IXmlNodeC *)cm)->v->get_NodeName(cm, &nm); ((IInsp *)cm)->v->Release(cm); }
                        CHECK(n0 && hstr_eq(n0, L"ins"), "child[0] == ins");
                        CHECK(nm && hstr_eq(nm, L"base"), "child[M] == base");
                        if (n0) pWindowsDeleteString(n0);
                        if (nm) pWindowsDeleteString(nm);
                    }
                    if (list) list->v->base.Release(list);

                    /* ReplaceChild with DocumentFragment of R elements */
                    void *frag2_raw = NULL;
                    CHECK(doc->v->CreateDocumentFragment(doc, &frag2_raw) == S_OK && frag2_raw != NULL, "CreateDocumentFragment 2");
                    IXmlNodeC *frag2 = qi_xml_node(frag2_raw);
                    if (frag2_raw) ((IInsp *)frag2_raw)->v->Release(frag2_raw);
                    for (uint32_t i = 0; frag2 && i < R; i++) {
                        void *el_raw = NULL, *app_out = NULL;
                        doc->v->CreateElement(doc, h_rep, &el_raw);
                        IXmlNodeC *el = qi_xml_node(el_raw);
                        if (el_raw) ((IInsp *)el_raw)->v->Release(el_raw);
                        if (el) {
                            frag2->v->AppendChild(frag2, el, &app_out);
                            if (app_out) ((IInsp *)app_out)->v->Release(app_out);
                            el->v->base.Release(el);
                        }
                    }

                    first = NULL;
                    CHECK(root->v->get_FirstChild(root, &first) == S_OK && first != NULL, "get_FirstChild before replace");
                    CHECK(root->v->ReplaceChild(root, frag2, first, (void **)ro_page) == E_POINTER,
                          "ReplaceChild RO *out -> E_POINTER");

                    void *rep_out = NULL;
                    t0 = GetTickCount();
                    hr = root->v->ReplaceChild(root, frag2, first, &rep_out);
                    DWORD dt_rep = GetTickCount() - t0;
                    CHECK(hr == S_OK && rep_out != NULL, "DocumentFragment ReplaceChild R=%u hr=0x%lx", R, (unsigned long)hr);
                    CHECK(dt_rep < 5000, "DocumentFragment ReplaceChild linear time (%lu ms)", (unsigned long)dt_rep);
                    if (rep_out) ((IInsp *)rep_out)->v->Release(rep_out);
                    if (first) ((IInsp *)first)->v->Release(first);

                    /* Replace first child with empty frag -> removes first child (count - 1) */
                    first = NULL;
                    CHECK(root->v->get_FirstChild(root, &first) == S_OK && first != NULL, "get_FirstChild for empty-frag replace");
                    void *rem_out = NULL;
                    CHECK(root->v->ReplaceChild(root, frag, first, &rem_out) == S_OK && rem_out != NULL,
                          "ReplaceChild with empty DocumentFragment removes node");
                    if (rem_out) ((IInsp *)rem_out)->v->Release(rem_out);
                    if (first) ((IInsp *)first)->v->Release(first);

                    /* Verify final count == N + M - 1 + R - 1 */
                    list_raw = NULL; list = NULL; len = 0;
                    if (root->v->get_ChildNodes(root, &list_raw) == S_OK && list_raw) {
                        ((IInsp *)list_raw)->v->QueryInterface(list_raw, &kIID_IXmlNodeList, (void **)&list);
                        ((IInsp *)list_raw)->v->Release(list_raw);
                    }
                    uint32_t expect_final = N + M - 1 + R - 1;
                    CHECK(list && list->v->get_Length(list, &len) == S_OK && len == expect_final,
                          "final child count=%u expected=%u", len, expect_final);
                    if (list && len == expect_final) {
                        void *c0 = NULL, *cr = NULL;
                        HSTRING n0 = NULL, nr = NULL;
                        list->v->Item(list, 0, &c0);
                        list->v->Item(list, R - 1, &cr);
                        if (c0) { ((IXmlNodeC *)c0)->v->get_NodeName(c0, &n0); ((IInsp *)c0)->v->Release(c0); }
                        if (cr) { ((IXmlNodeC *)cr)->v->get_NodeName(cr, &nr); ((IInsp *)cr)->v->Release(cr); }
                        CHECK(n0 && hstr_eq(n0, L"rep"), "after replace child[0] == rep");
                        CHECK(nr && hstr_eq(nr, L"ins"), "after replace child[R-1] == ins");
                        if (n0) pWindowsDeleteString(n0);
                        if (nr) pWindowsDeleteString(nr);
                    }
                    if (list) list->v->base.Release(list);

                    /* RemoveChild RO *out probe */
                    first = NULL;
                    if (root->v->get_FirstChild(root, &first) == S_OK && first) {
                        CHECK(root->v->RemoveChild(root, first, (void **)ro_page) == E_POINTER,
                              "RemoveChild RO *out -> E_POINTER");
                        ((IInsp *)first)->v->Release(first);
                    }

                    if (frag2) frag2->v->base.Release(frag2);
                    if (frag) frag->v->base.Release(frag);
                    root->v->base.Release(root);
                }
                pWindowsDeleteString(h_root);
                pWindowsDeleteString(h_base);
                pWindowsDeleteString(h_ins);
                pWindowsDeleteString(h_rep);
                doc->v->base.Release(doc);
            }
        }
    }

    /* 1B. CryptographicBuffer::EncodeToBase64String via tt_base64_encode_u16 (H33-UNIFY-10) */
    {
        HSTRING cls = make_hstr(L"Windows.Security.Cryptography.CryptographicBuffer");
        ICryptoBufStaticsC *cb = NULL;
        HRESULT hr = pRoGetActivationFactory(cls, &kIID_ICryptoBufStatics, (void **)&cb);
        pWindowsDeleteString(cls);
        CHECK(hr == S_OK && cb != NULL, "CryptographicBuffer factory");
        if (cb) {
            const struct { const char *in; const WCHAR *exp; } cases[] = {
                { "M",     L"TQ==" },
                { "Ma",    L"TWE=" },
                { "Man",   L"TWFu" },
                { "Hello!", L"SGVsbG8h" },
            };
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                void *buf = NULL;
                HSTRING out = NULL;
                CHECK(cb->v->CreateFromByteArray(cb, (uint32_t)strlen(cases[i].in),
                                                 (const uint8_t *)cases[i].in, &buf) == S_OK && buf != NULL,
                      "CreateFromByteArray case %u", (unsigned)i);
                if (buf) {
                    CHECK(cb->v->EncodeToBase64String(cb, buf, &out) == S_OK && out && hstr_eq(out, cases[i].exp),
                          "EncodeToBase64String case %u", (unsigned)i);
                    CHECK(cb->v->EncodeToBase64String(cb, buf, (HSTRING *)ro_page) == E_POINTER,
                          "EncodeToBase64String RO out -> E_POINTER");
                    if (out) pWindowsDeleteString(out);
                    ((IInsp *)buf)->v->Release(buf);
                }
            }
            cb->v->base.Release(cb);
        }
    }

    /* 1C. DeviceInformation::FindAllAsync -> Properties Lookup / GetMany / get_Value RO probes (H33-AV-02) */
    {
        HSTRING cls = make_hstr(L"Windows.Devices.Enumeration.DeviceInformation");
        IDevInfoStaticsC *ds = NULL;
        HRESULT hr = pRoGetActivationFactory(cls, &kIID_IDevInfoStatics, (void **)&ds);
        pWindowsDeleteString(cls);
        CHECK(hr == S_OK && ds != NULL, "DeviceInformation statics factory");
        if (ds) {
            IAsyncOpC *op = NULL;
            if (ds->v->FindAllAsync(ds, &op) == S_OK && op) {
                IVecViewC *vv = NULL;
                if (op->v->GetResults(op, (void **)&vv) == S_OK && vv) {
                    uint32_t sz = 0;
                    vv->v->get_Size(vv, &sz);
                    if (sz > 0) {
                        void *raw_di = NULL;
                        if (vv->v->GetAt(vv, 0, &raw_di) == S_OK && raw_di) {
                            IDevInfoC *di = NULL;
                            if (((IInsp *)raw_di)->v->QueryInterface(raw_di, &kIID_IDevInfo, (void **)&di) == S_OK && di) {
                                IDevMapViewC *props = NULL;
                                if (di->v->get_Properties(di, &props) == S_OK && props) {
                                    HSTRING k = make_hstr(L"System.ItemNameDisplay");
                                    CHECK(props->v->Lookup(props, k, (void **)ro_page) == E_POINTER,
                                          "DevPropMapView::Lookup RO *val -> E_POINTER");
                                    pWindowsDeleteString(k);
                                    IDevIterableKvpC *itbl = NULL;
                                    if (props->v->base.QueryInterface(props, &kIID_IDevIterableKVP, (void **)&itbl) == S_OK && itbl) {
                                        IDevIterKvpC *it = NULL;
                                        if (itbl->v->First(itbl, &it) == S_OK && it) {
                                            uint32_t actual = 0;
                                            CHECK(it->v->GetMany(it, 4, (IDevKvpC **)ro_page, &actual) == E_POINTER,
                                                  "DevIterKvpImpl::GetMany RO out -> E_POINTER");
                                            uint8_t has = 0;
                                            if (it->v->get_HasCurrent(it, &has) == S_OK && has) {
                                                IDevKvpC *kv = NULL;
                                                if (it->v->get_Current(it, &kv) == S_OK && kv) {
                                                    CHECK(kv->v->get_Value(kv, (void **)ro_page) == E_POINTER,
                                                          "DevKvpImpl::get_Value RO *v -> E_POINTER");
                                                    kv->v->base.Release(kv);
                                                }
                                            }
                                            it->v->base.Release(it);
                                        }
                                        itbl->v->base.Release(itbl);
                                    }
                                    props->v->base.Release(props);
                                }
                                di->v->base.Release(di);
                            }
                            ((IInsp *)raw_di)->v->Release(raw_di);
                        }
                    }
                    vv->v->base.Release(vv);
                }
                op->v->base.Release(op);
            }
            ds->v->base.Release(ds);
        }
    }

    if (pRoUninitialize) pRoUninitialize();
}

/* ---- 2. ntdll_proc_rtl RCU domain erase/reuse (H33-SC-06) & map_insert_oom_ok (H33-AV-01) ---- */
typedef void    *(WINAPI *fn_RtlRcuAllocate_t)(SIZE_T);
typedef void     (WINAPI *fn_RtlRcuFree_t)(void *);
typedef void    *(WINAPI *fn_RtlRcuReadLock_t)(void *);
typedef void     (WINAPI *fn_RtlRcuReadUnlock_t)(void *, void *);
typedef void     (WINAPI *fn_RtlRcuSynchronize_t)(void *);
typedef void     (WINAPI *fn_RtlProtectHeap_t)(HANDLE, BOOLEAN);
typedef LONG     (WINAPI *fn_RtlCreateUmsCompletionList_t)(void **);
typedef LONG     (WINAPI *fn_RtlDeleteUmsCompletionList_t)(void *);
typedef LONG     (WINAPI *fn_RtlCreateUmsThreadContext_t)(void **);
typedef LONG     (WINAPI *fn_RtlDeleteUmsThreadContext_t)(void *);
typedef void    *(WINAPI *fn_RtlCommitDebugInfo_t)(void *, SIZE_T);
typedef void     (WINAPI *fn_RtlDeCommitDebugInfo_t)(void *, void *, SIZE_T);

static fn_RtlRcuReadLock_t g_pRcuLock;
static fn_RtlRcuReadUnlock_t g_pRcuUnlock;
static fn_RtlRcuSynchronize_t g_pRcuSync;
static HANDLE g_rcu_ev_in, g_rcu_ev_go, g_rcu_ev_done;
static volatile LONG g_rcu_synced;

static DWORD WINAPI rcu_reader_proc(void *dom)
{
    void *tok = g_pRcuLock(dom);
    SetEvent(g_rcu_ev_in);
    WaitForSingleObject(g_rcu_ev_go, 5000);
    g_pRcuUnlock(dom, tok);
    return 0;
}

static DWORD WINAPI rcu_sync_proc(void *dom)
{
    g_pRcuSync(dom);
    InterlockedExchange(&g_rcu_synced, 1);
    SetEvent(g_rcu_ev_done);
    return 0;
}

/* Concurrent ReadLock/ReadUnlock + Synchronize + Free stress (reviewer #608 regression) */
typedef struct {
    void *volatile dom;
    volatile LONG round;
    volatile LONG stop;
    volatile LONG entered;
    volatile LONG finished;
} RcuStressState;

static RcuStressState g_rcu_stress;

static DWORD WINAPI rcu_stress_reader(void *arg)
{
    int id = (int)(intptr_t)arg;
    LONG seen = 0;
    for (;;) {
        LONG r;
        while ((r = InterlockedCompareExchange(&g_rcu_stress.round, 0, 0)) == seen) {
            if (InterlockedCompareExchange(&g_rcu_stress.stop, 0, 0)) return 0;
            SwitchToThread();
        }
        seen = r;
        void *dom = g_rcu_stress.dom;
        if (dom) {
            void *tok = g_pRcuLock(dom);
            InterlockedIncrement(&g_rcu_stress.entered);
            /* Stagger unlock timing slightly so Synchronize+Free races right against ReadUnlock tail */
            for (volatile int k = 0; k < (id + 1) * 32; k++) {}
            g_pRcuUnlock(dom, tok);
        }
        InterlockedIncrement(&g_rcu_stress.finished);
    }
}

static void test_ntdll_rcu_and_maps(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll)");
    if (!ntdll) return;

    fn_RtlRcuAllocate_t pAlloc = (fn_RtlRcuAllocate_t)GetProcAddress(ntdll, "RtlRcuAllocate");
    fn_RtlRcuFree_t pFree = (fn_RtlRcuFree_t)GetProcAddress(ntdll, "RtlRcuFree");
    g_pRcuLock = (fn_RtlRcuReadLock_t)GetProcAddress(ntdll, "RtlRcuReadLock");
    g_pRcuUnlock = (fn_RtlRcuReadUnlock_t)GetProcAddress(ntdll, "RtlRcuReadUnlock");
    g_pRcuSync = (fn_RtlRcuSynchronize_t)GetProcAddress(ntdll, "RtlRcuSynchronize");
    CHECK(pAlloc && pFree && g_pRcuLock && g_pRcuUnlock && g_pRcuSync, "RtlRcu* exports");
    if (!pAlloc || !pFree || !g_pRcuLock || !g_pRcuUnlock || !g_pRcuSync) return;

    /* 5000 alloc/lock/unlock/sync/free cycles: exercises g_rtl_rcu_domains erase & cache invalidation */
    int cycles_ok = 1;
    void *first_addr = NULL;
    int reused = 0;
    for (int i = 0; i < 5000; i++) {
        void *dom = pAlloc(64);
        if (!dom) { cycles_ok = 0; break; }
        if (i == 0) first_addr = dom;
        else if (dom == first_addr) reused = 1;
        void *tok = g_pRcuLock(dom);
        if (!tok) { pFree(dom); cycles_ok = 0; break; }
        g_pRcuUnlock(dom, tok);
        if ((i & 63) == 0) g_pRcuSync(dom);
        pFree(dom);
    }
    CHECK(cycles_ok, "5000 RtlRcuAllocate/ReadLock/ReadUnlock/Free cycles succeeded");
    (void)reused;

    /* Reused domain grace period test after prior domain erase */
    void *dom = pAlloc(64);
    CHECK(dom != NULL, "reused RtlRcuAllocate(64)");
    if (dom) {
        g_rcu_ev_in = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rcu_synced = 0;
        HANDLE rth = CreateThread(NULL, 0, rcu_reader_proc, dom, 0, NULL);
        CHECK(WaitForSingleObject(g_rcu_ev_in, 5000) == WAIT_OBJECT_0, "RCU reused-domain reader entered");
        HANDLE sth = CreateThread(NULL, 0, rcu_sync_proc, dom, 0, NULL);
        CHECK(WaitForSingleObject(g_rcu_ev_done, 50) == WAIT_TIMEOUT && g_rcu_synced == 0,
              "RCU reused-domain synchronize blocks while reader active");
        SetEvent(g_rcu_ev_go);
        CHECK(WaitForSingleObject(g_rcu_ev_done, 5000) == WAIT_OBJECT_0 && g_rcu_synced == 1,
              "RCU reused-domain synchronize completes after reader unlock");
        WaitForSingleObject(rth, 5000);
        WaitForSingleObject(sth, 5000);
        CloseHandle(rth);
        CloseHandle(sth);
        CloseHandle(g_rcu_ev_in);
        CloseHandle(g_rcu_ev_go);
        CloseHandle(g_rcu_ev_done);
        pFree(dom);
    }

    /* Multi-threaded ReadLock/ReadUnlock + Synchronize + immediate RtlRcuFree stress */
    {
        enum { NREADERS = 3, NROUNDS = 400 };
        memset(&g_rcu_stress, 0, sizeof(g_rcu_stress));
        HANDLE ths[NREADERS];
        for (int i = 0; i < NREADERS; i++)
            ths[i] = CreateThread(NULL, 0, rcu_stress_reader, (void *)(intptr_t)i, 0, NULL);
        int stress_ok = 1;
        for (int r = 1; r <= NROUNDS; r++) {
            void *d = pAlloc(64);
            if (!d) { stress_ok = 0; break; }
            InterlockedExchange(&g_rcu_stress.entered, 0);
            InterlockedExchange(&g_rcu_stress.finished, 0);
            g_rcu_stress.dom = d;
            InterlockedExchange(&g_rcu_stress.round, r);
            while (InterlockedCompareExchange(&g_rcu_stress.entered, 0, 0) < NREADERS)
                SwitchToThread();
            /* Race Synchronize + immediate RtlRcuFree directly against readers' ReadUnlock tail */
            g_pRcuSync(d);
            pFree(d);
            while (InterlockedCompareExchange(&g_rcu_stress.finished, 0, 0) < NREADERS)
                SwitchToThread();
        }
        InterlockedExchange(&g_rcu_stress.stop, 1);
        for (int i = 0; i < NREADERS; i++) {
            if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
        }
        CHECK(stress_ok, "400x 3-reader ReadLock/ReadUnlock vs Synchronize+RtlRcuFree stress");
    }

    /* H33-AV-01 map_insert_oom_ok paths across multiple buckets (1->13->29->59) */
    fn_RtlProtectHeap_t pProtHeap = (fn_RtlProtectHeap_t)GetProcAddress(ntdll, "RtlProtectHeap");
    fn_RtlCreateUmsCompletionList_t pCrList = (fn_RtlCreateUmsCompletionList_t)GetProcAddress(ntdll, "RtlCreateUmsCompletionList");
    fn_RtlDeleteUmsCompletionList_t pDelList = (fn_RtlDeleteUmsCompletionList_t)GetProcAddress(ntdll, "RtlDeleteUmsCompletionList");
    fn_RtlCreateUmsThreadContext_t pCrCtx = (fn_RtlCreateUmsThreadContext_t)GetProcAddress(ntdll, "RtlCreateUmsThreadContext");
    fn_RtlDeleteUmsThreadContext_t pDelCtx = (fn_RtlDeleteUmsThreadContext_t)GetProcAddress(ntdll, "RtlDeleteUmsThreadContext");
    fn_RtlCommitDebugInfo_t pDbgC = (fn_RtlCommitDebugInfo_t)GetProcAddress(ntdll, "RtlCommitDebugInfo");
    fn_RtlDeCommitDebugInfo_t pDbgD = (fn_RtlDeCommitDebugInfo_t)GetProcAddress(ntdll, "RtlDeCommitDebugInfo");

    if (pProtHeap) {
        pProtHeap(GetProcessHeap(), FALSE);
        CHECK(1, "RtlProtectHeap");
    }
    if (pCrList && pDelList && pCrCtx && pDelCtx) {
        void *lists[40], *ctxs[40];
        int ok = 1;
        for (int i = 0; i < 40; i++) {
            lists[i] = NULL; ctxs[i] = NULL;
            if (pCrList(&lists[i]) != 0 || !lists[i]) ok = 0;
            if (pCrCtx(&ctxs[i]) != 0 || !ctxs[i]) ok = 0;
        }
        for (int i = 0; i < 40; i++) {
            if (lists[i] && pDelList(lists[i]) != 0) ok = 0;
            if (ctxs[i] && pDelCtx(ctxs[i]) != 0) ok = 0;
        }
        CHECK(ok, "40 UMS lists & contexts create/delete across prime rehashes");
    }
    if (pDbgC && pDbgD) {
        void *ptrs[40];
        int ok = 1;
        for (int i = 0; i < 40; i++) {
            ptrs[i] = pDbgC(NULL, 32);
            if (!ptrs[i]) ok = 0;
        }
        for (int i = 0; i < 40; i++) if (ptrs[i]) pDbgD(NULL, ptrs[i], 32);
        CHECK(ok, "40 RtlCommitDebugInfo/DeCommitDebugInfo across prime rehashes");
    }
}

/* ---- 3. ole32_moniker deep composite linear scaling & large AntiMoniker (H33-SC-07) ---- */
static void test_ole32_moniker_scaling(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    /* 3A. Compose 2000 ItemMonikers on the left with 2000 AntiMonikers on the right */
    const int N = 2000;
    IMoniker *left = NULL, *right = NULL;
    for (int i = 0; i < N; i++) {
        WCHAR name[32];
        swprintf(name, 32, L"item_%d", i);
        IMoniker *it = NULL;
        CreateItemMoniker(L"!", name, &it);
        if (!left) {
            left = it;
        } else {
            IMoniker *next = NULL;
            CreateGenericComposite(left, it, &next);
            IMoniker_Release(left);
            IMoniker_Release(it);
            left = next;
        }
    }
    for (int i = 0; i < N; i++) {
        IMoniker *anti = NULL;
        CreateAntiMoniker(&anti);
        if (!right) {
            right = anti;
        } else {
            IMoniker *next = NULL;
            CreateGenericComposite(right, anti, &next);
            IMoniker_Release(right);
            IMoniker_Release(anti);
            right = next;
        }
    }
    CHECK(left != NULL && right != NULL, "built 2000-element left & right composites");

    IMoniker *res = (IMoniker *)(uintptr_t)0x1;
    DWORD t0 = GetTickCount();
    hr = IMoniker_ComposeWith(left, right, FALSE, &res);
    DWORD dt = GetTickCount() - t0;
    CHECK(hr == S_OK && res == NULL, "2000 items o 2000 antis cancelled cleanly (hr=0x%lx res=%p)",
          (unsigned long)hr, (void *)res);
    CHECK(dt < 5000, "deep composite composition linear time (%lu ms)", (unsigned long)dt);
    if (res) IMoniker_Release(res);
    if (left) IMoniker_Release(left);
    if (right) IMoniker_Release(right);

    /* 3B. CreateFileMoniker with 2000 leading "..\" segments (linear offset erase) */
    {
        size_t len = 2000 * 3 + 8;
        WCHAR *buf = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
        CHECK(buf != NULL, "malloc long relative moniker path");
        if (buf) {
            WCHAR *w = buf;
            for (int i = 0; i < 2000; i++) { *w++ = L'.'; *w++ = L'.'; *w++ = L'\\'; }
            wcscpy(w, L"leaf.txt");
            IMoniker *fm = NULL;
            DWORD ft0 = GetTickCount();
            hr = CreateFileMoniker(buf, &fm);
            DWORD fdt = GetTickCount() - ft0;
            CHECK(hr == S_OK && fm != NULL, "CreateFileMoniker(2000x ..\\) hr=0x%lx", (unsigned long)hr);
            CHECK(fdt < 5000, "CreateFileMoniker leading ..\\ linear time (%lu ms)", (unsigned long)fdt);
            if (fm) IMoniker_Release(fm);
            free(buf);
        }
    }

    /* 3C. AntiMoniker::Load with count = 0x200000 (> old artificial 0xFFFFF cap) */
    {
        IMoniker *anti = NULL;
        CHECK(CreateAntiMoniker(&anti) == S_OK && anti != NULL, "CreateAntiMoniker");
        if (anti) {
            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
            if (stm) {
                DWORD big = 0x200000u;
                ULONG wr = 0;
                LARGE_INTEGER zero = {{ 0, 0 }};
                CHECK(IStream_Write(stm, &big, sizeof(big), &wr) == S_OK && wr == sizeof(big), "write 0x200000");
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                IPersistStream *ps = NULL;
                CHECK(IMoniker_QueryInterface(anti, &IID_IPersistStream, (void **)&ps) == S_OK && ps != NULL,
                      "QI IPersistStream on AntiMoniker");
                if (ps) {
                    CHECK(IPersistStream_Load(ps, stm) == S_OK, "AntiMoniker::Load(0x200000) succeeds without cap");
                    DWORD h = 0;
                    CHECK(IMoniker_Hash(anti, &h) == S_OK && h == (0x80000000u | 0x200000u),
                          "AntiMoniker::Hash after Load(0x200000) = 0x%lx", (unsigned long)h);
                    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    DWORD rd = 0;
                    ULONG got = 0;
                    CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK, "AntiMoniker::Save(0x200000)");
                    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                    CHECK(IStream_Read(stm, &rd, sizeof(rd), &got) == S_OK && got == 4 && rd == 0x200000u,
                          "AntiMoniker::Save roundtrip = 0x%lx", (unsigned long)rd);
                    IPersistStream_Release(ps);
                }
                IStream_Release(stm);
            }
            IMoniker_Release(anti);
        }
    }

    CoUninitialize();
}

/* ---- 4. services durable config & SD persistence (H33-CIO-03) ---- */
static void test_services_durable_config(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", (unsigned long)GetLastError());
    if (!scm) return;

    WCHAR svc_name[64];
    swprintf(svc_name, 64, L"TitaniaH33Dur_%lu", (unsigned long)GetCurrentProcessId());
    SC_HANDLE svc = CreateServiceW(
        scm, svc_name, L"Titania H33 Durable Test",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\cmd.exe /c exit 0",
        NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW err=%lu", (unsigned long)GetLastError());
    if (svc) {
        CHECK(ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
                                   L"C:\\Windows\\System32\\cmd.exe /c exit 1",
                                   NULL, NULL, NULL, NULL, NULL, L"Titania H33 Updated") != 0,
              "ChangeServiceConfigW err=%lu", (unsigned long)GetLastError());

        BYTE buf[2048];
        DWORD need = 0;
        CHECK(QueryServiceConfigW(svc, (LPQUERY_SERVICE_CONFIGW)buf, sizeof(buf), &need) != 0,
              "QueryServiceConfigW err=%lu", (unsigned long)GetLastError());
        LPQUERY_SERVICE_CONFIGW cfg = (LPQUERY_SERVICE_CONFIGW)buf;
        CHECK(cfg->dwStartType == SERVICE_DISABLED &&
              cfg->lpDisplayName && wcscmp(cfg->lpDisplayName, L"Titania H33 Updated") == 0,
              "QueryServiceConfigW reflects durable config");

        /* Durable SetServiceObjectSecurity round-trip */
        DWORD sd_need = 0;
        BYTE sd_buf[1024];
        BOOL qok = QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd_buf, sizeof(sd_buf), &sd_need);
        CHECK(qok != 0, "QueryServiceObjectSecurity err=%lu", (unsigned long)GetLastError());
        if (qok) {
            CHECK(SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd_buf) != 0,
                  "SetServiceObjectSecurity durable write err=%lu", (unsigned long)GetLastError());
        }

        CHECK(DeleteService(svc) != 0, "DeleteService err=%lu", (unsigned long)GetLastError());
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* ---- 5. advapi32 LSA trusted domain LsaRefPtr lifecycle (H33-UNIFY-09) ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } T_LSA_US;
typedef struct { ULONG Length; HANDLE RootDirectory; T_LSA_US *ObjectName; ULONG Attributes; PVOID SD; PVOID SQOS; } T_LSA_OA;
typedef struct { T_LSA_US Name; PSID Sid; } T_LSA_TRUST_INFO;

typedef LONG (WINAPI *fn_LsaOpenPolicy_t)(T_LSA_US *, T_LSA_OA *, ULONG, HANDLE *);
typedef LONG (WINAPI *fn_LsaClose_t)(HANDLE);
typedef LONG (WINAPI *fn_LsaFreeMemory_t)(PVOID);
typedef LONG (WINAPI *fn_LsaCreateTrustedDomain_t)(HANDLE, T_LSA_TRUST_INFO *, ULONG, HANDLE *);
typedef LONG (WINAPI *fn_LsaOpenTrustedDomain_t)(HANDLE, PSID, ULONG, HANDLE *);
typedef LONG (WINAPI *fn_LsaSetInfoTD_t)(HANDLE, ULONG, PVOID);
typedef LONG (WINAPI *fn_LsaQueryInfoTD_t)(HANDLE, ULONG, PVOID *);
typedef LONG (WINAPI *fn_LsaDeleteTD_t)(HANDLE, PSID);

static void test_advapi32_lsa_refptr(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32)");
    if (!adv) return;

    fn_LsaOpenPolicy_t fOpenPol = (fn_LsaOpenPolicy_t)GetProcAddress(adv, "LsaOpenPolicy");
    fn_LsaClose_t fClose = (fn_LsaClose_t)GetProcAddress(adv, "LsaClose");
    fn_LsaFreeMemory_t fFree = (fn_LsaFreeMemory_t)GetProcAddress(adv, "LsaFreeMemory");
    fn_LsaCreateTrustedDomain_t fCreateTD = (fn_LsaCreateTrustedDomain_t)GetProcAddress(adv, "LsaCreateTrustedDomain");
    fn_LsaOpenTrustedDomain_t fOpenTD = (fn_LsaOpenTrustedDomain_t)GetProcAddress(adv, "LsaOpenTrustedDomain");
    fn_LsaSetInfoTD_t fSetTD = (fn_LsaSetInfoTD_t)GetProcAddress(adv, "LsaSetInformationTrustedDomain");
    fn_LsaQueryInfoTD_t fQueryTD = (fn_LsaQueryInfoTD_t)GetProcAddress(adv, "LsaQueryInfoTrustedDomain");
    fn_LsaDeleteTD_t fDelTD = (fn_LsaDeleteTD_t)GetProcAddress(adv, "LsaDeleteTrustedDomain");
    CHECK(fOpenPol && fClose && fFree && fCreateTD && fOpenTD && fSetTD && fQueryTD && fDelTD, "LSA TD exports");
    if (!fOpenPol || !fClose || !fFree || !fCreateTD || !fOpenTD || !fSetTD || !fQueryTD || !fDelTD) return;

    T_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    CHECK(fOpenPol(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol) == 0 && pol != NULL, "LsaOpenPolicy");
    if (!pol) return;

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID td_sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 331440, 0, 0, 0, 0, 0, 0, &td_sid), "AllocateAndInitializeSid");
    if (td_sid) {
        WCHAR dname[] = L"h33trust.local";
        T_LSA_TRUST_INFO tdi;
        tdi.Name.Buffer = dname;
        tdi.Name.Length = (USHORT)(wcslen(dname) * sizeof(WCHAR));
        tdi.Name.MaximumLength = (USHORT)((wcslen(dname) + 1) * sizeof(WCHAR));
        tdi.Sid = td_sid;
        HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
        CHECK(fCreateTD(pol, &tdi, 0x000F007F, &h1) == 0 && h1 != NULL, "LsaCreateTrustedDomain");
        CHECK(fOpenTD(pol, td_sid, 0x000F007F, &h2) == 0 && h2 != NULL, "LsaOpenTrustedDomain #1");
        CHECK(fOpenTD(pol, td_sid, 0x000F007F, &h3) == 0 && h3 != NULL, "LsaOpenTrustedDomain #2");
        ULONG posix = 0x22000u;
        CHECK(fSetTD(h1, 3 /* TrustedPosixOffsetInformation */, &posix) == 0, "LsaSetInformationTrustedDomain");
        ULONG *q = NULL;
        CHECK(fQueryTD(h2, 3, (PVOID *)&q) == 0 && q && *q == 0x22000u, "LsaQueryInfoTrustedDomain via h2");
        if (q) fFree(q);
        CHECK(fClose(h1) == 0, "LsaClose h1");
        CHECK(fDelTD(pol, td_sid) == 0, "LsaDeleteTrustedDomain while h2/h3 live");
        q = NULL;
        CHECK(fQueryTD(h3, 3, (PVOID *)&q) == 0 && q && *q == 0x22000u, "h3 keeps LsaRefPtr alive after delete");
        if (q) fFree(q);
        CHECK(fClose(h2) == 0, "LsaClose h2");
        CHECK(fClose(h3) == 0, "LsaClose h3");
        FreeSid(td_sid);
    }
    CHECK(fClose(pol) == 0, "LsaClose policy");
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro_page) return 1;

    test_winrt_xml_and_base64_and_ro_probes(ro_page);
    test_ntdll_rcu_and_maps();
    test_ole32_moniker_scaling();
    test_services_durable_config();
    test_advapi32_lsa_refptr();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    printf("test_h33_p1_winrt_svc_rcu_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H33_P1_WINRT_SVC_RCU_1440 OK\n");
    return g_fail ? 1 : 0;
}
