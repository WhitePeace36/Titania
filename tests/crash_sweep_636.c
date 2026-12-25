/*
 * Wave 636 regression test: OS, MSI, RPC, DWrite, WebServices, URLMon, P4 COM crash sweep
 *  1. browseui: ACLMulti IObjMgr::Append(NULL)->E_FAIL + IEnumString::Next/Reset delegation
 *  2. comsvcs: CoGetObject(L"new:msxml2.domdocument") ProgID resolution
 *  3. kernel32: QueryActCtxW(AssemblyDetailedInformation) with oversized 0xdeadbeef buffer size
 *  4. msado15: CLSID_Connection QI IID_ADOConnectionConstruction15 + WrapDSOandSession
 *  5. msdasql: CLSID_MSDASQL QI IID_IPersist + GetClassID
 *  6. sapi: CLSID_SpVoice QI IID_IConnectionPointContainer
 *  7. urlmon: CreateUri QI IID_IPersistStream + IsDirty/Save/GetSizeMax
 *  8. webservices: WsReadType(WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_STRUCT_TYPE) positioned on child element
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. browseui ACLMulti ---- */
static const GUID kCLSID_ACLMulti = { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kIID_IObjMgr    = { 0x00bb2761, 0x6a77, 0x11d0, { 0xa5,0x35,0x00,0xc0,0x4f,0xd7,0xd0,0x62 } };
static const GUID kIID_IEnumStr   = { 0x00000101, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

struct MockEnumStr {
    const void *const *vtbl;
    ULONG pos;
    const WCHAR *items[2];
};

static HRESULT WINAPI mes_qi(void *s, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IEnumStr)) { *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mes_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI mes_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI mes_next(void *s, ULONG celt, LPOLESTR *rgelt, ULONG *fetched)
{
    struct MockEnumStr *m = (struct MockEnumStr *)s;
    ULONG got = 0;
    while (got < celt && m->pos < 2) {
        const WCHAR *src = m->items[m->pos++];
        size_t bytes = (lstrlenW(src) + 1) * sizeof(WCHAR);
        WCHAR *dst = (WCHAR *)CoTaskMemAlloc(bytes);
        if (!dst) return E_OUTOFMEMORY;
        memcpy(dst, src, bytes);
        rgelt[got++] = dst;
    }
    if (fetched) *fetched = got;
    return got == celt ? S_OK : S_FALSE;
}
static HRESULT WINAPI mes_skip(void *s, ULONG c) { ((struct MockEnumStr *)s)->pos += c; return S_OK; }
static HRESULT WINAPI mes_reset(void *s) { ((struct MockEnumStr *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI mes_clone(void *s, void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static const void *const k_mes_vtbl[] = {
    (const void *)mes_qi, (const void *)mes_ar, (const void *)mes_rel,
    (const void *)mes_next, (const void *)mes_skip, (const void *)mes_reset, (const void *)mes_clone
};

static void test_aclmulti(void)
{
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ACLMulti, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(CLSID_ACLMulti) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    typedef HRESULT (WINAPI *pAppend_t)(void *, IUnknown *);
    void **mv = *(void ***)mgr;
    CHECK(((pAppend_t)mv[3])(mgr, NULL) == E_FAIL, "IObjMgr::Append(NULL) expected E_FAIL");

    IEnumString *es = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)mgr, &kIID_IEnumStr, (void **)&es);
    CHECK(hr == S_OK && es != NULL, "QI IEnumString on ACLMulti");
    if (es) {
        /* Finding 2a: Next(44, &single_ptr, &got) on empty list must NOT smash surrounding stack */
        struct {
            uintptr_t guard_before;
            LPOLESTR single_ptr;
            uintptr_t guard_after[8];
        } stk;
        stk.guard_before = 0x11223344u;
        stk.single_ptr = (LPOLESTR)(uintptr_t)0x55667788u;
        for (int k = 0; k < 8; k++) stk.guard_after[k] = 0xaabbccddu ^ (uintptr_t)k;
        ULONG got = 99;
        hr = IEnumString_Next(es, 44, &stk.single_ptr, &got);
        CHECK(hr == S_FALSE && got == 0 && stk.guard_before == 0x11223344u &&
              stk.guard_after[0] == 0xaabbccddu && stk.guard_after[7] == (0xaabbccddu ^ 7u),
              "ACLMulti empty Next(44, &single_ptr) must not overwrite stack");

        struct MockEnumStr child = { k_mes_vtbl, 0, { L"alpha", L"beta" } };
        CHECK(((pAppend_t)mv[3])(mgr, (IUnknown *)&child) == S_OK, "IObjMgr::Append(child)");

        LPOLESTR s = NULL;
        got = 0;
        hr = IEnumString_Next(es, 1, &s, &got);
        CHECK(hr == S_OK && got == 1 && s != NULL && lstrcmpW(s, L"alpha") == 0, "ACLMulti Next[0]");
        if (s) CoTaskMemFree(s);
        s = NULL; got = 0;
        hr = IEnumString_Next(es, 15, &s, &got);
        CHECK(hr == S_OK && got == 1 && s != NULL && lstrcmpW(s, L"beta") == 0, "ACLMulti Next(15) fetches 1 item");
        if (s) CoTaskMemFree(s);
        hr = IEnumString_Next(es, 1, &s, &got);
        CHECK(hr == S_FALSE && got == 0, "ACLMulti Next[2] -> S_FALSE");
        CHECK(IEnumString_Reset(es) == S_OK && child.pos == 0, "ACLMulti Reset resets child");
        IEnumString_Release(es);
    }
    IUnknown_Release((IUnknown *)mgr);
}

/* ---- 2. comsvcs CoGetObject("new:msxml2.domdocument") ---- */
static void test_cogetobject_new_progid(void)
{
    BIND_OPTS2 bo;
    memset(&bo, 0, sizeof(bo));
    bo.cbStruct = sizeof(bo);
    bo.dwClassContext = CLSCTX_INPROC_SERVER;
    IUnknown *obj = NULL;
    HRESULT hr = CoGetObject(L"new:msxml2.domdocument", (BIND_OPTS *)&bo, &IID_IUnknown, (void **)&obj);
    CHECK(hr == S_OK && obj != NULL, "CoGetObject(new:msxml2.domdocument) hr=0x%08lx", (unsigned long)hr);
    if (obj) IUnknown_Release(obj);
}

/* ---- 3. kernel32 QueryActCtxW oversized buffer size ---- */
static void test_actctx_oversized_query(void)
{
    char tmpdir[MAX_PATH], mpath[MAX_PATH + 64];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(mpath, sizeof(mpath), "%sactctx_636_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    static const char kManifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "<assemblyIdentity type=\"win32\" name=\"test.636\" version=\"1.2.3.4\"/>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { CHECK(0, "CreateFileA manifest failed"); return; }
    DWORD wr = 0;
    WriteFile(hf, kManifest, (DWORD)(sizeof(kManifest) - 1), &wr, NULL);
    CloseHandle(hf);

    ACTCTXA ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cbSize = sizeof(ctx);
    ctx.lpSource = mpath;
    HANDLE hact = CreateActCtxA(&ctx);
    DeleteFileA(mpath);
    CHECK(hact != INVALID_HANDLE_VALUE, "CreateActCtxA failed gle=%lu", GetLastError());
    if (hact != INVALID_HANDLE_VALUE) {
        DWORD id = 1;
        SIZE_T need = 0;
        BOOL ok = QueryActCtxW(0, hact, &id, AssemblyDetailedInformationInActivationContext, NULL, 0, &need);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0, "QueryActCtxW size query");
        if (need > 0) {
            BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need);
            memset(buf, 0xfe, need);
            SIZE_T fake_sz = 0xdeadbeefu;
            ok = QueryActCtxW(0, hact, &id, AssemblyDetailedInformationInActivationContext, buf, fake_sz, &fake_sz);
            CHECK(ok && fake_sz == need, "QueryActCtxW(size=0xdeadbeef) failed gle=%lu", GetLastError());
            HeapFree(GetProcessHeap(), 0, buf);
        }
        /* Finding 1: cls == 1 (BasicInfo) with unreadable buf must return FALSE + ERROR_NOACCESS */
        SIZE_T wr_basic = 0;
        SetLastError(0);
        ok = QueryActCtxW(0, hact, NULL, ActivationContextBasicInformation, (void *)(uintptr_t)0xdeadbeefu, 64, &wr_basic);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "QueryActCtxW(BasicInfo, bad buf) gle=%lu", GetLastError());
        ReleaseActCtx(hact);
    }
}

/* ---- 4, 5, 6. msado15 / msdasql / sapi ---- */
static const GUID kCLSID_ADOConnection = { 0x00000514, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kIID_ADOConn15Constr = { 0x00000516, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x6d,0x2e,0xa4 } };
static const GUID kCLSID_MSDASQL       = { 0xc8b522cb, 0x5cf3, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID kCLSID_SpVoice       = { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };
static const GUID kIID_ICPC            = { 0xb196b284, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };

static void test_p4_com_interfaces(void)
{
    /* msado15: ADOConnectionConstruction15 */
    void *conn = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ADOConnection, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &conn);
    CHECK(hr == S_OK && conn != NULL, "CoCreateInstance(ADOConnection)");
    if (conn) {
        void *cc = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)conn, &kIID_ADOConn15Constr, &cc);
        CHECK(hr == S_OK && cc != NULL, "QI ADOConnectionConstruction15 hr=0x%08lx", (unsigned long)hr);
        if (cc) {
            typedef HRESULT (WINAPI *pWrap_t)(void *, IUnknown *, IUnknown *);
            void **cv = *(void ***)cc;
            CHECK(((pWrap_t)cv[5])(cc, NULL, NULL) == S_OK, "WrapDSOandSession(NULL, NULL)");
            CHECK(((pWrap_t)cv[5])(cc, (IUnknown *)(uintptr_t)0xdeadbeefu, NULL) == E_INVALIDARG,
                  "WrapDSOandSession(bad ptr) expected E_INVALIDARG");
            IUnknown_Release((IUnknown *)cc);
        }
        IUnknown_Release((IUnknown *)conn);
    }

    /* msdasql: IPersist */
    IUnknown *msd = NULL;
    hr = CoCreateInstance(&kCLSID_MSDASQL, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&msd);
    CHECK(hr == S_OK && msd != NULL, "CoCreateInstance(MSDASQL)");
    if (msd) {
        IPersist *per = NULL;
        hr = IUnknown_QueryInterface(msd, &IID_IPersist, (void **)&per);
        CHECK(hr == S_OK && per != NULL, "MSDASQL QI IPersist hr=0x%08lx", (unsigned long)hr);
        if (per) {
            CLSID cid;
            memset(&cid, 0, sizeof(cid));
            hr = IPersist_GetClassID(per, &cid);
            CHECK(hr == S_OK && IsEqualGUID(&cid, &kCLSID_MSDASQL), "MSDASQL GetClassID");
            IPersist_Release(per);
        }
        IUnknown_Release(msd);
    }

    /* sapi: SpVoice IConnectionPointContainer */
    IUnknown *spv = NULL;
    hr = CoCreateInstance(&kCLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&spv);
    CHECK(hr == S_OK && spv != NULL, "CoCreateInstance(SpVoice)");
    if (spv) {
        IUnknown *cpc = NULL;
        hr = IUnknown_QueryInterface(spv, &kIID_ICPC, (void **)&cpc);
        CHECK(hr == S_OK && cpc != NULL, "SpVoice QI IConnectionPointContainer hr=0x%08lx", (unsigned long)hr);
        if (cpc) IUnknown_Release(cpc);
        IUnknown_Release(spv);
    }
}

/* ---- 7. urlmon IUri IPersistStream ---- */
static void test_urlmon_uri_persist(void)
{
    IUri *uri = NULL;
    HRESULT hr = CreateUri(L"http://example.com/path", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHECK(hr == S_OK && uri != NULL, "CreateUri hr=0x%08lx", (unsigned long)hr);
    if (!uri) return;
    IPersistStream *ps = NULL;
    hr = IUri_QueryInterface(uri, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "IUri QI IPersistStream hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        IStream *stm = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(IPersistStream_IsDirty(ps) == S_FALSE, "IUri IPersistStream::IsDirty -> S_FALSE");
        if (stm) {
            CHECK(IPersistStream_Save(ps, stm, FALSE) == S_OK, "IUri IPersistStream::Save");
            LARGE_INTEGER z = {{0, 0}};
            ULARGE_INTEGER sz = {{0, 0}}, maxsz = {{0, 0}};
            IStream_Seek(stm, z, STREAM_SEEK_CUR, &sz);
            CHECK(IPersistStream_GetSizeMax(ps, &maxsz) == S_OK && sz.LowPart + 2 == maxsz.LowPart,
                  "IUri GetSizeMax mismatch sz=%lu max=%lu", (unsigned long)sz.LowPart, (unsigned long)maxsz.LowPart);
            /* Finding 3: verify wire format has { props_count, prop_id=11 (RAW_URI) first, str_bytes } after 7-DWORD header;
               http saves RAW_URI, HOST, PATH, PORT, SCHEME_NAME = 5 (Wine urlmon uri.c test_IPersistStream props_no) */
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            DWORD hdr[7] = {0}, phdr[3] = {0};
            ULONG rd = 0;
            CHECK(IStream_Read(stm, hdr, sizeof(hdr), &rd) == S_OK && rd == sizeof(hdr), "Read Uri Save hdr");
            CHECK(IStream_Read(stm, phdr, sizeof(phdr), &rd) == S_OK && rd == sizeof(phdr), "Read Uri Save prop_hdr");
            CHECK(phdr[0] == 5 && phdr[1] == 11 /* Uri_PROPERTY_RAW_URI */ && phdr[2] == (24u * sizeof(WCHAR)),
                  "Uri Save prop_hdr mismatch count=%lu id=%lu bytes=%lu",
                  (unsigned long)phdr[0], (unsigned long)phdr[1], (unsigned long)phdr[2]);
            WCHAR rawbuf[64];
            memset(rawbuf, 0, sizeof(rawbuf));
            if (phdr[2] <= sizeof(rawbuf)) {
                CHECK(IStream_Read(stm, rawbuf, phdr[2], &rd) == S_OK && lstrcmpW(rawbuf, L"http://example.com/path") == 0,
                      "Uri Save raw string mismatch");
            }
            IStream_Release(stm);
        }
        IPersistStream_Release(ps);
    }
    IUri_Release(uri);
}

/* ---- 8. webservices WsReadType(WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_STRUCT_TYPE) ---- */
static void test_webservices_struct_content(void)
{
    HMODULE hw = LoadLibraryA("webservices.dll");
    CHECK(hw != NULL, "LoadLibrary(webservices.dll)");
    if (!hw) return;

    struct WS_XML_STRING_ { ULONG length; BYTE *bytes; void *dict; ULONG id; };
    struct WS_XML_READER_TEXT_ENCODING_ { int encodingType; int charSet; };
    struct WS_XML_READER_BUFFER_INPUT_ { int inputType; void *encodedData; ULONG encodedDataSize; };
    struct WS_FIELD_DESC_ {
        int mapping;
        struct WS_XML_STRING_ *localName;
        struct WS_XML_STRING_ *ns;
        int type;
        void *typeDescription;
        ULONG offset;
        ULONG options;
        void *defaultValue;
        ULONG countOffset;
        struct WS_XML_STRING_ *itemLocalName;
        struct WS_XML_STRING_ *itemNs;
        void *itemRange;
    };
    struct WS_STRUCT_DESC_ {
        ULONG size;
        ULONG alignment;
        struct WS_FIELD_DESC_ **fields;
        ULONG fieldCount;
        struct WS_XML_STRING_ *typeLocalName;
        struct WS_XML_STRING_ *typeNs;
        void *parentType;
        void **subTypes;
        ULONG subTypeCount;
        ULONG structOptions;
    };
    struct svc_s { WCHAR *generationtime; };
    struct cfg_s { struct svc_s *services; };

    typedef HRESULT (WINAPI *pCrHeap_t)(SIZE_T, SIZE_T, void *, ULONG, void **, void *);
    typedef void (WINAPI *pFrHeap_t)(void *);
    typedef HRESULT (WINAPI *pCrRdr_t)(void *, ULONG, void **, void *);
    typedef void (WINAPI *pFrRdr_t)(void *);
    typedef HRESULT (WINAPI *pSetIn_t)(void *, void *, void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *pReadTo_t)(void *, void *, void *, BOOL *, void *);
    typedef HRESULT (WINAPI *pReadStart_t)(void *, void *);
    typedef HRESULT (WINAPI *pReadType_t)(void *, int, int, const void *, int, void *, void *, ULONG, void *);

    pCrHeap_t pCrHeap = (pCrHeap_t)(void *)GetProcAddress(hw, "WsCreateHeap");
    pFrHeap_t pFrHeap = (pFrHeap_t)(void *)GetProcAddress(hw, "WsFreeHeap");
    pCrRdr_t pCrRdr = (pCrRdr_t)(void *)GetProcAddress(hw, "WsCreateReader");
    pFrRdr_t pFrRdr = (pFrRdr_t)(void *)GetProcAddress(hw, "WsFreeReader");
    pSetIn_t pSetIn = (pSetIn_t)(void *)GetProcAddress(hw, "WsSetInput");
    pReadTo_t pReadTo = (pReadTo_t)(void *)GetProcAddress(hw, "WsReadToStartElement");
    pReadStart_t pReadStart = (pReadStart_t)(void *)GetProcAddress(hw, "WsReadStartElement");
    pReadType_t pReadType = (pReadType_t)(void *)GetProcAddress(hw, "WsReadType");

    if (pCrHeap && pFrHeap && pCrRdr && pFrRdr && pSetIn && pReadTo && pReadStart && pReadType) {
        void *heap = NULL, *rdr = NULL;
        pCrHeap(65536, 0, NULL, 0, &heap, NULL);
        pCrRdr(NULL, 0, &rdr, NULL);
        if (heap && rdr) {
            static const char xml[] = "<officeconfig><services generationtime=\"2015-09-03T18:47:54\"/></officeconfig>";
            struct WS_XML_READER_TEXT_ENCODING_ enc = { 1, 1 };
            struct WS_XML_READER_BUFFER_INPUT_ inp = { 1, (void *)xml, (ULONG)(sizeof(xml) - 1) };
            pSetIn(rdr, &enc, &inp, NULL, 0, NULL);
            struct WS_XML_STRING_ ns = { 0, NULL, NULL, 0 };
            struct WS_XML_STRING_ s_cfg = { 12, (BYTE *)"officeconfig", NULL, 0 };
            struct WS_XML_STRING_ s_svc = { 8, (BYTE *)"services", NULL, 0 };
            struct WS_XML_STRING_ s_gt  = { 14, (BYTE *)"generationtime", NULL, 0 };
            BOOL found = FALSE;
            pReadTo(rdr, &s_cfg, &ns, &found, NULL);
            pReadStart(rdr, NULL);

            struct WS_FIELD_DESC_ f2;
            memset(&f2, 0, sizeof(f2));
            f2.mapping = 1; /* WS_ATTRIBUTE_FIELD_MAPPING */
            f2.localName = &s_gt;
            f2.ns = &ns;
            f2.type = 17; /* WS_WSZ_TYPE */
            f2.options = 0x20; /* WS_FIELD_OPTIONAL */
            struct WS_FIELD_DESC_ *fields2[1] = { &f2 };
            struct WS_STRUCT_DESC_ s2;
            memset(&s2, 0, sizeof(s2));
            s2.size = sizeof(struct svc_s);
            s2.alignment = sizeof(void *);
            s2.fields = fields2;
            s2.fieldCount = 1;
            s2.typeLocalName = &s_svc;
            s2.typeNs = &ns;

            struct WS_FIELD_DESC_ f;
            memset(&f, 0, sizeof(f));
            f.mapping = 2; /* WS_ELEMENT_FIELD_MAPPING */
            f.localName = &s_svc;
            f.ns = &ns;
            f.type = 26; /* WS_STRUCT_TYPE */
            f.typeDescription = &s2;
            f.options = 0x1; /* WS_FIELD_POINTER */
            struct WS_FIELD_DESC_ *fields[1] = { &f };
            struct WS_STRUCT_DESC_ s;
            memset(&s, 0, sizeof(s));
            s.size = sizeof(struct cfg_s);
            s.alignment = sizeof(void *);
            s.fields = fields;
            s.fieldCount = 1;
            s.typeLocalName = &s_cfg;
            s.typeNs = &ns;

            struct cfg_s *out = NULL;
            HRESULT hr = pReadType(rdr, 3 /* WS_ELEMENT_CONTENT_TYPE_MAPPING */, 26 /* WS_STRUCT_TYPE */,
                                   &s, 2 /* WS_READ_REQUIRED_POINTER */, heap, &out, sizeof(out), NULL);
            CHECK(hr == S_OK && out != NULL && out->services != NULL && out->services->generationtime != NULL &&
                  lstrcmpW(out->services->generationtime, L"2015-09-03T18:47:54") == 0,
                  "WsReadType(ELEMENT_CONTENT, STRUCT) failed hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);
        }
        if (rdr) pFrRdr(rdr);
        if (heap) pFrHeap(heap);
    }
    FreeLibrary(hw);
}

/* ---- 9. DWrite GdiMemLoader 4B key + GetLastWriteTime E_NOTIMPL ---- */
static void test_dwrite_gdimem_loader(void)
{
    HMODULE hd = LoadLibraryA("dwrite.dll");
    CHECK(hd != NULL, "LoadLibrary(dwrite.dll)");
    if (!hd) return;
    static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };
    typedef HRESULT (WINAPI *pDWCreate_t)(int, REFIID, IUnknown **);
    pDWCreate_t pCreate = (pDWCreate_t)(void *)GetProcAddress(hd, "DWriteCreateFactory");
    IUnknown *fac = NULL;
    if (pCreate && SUCCEEDED(pCreate(0, &kIID_IDWriteFactory, &fac)) && fac) {
        typedef HRESULT (WINAPI *pGetGdi_t)(void *, void **);
        typedef HRESULT (WINAPI *pFaceFromHdc_t)(void *, HDC, void **);
        typedef HRESULT (WINAPI *pGetFiles_t)(void *, UINT32 *, void **);
        typedef HRESULT (WINAPI *pGetRefKey_t)(void *, const void **, UINT32 *);
        typedef HRESULT (WINAPI *pGetLoader_t)(void *, void **);
        typedef HRESULT (WINAPI *pCrStream_t)(void *, const void *, UINT32, void **);
        typedef HRESULT (WINAPI *pLastWrite_t)(void *, UINT64 *);
        void **fv = *(void ***)fac;
        void *gdi = NULL;
        if (SUCCEEDED(((pGetGdi_t)fv[17])(fac, &gdi)) && gdi) {
            HDC hdc = CreateCompatibleDC(NULL);
            void *face = NULL;
            /* Win11 26100 (own-tests/classified.tsv:1670): default stock SYSTEM_FONT is raster -> DWRITE_E_FILEFORMAT (0x88985000). */
            HRESULT hr_sys = hdc ? ((pFaceFromHdc_t)(*(void ***)gdi)[6])(gdi, hdc, &face) : E_FAIL;
            CHECK(hr_sys == (HRESULT)0x88985000u && face == NULL, "CreateFontFaceFromHdc(SYSTEM_FONT) hr=0x%08lx", (unsigned long)hr_sys);
            /* Load a private renamed TrueType font via AddFontMemResourceEx so CreateFontFaceFromHdc exercises GdiMemLoader (4B key). */
            HFONT hf_src = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, L"Arial");
            HGDIOBJ oldf = (hdc && hf_src) ? SelectObject(hdc, hf_src) : NULL;
            DWORD flen = (hdc && hf_src) ? GetFontData(hdc, 0, 0, NULL, 0) : GDI_ERROR;
            BYTE *fbuf = (flen != GDI_ERROR && flen > 16) ? (BYTE *)malloc(flen) : NULL;
            if (fbuf && GetFontData(hdc, 0, 0, fbuf, flen) != flen) { free(fbuf); fbuf = NULL; }
            if (oldf) SelectObject(hdc, oldf);
            if (hf_src) DeleteObject(hf_src);
            WCHAR mem_fam[32] = { 0 };
            HANDLE hmem_font = NULL;
            if (fbuf && memcmp(fbuf, "ttcf", 4) != 0) {
                WORD nt = (WORD)((fbuf[4] << 8) | fbuf[5]);
                BYTE *ntbl = NULL;
                for (WORD i = 0; i < nt && (DWORD)(12 + 16 * (i + 1)) <= flen; i++) {
                    if (memcmp(fbuf + 12 + 16 * i, "name", 4) == 0) {
                        DWORD off = ((DWORD)fbuf[20 + 16 * i] << 24) | ((DWORD)fbuf[21 + 16 * i] << 16) |
                                    ((DWORD)fbuf[22 + 16 * i] << 8) | fbuf[23 + 16 * i];
                        if (off + 6 <= flen) ntbl = fbuf + off;
                        break;
                    }
                }
                if (ntbl) {
                    static const char pat[] = "Zqcr6";
                    WORD cnt = (WORD)((ntbl[2] << 8) | ntbl[3]);
                    WORD stroff = (WORD)((ntbl[4] << 8) | ntbl[5]);
                    int fl = 0, tl = 0;
                    for (WORD j = 0; j < cnt; j++) {
                        BYTE *r = ntbl + 6 + 12 * j;
                        WORD plat = (WORD)((r[0] << 8) | r[1]), nid = (WORD)((r[6] << 8) | r[7]);
                        WORD sl = (WORD)((r[8] << 8) | r[9]), so = (WORD)((r[10] << 8) | r[11]);
                        if (nid != 1 && nid != 4 && nid != 16) continue;
                        BYTE *s = ntbl + stroff + so;
                        if (plat == 1) { for (WORD k = 0; k < sl; k++) s[k] = (BYTE)pat[k % 5]; }
                        else { for (WORD k = 0; k < sl / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = (BYTE)pat[k % 5]; } }
                        if (plat == 3 && nid == 1) fl = sl / 2;
                        if (plat == 3 && nid == 16) tl = sl / 2;
                    }
                    int mn = tl ? tl : fl;
                    if (mn > 0 && mn < 32) {
                        for (int k = 0; k < mn; k++) mem_fam[k] = (WCHAR)pat[k % 5];
                        DWORD nadded = 0;
                        hmem_font = AddFontMemResourceEx(fbuf, flen, NULL, &nadded);
                    }
                }
            }
            free(fbuf);
            HFONT hf_mem = mem_fam[0] ? CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, mem_fam) : NULL;
            HGDIOBJ old_mem = (hdc && hf_mem) ? SelectObject(hdc, hf_mem) : NULL;
            HRESULT hr_hdc = (hdc && hf_mem) ? ((pFaceFromHdc_t)(*(void ***)gdi)[6])(gdi, hdc, &face) : E_FAIL;
            CHECK(hr_hdc == S_OK && face != NULL, "CreateFontFaceFromHdc(mem TT) hr=0x%08lx", (unsigned long)hr_hdc);
            if (SUCCEEDED(hr_hdc) && face) {
                UINT32 cnt = 1;
                void *ff = NULL;
                if (SUCCEEDED(((pGetFiles_t)(*(void ***)face)[4])(face, &cnt, &ff)) && ff) {
                    const void *key = NULL;
                    UINT32 ksz = 0;
                    HRESULT hr = ((pGetRefKey_t)(*(void ***)ff)[3])(ff, &key, &ksz);
                    CHECK(hr == S_OK && ksz == 4 && key != NULL, "GdiMemLoader 4-byte key (ksz=%u)", ksz);
                    void *ldr = NULL;
                    if (SUCCEEDED(((pGetLoader_t)(*(void ***)ff)[4])(ff, &ldr)) && ldr) {
                        void *stm = NULL;
                        DWORD any_key = 0x12345678u;
                        hr = ((pCrStream_t)(*(void ***)ldr)[3])(ldr, &any_key, 4, &stm);
                        CHECK(hr == S_OK && stm != NULL, "GdiMemLoader CreateStreamFromKey(4B)");
                        if (stm) {
                            UINT64 lwt = 0xdeadbeefull;
                            hr = ((pLastWrite_t)(*(void ***)stm)[6])(stm, &lwt);
                            CHECK(hr == E_NOTIMPL && lwt == 0xdeadbeefull, "GdiMemStream GetLastWriteTime -> E_NOTIMPL");
                            IUnknown_Release((IUnknown *)stm);
                        }
                        IUnknown_Release((IUnknown *)ldr);
                    }
                    IUnknown_Release((IUnknown *)ff);
                }
                IUnknown_Release((IUnknown *)face);
            }
            if (old_mem) SelectObject(hdc, old_mem);
            if (hf_mem) DeleteObject(hf_mem);
            if (hmem_font) RemoveFontMemResourceEx(hmem_font);
            if (hdc) DeleteDC(hdc);
            IUnknown_Release((IUnknown *)gdi);
        }
        IUnknown_Release(fac);
    }
    FreeLibrary(hd);
}

/* ---- 10. orpc CoRegisterPSClsid / CoGetPSClsid ---- */
static void test_orpc_psclsid(void)
{
    static const GUID kTestIid   = { 0x63600001, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };
    static const GUID kTestClsid = { 0x63600002, 0x1234, 0x5678, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };
    HRESULT hr = CoRegisterPSClsid(&kTestIid, &kTestClsid);
    CHECK(hr == S_OK, "CoRegisterPSClsid hr=0x%08lx", (unsigned long)hr);
    CLSID got;
    memset(&got, 0, sizeof(got));
    hr = CoGetPSClsid(&kTestIid, &got);
    CHECK(hr == S_OK && IsEqualGUID(&got, &kTestClsid), "CoGetPSClsid round-trip hr=0x%08lx", (unsigned long)hr);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_aclmulti();
    test_cogetobject_new_progid();
    test_actctx_oversized_query();
    test_p4_com_interfaces();
    test_urlmon_uri_persist();
    test_webservices_struct_content();
    test_dwrite_gdimem_loader();
    test_orpc_psclsid();

    CoUninitialize();
    printf("crash_sweep_636: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("CRASH_SWEEP_636 OK");
    return g_fail ? 1 : 0;
}
