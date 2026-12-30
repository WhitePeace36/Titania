/*
 * Regression test for Hunt 51 P0/P1/P2 fixes across kernel32_ext, dnsapi,
 * snmp_net_ext, com_runtime, opcservices, oleaut32_ext, fusion, rpc_rt,
 * and ole32_moniker.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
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

/* =========================================================================
 * 1. H51-AV-01: CreateRemoteThreadEx GROUP_AFFINITY single-fetch snapshot
 * ========================================================================= */
static DWORD WINAPI dummy_thread_fn(void *arg)
{
    volatile LONG *flag = (volatile LONG *)arg;
    InterlockedExchange(flag, 1);
    return 42;
}

typedef BOOL (WINAPI *pfn_InitAttr)(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD, PSIZE_T);
typedef BOOL (WINAPI *pfn_UpdAttr)(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD_PTR, PVOID, SIZE_T, PVOID, PSIZE_T);
typedef VOID (WINAPI *pfn_DelAttr)(LPPROC_THREAD_ATTRIBUTE_LIST);
typedef HANDLE (WINAPI *pfn_CRTE)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPPROC_THREAD_ATTRIBUTE_LIST, LPDWORD);

static void test_create_remote_thread_ex(void *unmapped)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_InitAttr init_attr = (pfn_InitAttr)GetProcAddress(k32, "InitializeProcThreadAttributeList");
    pfn_UpdAttr  upd_attr  = (pfn_UpdAttr)GetProcAddress(k32, "UpdateProcThreadAttribute");
    pfn_DelAttr  del_attr  = (pfn_DelAttr)GetProcAddress(k32, "DeleteProcThreadAttributeList");
    pfn_CRTE     crte      = (pfn_CRTE)GetProcAddress(k32, "CreateRemoteThreadEx");
    CHECK(init_attr && upd_attr && del_attr && crte, "kernel32 CreateRemoteThreadEx exports present");
    if (!init_attr || !upd_attr || !del_attr || !crte) return;

    SIZE_T sz = 0;
    init_attr(NULL, 1, 0, &sz);
    CHECK(sz > 0, "attr list size > 0");
    LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
    CHECK(list != NULL, "attr list alloc");
    if (!list) return;

    CHECK(init_attr(list, 1, 0, &sz), "InitializeProcThreadAttributeList ok");
    GROUP_AFFINITY gaff;
    memset(&gaff, 0, sizeof(gaff));
    gaff.Mask = 1;
    gaff.Group = 0;
    CHECK(upd_attr(list, 0, 0x00030003u /* PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY */, &gaff, sizeof(gaff), NULL, NULL),
          "UpdateProcThreadAttribute GROUP_AFFINITY ok");

    volatile LONG ran = 0;
    DWORD tid = 0;
    HANDLE th = crte(GetCurrentProcess(), NULL, 0, dummy_thread_fn, (void *)&ran, 0, list, &tid);
    CHECK(th != NULL, "CreateRemoteThreadEx with valid GROUP_AFFINITY succeeded (err=%lu)", GetLastError());
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "thread finished");
        CHECK(ran == 1 && tid != 0, "thread ran and set tid=%lu", tid);
        CloseHandle(th);
    }

    /* Fault-safe rejection when attribute value points to unmapped memory */
    del_attr(list);
    memset(list, 0, sz);
    CHECK(init_attr(list, 1, 0, &sz), "re-init attr list");
    CHECK(upd_attr(list, 0, 0x00030003u, unmapped, sizeof(gaff), NULL, NULL), "set unmapped attr value");
    SetLastError(0);
    HANDLE bad = crte(GetCurrentProcess(), NULL, 0, dummy_thread_fn, (void *)&ran, 0, list, NULL);
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "unmapped GROUP_AFFINITY rejected cleanly (h=%p err=%lu)", bad, GetLastError());
    if (bad) CloseHandle(bad);

    del_attr(list);
    HeapFree(GetProcessHeap(), 0, list);
}

/* =========================================================================
 * 2. H51-AV-02: dnsapi Free*List single-fetch snapshot
 * ========================================================================= */
typedef struct { DWORD count; void *proxies; } DnsConnProxyList_T;
typedef struct { DWORD count; void *names; }   DnsConnNameList_T;
typedef VOID (WINAPI *pfn_DnsFreeProxyList)(DnsConnProxyList_T *);
typedef VOID (WINAPI *pfn_DnsFreeNameList)(DnsConnNameList_T *);
typedef VOID (WINAPI *pfn_DnsFreeNrptNames)(WCHAR **, DWORD);

static void test_dnsapi_free_lists(void *ro_page, void *unmapped)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "load dnsapi.dll");
    if (!dns) return;

    pfn_DnsFreeProxyList free_pl = (pfn_DnsFreeProxyList)GetProcAddress(dns, "DnsConnectionFreeProxyList");
    pfn_DnsFreeNameList  free_nl = (pfn_DnsFreeNameList)GetProcAddress(dns, "DnsConnectionFreeNameList");
    pfn_DnsFreeNrptNames free_nr = (pfn_DnsFreeNrptNames)GetProcAddress(dns, "DnsFreeNrptRuleNamesList");
    if (free_pl) {
        DnsConnProxyList_T pl = { 0, NULL };
        free_pl(&pl);
        free_pl((DnsConnProxyList_T *)ro_page);
        free_pl((DnsConnProxyList_T *)unmapped);
        CHECK(pl.count == 0 && pl.proxies == NULL, "DnsConnectionFreeProxyList safe");
    }
    if (free_nl) {
        DnsConnNameList_T nl = { 0, NULL };
        free_nl(&nl);
        free_nl((DnsConnNameList_T *)ro_page);
        free_nl((DnsConnNameList_T *)unmapped);
        CHECK(nl.count == 0 && nl.names == NULL, "DnsConnectionFreeNameList safe");
    }
    if (free_nr) {
        free_nr(NULL, 0);
        free_nr((WCHAR **)unmapped, 4);
    }
    FreeLibrary(dns);
}

/* =========================================================================
 * 3. H51-AV-02: snmpapi SnmpSvcEncodeMessage single-fetch snapshot
 * ========================================================================= */
#pragma pack(push, 4)
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } AsnOctetString_T;
typedef struct { UINT idLength; UINT *ids; } AsnObjectIdentifier_T;
typedef struct {
    BYTE asnType;
    union {
        int32_t number;
        UINT unsigned32;
        uint64_t counter64;
        AsnOctetString_T string;
        AsnObjectIdentifier_T object;
    } asnValue;
} AsnAny_T;
typedef struct { AsnObjectIdentifier_T name; AsnAny_T value; } SnmpVarBind_T;
typedef struct { SnmpVarBind_T *list; UINT len; } SnmpVarBindList_T;
#pragma pack(pop)
typedef struct {
    AsnOctetString_T dstParty;
    AsnOctetString_T srcParty;
    AsnOctetString_T context;
    BYTE pduType;
    BYTE pad[3];
    int32_t reqId;
    int32_t errStatus;
    int32_t errIndex;
    SnmpVarBindList_T vbl;
} SnmpMgmtCom_T;

typedef DWORD (WINAPI *pfn_SnmpEncode)(DWORD, void *, BYTE **, UINT *);
typedef VOID  (WINAPI *pfn_SnmpFree)(void *);

static void test_snmp_encode(void *ro_page, void *unmapped)
{
    HMODULE snmp = LoadLibraryA("snmpapi.dll");
    CHECK(snmp != NULL, "load snmpapi.dll");
    if (!snmp) return;
    pfn_SnmpEncode enc = (pfn_SnmpEncode)GetProcAddress(snmp, "SnmpSvcEncodeMessage");
    pfn_SnmpFree   sfree = (pfn_SnmpFree)GetProcAddress(snmp, "SnmpUtilMemFree");
    CHECK(enc && sfree, "SnmpSvcEncodeMessage/SnmpUtilMemFree present");
    if (enc && sfree) {
        UINT oid[4] = { 1, 3, 6, 1 };
        BYTE oct[3] = { 'a', 'b', 'c' };
        SnmpVarBind_T vbs[2];
        memset(vbs, 0, sizeof(vbs));
        vbs[0].name.idLength = 4;
        vbs[0].name.ids = oid;
        vbs[0].value.asnType = 0x02; /* ASN_INTEGER */
        vbs[0].value.asnValue.number = 12345;
        vbs[1].name.idLength = 4;
        vbs[1].name.ids = oid;
        vbs[1].value.asnType = 0x04; /* ASN_OCTETSTRING */
        vbs[1].value.asnValue.string.stream = oct;
        vbs[1].value.asnValue.string.length = 3;

        BYTE ctx[6] = { 'p', 'u', 'b', 'l', 'i', 'c' };
        SnmpMgmtCom_T msg;
        memset(&msg, 0, sizeof(msg));
        msg.context.stream = ctx;
        msg.context.length = 6;
        msg.pduType = 0xA0;
        msg.reqId = 7;
        msg.vbl.list = vbs;
        msg.vbl.len = 2;

        BYTE *buf = NULL;
        UINT len = 0;
        DWORD rc = enc(1, &msg, &buf, &len);
        CHECK(rc == 0 && buf != NULL && len > 10, "SnmpSvcEncodeMessage valid rc=%lu len=%u", rc, len);
        if (buf) sfree(buf);

        /* Bad pointers must fail cleanly */
        CHECK(enc(1, unmapped, &buf, &len) != 0, "SnmpSvcEncodeMessage unmapped pMgmtPdu rejected");
        CHECK(enc(1, &msg, (BYTE **)ro_page, &len) != 0, "SnmpSvcEncodeMessage ro pBuffer rejected");
        msg.vbl.list = (SnmpVarBind_T *)unmapped;
        CHECK(enc(1, &msg, &buf, &len) != 0, "SnmpSvcEncodeMessage unmapped vbl.list rejected");
    }
    FreeLibrary(snmp);
}

/* =========================================================================
 * 4. H51-COM-03 + H51-AV-11 + H51-AV-08: ROT GetObject & Monikers
 * ========================================================================= */
static const GUID T_CLSID_ItemMoniker = { 0x00000304, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID T_CLSID_FileMoniker = { 0x00000303, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID T_CLSID_AntiMoniker = { 0x00000305, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs);
}
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_rot_and_monikers(void *ro_page)
{
    IMoniker *imk = NULL;
    HRESULT hr = CreateItemMoniker(L"!", L"h51_item", &imk);
    CHECK(hr == S_OK && imk != NULL, "CreateItemMoniker hr=0x%08lx", (unsigned long)hr);
    if (imk) {
        GUID cid;
        CHECK(IMoniker_GetClassID(imk, NULL) == E_POINTER, "ItemMoniker GetClassID(NULL) == E_POINTER");
        CHECK(IMoniker_GetClassID(imk, (GUID *)ro_page) == E_POINTER, "ItemMoniker GetClassID(ro) == E_POINTER");
        hr = IMoniker_GetClassID(imk, &cid);
        CHECK(hr == S_OK && IsEqualGUID(&cid, &T_CLSID_ItemMoniker), "ItemMoniker GetClassID matches");

        /* PersistStream Save + Load roundtrip */
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal for ItemMoniker");
        if (stm) {
            hr = IMoniker_Save(imk, stm, FALSE);
            CHECK(hr == S_OK, "ItemMoniker Save hr=0x%08lx", (unsigned long)hr);
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            IMoniker *imk2 = NULL;
            if (CreateItemMoniker(L"!", L"placeholder", &imk2) == S_OK && imk2) {
                hr = IMoniker_Load(imk2, stm);
                CHECK(hr == S_OK, "ItemMoniker Load hr=0x%08lx", (unsigned long)hr);
                CHECK(IMoniker_IsEqual(imk, imk2) == S_OK, "ItemMoniker roundtrip equal");
                IMoniker_Release(imk2);
            }
            IStream_Release(stm);
        }

        /* RunningObjectTable GetObject valid + read-only out ptr rollback */
        IRunningObjectTable *rot = NULL;
        hr = GetRunningObjectTable(0, &rot);
        CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=0x%08lx", (unsigned long)hr);
        if (rot) {
            DummyUnk obj = { &g_dummy_vtbl, 1 };
            DWORD cookie = 0;
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, imk, &cookie);
            CHECK(hr == S_OK && cookie != 0, "ROT Register hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                LONG refs_before = obj.refs;
                hr = IRunningObjectTable_GetObject(rot, imk, (IUnknown **)ro_page);
                CHECK(hr == E_POINTER, "ROT GetObject(ro_page) == E_POINTER (got 0x%08lx)", (unsigned long)hr);
                CHECK(obj.refs == refs_before, "ROT GetObject(ro_page) did not leak ref (%ld vs %ld)", obj.refs, refs_before);

                IUnknown *got = NULL;
                hr = IRunningObjectTable_GetObject(rot, imk, &got);
                CHECK(hr == S_OK && got == (IUnknown *)&obj, "ROT GetObject valid hr=0x%08lx", (unsigned long)hr);
                if (got) IUnknown_Release(got);
                IRunningObjectTable_Revoke(rot, cookie);
            }
            IRunningObjectTable_Release(rot);
        }
        IMoniker_Release(imk);
    }

    IMoniker *fmk = NULL;
    if (CreateFileMoniker(L"C:\\test\\file.txt", &fmk) == S_OK && fmk) {
        GUID cid;
        CHECK(IMoniker_GetClassID(fmk, (GUID *)ro_page) == E_POINTER, "FileMoniker GetClassID(ro) == E_POINTER");
        CHECK(IMoniker_GetClassID(fmk, &cid) == S_OK && IsEqualGUID(&cid, &T_CLSID_FileMoniker), "FileMoniker GetClassID matches");
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
            CHECK(IMoniker_Save(fmk, stm, FALSE) == S_OK, "FileMoniker Save");
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            IMoniker *fmk2 = NULL;
            if (CreateFileMoniker(L"C:\\other.txt", &fmk2) == S_OK && fmk2) {
                CHECK(IMoniker_Load(fmk2, stm) == S_OK, "FileMoniker Load");
                CHECK(IMoniker_IsEqual(fmk, fmk2) == S_OK, "FileMoniker roundtrip equal");
                IMoniker_Release(fmk2);
            }
            IStream_Release(stm);
        }
        IMoniker_Release(fmk);
    }

    IMoniker *amk = NULL;
    if (CreateAntiMoniker(&amk) == S_OK && amk) {
        GUID cid;
        CHECK(IMoniker_GetClassID(amk, (GUID *)ro_page) == E_POINTER, "AntiMoniker GetClassID(ro) == E_POINTER");
        CHECK(IMoniker_GetClassID(amk, &cid) == S_OK && IsEqualGUID(&cid, &T_CLSID_AntiMoniker), "AntiMoniker GetClassID matches");
        IMoniker_Release(amk);
    }
}

/* =========================================================================
 * 5. H51-COM-03 + H51-UNI-03 + H51-ABI-03 + H51-AV-10: opcservices
 * ========================================================================= */
static const GUID T_CLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID T_IID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcFactory_T IOpcFactory_T;
typedef struct IOpcPackage_T IOpcPackage_T;
typedef struct IOpcPartUri_T IOpcPartUri_T;
typedef struct IOpcPartSet_T IOpcPartSet_T;
typedef struct IOpcPart_T    IOpcPart_T;
typedef struct IOpcSigMgr_T  IOpcSigMgr_T;
typedef struct IOpcSigOpts_T IOpcSigOpts_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreatePackageRootUri)(void *, void **);
    HRESULT (WINAPI *CreatePartUri)(void *, LPCWSTR, IOpcPartUri_T **);
    HRESULT (WINAPI *CreateStreamOnFile)(void *, LPCWSTR, int, void *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(void *, IOpcPackage_T **);
    HRESULT (WINAPI *ReadPackageFromStream)(void *, IStream *, DWORD, IOpcPackage_T **);
    HRESULT (WINAPI *WritePackageToStream)(void *, IOpcPackage_T *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(void *, IOpcPackage_T *, IOpcSigMgr_T **);
} IOpcFactoryVtbl_T;
struct IOpcFactory_T { IOpcFactoryVtbl_T *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPartSet)(void *, IOpcPartSet_T **);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
} IOpcPackageVtbl_T;
struct IOpcPackage_T { IOpcPackageVtbl_T *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPart)(void *, IOpcPartUri_T *, IOpcPart_T **);
    HRESULT (WINAPI *CreatePart)(void *, IOpcPartUri_T *, LPCWSTR, int, IOpcPart_T **);
} IOpcPartSetVtbl_T;
struct IOpcPartSet_T { IOpcPartSetVtbl_T *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRelationshipSet)(void *, void **);
    HRESULT (WINAPI *GetContentStream)(void *, IStream **);
} IOpcPartVtbl_T;
struct IOpcPart_T { IOpcPartVtbl_T *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureOriginPartName)(void *, IOpcPartUri_T **);
    HRESULT (WINAPI *SetSignatureOriginPartName)(void *, IOpcPartUri_T *);
    HRESULT (WINAPI *GetSignatureEnumerator)(void *, void **);
    HRESULT (WINAPI *RemoveSignature)(void *, IOpcPartUri_T *);
    HRESULT (WINAPI *CreateSigningOptions)(void *, IOpcSigOpts_T **);
    HRESULT (WINAPI *Validate)(void *, void *, const void *, DWORD *);
    HRESULT (WINAPI *Sign)(void *, const void *, IOpcSigOpts_T *, void **);
    HRESULT (WINAPI *ReplaceSignatureXml)(void *, IOpcPartUri_T *, const BYTE *, UINT32, void **);
} IOpcSigMgrVtbl_T;
struct IOpcSigMgr_T { IOpcSigMgrVtbl_T *v; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSignatureId)(void *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureId)(void *, LPCWSTR);
    HRESULT (WINAPI *GetSignatureMethod)(void *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureMethod)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDefaultDigestMethod)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDefaultDigestMethod)(void *, LPCWSTR);
    HRESULT (WINAPI *GetCertificateEmbeddingOption)(void *, DWORD *);
    HRESULT (WINAPI *SetCertificateEmbeddingOption)(void *, DWORD);
    HRESULT (WINAPI *GetTimeFormat)(void *, DWORD *);
    HRESULT (WINAPI *SetTimeFormat)(void *, DWORD);
    HRESULT (WINAPI *GetSignaturePartReferenceSet)(void *, void **);
    HRESULT (WINAPI *GetSignatureRelationshipReferenceSet)(void *, void **);
    HRESULT (WINAPI *GetCustomObjectSet)(void *, void **);
    HRESULT (WINAPI *GetCustomReferenceSet)(void *, void **);
    HRESULT (WINAPI *GetCertificateSet)(void *, void **);
    HRESULT (WINAPI *GetSignaturePartName)(void *, IOpcPartUri_T **);
    HRESULT (WINAPI *SetSignaturePartName)(void *, IOpcPartUri_T *);
} IOpcSigOptsVtbl_T;
struct IOpcSigOpts_T { IOpcSigOptsVtbl_T *v; };

static void test_opcservices(void *ro_page)
{
    IOpcFactory_T *fac = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &T_IID_IOpcFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IOpcPackage_T *pkg = NULL;
    hr = fac->v->CreatePackage(fac, &pkg);
    CHECK(hr == S_OK && pkg != NULL, "CreatePackage hr=0x%08lx", (unsigned long)hr);
    if (!pkg) { fac->v->Release(fac); return; }

    /* Create a part, write data, CopyTo another stream, write/read ZIP package */
    IOpcPartUri_T *uri = NULL;
    IOpcPartSet_T *ps = NULL;
    IOpcPart_T *part = NULL;
    if (fac->v->CreatePartUri(fac, L"/hello.txt", &uri) == S_OK &&
        pkg->v->GetPartSet(pkg, &ps) == S_OK &&
        ps->v->CreatePart(ps, uri, L"text/plain", 0, &part) == S_OK) {
        IStream *cs = NULL;
        if (part->v->GetContentStream(part, &cs) == S_OK && cs) {
            const char payload[] = "Hunt51 OPC stream payload!";
            ULONG wr = 0;
            CHECK(IStream_Write(cs, payload, (ULONG)strlen(payload), &wr) == S_OK && wr == strlen(payload),
                  "PartContentStream Write");
            LARGE_INTEGER z = { 0 };
            IStream_Seek(cs, z, STREAM_SEEK_SET, NULL);
            IStream *dst = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &dst) == S_OK && dst) {
                ULARGE_INTEGER cb, rd, w2;
                cb.QuadPart = strlen(payload);
                rd.QuadPart = w2.QuadPart = 0;
                hr = IStream_CopyTo(cs, dst, cb, &rd, &w2);
                CHECK(hr == S_OK && rd.QuadPart == strlen(payload) && w2.QuadPart == strlen(payload),
                      "PartContentStream CopyTo hr=0x%08lx rd=%llu wr=%llu",
                      (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)w2.QuadPart);
                IStream_Release(dst);
            }
            IStream_Release(cs);
        }
    }
    if (part) part->v->Release(part);
    if (ps)   ps->v->Release(ps);
    if (uri)  IUnknown_Release((IUnknown *)uri);

    /* ZIP WritePackageToStream + ReadPackageFromStream roundtrip */
    IStream *zstm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &zstm) == S_OK && zstm) {
        hr = fac->v->WritePackageToStream(fac, pkg, 0, zstm);
        CHECK(hr == S_OK, "WritePackageToStream hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER z = { 0 };
        IStream_Seek(zstm, z, STREAM_SEEK_SET, NULL);
        IOpcPackage_T *pkg2 = NULL;
        hr = fac->v->ReadPackageFromStream(fac, zstm, 0, &pkg2);
        CHECK(hr == S_OK && pkg2 != NULL, "ReadPackageFromStream hr=0x%08lx", (unsigned long)hr);
        if (pkg2) pkg2->v->Release(pkg2);
        IStream_Release(zstm);
    }

    /* Digital signature manager + signing options GetSignaturePartName + Sign + ReplaceSignatureXml + RemoveSignature */
    IOpcSigMgr_T *mgr = NULL;
    hr = fac->v->CreateDigitalSignatureManager(fac, pkg, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CreateDigitalSignatureManager hr=0x%08lx", (unsigned long)hr);
    if (mgr) {
        IOpcSigOpts_T *opts = NULL;
        hr = mgr->v->CreateSigningOptions(mgr, &opts);
        CHECK(hr == S_OK && opts != NULL, "CreateSigningOptions hr=0x%08lx", (unsigned long)hr);
        if (opts) {
            IOpcPartUri_T *suri = NULL;
            CHECK(fac->v->CreatePartUri(fac, L"/package/services/digital-signature/xml-signature/s1.xml", &suri) == S_OK,
                  "CreatePartUri sig");
            if (suri) {
                CHECK(opts->v->SetSignaturePartName(opts, suri) == S_OK, "SetSignaturePartName");
                CHECK(opts->v->GetSignaturePartName(opts, (IOpcPartUri_T **)ro_page) == E_POINTER,
                      "GetSignaturePartName(ro_page) == E_POINTER");
                IOpcPartUri_T *got = NULL;
                CHECK(opts->v->GetSignaturePartName(opts, &got) == S_OK && got != NULL, "GetSignaturePartName valid");
                if (got) IUnknown_Release((IUnknown *)got);

                opts->v->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha1");
                opts->v->SetDefaultDigestMethod(opts, L"http://www.w3.org/2000/09/xmldsig#sha1");
                DWORD dummy_cert = 1;
                IUnknown *sig = NULL;
                hr = mgr->v->Sign(mgr, &dummy_cert, opts, (void **)&sig);
                CHECK(hr == S_OK && sig != NULL, "OpcDigitalSignatureManager::Sign hr=0x%08lx", (unsigned long)hr);
                if (sig) IUnknown_Release(sig);

                IUnknown *en = NULL;
                hr = mgr->v->GetSignatureEnumerator(mgr, (void **)&en);
                CHECK(hr == S_OK && en != NULL, "GetSignatureEnumerator hr=0x%08lx", (unsigned long)hr);
                if (en) IUnknown_Release(en);

                const char *new_xml = "<Signature><SignatureValue>BBBB</SignatureValue></Signature>";
                IUnknown *sig2 = NULL;
                hr = mgr->v->ReplaceSignatureXml(mgr, suri, (const BYTE *)new_xml, (UINT32)strlen(new_xml), (void **)&sig2);
                CHECK(hr == S_OK && sig2 != NULL, "ReplaceSignatureXml hr=0x%08lx", (unsigned long)hr);
                if (sig2) IUnknown_Release(sig2);

                hr = mgr->v->RemoveSignature(mgr, suri);
                CHECK(hr == S_OK, "RemoveSignature hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)suri);
            }
            opts->v->Release(opts);
        }
        mgr->v->Release(mgr);
    }

    pkg->v->Release(pkg);
    fac->v->Release(fac);
}

/* =========================================================================
 * 6. H51-UNI-02 + H51-AV-10: fusion AssemblyName hex formatting
 * ========================================================================= */
typedef struct IAssemblyName_T IAssemblyName_T;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR, DWORD *, DWORD);
} IAssemblyNameVtbl_T;
struct IAssemblyName_T { IAssemblyNameVtbl_T *v; };
typedef HRESULT (WINAPI *pfn_CreateAsmName)(IAssemblyName_T **, LPCWSTR, DWORD, void *);

static void test_fusion_hex(void)
{
    HMODULE fus = LoadLibraryA("fusion.dll");
    CHECK(fus != NULL, "load fusion.dll");
    if (!fus) return;
    pfn_CreateAsmName can = (pfn_CreateAsmName)GetProcAddress(fus, "CreateAssemblyNameObject");
    CHECK(can != NULL, "CreateAssemblyNameObject present");
    if (can) {
        IAssemblyName_T *an = NULL;
        HRESULT hr = can(&an, L"TestAsm, Version=1.2.3.4, Culture=neutral, PublicKeyToken=0123456789abcdef", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
        CHECK(hr == S_OK && an != NULL, "CreateAssemblyNameObject hr=0x%08lx", (unsigned long)hr);
        if (an) {
            WCHAR buf[256] = { 0 };
            DWORD cc = 256;
            hr = an->v->GetDisplayName(an, buf, &cc, 0);
            CHECK(hr == S_OK && wcsstr(buf, L"0123456789abcdef") != NULL,
                  "GetDisplayName contains hex token (hr=0x%08lx)", (unsigned long)hr);
            an->v->Release(an);
        }
    }
    FreeLibrary(fus);
}

/* =========================================================================
 * 7. H51-DLK-04 + H51-COM-07: rpc_rt at_end waiter cleanup on TerminateThread
 * ========================================================================= */
typedef LONG (WINAPI *pfn_RpcUseProtseqEpA)(unsigned char *, unsigned int, unsigned char *, void *);
typedef LONG (WINAPI *pfn_RpcServerListen)(unsigned int, unsigned int, unsigned int);
typedef LONG (WINAPI *pfn_RpcMgmtStop)(void *);
typedef LONG (WINAPI *pfn_RpcMgmtWait)(void);

typedef struct {
    pfn_RpcMgmtWait wait_fn;
    volatile LONG entered;
} RpcWaitArg;

static DWORD WINAPI rpc_waiter_thread(void *p)
{
    RpcWaitArg *a = (RpcWaitArg *)p;
    InterlockedExchange(&a->entered, 1);
    a->wait_fn();
    return 0;
}

static void test_rpc_waiter_terminate(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "load rpcrt4.dll");
    if (!rpc) return;
    pfn_RpcUseProtseqEpA use_ep  = (pfn_RpcUseProtseqEpA)GetProcAddress(rpc, "RpcServerUseProtseqEpA");
    pfn_RpcServerListen  listen  = (pfn_RpcServerListen)GetProcAddress(rpc, "RpcServerListen");
    pfn_RpcMgmtStop      stop    = (pfn_RpcMgmtStop)GetProcAddress(rpc, "RpcMgmtStopServerListening");
    pfn_RpcMgmtWait      wait_fn = (pfn_RpcMgmtWait)GetProcAddress(rpc, "RpcMgmtWaitServerListen");
    CHECK(use_ep && listen && stop && wait_fn, "rpcrt4 server exports present");
    if (!use_ep || !listen || !stop || !wait_fn) { FreeLibrary(rpc); return; }

    char ep[64];
    snprintf(ep, sizeof(ep), "h51_rpc_%lu", (unsigned long)GetCurrentProcessId());
    LONG st = use_ep((unsigned char *)"ncalrpc", 10, (unsigned char *)ep, NULL);
    CHECK(st == 0, "RpcServerUseProtseqEpA st=%ld", st);

    st = listen(1, 20, 1 /* dontwait */);
    CHECK(st == 0, "first RpcServerListen st=%ld", st);

    RpcWaitArg warg = { wait_fn, 0 };
    HANDLE wt = CreateThread(NULL, 0, rpc_waiter_thread, &warg, 0, NULL);
    CHECK(wt != NULL, "spawn rpc waiter thread");
    if (wt) {
        for (int i = 0; i < 200 && !warg.entered; i++) Sleep(5);
        Sleep(50); /* let waiter block inside tt_cond_wait_look(&srv_cond, &srv_lock) */
        CHECK(TerminateThread(wt, 99), "TerminateThread on RpcMgmtWaitServerListen waiter");
        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "terminated waiter exited");
        CloseHandle(wt);
    }

    st = stop(NULL);
    CHECK(st == 0, "RpcMgmtStopServerListening st=%ld", st);

    /* Without at_end=true undo_listen_waiter, listen_waiters stays > 0 and this returns RPC_S_ALREADY_LISTENING! */
    st = listen(1, 20, 1 /* dontwait */);
    CHECK(st == 0, "second RpcServerListen after terminated waiter st=%ld (must be 0, not ALREADY_LISTENING)", st);
    CHECK(stop(NULL) == 0, "second RpcMgmtStopServerListening");
    CHECK(wait_fn() == 0, "RpcMgmtWaitServerListen completes cleanly");

    FreeLibrary(rpc);
}

/* =========================================================================
 * 8. H51-AV-08: oleaut32 OleFontPersistTearOff::Load
 * ========================================================================= */
static const GUID T_IID_IFont          = { 0xBEF6E002, 0xA874, 0x101A, { 0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID T_IID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
typedef struct {
    UINT cbSizeofstruct;
    LPOLESTR lpstrName;
    CY cySize;
    SHORT sWeight;
    SHORT sCharset;
    BOOL fItalic;
    BOOL fUnderline;
    BOOL fStrikethrough;
} FONTDESC_T;
typedef HRESULT (WINAPI *pfn_OleCreateFontIndirect)(FONTDESC_T *, REFIID, void **);

static void test_olefont_persist(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "load oleaut32.dll");
    if (!oa) return;
    pfn_OleCreateFontIndirect cfi = (pfn_OleCreateFontIndirect)GetProcAddress(oa, "OleCreateFontIndirect");
    CHECK(cfi != NULL, "OleCreateFontIndirect present");
    if (cfi) {
        FONTDESC_T fd;
        memset(&fd, 0, sizeof(fd));
        fd.cbSizeofstruct = sizeof(fd);
        fd.lpstrName = L"Segoe UI";
        fd.cySize.int64 = 120000;
        fd.sWeight = 400;
        IUnknown *f1 = NULL, *f2 = NULL;
        HRESULT hr = cfi(&fd, &T_IID_IFont, (void **)&f1);
        CHECK(hr == S_OK && f1 != NULL, "OleCreateFontIndirect f1 hr=0x%08lx", (unsigned long)hr);
        fd.lpstrName = L"Arial";
        hr = cfi(&fd, &T_IID_IFont, (void **)&f2);
        CHECK(hr == S_OK && f2 != NULL, "OleCreateFontIndirect f2 hr=0x%08lx", (unsigned long)hr);
        if (f1 && f2) {
            IPersistStream *ps1 = NULL, *ps2 = NULL;
            IStream *stm = NULL;
            if (IUnknown_QueryInterface(f1, &T_IID_IPersistStream, (void **)&ps1) == S_OK &&
                IUnknown_QueryInterface(f2, &T_IID_IPersistStream, (void **)&ps2) == S_OK &&
                CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK) {
                CHECK(IPersistStream_Save(ps1, stm, FALSE) == S_OK, "OleFont Save");
                LARGE_INTEGER z = { 0 };
                IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                CHECK(IPersistStream_Load(ps2, stm) == S_OK, "OleFont Load");
            }
            if (stm) IStream_Release(stm);
            if (ps1) IPersistStream_Release(ps1);
            if (ps2) IPersistStream_Release(ps2);
        }
        if (f1) IUnknown_Release(f1);
        if (f2) IUnknown_Release(f2);
    }
    FreeLibrary(oa);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *no_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && no_page, "alloc ro_page and no_page");

    test_create_remote_thread_ex(no_page);
    test_dnsapi_free_lists(ro_page, no_page);
    test_snmp_encode(ro_page, no_page);
    test_rot_and_monikers(ro_page);
    test_opcservices(ro_page);
    test_fusion_hex();
    test_rpc_waiter_terminate();
    test_olefont_persist();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(no_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H51_P0_OPC_RPC_AV2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H51_P0_OPC_RPC_AV2_1440 OK\n");
    return 0;
}
