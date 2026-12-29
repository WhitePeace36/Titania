/*
 * test_h30_sec_misc_1440.c — Bug Hunt 29/30 NetProfM/MSI/WS2/WevtAPI/Crypt32 regression test.
 * Pins:
 *  - H29-NSRS-02 (netprofm): probe out/in pointers across DllGetClassObject, INetworkListManager,
 *    IEnumNetworks, IConnectionPointContainer, IConnectionPoint, INetworkCostManager, INetwork, INetworkConnection
 *  - H29-NSRS-04 (msi_package): unique atomic temp files during CAB extraction (no fixed .tt-msi race or leftover)
 *  - H30-NSCS-07 (ws2_32_ext): SIO_ADDRESS_LIST_SORT, SIO_ROUTING_INTERFACE_QUERY, WSAAsyncSelect closed-with-data FD_READ|FD_CLOSE
 *  - H30-NSCS-08 (wevtapi): uncapped >4096 WINEVT channel registry subkey enumeration & >65536-byte reg_read_str
 *  - H30-NSCS-09 (crypt_keys): CertCreateSelfSignCertificate with container name >= 260 chars (dynamic CryptGetProvParam)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <msi.h>
#include <msiquery.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. NetProfM COM pointer probes ---- */
static const GUID CLSID_NLM = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID IID_INLM = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID IID_INLM_Ev = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID IID_INCM = { 0xdcb00008, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID IID_ICPC = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID IID_ICP = { 0xB196B286, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID IID_ICF = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_NULL_G = { 0, 0, 0, { 0 } };

typedef struct INLM INLM;
typedef struct INLMVtbl {
    HRESULT (WINAPI *QueryInterface)(INLM *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INLM *);
    ULONG   (WINAPI *Release)(INLM *);
    HRESULT (WINAPI *GetTypeInfoCount)(INLM *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INLM *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INLM *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(INLM *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetNetworks)(INLM *, int, void **);
    HRESULT (WINAPI *GetNetwork)(INLM *, GUID, void **);
    HRESULT (WINAPI *GetNetworkConnections)(INLM *, void **);
    HRESULT (WINAPI *GetNetworkConnection)(INLM *, GUID, void **);
    HRESULT (WINAPI *IsConnectedToInternet)(INLM *, VARIANT_BOOL *);
    HRESULT (WINAPI *IsConnected)(INLM *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetConnectivity)(INLM *, int *);
} INLMVtbl;
struct INLM { const INLMVtbl *vt; };

typedef struct IEnumNet IEnumNet;
typedef struct IEnumNetVtbl {
    HRESULT (WINAPI *QueryInterface)(IEnumNet *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumNet *);
    ULONG   (WINAPI *Release)(IEnumNet *);
    HRESULT (WINAPI *GetTypeInfoCount)(IEnumNet *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IEnumNet *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IEnumNet *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IEnumNet *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IEnumNet *, IUnknown **);
    HRESULT (WINAPI *Next)(IEnumNet *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumNet *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumNet *);
    HRESULT (WINAPI *Clone)(IEnumNet *, void **);
} IEnumNetVtbl;
struct IEnumNet { const IEnumNetVtbl *vt; };

typedef struct INet INet;
typedef struct INetVtbl {
    HRESULT (WINAPI *QueryInterface)(INet *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INet *);
    ULONG   (WINAPI *Release)(INet *);
    HRESULT (WINAPI *GetTypeInfoCount)(INet *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(INet *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(INet *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(INet *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(INet *, BSTR *);
    HRESULT (WINAPI *SetName)(INet *, BSTR);
    HRESULT (WINAPI *GetDescription)(INet *, BSTR *);
    HRESULT (WINAPI *SetDescription)(INet *, BSTR);
    HRESULT (WINAPI *GetNetworkId)(INet *, GUID *);
    HRESULT (WINAPI *GetDomainType)(INet *, int *);
    HRESULT (WINAPI *GetNetworkConnections)(INet *, void **);
    HRESULT (WINAPI *GetTimeCreatedAndConnected)(INet *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *get_IsConnectedToInternet)(INet *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_IsConnected)(INet *, VARIANT_BOOL *);
    HRESULT (WINAPI *GetConnectivity)(INet *, int *);
    HRESULT (WINAPI *GetCategory)(INet *, int *);
    HRESULT (WINAPI *SetCategory)(INet *, int);
} INetVtbl;
struct INet { const INetVtbl *vt; };

typedef struct ICPC ICPC;
typedef struct ICPCVtbl {
    HRESULT (WINAPI *QueryInterface)(ICPC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICPC *);
    ULONG   (WINAPI *Release)(ICPC *);
    HRESULT (WINAPI *EnumConnectionPoints)(ICPC *, IUnknown **);
    HRESULT (WINAPI *FindConnectionPoint)(ICPC *, REFIID, void **);
} ICPCVtbl;
struct ICPC { const ICPCVtbl *vt; };

typedef struct ICP ICP;
typedef struct ICPVtbl {
    HRESULT (WINAPI *QueryInterface)(ICP *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICP *);
    ULONG   (WINAPI *Release)(ICP *);
    HRESULT (WINAPI *GetConnectionInterface)(ICP *, GUID *);
    HRESULT (WINAPI *GetConnectionPointContainer)(ICP *, void **);
    HRESULT (WINAPI *Advise)(ICP *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(ICP *, DWORD);
    HRESULT (WINAPI *EnumConnections)(ICP *, IUnknown **);
} ICPVtbl;
struct ICP { const ICPVtbl *vt; };

typedef struct INCM INCM;
typedef struct INCMVtbl {
    HRESULT (WINAPI *QueryInterface)(INCM *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INCM *);
    ULONG   (WINAPI *Release)(INCM *);
    HRESULT (WINAPI *GetCost)(INCM *, DWORD *, void *);
    HRESULT (WINAPI *GetDataPlanStatus)(INCM *, void *, void *);
    HRESULT (WINAPI *SetDestinationAddresses)(INCM *, UINT, void *, VARIANT_BOOL);
} INCMVtbl;
struct INCM { const INCMVtbl *vt; };

typedef HRESULT (WINAPI *fn_DllGetClassObject)(REFCLSID, REFIID, void **);

static void test_netprofm_probes(void *ro_page, void *na_page)
{
    HMODULE hm = LoadLibraryA("netprofm.dll");
    CHECK(hm != NULL, "load netprofm.dll");
    if (hm) {
        fn_DllGetClassObject dgco = (fn_DllGetClassObject)GetProcAddress(hm, "DllGetClassObject");
        CHECK(dgco != NULL, "DllGetClassObject export");
        if (dgco) {
            void *cf = NULL;
            CHECK(dgco(&CLSID_NLM, &IID_ICF, (void **)ro_page) == E_POINTER, "DGCO RO out -> E_POINTER");
            CHECK(dgco(&CLSID_NLM, &IID_ICF, (void **)na_page) == E_POINTER, "DGCO NA out -> E_POINTER");
            CHECK(dgco((REFCLSID)na_page, &IID_ICF, &cf) == E_INVALIDARG, "DGCO NA clsid -> E_INVALIDARG");
            CHECK(dgco(&CLSID_NLM, (REFIID)na_page, &cf) == E_INVALIDARG, "DGCO NA iid -> E_INVALIDARG");
            CHECK(dgco(&CLSID_NLM, &IID_ICF, &cf) == S_OK && cf != NULL, "DGCO valid -> S_OK");
            if (cf) ((IUnknown *)cf)->lpVtbl->Release((IUnknown *)cf);
        }
        FreeLibrary(hm);
    }

    INLM *nlm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NLM, NULL, CLSCTX_ALL, &IID_INLM, (void **)&nlm);
    CHECK(hr == S_OK && nlm != NULL, "CoCreateInstance INetworkListManager hr=%#lx", (unsigned long)hr);
    if (!nlm) return;

    void *dummy_out = NULL;
    CHECK(nlm->vt->QueryInterface(nlm, &IID_INLM, (void **)ro_page) == E_POINTER, "NLM QI RO out");
    CHECK(nlm->vt->QueryInterface(nlm, &IID_INLM, (void **)na_page) == E_POINTER, "NLM QI NA out");
    CHECK(nlm->vt->QueryInterface(nlm, (REFIID)na_page, &dummy_out) == E_INVALIDARG, "NLM QI NA riid");
    CHECK(nlm->vt->GetTypeInfoCount(nlm, (UINT *)ro_page) == E_POINTER, "NLM GetTypeInfoCount RO");
    CHECK(nlm->vt->GetTypeInfoCount(nlm, (UINT *)na_page) == E_POINTER, "NLM GetTypeInfoCount NA");
    CHECK(nlm->vt->GetTypeInfo(nlm, 0, 0, (void **)ro_page) == E_POINTER, "NLM GetTypeInfo RO");
    CHECK(nlm->vt->IsConnected(nlm, (VARIANT_BOOL *)ro_page) == E_POINTER, "NLM IsConnected RO");
    CHECK(nlm->vt->IsConnectedToInternet(nlm, (VARIANT_BOOL *)na_page) == E_POINTER, "NLM IsConnectedToInternet NA");
    CHECK(nlm->vt->GetConnectivity(nlm, (int *)ro_page) == E_POINTER, "NLM GetConnectivity RO");
    CHECK(nlm->vt->GetNetworks(nlm, 3, (void **)ro_page) == E_POINTER, "NLM GetNetworks RO");
    CHECK(nlm->vt->GetNetworkConnections(nlm, (void **)na_page) == E_POINTER, "NLM GetNetworkConnections NA");
    CHECK(nlm->vt->GetNetwork(nlm, IID_NULL_G, (void **)ro_page) == E_POINTER, "NLM GetNetwork RO");
    CHECK(nlm->vt->GetNetworkConnection(nlm, IID_NULL_G, (void **)na_page) == E_POINTER, "NLM GetNetworkConnection NA");

    /* IEnumNetworks probes */
    IEnumNet *en = NULL;
    hr = nlm->vt->GetNetworks(nlm, 3, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "NLM GetNetworks valid");
    if (en) {
        CHECK(en->vt->QueryInterface(en, &IID_INLM, (void **)ro_page) == E_POINTER, "Enum QI RO");
        CHECK(en->vt->QueryInterface(en, (REFIID)na_page, &dummy_out) == E_INVALIDARG, "Enum QI NA riid");
        CHECK(en->vt->get__NewEnum(en, (IUnknown **)ro_page) == E_POINTER, "Enum get__NewEnum RO");
        CHECK(en->vt->Clone(en, (void **)na_page) == E_POINTER, "Enum Clone NA");
        void *slot[2] = { NULL, NULL };
        ULONG fetched = 0;
        CHECK(en->vt->Next(en, 1, (void **)ro_page, &fetched) == E_POINTER, "Enum Next RO out");
        CHECK(en->vt->Next(en, 1, slot, (ULONG *)ro_page) == E_POINTER, "Enum Next RO fetched");
        CHECK(en->vt->Invoke(en, -4 /* DISPID_NEWENUM */, &IID_NULL_G, 0, DISPATCH_PROPERTYGET, NULL, (VARIANT *)ro_page, NULL, NULL) == E_POINTER,
              "Enum Invoke DISPID_NEWENUM RO res");

        /* If an adapter is connected in this environment, also exercise INetwork probes + page-boundary BSTR cases */
        INet *net = NULL;
        VARIANT_BOOL is_conn = VARIANT_FALSE;
        (void)nlm->vt->IsConnected(nlm, &is_conn);
        HRESULT nhr = en->vt->Next(en, 1, (void **)&net, &fetched);
        if (is_conn == VARIANT_TRUE) CHECK(nhr == S_OK && net != NULL, "INetwork available when IsConnected==TRUE");
        if (nhr == S_OK && net) {
            DWORD d0 = 0;
            CHECK(net->vt->GetName(net, (BSTR *)ro_page) == E_POINTER, "INetwork GetName RO");
            CHECK(net->vt->SetName(net, (BSTR)na_page) == E_POINTER, "INetwork SetName NA");
            CHECK(net->vt->SetName(net, (BSTR)(uintptr_t)2) == E_POINTER, "INetwork SetName low ptr");
            CHECK(net->vt->GetDescription(net, (BSTR *)na_page) == E_POINTER, "INetwork GetDescription NA");
            CHECK(net->vt->GetNetworkId(net, (GUID *)ro_page) == E_POINTER, "INetwork GetNetworkId RO");
            CHECK(net->vt->GetDomainType(net, (int *)ro_page) == E_POINTER, "INetwork GetDomainType RO");
            CHECK(net->vt->GetNetworkConnections(net, (void **)ro_page) == E_POINTER, "INetwork GetNetworkConnections RO");
            CHECK(net->vt->GetTimeCreatedAndConnected(net, &d0, &d0, &d0, (DWORD *)ro_page) == E_POINTER, "INetwork GetTime RO");
            CHECK(net->vt->get_IsConnected(net, (VARIANT_BOOL *)ro_page) == E_POINTER, "INetwork get_IsConnected RO");
            CHECK(net->vt->GetConnectivity(net, (int *)na_page) == E_POINTER, "INetwork GetConnectivity NA");
            CHECK(net->vt->GetCategory(net, (int *)ro_page) == E_POINTER, "INetwork GetCategory RO");

            /* Page-boundary unterminated BSTR & zero-length-prefixed BSTR at PAGE_NOACCESS boundary */
            BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pair != NULL, "VirtualAlloc 2-page BSTR boundary buffer");
            if (pair) {
                DWORD op = 0;
                VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &op);
                BYTE *guard = pair + 4096;
                /* 1) Unterminated 4-WCHAR BSTR flush against PAGE_NOACCESS (no NUL before guard!) */
                DWORD blen = 8;
                memcpy(guard - 12, &blen, 4);
                WCHAR abcd[4] = { L'A', L'B', L'C', L'D' };
                memcpy(guard - 8, abcd, 8);
                CHECK(net->vt->SetName(net, (BSTR)(guard - 8)) == S_OK, "INetwork SetName unterminated page-boundary BSTR");
                BSTR got_name = NULL;
                CHECK(net->vt->GetName(net, &got_name) == S_OK && got_name != NULL && wcscmp(got_name, L"ABCD") == 0,
                      "INetwork GetName after unterminated page-boundary BSTR");
                if (got_name) SysFreeString(got_name);
                /* 2) Straddling BSTR (blen=16 with only 8 bytes before PAGE_NOACCESS) -> E_POINTER */
                blen = 16;
                memcpy(guard - 12, &blen, 4);
                CHECK(net->vt->SetDescription(net, (BSTR)(guard - 8)) == E_POINTER, "INetwork SetDescription straddling BSTR -> E_POINTER");
                /* 3) Zero-length-prefixed BSTR right at PAGE_NOACCESS boundary -> E_INVALIDARG without touching guard */
                blen = 0;
                memcpy(guard - 4, &blen, 4);
                CHECK(net->vt->SetName(net, (BSTR)guard) == E_INVALIDARG, "INetwork SetName zero-len BSTR at PAGE_NOACCESS -> E_INVALIDARG");
                VirtualFree(pair, 0, MEM_RELEASE);
            }
            net->vt->Release(net);
        }
        en->vt->Release(en);
    }

    /* IConnectionPointContainer & IConnectionPoint probes */
    ICPC *cpc = NULL;
    hr = nlm->vt->QueryInterface(nlm, &IID_ICPC, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "QI IConnectionPointContainer");
    if (cpc) {
        CHECK(cpc->vt->EnumConnectionPoints(cpc, (IUnknown **)ro_page) == E_POINTER, "CPC EnumCP RO");
        CHECK(cpc->vt->FindConnectionPoint(cpc, &IID_INLM_Ev, (void **)ro_page) == E_POINTER, "CPC FindCP RO");
        CHECK(cpc->vt->FindConnectionPoint(cpc, (REFIID)na_page, &dummy_out) == E_INVALIDARG, "CPC FindCP NA riid");
        ICP *cp = NULL;
        hr = cpc->vt->FindConnectionPoint(cpc, &IID_INLM_Ev, (void **)&cp);
        CHECK(hr == S_OK && cp != NULL, "CPC FindCP valid");
        if (cp) {
            CHECK(cp->vt->QueryInterface(cp, &IID_ICP, (void **)ro_page) == E_POINTER, "CP QI RO");
            CHECK(cp->vt->QueryInterface(cp, (REFIID)na_page, &dummy_out) == E_INVALIDARG, "CP QI NA riid");
            CHECK(cp->vt->GetConnectionInterface(cp, (GUID *)ro_page) == E_POINTER, "CP GetConnectionInterface RO");
            CHECK(cp->vt->GetConnectionInterface(cp, (GUID *)na_page) == E_POINTER, "CP GetConnectionInterface NA");
            GUID g = { 0 };
            CHECK(cp->vt->GetConnectionInterface(cp, &g) == S_OK && memcmp(&g, &IID_INLM_Ev, sizeof g) == 0, "CP GetConnectionInterface valid");
            cp->vt->Release(cp);
        }
        cpc->vt->Release(cpc);
    }

    /* INetworkCostManager probes */
    INCM *ncm = NULL;
    hr = nlm->vt->QueryInterface(nlm, &IID_INCM, (void **)&ncm);
    CHECK(hr == S_OK && ncm != NULL, "QI INetworkCostManager");
    if (ncm) {
        DWORD cost = 0;
        unsigned char plan[56];
        memset(plan, 0xAA, sizeof plan);
        CHECK(ncm->vt->GetCost(ncm, (DWORD *)ro_page, NULL) == E_POINTER, "NCM GetCost RO");
        CHECK(ncm->vt->GetDataPlanStatus(ncm, na_page, NULL) == E_POINTER, "NCM GetDataPlanStatus NA");
        CHECK(ncm->vt->GetCost(ncm, &cost, NULL) == S_OK && cost == 1, "NCM GetCost valid");
        CHECK(ncm->vt->GetDataPlanStatus(ncm, plan, NULL) == S_OK, "NCM GetDataPlanStatus valid");
        ncm->vt->Release(ncm);
    }

    nlm->vt->Release(nlm);
}

/* ---- 2. MSI CAB extraction unique temp file (no fixed .tt-msi race or leftover) ---- */
static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)((v >> 8) & 0xff); p[2] = (uint8_t)((v >> 16) & 0xff); p[3] = (uint8_t)(v >> 24); }

static BOOL write_uncompressed_cab(const char *path, const char *fname, const char *payload)
{
    uint32_t fnlen = (uint32_t)strlen(fname) + 1;
    uint32_t plen = (uint32_t)strlen(payload);
    uint32_t off_files = 36 + 8;
    uint32_t off_data = off_files + 16 + fnlen;
    uint32_t total = off_data + 8 + plen;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return FALSE;
    /* CFHEADER (36B) */
    memcpy(buf, "MSCF", 4);
    put_le32(buf + 8, total);
    put_le32(buf + 16, off_files);
    buf[24] = 3; buf[25] = 1; /* version 1.3 */
    put_le16(buf + 26, 1);    /* cFolders */
    put_le16(buf + 28, 1);    /* cFiles */
    /* CFFOLDER (8B) */
    put_le32(buf + 36, off_data);
    put_le16(buf + 40, 1);    /* cCFData */
    put_le16(buf + 42, 0);    /* typeCompress = NONE */
    /* CFFILE (16B + name) */
    put_le32(buf + off_files + 0, plen);
    put_le32(buf + off_files + 4, 0); /* uoffFolderStart */
    put_le16(buf + off_files + 8, 0); /* iFolder */
    put_le16(buf + off_files + 10, 0x5821);
    put_le16(buf + off_files + 12, 0);
    put_le16(buf + off_files + 14, 0x20);
    memcpy(buf + off_files + 16, fname, fnlen);
    /* CFDATA (8B + payload; csum = 0 means no checksum) */
    put_le32(buf + off_data + 0, 0);
    put_le16(buf + off_data + 4, (uint16_t)plen);
    put_le16(buf + off_data + 6, (uint16_t)plen);
    memcpy(buf + off_data + 8, payload, plen);

    FILE *f = fopen(path, "wb");
    BOOL ok = f && fwrite(buf, 1, total, f) == total;
    if (f) fclose(f);
    free(buf);
    return ok;
}

static UINT msi_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (r) return r;
    r = MsiViewExecute(v, 0);
    MsiViewClose(v);
    MsiCloseHandle(v);
    return r;
}

static void test_msi_cab_atomic(void)
{
    char base[MAX_PATH], cabp[MAX_PATH], msip[MAX_PATH], instdir[MAX_PATH], out1[MAX_PATH], out2[MAX_PATH], decoy[MAX_PATH];
    snprintf(base, sizeof base, "C:\\h30_msi_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(instdir, sizeof instdir, "%s\\dst", base);
    CreateDirectoryA(base, NULL);
    CreateDirectoryA(instdir, NULL);
    snprintf(cabp, sizeof cabp, "%s\\data.cab", base);
    snprintf(msip, sizeof msip, "%s\\pkg.msi", base);
    snprintf(out1, sizeof out1, "%s\\hello1.txt", instdir);
    snprintf(out2, sizeof out2, "%s\\hello2.txt", instdir);
    /* Pre-create fixed ".tt-msi" and ".tt-msi.0" directories to prove MSI does NOT unlink or use fixed .tt-msi names! */
    snprintf(decoy, sizeof decoy, "%s.tt-msi.0", out1);
    CreateDirectoryA(decoy, NULL);
    char decoy2[MAX_PATH];
    snprintf(decoy2, sizeof decoy2, "%s.tt-msi", out2);
    CreateDirectoryA(decoy2, NULL);

    const char *payload = "H30-ATOMIC-MSI-CAB-PAYLOAD";
    CHECK(write_uncompressed_cab(cabp, "F1", payload), "write uncompressed cab");

    MSIHANDLE db = 0;
    UINT r = MsiOpenDatabaseA(msip, MSIDBOPEN_CREATE, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseA create r=%u", r);
    if (db) {
        CHECK(msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)") == 0, "tbl Property");
        CHECK(msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0, "tbl Directory");
        CHECK(msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0, "tbl Feature");
        CHECK(msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == 0, "tbl Component");
        CHECK(msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == 0, "tbl FeatureComponents");
        CHECK(msi_sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)") == 0, "tbl File");
        CHECK(msi_sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)") == 0, "tbl Media");
        CHECK(msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)") == 0, "tbl IES");

        CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{H30AA111-2222-3333-4444-555566667777}')") == 0, "prop ProductCode");
        CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H30CabTest')") == 0, "prop ProductName");
        CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')") == 0, "prop ProductVersion");
        CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')") == 0, "prop Manufacturer");
        CHECK(msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')") == 0, "dir TARGETDIR");
        CHECK(msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '.')") == 0, "dir INSTALLDIR");
        CHECK(msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'INSTALLDIR', 0)") == 0, "feat Main");
        CHECK(msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('C1', '{11112222-3333-4444-5555-666677778888}', 'INSTALLDIR', 0, '', 'F1')") == 0, "comp C1");
        CHECK(msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C1')") == 0, "fc Main C1");
        /* Insert F1 (compressed, attr 0x4000) -> extracts via open_unique_msi_tmp */
        CHECK(msi_sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('F1', 'C1', 'hello1.txt', 26, 16384, 1)") == 0, "file F1");
        CHECK(msi_sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, 'data.cab')") == 0, "media 1");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)") == 0, "seq 1");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)") == 0, "seq 2");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)") == 0, "seq 3");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)") == 0, "seq 4");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)") == 0, "seq 5");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)") == 0, "seq 6");
        CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)") == 0, "seq 7");

        MSIHANDLE si = 0;
        if (MsiGetSummaryInformationA(db, NULL, 8, &si) == ERROR_SUCCESS) {
            MsiSummaryInfoSetPropertyA(si, 7, VT_LPSTR, 0, NULL, "Intel;1033");
            MsiSummaryInfoSetPropertyA(si, 9, VT_LPSTR, 0, NULL, "{H30PKG00-1111-2222-3333-444455556666}");
            MsiSummaryInfoSetPropertyA(si, 14, VT_I4, 200, NULL, NULL);
            MsiSummaryInfoSetPropertyA(si, 15, VT_I4, 2, NULL, NULL); /* compressed */
            MsiSummaryInfoPersist(si);
            MsiCloseHandle(si);
        }
        CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
        MsiCloseHandle(db);
    }

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "INSTALLDIR=\"%s\"", instdir);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    r = MsiInstallProductA(msip, cmd);
    CHECK(r == ERROR_SUCCESS, "MsiInstallProductA with decoy .tt-msi.0 dir must succeed (got %u)", r);

    FILE *f = fopen(out1, "rb");
    char got[64] = { 0 };
    if (f) {
        size_t n = fread(got, 1, sizeof(got) - 1, f);
        got[n] = 0;
        fclose(f);
    }
    CHECK(strcmp(got, payload) == 0, "MSI CAB extracted payload mismatch: '%s'", got);

    /* Cleanup */
    DeleteFileA(out1);
    RemoveDirectoryA(decoy);
    RemoveDirectoryA(decoy2);
    RemoveDirectoryA(instdir);
    DeleteFileA(msip);
    DeleteFileA(cabp);
    RemoveDirectoryA(base);
}

/* ---- 3. WS2_32 SIO_ADDRESS_LIST_SORT, SIO_ROUTING_INTERFACE_QUERY, WSAAsyncSelect ---- */
static LONG g_async_events = 0;
static LRESULT CALLBACK async_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_USER + 77) {
        g_async_events |= WSAGETSELECTEVENT(lp);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_ws2_ext_ioctls_and_async(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "UDP socket");
    if (s != INVALID_SOCKET) {
        /* SIO_ROUTING_INTERFACE_QUERY for 127.0.0.1:9 */
        struct sockaddr_in dst, loc;
        memset(&dst, 0, sizeof dst);
        memset(&loc, 0, sizeof loc);
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(9);
        DWORD ret = 0;
        int rc = WSAIoctl(s, SIO_ROUTING_INTERFACE_QUERY, &dst, sizeof dst, &loc, sizeof loc, &ret, NULL, NULL);
        CHECK(rc == 0 && ret >= sizeof(struct sockaddr_in) && loc.sin_family == AF_INET &&
              loc.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "SIO_ROUTING_INTERFACE_QUERY rc=%d err=%d ret=%lu", rc, WSAGetLastError(), (unsigned long)ret);

        /* SIO_ADDRESS_LIST_SORT */
        struct sockaddr_in a1, a2;
        memset(&a1, 0, sizeof a1);
        memset(&a2, 0, sizeof a2);
        a1.sin_family = AF_INET; a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a1.sin_port = htons(9);
        a2.sin_family = AF_INET; a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a2.sin_port = htons(10);
        struct {
            INT iAddressCount;
            SOCKET_ADDRESS Address[2];
        } in_list, out_list;
        memset(&in_list, 0, sizeof in_list);
        memset(&out_list, 0, sizeof out_list);
        in_list.iAddressCount = 2;
        in_list.Address[0].lpSockaddr = (LPSOCKADDR)&a1;
        in_list.Address[0].iSockaddrLength = sizeof a1;
        in_list.Address[1].lpSockaddr = (LPSOCKADDR)&a2;
        in_list.Address[1].iSockaddrLength = sizeof a2;
        ret = 0;
        rc = WSAIoctl(s, SIO_ADDRESS_LIST_SORT, &in_list, sizeof in_list, &out_list, sizeof out_list, &ret, NULL, NULL);
        CHECK(rc == 0 && out_list.iAddressCount == 2 && ret == sizeof(out_list),
              "SIO_ADDRESS_LIST_SORT rc=%d err=%d count=%d", rc, WSAGetLastError(), out_list.iAddressCount);
        closesocket(s);
    }

    /* WSAAsyncSelect on closed-with-unread-data TCP socket posts both FD_READ and FD_CLOSE */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = async_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H30WsAsyncWnd";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowExA(0, wc.lpszClassName, "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA HWND_MESSAGE");

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof sin;
    CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sin, sizeof sin) == 0 &&
          listen(srv, 1) == 0 && getsockname(srv, (struct sockaddr *)&sin, &slen) == 0, "listen tcp");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sin, sizeof sin) == 0, "connect tcp");
    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept tcp");

    if (cli != INVALID_SOCKET && acc != INVALID_SOCKET && hwnd) {
        const char msg[] = "h30-unread";
        CHECK(send(acc, msg, (int)sizeof(msg) - 1, 0) == (int)sizeof(msg) - 1, "peer send");
        closesocket(acc);
        acc = INVALID_SOCKET;
        /* Arm WSAEventSelect briefly so epoll observes peer FIN (rd_eof=true), then switch to WSAAsyncSelect */
        WSAEVENT ev = WSACreateEvent();
        WSAEventSelect(cli, ev, FD_CLOSE);
        WaitForSingleObject(ev, 500);
        WSACloseEvent(ev);

        g_async_events = 0;
        CHECK(WSAAsyncSelect(cli, hwnd, WM_USER + 77, FD_READ | FD_CLOSE) == 0, "WSAAsyncSelect");
        DWORD start = GetTickCount();
        MSG m;
        while ((g_async_events & (FD_READ | FD_CLOSE)) != (FD_READ | FD_CLOSE) && GetTickCount() - start < 1000) {
            if (PeekMessageA(&m, hwnd, 0, 0, PM_REMOVE)) {
                DispatchMessageA(&m);
            } else {
                Sleep(10);
            }
        }
        CHECK((g_async_events & FD_READ) != 0 && (g_async_events & FD_CLOSE) != 0,
              "WSAAsyncSelect closed-with-unread-data events=%#lx (want FD_READ|FD_CLOSE)", (unsigned long)g_async_events);
    }
    if (acc != INVALID_SOCKET) closesocket(acc);
    if (cli != INVALID_SOCKET) closesocket(cli);
    if (srv != INVALID_SOCKET) closesocket(srv);
    if (hwnd) DestroyWindow(hwnd);
    WSACleanup();
}

/* ---- 4. WevtAPI uncapped >4096 channel subkey enumeration & >65536B reg_read_str ---- */
typedef HANDLE (WINAPI *fn_EvtOpenChannelEnum)(HANDLE, DWORD);
typedef BOOL   (WINAPI *fn_EvtNextChannelPath)(HANDLE, DWORD, LPWSTR, DWORD *);
typedef HANDLE (WINAPI *fn_EvtOpenChannelConfig)(HANDLE, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *fn_EvtGetChannelConfigProperty)(HANDLE, DWORD, DWORD, DWORD, void *, DWORD *);
typedef BOOL   (WINAPI *fn_EvtClose)(HANDLE);

typedef struct {
    union {
        LPCWSTR StringVal;
        uint64_t U64;
    };
    DWORD Count;
    DWORD Type;
} EVT_VAR_MIN;

static void test_wevtapi_uncapped_channels(void)
{
    HMODULE hE = LoadLibraryA("wevtapi.dll");
    CHECK(hE != NULL, "load wevtapi.dll");
    if (!hE) return;
    fn_EvtOpenChannelEnum pOpenEnum = (fn_EvtOpenChannelEnum)GetProcAddress(hE, "EvtOpenChannelEnum");
    fn_EvtNextChannelPath pNextPath = (fn_EvtNextChannelPath)GetProcAddress(hE, "EvtNextChannelPath");
    fn_EvtOpenChannelConfig pOpenCfg = (fn_EvtOpenChannelConfig)GetProcAddress(hE, "EvtOpenChannelConfig");
    fn_EvtGetChannelConfigProperty pGetProp = (fn_EvtGetChannelConfigProperty)GetProcAddress(hE, "EvtGetChannelConfigProperty");
    fn_EvtClose pClose = (fn_EvtClose)GetProcAddress(hE, "EvtClose");
    CHECK(pOpenEnum && pNextPath && pOpenCfg && pGetProp && pClose, "wevtapi exports");
    if (!pOpenEnum || !pNextPath || !pOpenCfg || !pGetProp || !pClose) { FreeLibrary(hE); return; }

    HKEY hRoot = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels",
                              0, NULL, 0, KEY_ALL_ACCESS, NULL, &hRoot, NULL);
    CHECK(rc == ERROR_SUCCESS && hRoot != NULL, "open WINEVT\\Channels rc=%ld", rc);
    if (!hRoot) { FreeLibrary(hE); return; }

    const int N_CH = 4200; /* exceeds old 4096 subkey cap */
    const int LONG_WCHARS = 40000; /* 80000 bytes > old 65536-byte reg_read_str cap */
    WCHAR sub[64];
    int created = 0;
    for (int i = 0; i < N_CH; i++) {
        swprintf(sub, 64, L"H30Ch_%04d", i);
        HKEY hk = NULL;
        if (RegCreateKeyExW(hRoot, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            created++;
            if (i == N_CH - 1) {
                WCHAR *big = (WCHAR *)malloc((size_t)(LONG_WCHARS + 1) * sizeof(WCHAR));
                if (big) {
                    for (int j = 0; j < LONG_WCHARS; j++) big[j] = L'A' + (j % 26);
                    big[LONG_WCHARS] = 0;
                    RegSetValueExW(hk, L"ChannelAccess", 0, REG_SZ, (const BYTE *)big, (DWORD)((LONG_WCHARS + 1) * sizeof(WCHAR)));
                    free(big);
                }
            }
            RegCloseKey(hk);
        }
    }
    CHECK(created == N_CH, "created %d/%d WINEVT channel subkeys", created, N_CH);

    HANDLE he = pOpenEnum(NULL, 0);
    CHECK(he != NULL, "EvtOpenChannelEnum");
    if (he) {
        WCHAR buf[256];
        int found = 0, saw_last = 0;
        for (;;) {
            DWORD used = 0;
            if (!pNextPath(he, 256, buf, &used)) {
                CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "EvtNextChannelPath end err=%lu", (unsigned long)GetLastError());
                break;
            }
            if (wcsncmp(buf, L"H30Ch_", 6) == 0) {
                found++;
                if (wcscmp(buf, L"H30Ch_4199") == 0) saw_last = 1;
            }
        }
        pClose(he);
        CHECK(found == N_CH && saw_last == 1, "EvtOpenChannelEnum found %d/%d channels (saw_last=%d; old cap was 4096)",
              found, N_CH, saw_last);
    }

    /* Verify reg_read_str > 65536 bytes works without truncation */
    HANDLE hcfg = pOpenCfg(NULL, L"H30Ch_4199", 0);
    CHECK(hcfg != NULL, "EvtOpenChannelConfig H30Ch_4199");
    if (hcfg) {
        DWORD need = 0;
        BOOL ok = pGetProp(hcfg, 5 /* EvtChannelConfigAccess */, 0, 0, NULL, &need);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 80000,
              "EvtGetChannelConfigProperty size query ok=%d err=%lu need=%lu", (int)ok, (unsigned long)GetLastError(), (unsigned long)need);
        if (need > 0) {
            void *pbuf = malloc(need);
            DWORD used = 0;
            ok = pbuf && pGetProp(hcfg, 5 /* EvtChannelConfigAccess */, 0, need, pbuf, &used);
            EVT_VAR_MIN *v = (EVT_VAR_MIN *)pbuf;
            size_t slen = (ok && v && v->Type == 1 && v->StringVal) ? wcslen(v->StringVal) : 0;
            CHECK(ok && slen == (size_t)LONG_WCHARS, "EvtChannelConfigAccess full length=%zu (expected %d)", slen, LONG_WCHARS);
            free(pbuf);
        }
        pClose(hcfg);
    }

    for (int i = 0; i < N_CH; i++) {
        swprintf(sub, 64, L"H30Ch_%04d", i);
        RegDeleteKeyW(hRoot, sub);
    }
    RegCloseKey(hRoot);
    FreeLibrary(hE);
}

/* ---- 5. Crypt32 CertCreateSelfSignCertificate with container name >= 260 bytes ---- */
static void test_crypt_long_container_selfsign(void)
{
    WCHAR cont[320];
    const WCHAR *pfx = L"H30LongCont_";
    size_t plen = wcslen(pfx);
    memcpy(cont, pfx, plen * sizeof(WCHAR));
    for (size_t i = plen; i < 300; i++) cont[i] = (WCHAR)(L'A' + (i % 26));
    cont[300] = 0; /* 300 chars >= old 260-byte cname[260] buffer */

    HCRYPTPROV hProv = 0;
    CryptAcquireContextW(&hProv, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    BOOL ok = CryptAcquireContextW(&hProv, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET);
    CHECK(ok && hProv != 0, "CryptAcquireContextW 300-char container ok=%d err=%#lx", (int)ok, (unsigned long)GetLastError());
    if (!ok || !hProv) return;

    HCRYPTKEY hKey = 0;
    ok = CryptGenKey(hProv, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey);
    CHECK(ok && hKey != 0, "CryptGenKey ok=%d err=%#lx", (int)ok, (unsigned long)GetLastError());

    BYTE subj_buf[256];
    DWORD subj_len = sizeof subj_buf;
    ok = CertStrToNameW(X509_ASN_ENCODING, L"CN=H30LongContTest", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL);
    CHECK(ok, "CertStrToNameW ok=%d", (int)ok);

    if (ok && hKey) {
        CERT_NAME_BLOB subj = { subj_len, subj_buf };
        /* pKeyProvInfo == NULL forces tt_CertCreateSelfSignCertificate to query PP_CONTAINER & PP_NAME */
        PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(hProv, &subj, 0, NULL, NULL, NULL, NULL, NULL);
        CHECK(cert != NULL, "CertCreateSelfSignCertificate long container failed err=%#lx", (unsigned long)GetLastError());
        if (cert) {
            DWORD kpi_len = 0;
            BOOL pok = CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &kpi_len);
            CHECK(pok && kpi_len > sizeof(CRYPT_KEY_PROV_INFO), "get CERT_KEY_PROV_INFO size pok=%d len=%lu", (int)pok, (unsigned long)kpi_len);
            if (pok && kpi_len > 0) {
                CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)malloc(kpi_len);
                if (kpi && CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &kpi_len)) {
                    CHECK(kpi->pwszContainerName != NULL && wcscmp(kpi->pwszContainerName, cont) == 0,
                          "CERT_KEY_PROV_INFO container mismatch (len=%zu)",
                          kpi->pwszContainerName ? wcslen(kpi->pwszContainerName) : 0);
                    CHECK(kpi->pwszProvName != NULL && kpi->pwszProvName[0] != 0, "CERT_KEY_PROV_INFO prov name non-empty");
                } else {
                    CHECK(0, "CertGetCertificateContextProperty read failed");
                }
                free(kpi);
            }
            CertFreeCertificateContext(cert);
        }
    }

    if (hKey) CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);
    CryptAcquireContextW(&hProv, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc guard pages");
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_netprofm_probes(ro_page, na_page);
    test_msi_cab_atomic();
    test_ws2_ext_ioctls_and_async();
    test_wevtapi_uncapped_channels();
    test_crypt_long_container_selfsign();
    CoUninitialize();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H30_SEC_MISC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H30_SEC_MISC_1440 OK\n");
    return 0;
}
