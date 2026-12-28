/*
 * Regression test for Bug Hunt 30 satellite artificial caps, OOM probes, and ATL long-path fix:
 *   1. tdh.dll:      TdhAggregatePayloadFilters (> 4096 filters + checked_mul overflow rejection)
 *   2. sspicli/sec:  CredMarshalTargetInfo / CredUnmarshalTargetInfo (> 64 cred types, > 4096-char string, > 1 MiB blob)
 *                    SEC_WINNT_AUTH_IDENTITY_EX2 (> 1 MiB copy/encrypt/decrypt via Sspi*AuthIdentity)
 *   3. schannel.dll: SslLoadCertificate / SslCrackCertificate (> 1 MiB buffer not rejected with ERROR_INVALID_PARAMETER)
 *   4. adsldpc.dll:  LdapFirstAttribute / LdapNextAttribute (> 4096 concurrent live iterators, no eviction)
 *   5. atl.dll:      AtlCreateTargetDC (> 1 MiB DVTARGETDEVICE) & AtlModuleUpdateRegistryFromResourceD (> MAX_PATH module path)
 *   6. perflib.dll:  PerfAddCounters / PerfDeleteCounters (> 16 MiB buffer)
 *   7. olethk32.dll: ConvertObjDescriptor (> 1 MiB OLE_OBJECTDESCRIPTOR)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. tdh.dll */
typedef struct {
    USHORT Id;
    UCHAR  Version;
    UCHAR  Channel;
    UCHAR  Level;
    UCHAR  Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} TDH_EV_DESC;

typedef struct {
    WCHAR  *FieldName;
    USHORT  CompareOp;
    WCHAR  *Value;
} TDH_PRED;

typedef struct {
    ULONGLONG Ptr;
    ULONG     Size;
    ULONG     Type;
} TDH_EFD;

static void test_tdh_aggregate(void)
{
    HMODULE h = LoadLibraryA("tdh.dll");
    CHECK(h != NULL, "LoadLibrary tdh.dll");
    if (!h) return;

    typedef ULONG (WINAPI *create_pf_t)(const GUID *, const TDH_EV_DESC *, BOOLEAN, ULONG, const TDH_PRED *, void **);
    typedef ULONG (WINAPI *del_pf_t)(void **);
    typedef ULONG (WINAPI *agg_pf_t)(ULONG, void **, BOOLEAN *, TDH_EFD *);
    typedef ULONG (WINAPI *clean_pf_t)(TDH_EFD *);

    create_pf_t pCreate = (create_pf_t)(void *)GetProcAddress(h, "TdhCreatePayloadFilter");
    del_pf_t    pDel    = (del_pf_t)(void *)GetProcAddress(h, "TdhDeletePayloadFilter");
    agg_pf_t    pAgg    = (agg_pf_t)(void *)GetProcAddress(h, "TdhAggregatePayloadFilters");
    clean_pf_t  pClean  = (clean_pf_t)(void *)GetProcAddress(h, "TdhCleanupPayloadEventFilterDescriptor");
    CHECK(pCreate && pDel && pAgg && pClean, "tdh exports");
    if (!pCreate || !pDel || !pAgg || !pClean) { FreeLibrary(h); return; }

    static const GUID prov = { 0x30144001, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    TDH_EV_DESC ed = { 1, 0, 0, 4, 0, 0, 0 };
    WCHAR fname[] = L"FieldA";
    WCHAR fval[]  = L"ValA";
    TDH_PRED pred = { fname, 0 /* PAYLOADFIELD_EQ */, fval };
    void *pf = NULL;
    ULONG rc = pCreate(&prov, &ed, FALSE, 1, &pred, &pf);
    CHECK(rc == ERROR_SUCCESS && pf != NULL, "TdhCreatePayloadFilter rc=%lu", rc);
    if (rc == ERROR_SUCCESS && pf) {
        enum { N = 4100 };
        void **arr = (void **)malloc(N * sizeof(void *));
        CHECK(arr != NULL, "malloc arr");
        if (arr) {
            for (int i = 0; i < N; i++) arr[i] = pf;
            TDH_EFD desc;
            memset(&desc, 0, sizeof(desc));
            rc = pAgg(N, arr, NULL, &desc);
            CHECK(rc == ERROR_SUCCESS && desc.Ptr != 0 && desc.Size == 24u + (ULONG)N * 16u,
                  "TdhAggregatePayloadFilters(4100) rc=%lu size=%lu", rc, desc.Size);
            if (rc == ERROR_SUCCESS) pClean(&desc);

            /* Overflow / impossible count must fail cleanly with ERROR_INVALID_PARAMETER */
            memset(&desc, 0, sizeof(desc));
            rc = pAgg(0x40000001u, arr, NULL, &desc);
            CHECK(rc == ERROR_INVALID_PARAMETER, "TdhAggregatePayloadFilters overflow rc=%lu", rc);
            free(arr);
        }
        CHECK(pDel(&pf) == ERROR_SUCCESS, "TdhDeletePayloadFilter");
    }
    FreeLibrary(h);
}

/* ================================================================== 2. sspicli / secur32 */
typedef struct {
    WCHAR *TargetName;
    WCHAR *NetbiosServerName;
    WCHAR *DnsServerName;
    WCHAR *NetbiosDomainName;
    WCHAR *DnsDomainName;
    WCHAR *DnsTreeName;
    WCHAR *PackageName;
    ULONG  Flags;
    DWORD  CredTypeCount;
    DWORD *CredTypes;
} CTI_W;

typedef struct {
    ULONG  Version;
    ULONG  cbHeaderLength;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
} AUTH_ID_EX2;

static void test_cred_and_sspi_ex2(void)
{
    HMODULE hs = LoadLibraryA("sspicli.dll");
    HMODULE h32 = LoadLibraryA("secur32.dll");
    CHECK(hs != NULL && h32 != NULL, "LoadLibrary sspicli/secur32");
    if (!hs || !h32) return;

    typedef LONG (WINAPI *marshal_t)(void *, USHORT **, ULONG *);
    typedef LONG (WINAPI *unmarshal_t)(USHORT *, ULONG, void **, ULONG *);
    typedef LONG (WINAPI *copy_id_t)(void *, void **);
    typedef LONG (WINAPI *enc_id_t)(void *);
    typedef BOOLEAN (WINAPI *is_enc_t)(void *);

    marshal_t   pMarshal   = (marshal_t)(void *)GetProcAddress(hs, "CredMarshalTargetInfo");
    unmarshal_t pUnmarshal = (unmarshal_t)(void *)GetProcAddress(hs, "CredUnmarshalTargetInfo");
    copy_id_t   pCopyId    = (copy_id_t)(void *)GetProcAddress(h32, "SspiCopyAuthIdentity");
    enc_id_t    pEncId     = (enc_id_t)(void *)GetProcAddress(h32, "SspiEncryptAuthIdentity");
    enc_id_t    pDecId     = (enc_id_t)(void *)GetProcAddress(h32, "SspiDecryptAuthIdentity");
    is_enc_t    pIsEnc     = (is_enc_t)(void *)GetProcAddress(h32, "SspiIsAuthIdentityEncrypted");
    CHECK(pMarshal && pUnmarshal && pCopyId && pEncId && pDecId && pIsEnc, "sspicli/secur32 exports");

    if (pMarshal && pUnmarshal) {
        enum { CT_CNT = 80, TGT_LEN = 5000, DNS_LEN = 550000 };
        DWORD ctypes[CT_CNT];
        for (int i = 0; i < CT_CNT; i++) ctypes[i] = (DWORD)(1000 + i);
        WCHAR *tgt = (WCHAR *)malloc((TGT_LEN + 1) * sizeof(WCHAR));
        WCHAR *dns = (WCHAR *)malloc((DNS_LEN + 1) * sizeof(WCHAR));
        CHECK(tgt != NULL && dns != NULL, "alloc cred strings");
        if (tgt && dns) {
            for (int i = 0; i < TGT_LEN; i++) tgt[i] = L'A';
            tgt[TGT_LEN] = 0;
            for (int i = 0; i < DNS_LEN; i++) dns[i] = L'B';
            dns[DNS_LEN] = 0;

            CTI_W in_ti;
            memset(&in_ti, 0, sizeof(in_ti));
            in_ti.TargetName = tgt;
            in_ti.DnsServerName = dns;
            in_ti.PackageName = (WCHAR *)L"Negotiate";
            in_ti.Flags = 0x15;
            in_ti.CredTypeCount = CT_CNT;
            in_ti.CredTypes = ctypes;

            USHORT *blob = NULL;
            ULONG blob_sz = 0;
            LONG st = pMarshal(&in_ti, &blob, &blob_sz);
            CHECK(st == 0 && blob != NULL && blob_sz > 1024u * 1024u,
                  "CredMarshalTargetInfo(>64 types, >4096 str, >1 MiB) st=%#lx sz=%lu", (unsigned long)st, blob_sz);
            if (st == 0 && blob) {
                CTI_W *out_ti = NULL;
                ULONG actual = 0;
                st = pUnmarshal(blob, blob_sz, (void **)&out_ti, &actual);
                CHECK(st == 0 && out_ti != NULL && actual == blob_sz,
                      "CredUnmarshalTargetInfo(>1 MiB) st=%#lx actual=%lu", (unsigned long)st, actual);
                if (st == 0 && out_ti) {
                    CHECK(out_ti->CredTypeCount == CT_CNT && out_ti->CredTypes[CT_CNT - 1] == 1000u + CT_CNT - 1,
                          "unmarshaled cred_type_count=%lu", out_ti->CredTypeCount);
                    CHECK(out_ti->TargetName && wcslen(out_ti->TargetName) == TGT_LEN && out_ti->TargetName[TGT_LEN - 1] == L'A',
                          "unmarshaled TargetName len");
                    CHECK(out_ti->DnsServerName && wcslen(out_ti->DnsServerName) == DNS_LEN && out_ti->DnsServerName[DNS_LEN - 1] == L'B',
                          "unmarshaled DnsServerName len");
                    LocalFree(out_ti);
                }
                LocalFree(blob);
            }
        }
        free(tgt);
        free(dns);
    }

    if (pCopyId && pEncId && pDecId && pIsEnc) {
        DWORD big_sz = 1024u * 1024u + 4096u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc EX2 > 1 MiB");
        if (buf) {
            AUTH_ID_EX2 *ex2 = (AUTH_ID_EX2 *)buf;
            ex2->Version = 0x201u;
            ex2->cbHeaderLength = sizeof(AUTH_ID_EX2);
            ex2->cbStructureLength = big_sz;
            ex2->UserOffset = sizeof(AUTH_ID_EX2);
            ex2->UserLength = 8;
            memcpy(buf + ex2->UserOffset, L"user", 8);
            ex2->PackedCredentialsOffset = sizeof(AUTH_ID_EX2) + 16;
            ex2->PackedCredentialsLength = 12;
            memcpy(buf + ex2->PackedCredentialsOffset, "secret123456", 12);
            ex2->Flags = 2u; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
            buf[big_sz - 1] = 0x5Au;

            void *copy = NULL;
            LONG st = pCopyId(ex2, &copy);
            CHECK(st == 0 && copy != NULL, "SspiCopyAuthIdentity(>1 MiB EX2) st=%#lx", (unsigned long)st);
            if (st == 0 && copy) {
                CHECK(((BYTE *)copy)[big_sz - 1] == 0x5Au, "EX2 copy preserved tail byte");
                CHECK(pIsEnc(copy) == FALSE, "EX2 initially plaintext");
                CHECK(pEncId(copy) == 0, "SspiEncryptAuthIdentity(>1 MiB EX2)");
                CHECK(pIsEnc(copy) == TRUE, "EX2 encrypted flag set");
                CHECK(pDecId(copy) == 0, "SspiDecryptAuthIdentity(>1 MiB EX2)");
                CHECK(memcmp((BYTE *)copy + ex2->PackedCredentialsOffset, "secret123456", 12) == 0,
                      "EX2 decrypted payload matches");
                LocalFree(copy);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    FreeLibrary(h32);
    FreeLibrary(hs);
}

/* ================================================================== 3. schannel.dll */
static void test_schannel_big_cert(void)
{
    HMODULE h = LoadLibraryA("schannel.dll");
    CHECK(h != NULL, "LoadLibrary schannel.dll");
    if (!h) return;

    typedef BOOL (WINAPI *load_cert_t)(const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *crack_cert_t)(BYTE *, DWORD, DWORD, void **);
    load_cert_t  pLoad  = (load_cert_t)(void *)GetProcAddress(h, "SslLoadCertificate");
    crack_cert_t pCrack = (crack_cert_t)(void *)GetProcAddress(h, "SslCrackCertificate");
    CHECK(pLoad && pCrack, "schannel exports");
    if (pLoad && pCrack) {
        DWORD big_sz = 1024u * 1024u + 64u;
        BYTE *der = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(der != NULL, "VirtualAlloc big der");
        if (der) {
            memset(der, 0xFF, big_sz);
            SetLastError(0);
            BOOL ok = pLoad(der, big_sz, 0);
            DWORD gle = GetLastError();
            /* Must reach CertCreateCertificateContext (ERROR_INVALID_DATA=13), not fail 1 MiB cap (ERROR_INVALID_PARAMETER=87) */
            CHECK(!ok && gle == ERROR_INVALID_DATA, "SslLoadCertificate(>1 MiB invalid DER) ok=%d gle=%lu", ok, gle);

            void *out = NULL;
            SetLastError(0);
            ok = pCrack(der, big_sz, 0, &out);
            gle = GetLastError();
            CHECK(!ok && out == NULL && gle == ERROR_INVALID_DATA,
                  "SslCrackCertificate(>1 MiB invalid DER) ok=%d gle=%lu", ok, gle);

            SetLastError(0);
            CHECK(!pLoad(der, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SslLoadCertificate(0)");
            VirtualFree(der, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(h);
}

/* ================================================================== 4. adsldpc.dll */
static void test_adsldpc_attr_iters(void)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibrary adsldpc.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *open_t)(const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void    (WINAPI *close_t)(void *);
    typedef HRESULT (WINAPI *add_t)(void *, const WCHAR *, void **);
    typedef HRESULT (WINAPI *search_t)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **);
    typedef HRESULT (WINAPI *first_ent_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *first_attr_t)(void *, void *, void **, WCHAR **);
    typedef HRESULT (WINAPI *next_attr_t)(void *, void *, void *, WCHAR **);
    typedef void    (WINAPI *attr_free_t)(WCHAR *);
    typedef void    (WINAPI *msg_free_t)(void *);

    open_t       pOpen      = (open_t)(void *)GetProcAddress(h, "LdapOpenObject");
    close_t      pClose     = (close_t)(void *)GetProcAddress(h, "LdapCloseObject");
    add_t        pAdd       = (add_t)(void *)GetProcAddress(h, "LdapAddS");
    search_t     pSearch    = (search_t)(void *)GetProcAddress(h, "LdapSearchS");
    first_ent_t  pFirstEnt  = (first_ent_t)(void *)GetProcAddress(h, "LdapFirstEntry");
    first_attr_t pFirstAttr = (first_attr_t)(void *)GetProcAddress(h, "LdapFirstAttribute");
    next_attr_t  pNextAttr  = (next_attr_t)(void *)GetProcAddress(h, "LdapNextAttribute");
    attr_free_t  pAttrFree  = (attr_free_t)(void *)GetProcAddress(h, "LdapAttributeFree");
    msg_free_t   pMsgFree   = (msg_free_t)(void *)GetProcAddress(h, "LdapMsgFree");
    CHECK(pOpen && pClose && pAdd && pSearch && pFirstEnt && pFirstAttr && pNextAttr && pAttrFree && pMsgFree,
          "adsldpc exports");
    if (!pOpen || !pClose || !pAdd || !pSearch || !pFirstEnt || !pFirstAttr || !pNextAttr || !pAttrFree || !pMsgFree) {
        FreeLibrary(h);
        return;
    }

    void *ld = NULL;
    CHECK(pOpen(NULL, L"localhost", &ld, NULL, 389) == S_OK && ld != NULL, "LdapOpenObject");
    if (ld) {
        CHECK(pAdd(ld, L"CN=h30item,DC=h30,DC=local", NULL) == S_OK, "LdapAddS");
        void *msg = NULL;
        CHECK(pSearch(ld, L"DC=h30,DC=local", 2, L"(objectClass=*)", NULL, 0, &msg) == S_OK && msg != NULL, "LdapSearchS");
        if (msg) {
            void *ent = NULL;
            CHECK(pFirstEnt(ld, msg, &ent) == S_OK && ent != NULL, "LdapFirstEntry");
            if (ent) {
                enum { N = 4150 };
                void **iters = (void **)calloc(N, sizeof(void *));
                CHECK(iters != NULL, "calloc iters");
                if (iters) {
                    int opened = 0;
                    for (int i = 0; i < N; i++) {
                        WCHAR *a = NULL;
                        HRESULT hr = pFirstAttr(ld, ent, &iters[i], &a);
                        if (hr == S_OK && iters[i] && a) opened++;
                        if (a) pAttrFree(a);
                    }
                    CHECK(opened == N, "opened %d/%d concurrent LdapFirstAttribute iterators", opened, N);
                    /* Oldest iterator must still be live (not evicted at 4096) and yield 2nd attribute */
                    WCHAR *second = NULL;
                    HRESULT hr0 = pNextAttr(ld, ent, iters[0], &second);
                    CHECK(hr0 == S_OK && second != NULL, "oldest iterator iters[0] survived >4096 cap (hr=%#lx attr=%p)",
                          (unsigned long)hr0, (void *)second);
                    if (second) pAttrFree(second);
                    /* Drain remaining iterators cleanly */
                    for (int i = 1; i < N; i++) {
                        WCHAR *a = NULL;
                        pNextAttr(ld, ent, iters[i], &a);
                        if (a) pAttrFree(a);
                    }
                    free(iters);
                }
            }
            pMsgFree(msg);
        }
        pClose(ld);
    }
    FreeLibrary(h);
}

/* ================================================================== 5. atl.dll */
typedef struct {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    void *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csTypeInfoHolder;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    void *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    void *m_pTermFuncs;
} ATL_MODW;

typedef struct CapReg CapReg;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CapReg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CapReg *);
    ULONG   (WINAPI *Release)(CapReg *);
    HRESULT (WINAPI *AddReplacement)(CapReg *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ClearReplacements)(CapReg *);
    HRESULT (WINAPI *ResourceRegisterSz)(CapReg *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregisterSz)(CapReg *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *FileRegister)(CapReg *, LPCOLESTR);
    HRESULT (WINAPI *FileUnregister)(CapReg *, LPCOLESTR);
    HRESULT (WINAPI *StringRegister)(CapReg *, LPCOLESTR);
    HRESULT (WINAPI *StringUnregister)(CapReg *, LPCOLESTR);
    HRESULT (WINAPI *ResourceRegister)(CapReg *, LPCOLESTR, UINT, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregister)(CapReg *, LPCOLESTR, UINT, LPCOLESTR);
} CapRegVtbl;

struct CapReg {
    const CapRegVtbl *lpVtbl;
    LONG refs;
    WCHAR mod_repl[1024];
    WCHAR res_file[1024];
};

static HRESULT WINAPI cr_qi(CapReg *s, REFIID r, void **p) { (void)r; *p = s; s->refs++; return S_OK; }
static ULONG   WINAPI cr_ar(CapReg *s) { return (ULONG)++s->refs; }
static ULONG   WINAPI cr_rel(CapReg *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI cr_add(CapReg *s, LPCOLESTR k, LPCOLESTR d)
{
    if (k && d && wcscmp(k, L"MODULE") == 0) {
        wcsncpy(s->mod_repl, d, 1023);
        s->mod_repl[1023] = 0;
    }
    return S_OK;
}
static HRESULT WINAPI cr_clr(CapReg *s) { (void)s; return S_OK; }
static HRESULT WINAPI cr_rrsz(CapReg *s, LPCOLESTR f, LPCOLESTR n, LPCOLESTR t) { (void)s; (void)f; (void)n; (void)t; return S_OK; }
static HRESULT WINAPI cr_fr(CapReg *s, LPCOLESTR f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cr_rr(CapReg *s, LPCOLESTR f, UINT id, LPCOLESTR t)
{
    (void)id; (void)t;
    if (f) {
        wcsncpy(s->res_file, f, 1023);
        s->res_file[1023] = 0;
    }
    return S_OK;
}
static const CapRegVtbl g_cr_vtbl = {
    cr_qi, cr_ar, cr_rel, cr_add, cr_clr, cr_rrsz, cr_rrsz, cr_fr, cr_fr, cr_fr, cr_fr, cr_rr, cr_rr
};

typedef struct {
    DWORD tdSize;
    WORD  tdDriverNameOffset;
    WORD  tdDeviceNameOffset;
    WORD  tdPortNameOffset;
    WORD  tdExtDevmodeOffset;
    BYTE  tdData[1];
} DVTD;

static void test_atl_caps_and_longpath(void)
{
    HMODULE h = LoadLibraryA("atl.dll");
    CHECK(h != NULL, "LoadLibrary atl.dll");
    if (!h) return;

    typedef HDC     (WINAPI *tdc_t)(HDC, const void *);
    typedef HRESULT (WINAPI *upd_t)(ATL_MODW *, LPCOLESTR, BOOL, void *, void *);
    tdc_t pTDC = (tdc_t)(void *)GetProcAddress(h, "AtlCreateTargetDC");
    upd_t pUpd = (upd_t)(void *)GetProcAddress(h, "AtlModuleUpdateRegistryFromResourceD");
    CHECK(pTDC && pUpd, "atl exports");

    /* 5a. AtlCreateTargetDC with > 1 MiB DVTARGETDEVICE */
    if (pTDC) {
        DWORD big_sz = 1024u * 1024u + 4096u;
        DVTD *td = (DVTD *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(td != NULL, "VirtualAlloc DVTARGETDEVICE > 1 MiB");
        if (td) {
            td->tdSize = big_sz;
            td->tdDriverNameOffset = (WORD)offsetof(DVTD, tdData);
            memcpy(td->tdData, L"DISPLAY", sizeof(L"DISPLAY"));
            HDC dc = pTDC(NULL, td);
            CHECK(dc != NULL, "AtlCreateTargetDC(>1 MiB) failed gle=%lu", GetLastError());
            if (dc) DeleteDC(dc);
            VirtualFree(td, 0, MEM_RELEASE);
        }
    }

    /* 5b. AtlModuleUpdateRegistryFromResourceD with > MAX_PATH module path */
    if (pUpd) {
        WCHAR self_path[1024] = { 0 };
        WCHAR tmp_dir[512] = { 0 };
        DWORD slen = GetModuleFileNameW(NULL, self_path, 1024);
        DWORD tlen = GetTempPathW(512, tmp_dir);
        CHECK(slen > 0 && tlen > 0, "self/temp paths");
        if (slen > 0 && tlen > 0) {
            /* Build a > 280-char path using \\?\ prefix for directory creation & CopyFileW */
            WCHAR dir1[1024], dir2[1024], dir3[1024], dst[1024], unc_dir1[1024], unc_dir2[1024], unc_dir3[1024], unc_dst[1024];
            static const WCHAR seg[] = L"h30_long_atl_dir_segment_0123456789_0123456789_0123456789_0123456789_0123456789";
            if (tmp_dir[tlen - 1] == L'\\') tmp_dir[tlen - 1] = 0;
            _snwprintf(dir1, 1024, L"%ls\\h30_atl_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
            _snwprintf(dir2, 1024, L"%ls\\%ls", dir1, seg);
            _snwprintf(dir3, 1024, L"%ls\\%ls", dir2, seg);
            _snwprintf(dst,  1024, L"%ls\\%ls_mod.exe", dir3, seg);
            _snwprintf(unc_dir1, 1024, L"\\\\?\\%ls", dir1);
            _snwprintf(unc_dir2, 1024, L"\\\\?\\%ls", dir2);
            _snwprintf(unc_dir3, 1024, L"\\\\?\\%ls", dir3);
            _snwprintf(unc_dst,  1024, L"\\\\?\\%ls", dst);
            CHECK(wcslen(dst) > 270, "constructed path len=%u", (unsigned)wcslen(dst));
            CreateDirectoryW(unc_dir1, NULL);
            CreateDirectoryW(unc_dir2, NULL);
            CreateDirectoryW(unc_dir3, NULL);
            BOOL copied = CopyFileW(self_path, unc_dst, FALSE);
            CHECK(copied, "CopyFileW long path gle=%lu", GetLastError());
            if (copied) {
                HMODULE lm = LoadLibraryExW(unc_dst, NULL, DONT_RESOLVE_DLL_REFERENCES);
                CHECK(lm != NULL, "LoadLibraryExW long path gle=%lu", GetLastError());
                if (lm) {
                    WCHAR expected[1024] = { 0 };
                    DWORD elen = GetModuleFileNameW(lm, expected, 1024);
                    CHECK(elen > 260 && elen < 1024, "GetModuleFileNameW long path elen=%lu", elen);

                    ATL_MODW pm;
                    memset(&pm, 0, sizeof(pm));
                    pm.cbSize = sizeof(pm);
                    pm.m_hInst = lm;
                    CapReg reg;
                    memset(&reg, 0, sizeof(reg));
                    reg.lpVtbl = &g_cr_vtbl;
                    reg.refs = 1;
                    HRESULT hr = pUpd(&pm, (LPCOLESTR)(uintptr_t)1, TRUE, NULL, &reg);
                    CHECK(hr == S_OK, "AtlModuleUpdateRegistryFromResourceD long path hr=%#lx", (unsigned long)hr);
                    CHECK(wcslen(reg.mod_repl) == elen && wcscmp(reg.mod_repl, expected) == 0,
                          "MODULE repl untruncated (got=%u exp=%lu)", (unsigned)wcslen(reg.mod_repl), elen);
                    CHECK(wcslen(reg.res_file) == elen && wcscmp(reg.res_file, expected) == 0,
                          "ResourceRegister path untruncated (got=%u exp=%lu)", (unsigned)wcslen(reg.res_file), elen);
                    FreeLibrary(lm);
                }
                DeleteFileW(unc_dst);
            }
            RemoveDirectoryW(unc_dir3);
            RemoveDirectoryW(unc_dir2);
            RemoveDirectoryW(unc_dir1);
        }
    }

    FreeLibrary(h);
}

/* ================================================================== 6. perflib.dll */
typedef struct {
    GUID  CounterSetGuid;
    ULONG Status;
    ULONG Size;
    ULONG CounterId;
    ULONG InstanceId;
    ULONG Index;
    ULONG Reserved;
} PERF_CID;

static void test_perflib_big_counters(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary advapi32.dll");
    if (!h) return;

    typedef ULONG (WINAPI *open_t)(const WCHAR *, HANDLE *);
    typedef ULONG (WINAPI *close_t)(HANDLE);
    typedef ULONG (WINAPI *add_t)(HANDLE, PERF_CID *, DWORD);
    typedef ULONG (WINAPI *del_t)(HANDLE, PERF_CID *, DWORD);

    open_t  pOpen  = (open_t)(void *)GetProcAddress(h, "PerfOpenQueryHandle");
    close_t pClose = (close_t)(void *)GetProcAddress(h, "PerfCloseQueryHandle");
    add_t   pAdd   = (add_t)(void *)GetProcAddress(h, "PerfAddCounters");
    del_t   pDel   = (del_t)(void *)GetProcAddress(h, "PerfDeleteCounters");
    CHECK(pOpen && pClose && pAdd && pDel, "perflib exports");
    if (pOpen && pClose && pAdd && pDel) {
        HANDLE q = NULL;
        CHECK(pOpen(NULL, &q) == ERROR_SUCCESS && q != NULL, "PerfOpenQueryHandle");
        if (q) {
            DWORD big_sz = 17u * 1024u * 1024u;
            PERF_CID *cid = (PERF_CID *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(cid != NULL, "VirtualAlloc 17 MiB PerfCounterIdentifier");
            if (cid) {
                static const GUID fake_set = { 0x30144002, 0xaaaa, 0xbbbb, { 9, 8, 7, 6, 5, 4, 3, 2 } };
                cid->CounterSetGuid = fake_set;
                cid->Size = big_sz;
                cid->CounterId = 1;
                ULONG rc = pAdd(q, cid, big_sz);
                CHECK(rc == ERROR_SUCCESS && cid->Status == 4200u /* ERROR_WMI_GUID_NOT_FOUND */,
                      "PerfAddCounters(17 MiB) rc=%lu status=%lu", rc, cid->Status);

                cid->Status = 0;
                rc = pDel(q, cid, big_sz);
                CHECK(rc == ERROR_SUCCESS && cid->Status == ERROR_NOT_FOUND,
                      "PerfDeleteCounters(17 MiB) rc=%lu status=%lu", rc, cid->Status);
                VirtualFree(cid, 0, MEM_RELEASE);
            }
            CHECK(pClose(q) == ERROR_SUCCESS, "PerfCloseQueryHandle");
        }
    }
    FreeLibrary(h);
}

/* ================================================================== 7. olethk32.dll */
typedef struct {
    ULONG cbSize;
    GUID  clsid;
    DWORD dwDrawAspect;
    LONG  sizel_cx, sizel_cy;
    LONG  pointl_x, pointl_y;
    DWORD dwStatus;
    DWORD dwFullUserTypeName;
    DWORD dwSrcOfCopy;
} OLE_OBJDESC;

static void test_olethk_objdesc(void)
{
    HMODULE h = LoadLibraryA("olethk32.dll");
    CHECK(h != NULL, "LoadLibrary olethk32.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *conv_t)(const OLE_OBJDESC *, OLE_OBJDESC **);
    conv_t pConv = (conv_t)(void *)GetProcAddress(h, "ConvertObjDescriptor");
    CHECK(pConv != NULL, "olethk32!ConvertObjDescriptor export");
    if (pConv) {
        ULONG big_sz = 1024u * 1024u + 64u;
        BYTE *src = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(src != NULL, "VirtualAlloc OLE_OBJECTDESCRIPTOR > 1 MiB");
        if (src) {
            ((OLE_OBJDESC *)src)->cbSize = big_sz;
            src[big_sz - 1] = 0xA5u;
            OLE_OBJDESC *dst = NULL;
            HRESULT hr = pConv((const OLE_OBJDESC *)src, &dst);
            CHECK(hr == S_OK && dst != NULL && dst->cbSize == big_sz && ((BYTE *)dst)[big_sz - 1] == 0xA5u,
                  "ConvertObjDescriptor(>1 MiB) hr=%#lx dst=%p", (unsigned long)hr, (void *)dst);
            if (dst) CoTaskMemFree(dst);
            VirtualFree(src, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(h);
}

int main(void)
{
    test_tdh_aggregate();
    test_cred_and_sspi_ex2();
    test_schannel_big_cert();
    test_adsldpc_attr_iters();
    test_atl_caps_and_longpath();
    test_perflib_big_counters();
    test_olethk_objdesc();

    if (g_fails) {
        fprintf(stderr, "TEST_H30_SAT_CAPS_OOM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H30_SAT_CAPS_OOM_1440 OK\n");
    return 0;
}
