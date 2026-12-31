/*
 * test_h67_p3_hash_probe_1440.c — Hunt 67 P3 #2 + sibling hash/deque probe & ncrypt cached lookup regression:
 *   1. src/crypto_ncrypt.inc:
 *      - NCryptRegisterProtectionDescriptorName across 45 entries (rehashes 1->13->29->59) + query/update/delete
 *      - Persisted key with non-ASCII Unicode name ("Ä..." vs "ä...") exercising cached RtlUpcaseUnicodeChar
 *      - NCryptGetProperty("Security Descr", DACL_SECURITY_INFORMATION) exercising cached ConvertStringSecurityDescriptorToSecurityDescriptorA
 *   2. src/snmp_net_ext.cpp:
 *      - WinSNMP SnmpSendMsg (both non-NULL src and NULL src, varbinds with OID + octets) x 48 messages
 *        crossing deque chunk growth + SnmpRecvMsg round-trip verification
 *   3. src/dcomp_effects.inc:
 *      - 24-node IDCompositionFilterEffect chain exercising filter_reaches_locked seen-set rehash (>13) + cycle rejection
 *   4. src/p123_com_classes.cpp:
 *      - 25 live NewMonikerObj instances (75 LiveComMap entries crossing 13->29->59->127) + IMoniker::IsEqual acquire
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOut)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnSetInput)(void *, UINT, void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnIsEqual)(void *, void *);

/* ---- 1. crypto_ncrypt.inc ---- */
static void test_ncrypt(void)
{
    HMODULE h = LoadLibraryA("ncrypt.dll");
    CHECK(h != NULL, "LoadLibraryA(ncrypt.dll)");
    if (!h) return;

    typedef LONG (WINAPI *pfn_Reg)(LPCWSTR, LPCWSTR, DWORD);
    typedef LONG (WINAPI *pfn_Qry)(LPCWSTR, LPWSTR, SIZE_T *, DWORD);
    typedef LONG (WINAPI *pfn_OpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *pfn_CreateKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *pfn_OpenKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *pfn_Finalize)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *pfn_GetProp)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pfn_DeleteKey)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *pfn_FreeObj)(ULONG_PTR);

    pfn_Reg pReg = (pfn_Reg)(void *)GetProcAddress(h, "NCryptRegisterProtectionDescriptorName");
    pfn_Qry pQry = (pfn_Qry)(void *)GetProcAddress(h, "NCryptQueryProtectionDescriptorName");
    pfn_OpenProv pOpenProv = (pfn_OpenProv)(void *)GetProcAddress(h, "NCryptOpenStorageProvider");
    pfn_CreateKey pCreateKey = (pfn_CreateKey)(void *)GetProcAddress(h, "NCryptCreatePersistedKey");
    pfn_OpenKey pOpenKey = (pfn_OpenKey)(void *)GetProcAddress(h, "NCryptOpenKey");
    pfn_Finalize pFinalize = (pfn_Finalize)(void *)GetProcAddress(h, "NCryptFinalizeKey");
    pfn_GetProp pGetProp = (pfn_GetProp)(void *)GetProcAddress(h, "NCryptGetProperty");
    pfn_DeleteKey pDeleteKey = (pfn_DeleteKey)(void *)GetProcAddress(h, "NCryptDeleteKey");
    pfn_FreeObj pFreeObj = (pfn_FreeObj)(void *)GetProcAddress(h, "NCryptFreeObject");
    CHECK(pReg && pQry && pOpenProv && pCreateKey && pOpenKey && pFinalize && pGetProp && pDeleteKey && pFreeObj,
          "ncrypt exports present");
    if (!pReg || !pQry || !pOpenProv || !pCreateKey || !pOpenKey || !pFinalize || !pGetProp || !pDeleteKey || !pFreeObj)
        return;

    /* Register 45 descriptor names to cross multiple unordered_map rehash thresholds */
    int reg_ok = 0;
    for (int i = 0; i < 45; i++) {
        WCHAR nm[64], ds[64];
        wsprintfW(nm, L"H67_P3_DESC_%02d", i);
        wsprintfW(ds, L"LOCAL=user_%02d", i);
        if (pReg(nm, ds, 0) == 0) reg_ok++;
    }
    CHECK(reg_ok == 45, "NCryptRegisterProtectionDescriptorName %d/45", reg_ok);

    /* Update existing & verify query */
    CHECK(pReg(L"H67_P3_DESC_10", L"LOCAL=updated_10", 0) == 0, "update existing desc");
    SIZE_T cch = 0;
    CHECK(pQry(L"H67_P3_DESC_10", NULL, &cch, 0) == 0 && cch > 0, "query desc len");
    WCHAR qbuf[64] = {0};
    cch = 64;
    CHECK(pQry(L"H67_P3_DESC_10", qbuf, &cch, 0) == 0 && wcscmp(qbuf, L"LOCAL=updated_10") == 0,
          "query updated desc match");

    /* Delete all & confirm NTE_NOT_FOUND (0x80090011) */
    for (int i = 0; i < 45; i++) {
        WCHAR nm[64];
        wsprintfW(nm, L"H67_P3_DESC_%02d", i);
        CHECK(pReg(nm, NULL, 0) == 0, "delete desc %d", i);
    }
    cch = 0;
    CHECK(pQry(L"H67_P3_DESC_10", NULL, &cch, 0) == (LONG)0x80090011L, "deleted desc NTE_NOT_FOUND");

    /* Persisted key with non-ASCII Unicode name (cached RtlUpcaseUnicodeChar) + Security Descr (cached SDDL) */
    ULONG_PTR prov = 0, key = 0, key2 = 0;
    CHECK(pOpenProv(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov, "NCryptOpenStorageProvider");
    if (prov) {
        const WCHAR k_upper[] = { 0x00C4, L'H', L'6', L'7', L'K', L'e', L'y', L'1', L'4', L'4', L'0', 0 }; /* ÄH67Key1440 */
        const WCHAR k_lower[] = { 0x00E4, L'h', L'6', L'7', L'k', L'e', L'y', L'1', L'4', L'4', L'0', 0 }; /* äh67key1440 */
        /* Clean any stale leftover first */
        if (pOpenKey(prov, &key, k_upper, 0, 0) == 0 && key) { pDeleteKey(key, 0); key = 0; }
        CHECK(pCreateKey(prov, &key, L"ECDSA_P256", k_upper, 0, 0x00000080 /* NCRYPT_OVERWRITE_KEY_FLAG */) == 0 && key,
              "NCryptCreatePersistedKey non-ASCII");
        if (key) {
            CHECK(pFinalize(key, 0) == 0, "NCryptFinalizeKey");
            /* Repeated Security Descr calls exercise cached ConvertStringSecurityDescriptorToSecurityDescriptorA */
            for (int iter = 0; iter < 3; iter++) {
                BYTE sd[512];
                DWORD cb = 0;
                LONG st = pGetProp(key, L"Security Descr", sd, sizeof(sd), &cb, 0x00000004 /* DACL_SECURITY_INFORMATION */);
                CHECK(st == 0 && cb > 0, "NCryptGetProperty(Security Descr) iter=%d st=%#lx cb=%lu",
                      iter, (unsigned long)st, (unsigned long)cb);
            }
            /* Reopen by lowercased non-ASCII name: exercises cached RtlUpcaseUnicodeChar in fold_name */
            CHECK(pOpenKey(prov, &key2, k_lower, 0, 0) == 0 && key2, "NCryptOpenKey folded non-ASCII");
            if (key2) pFreeObj(key2);
            CHECK(pDeleteKey(key, 0) == 0, "NCryptDeleteKey");
        }
        pFreeObj(prov);
    }
}

/* ---- 2. snmp_net_ext.cpp ---- */
typedef struct { uint32_t len; BYTE *ptr; } T_smiOCTETS;
typedef struct { uint32_t len; uint32_t *ptr; } T_smiOID;
typedef struct {
    uint32_t syntax;
    union {
        int32_t sNumber;
        uint32_t uNumber;
        struct { uint32_t hipart; uint32_t lopart; } hNumber;
        T_smiOCTETS string;
        T_smiOID oid;
        BYTE empty;
    } value;
} T_smiVALUE;

static void test_wsnmp(void)
{
    HMODULE h = LoadLibraryA("wsnmp32.dll");
    CHECK(h != NULL, "LoadLibraryA(wsnmp32.dll)");
    if (!h) return;

    typedef DWORD  (WINAPI *pfn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
    typedef DWORD  (WINAPI *pfn_Clean)(void);
    typedef HANDLE (WINAPI *pfn_Open)(HWND, UINT);
    typedef HANDLE (WINAPI *pfn_S2E)(HANDLE, const char *);
    typedef DWORD  (WINAPI *pfn_SetD)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *pfn_S2C)(HANDLE, const T_smiOCTETS *);
    typedef HANDLE (WINAPI *pfn_CreateVbl)(HANDLE, const T_smiOID *, const T_smiVALUE *);
    typedef DWORD  (WINAPI *pfn_SetVb)(HANDLE, DWORD, const T_smiOID *, const T_smiVALUE *);
    typedef HANDLE (WINAPI *pfn_CreatePdu)(HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE);
    typedef DWORD  (WINAPI *pfn_SetPdu)(HANDLE, const DWORD *, const DWORD *, const DWORD *, const DWORD *, const HANDLE *);
    typedef DWORD  (WINAPI *pfn_GetPdu)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, HANDLE *);
    typedef DWORD  (WINAPI *pfn_Send)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE);
    typedef DWORD  (WINAPI *pfn_Recv)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *);
    typedef DWORD  (WINAPI *pfn_FreeH)(HANDLE);

    pfn_Start pStart = (pfn_Start)(void *)GetProcAddress(h, "SnmpStartup");
    pfn_Clean pClean = (pfn_Clean)(void *)GetProcAddress(h, "SnmpCleanup");
    pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(h, "SnmpOpen");
    pfn_S2E pS2E = (pfn_S2E)(void *)GetProcAddress(h, "SnmpStrToEntity");
    pfn_SetD pListen = (pfn_SetD)(void *)GetProcAddress(h, "SnmpListen");
    pfn_S2C pS2C = (pfn_S2C)(void *)GetProcAddress(h, "SnmpStrToContext");
    pfn_CreateVbl pCreateVbl = (pfn_CreateVbl)(void *)GetProcAddress(h, "SnmpCreateVbl");
    pfn_SetVb pSetVb = (pfn_SetVb)(void *)GetProcAddress(h, "SnmpSetVb");
    pfn_CreatePdu pCreatePdu = (pfn_CreatePdu)(void *)GetProcAddress(h, "SnmpCreatePdu");
    pfn_SetPdu pSetPdu = (pfn_SetPdu)(void *)GetProcAddress(h, "SnmpSetPduData");
    pfn_GetPdu pGetPdu = (pfn_GetPdu)(void *)GetProcAddress(h, "SnmpGetPduData");
    pfn_Send pSend = (pfn_Send)(void *)GetProcAddress(h, "SnmpSendMsg");
    pfn_Recv pRecv = (pfn_Recv)(void *)GetProcAddress(h, "SnmpRecvMsg");
    pfn_FreeH pFreeEnt = (pfn_FreeH)(void *)GetProcAddress(h, "SnmpFreeEntity");
    pfn_FreeH pFreeCtx = (pfn_FreeH)(void *)GetProcAddress(h, "SnmpFreeContext");
    pfn_FreeH pFreeVbl = (pfn_FreeH)(void *)GetProcAddress(h, "SnmpFreeVbl");
    pfn_FreeH pFreePdu = (pfn_FreeH)(void *)GetProcAddress(h, "SnmpFreePdu");
    pfn_FreeH pClose = (pfn_FreeH)(void *)GetProcAddress(h, "SnmpClose");

    CHECK(pStart && pClean && pOpen && pS2E && pListen && pS2C && pCreateVbl && pSetVb &&
          pCreatePdu && pSetPdu && pGetPdu && pSend && pRecv && pFreeEnt && pFreeCtx && pFreeVbl && pFreePdu && pClose,
          "wsnmp32 exports present");
    if (!pStart || !pOpen || !pS2E || !pS2C || !pCreateVbl || !pSetVb || !pCreatePdu || !pSetPdu || !pGetPdu || !pSend || !pRecv)
        return;

    DWORD maj = 0, min = 0, lvl = 0, tm = 0, rm = 0;
    CHECK(pStart(&maj, &min, &lvl, &tm, &rm) == 1, "SnmpStartup");
    HANDLE sess = pOpen(NULL, 0);
    HANDLE ent = pS2E(sess, "127.0.0.1");
    pListen(ent, 1);
    T_smiOCTETS co = { 6, (BYTE *)"public" };
    HANDLE ctx = pS2C(sess, &co);

    uint32_t oid_arr[6] = { 1, 3, 6, 1, 2, 1 };
    T_smiOID oid = { 6, oid_arr };
    BYTE payload[128];
    memset(payload, 'A', sizeof(payload));
    T_smiVALUE val;
    memset(&val, 0, sizeof(val));
    val.syntax = 0x04; /* SNMP_SYNTAX_OCTETS */
    val.value.string.len = sizeof(payload);
    val.value.string.ptr = payload;
    HANDLE vbl = pCreateVbl(sess, &oid, &val);
    CHECK(vbl != NULL, "SnmpCreateVbl");
    CHECK(pSetVb(vbl, 0, &oid, &val) != 0, "SnmpSetVb append");
    HANDLE pdu = pCreatePdu(sess, 0xA0, 3000, 0, 0, vbl);
    CHECK(pdu != NULL, "SnmpCreatePdu");

    /* Send 48 messages alternating non-NULL src and NULL src across deque chunk growth */
    int sent = 0;
    for (int i = 0; i < 48; i++) {
        DWORD rid = (DWORD)(3000 + i);
        pSetPdu(pdu, NULL, &rid, NULL, NULL, NULL);
        HANDLE s_arg = (i & 1) ? NULL : ent;
        if (pSend(sess, s_arg, ent, ctx, pdu) == 1) sent++;
    }
    CHECK(sent == 48, "SnmpSendMsg sent %d/48", sent);

    int recvd = 0, rid_ok = 1;
    for (int i = 0; i < 48; i++) {
        HANDLE ds = NULL, dd = NULL, dc = NULL, dp = NULL;
        if (pRecv(sess, &ds, &dd, &dc, &dp) != 1) break;
        DWORD pt = 0, rid = 0, es = 0, ei = 0;
        if (pGetPdu(dp, &pt, &rid, &es, &ei, NULL) != 1 || rid != (DWORD)(3000 + i)) rid_ok = 0;
        pFreeEnt(ds); pFreeEnt(dd); pFreeCtx(dc); pFreePdu(dp);
        recvd++;
    }
    CHECK(recvd == 48 && rid_ok, "SnmpRecvMsg recvd=%d/48 rid_ok=%d", recvd, rid_ok);

    pFreePdu(pdu); pFreeVbl(vbl); pFreeCtx(ctx); pFreeEnt(ent); pClose(sess); pClean();
}

/* ---- 3. dcomp_effects.inc ---- */
static const GUID IID_IDCompDevice  = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
static const GUID IID_IDCompDevice3 = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };

static void test_dcomp_filter_chain(void)
{
    HMODULE h = LoadLibraryA("dcomp.dll");
    CHECK(h != NULL, "LoadLibraryA(dcomp.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_CreateDev)(void *, const GUID *, void **);
    pfn_CreateDev pCreate = (pfn_CreateDev)(void *)GetProcAddress(h, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "DCompositionCreateDevice");
    if (!pCreate) return;

    void *dev1 = NULL, *dev3 = NULL;
    CHECK(pCreate(NULL, &IID_IDCompDevice, &dev1) == S_OK && dev1, "DCompositionCreateDevice");
    if (!dev1) return;
    CHECK(VT(dev1, 0, FnQI)(dev1, &IID_IDCompDevice3, &dev3) == S_OK && dev3, "QI IDCompositionDevice3");
    if (dev3) {
        enum { N = 24 };
        void *eff[N];
        memset(eff, 0, sizeof(eff));
        int created = 0;
        for (int i = 0; i < N; i++) {
            /* IDCompositionDevice3 slot 24 = CreateGaussianBlurEffect */
            if (VT(dev3, 24, FnOut)(dev3, &eff[i]) == S_OK && eff[i]) created++;
        }
        CHECK(created == N, "CreateGaussianBlurEffect %d/%d", created, N);
        if (created == N) {
            /* Link eff[i]->SetInput(0, eff[i-1], 0) for i=1..23 (non-cyclic chain) */
            int linked = 0;
            for (int i = 1; i < N; i++) {
                /* IDCompositionFilterEffect slot 3 = SetInput */
                if (VT(eff[i], 3, FnSetInput)(eff[i], 0, eff[i - 1], 0) == S_OK) linked++;
            }
            CHECK(linked == N - 1, "FilterEffect chain linked %d/%d", linked, N - 1);
            /* Closing the 24-node cycle forces filter_reaches_locked seen-set past bucket_count 13;
             * Win11 dcomp accepts cyclic SetInput with S_OK while dropping the cycle edge internally. */
            HRESULT cyc_hr = VT(eff[0], 3, FnSetInput)(eff[0], 0, eff[N - 1], 0);
            CHECK(cyc_hr == S_OK, "FilterEffect 24-node cycle handled (hr=%#lx)", (unsigned long)cyc_hr);
            /* Break links before releasing */
            for (int i = 1; i < N; i++) VT(eff[i], 3, FnSetInput)(eff[i], 0, NULL, 0);
        }
        for (int i = 0; i < N; i++) if (eff[i]) VT(eff[i], 2, FnRelease)(eff[i]);
        VT(dev3, 2, FnRelease)(dev3);
    }
    VT(dev1, 2, FnRelease)(dev1);
}

/* ---- 4. p123_com_classes.cpp (LiveComMap<NewMonikerObj>) ---- */
static const GUID CLSID_NewMoniker_ = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID IID_IMoniker_     = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void test_live_com_map(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole) return;

    typedef HRESULT (WINAPI *pfn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *pfn_CoUninit)(void);
    typedef HRESULT (WINAPI *pfn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    pfn_CoInitEx pInit = (pfn_CoInitEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninit pUninit = (pfn_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    pfn_CoCreate pCreate = (pfn_CoCreate)(void *)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pInit && pUninit && pCreate, "ole32 exports present");
    if (!pInit || !pUninit || !pCreate) return;

    HRESULT hr = pInit(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    /* 25 NewMonikerObj instances = 75 LiveComMap entries (rehashes 13->29->59->127) */
    enum { M = 25 };
    void *mks[M];
    memset(mks, 0, sizeof(mks));
    int ok = 0;
    for (int i = 0; i < M; i++) {
        if (pCreate(&CLSID_NewMoniker_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IMoniker_, &mks[i]) == S_OK && mks[i])
            ok++;
    }
    CHECK(ok == M, "CoCreateInstance(CLSID_NewMoniker) %d/%d", ok, M);
    if (ok == M) {
        /* IMoniker::IsEqual is vtable slot 13 (IUnknown:0..2, IPersist:3, IPersistStream:4..7, BindToObject:8..Enum:12, IsEqual:13) */
        CHECK(VT(mks[0], 13, FnIsEqual)(mks[0], mks[M - 1]) == S_OK, "NewMoniker IsEqual via LiveComMap::acquire");
    }
    for (int i = 0; i < M; i++) if (mks[i]) VT(mks[i], 2, FnRelease)(mks[i]);
    pUninit();
}

int main(void)
{
    test_ncrypt();
    test_wsnmp();
    test_dcomp_filter_chain();
    test_live_com_map();
    if (g_fails) {
        fprintf(stderr, "TEST_H67_P3_HASH_PROBE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P3_HASH_PROBE_1440 OK\n");
    return 0;
}
