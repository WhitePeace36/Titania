/*
 * Bug Hunt 20 Slice 5 Final P2 regression test (H20-S5-33..37):
 * Verifies removal of artificial caps across 9 disjoint net/security/cfgmgr32 DLLs:
 *   1. activeds.cpp       (H20-S5-33): ConvertSecDescriptorToVariant > 64 KiB self-relative SD
 *   2. cfgmgr32_ext.cpp   (H20-S5-34): CM_*_Res_Des > 16 MiB & CM_Set_*_PropertyW > 1 MiB
 *   3. fwpuclnt.cpp       (H20-S5-35): FwpmFilterAdd0 > 16 MiB payload & > 65536 conditions
 *   4. wldap32.cpp        (H20-S5-36): BER > 64 MiB, LdapUTF8ToUnicode/UnicodeToUTF8 > 1 MiB,
 *                                      ldap_count_values* > 65536
 *   5. wlanapi.cpp        (H20-S5-37): WlanExtractPsdIEDataList > 1 MiB, WlanSetSecuritySettings > 512 KiB,
 *                                      WlanSetFilterList > 4096
 *   6. security_access.cpp(H20-S5-37): (Nt)AccessCheckByTypeResultList nlist=65537,
 *                                      LsaAddAccountRights/LsaEnumerateAccountRights > 4096 & > 1 MiB
 *   7. netapi32.cpp       (H20-S5-37): NetUserSetGroups/NetGroupSetUsers/NetLocalGroup*Members 65537 entries
 *   8. netapi32_ext.cpp   (H20-S5-37): DsMergeForestTrustInformationW 20 MiB total & 2 MiB single record
 *   9. winscard.cpp       (H20-S5-37): SCardWriteCacheW/SCardReadCacheW > 16 MiB & > 1024 card interfaces
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. H20-S5-33: activeds.cpp — ConvertSecDescriptorToVariant > 64 KiB SD
 * ============================================================================ */
static void test_h20_s5_33_activeds(void)
{
    HMODULE ads = LoadLibraryA("activeds.dll");
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(ads != NULL && oleaut != NULL, "load activeds/oleaut32");
    if (!ads || !oleaut) return;

    typedef HRESULT (WINAPI *pConvToVar)(LPCWSTR, void *, DWORD, BYTE *, DWORD, void *);
    typedef HRESULT (WINAPI *pConvToSd)(LPCWSTR, void *, DWORD, void *, BYTE **, DWORD *, DWORD);
    typedef BOOL    (WINAPI *pFreeADs)(void *);
    typedef HRESULT (WINAPI *pVarClear)(void *);

    pConvToVar fnToVar = (pConvToVar)(void *)GetProcAddress(ads, "ConvertSecDescriptorToVariant");
    pConvToSd  fnToSd  = (pConvToSd)(void *)GetProcAddress(ads, "ConvertSecurityDescriptorToSecDes");
    pFreeADs   fnFree  = (pFreeADs)(void *)GetProcAddress(ads, "FreeADsMem");
    pVarClear  fnVClr  = (pVarClear)(void *)GetProcAddress(oleaut, "VariantClear");
    CHECK(fnToVar && fnToSd && fnFree && fnVClr, "activeds exports");
    if (!fnToVar || !fnToSd || !fnFree || !fnVClr) return;

    /* Build a valid 70,060-byte (> 64 KiB) self-relative SD:
     * 20B header + 12B Owner + 12B Group + 35,008B SACL (1750 ACEs) + 35,008B DACL (1750 ACEs). */
    const DWORD ace_cnt = 1750u;
    const DWORD acl_sz  = 8u + ace_cnt * 20u; /* 35008 bytes */
    const DWORD owner_off = 20u;
    const DWORD group_off = 32u;
    const DWORD sacl_off  = 44u;
    const DWORD dacl_off  = sacl_off + acl_sz;
    const DWORD sd_len    = dacl_off + acl_sz; /* 70060 bytes > 65536 */
    static const BYTE sid_everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 */

    BYTE *sd = (BYTE *)VirtualAlloc(NULL, sd_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sd != NULL, "VirtualAlloc 70KiB SD");
    if (!sd) return;

    sd[0] = 1; /* Revision */
    WORD ctrl = 0x8000u | 0x0004u | 0x0010u; /* SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT */
    memcpy(sd + 2, &ctrl, 2);
    memcpy(sd + 4, &owner_off, 4);
    memcpy(sd + 8, &group_off, 4);
    memcpy(sd + 12, &sacl_off, 4);
    memcpy(sd + 16, &dacl_off, 4);
    memcpy(sd + owner_off, sid_everyone, 12);
    memcpy(sd + group_off, sid_everyone, 12);

    /* Fill SACL and DACL */
    for (int which = 0; which < 2; which++) {
        BYTE *acl = sd + (which == 0 ? sacl_off : dacl_off);
        acl[0] = 2; /* ACL_REVISION */
        WORD asz = (WORD)acl_sz;
        WORD acn = (WORD)ace_cnt;
        memcpy(acl + 2, &asz, 2);
        memcpy(acl + 4, &acn, 2);
        BYTE ace_type  = (which == 0) ? 2 : 0;   /* SYSTEM_AUDIT_ACE_TYPE / ACCESS_ALLOWED_ACE_TYPE */
        BYTE ace_flags = (which == 0) ? 0xC0 : 0;
        DWORD mask     = (which == 0) ? 1u : 0x10000000u;
        for (DWORD i = 0; i < ace_cnt; i++) {
            BYTE *a = acl + 8u + i * 20u;
            a[0] = ace_type;
            a[1] = ace_flags;
            WORD esz = 20;
            memcpy(a + 2, &esz, 2);
            memcpy(a + 4, &mask, 4);
            memcpy(a + 8, sid_everyone, 12);
        }
    }

    struct { WORD vt; WORD r1, r2, r3; void *ptr; void *pad; } var;
    memset(&var, 0, sizeof(var));
    HRESULT hr = fnToVar(NULL, NULL, 0, sd, sd_len, &var);
    CHECK(hr == S_OK && var.vt == 9 /* VT_DISPATCH */ && var.ptr != NULL,
          "H20-S5-33 ConvertSecDescriptorToVariant(70060B) hr=0x%08lx vt=%u ptr=%p",
          (unsigned long)hr, (unsigned)var.vt, var.ptr);
    if (hr == S_OK && var.ptr) {
        BYTE *out_sd = NULL;
        DWORD out_len = 0;
        HRESULT hr2 = fnToSd(NULL, NULL, 0, var.ptr, &out_sd, &out_len, 0xFu);
        CHECK(hr2 == S_OK && out_sd != NULL && out_len == sd_len,
              "H20-S5-33 roundtrip ConvertSecurityDescriptorToSecDes hr=0x%08lx len=%lu (want %lu)",
              (unsigned long)hr2, (unsigned long)out_len, (unsigned long)sd_len);
        if (out_sd) fnFree(out_sd);
        fnVClr(&var);
    }

    /* Truncated / bad SD still fails cleanly with E_ADS_BAD_PARAMETER (0x80005008) */
    memset(&var, 0, sizeof(var));
    hr = fnToVar(NULL, NULL, 0, sd, 19, &var);
    CHECK(hr == (HRESULT)0x80005008u, "ConvertSecDescriptorToVariant(19B) hr=0x%08lx", (unsigned long)hr);

    VirtualFree(sd, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H20-S5-34: cfgmgr32_ext.cpp — >16 MiB ResDes & >1 MiB CM properties
 * ============================================================================ */
typedef struct { GUID fmtid; ULONG pid; } T_DEVPROPKEY;

static void test_h20_s5_34_cfgmgr32(void)
{
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL, "load cfgmgr32.dll");
    if (!hcm) return;

    typedef DWORD (WINAPI *pLoc)(DWORD *, const WCHAR *, ULONG);
    typedef DWORD (WINAPI *pAddLc)(DWORD_PTR *, DWORD, ULONG, ULONG);
    typedef DWORD (WINAPI *pFreeLc)(DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pFreeLcH)(DWORD_PTR);
    typedef DWORD (WINAPI *pAddRd)(DWORD_PTR *, DWORD_PTR, ULONG, const void *, ULONG, ULONG);
    typedef DWORD (WINAPI *pModRd)(DWORD_PTR *, DWORD_PTR, ULONG, const void *, ULONG, ULONG);
    typedef DWORD (WINAPI *pGetRdSz)(ULONG *, DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pFreeRdH)(DWORD_PTR);
    typedef DWORD (WINAPI *pDetConf)(DWORD, ULONG, const void *, ULONG, BOOL *, ULONG);
    typedef DWORD (WINAPI *pQryConf)(DWORD_PTR *, DWORD, ULONG, const void *, ULONG, ULONG, void *);
    typedef DWORD (WINAPI *pFreeConf)(DWORD_PTR);
    typedef DWORD (WINAPI *pSetDn)(DWORD, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
    typedef DWORD (WINAPI *pSetCls)(const GUID *, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
    typedef DWORD (WINAPI *pSetIf)(const WCHAR *, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
    typedef struct { T_DEVPROPKEY Key; DWORD Store; const WCHAR *LocaleName; } T_DEVPROPCOMPKEY;
    typedef struct { T_DEVPROPCOMPKEY CompKey; DWORD Type; ULONG BufferSize; void *Buffer; } T_DEVPROPERTY;
    typedef HRESULT (WINAPI *pDevGetProps)(DWORD, const WCHAR *, ULONG, ULONG, const void *, ULONG *, const T_DEVPROPERTY **);
    typedef void    (WINAPI *pDevFreeProps)(ULONG, const T_DEVPROPERTY *);

    pLoc         fnLoc         = (pLoc)(void *)GetProcAddress(hcm, "CM_Locate_DevNodeW");
    pAddLc       fnAddLc       = (pAddLc)(void *)GetProcAddress(hcm, "CM_Add_Empty_Log_Conf");
    pFreeLc      fnFreeLc      = (pFreeLc)(void *)GetProcAddress(hcm, "CM_Free_Log_Conf");
    pFreeLcH     fnFreeLcH     = (pFreeLcH)(void *)GetProcAddress(hcm, "CM_Free_Log_Conf_Handle");
    pAddRd       fnAddRd       = (pAddRd)(void *)GetProcAddress(hcm, "CM_Add_Res_Des");
    pModRd       fnModRd       = (pModRd)(void *)GetProcAddress(hcm, "CM_Modify_Res_Des");
    pGetRdSz     fnGetRdSz     = (pGetRdSz)(void *)GetProcAddress(hcm, "CM_Get_Res_Des_Data_Size");
    pFreeRdH     fnFreeRdH     = (pFreeRdH)(void *)GetProcAddress(hcm, "CM_Free_Res_Des_Handle");
    pDetConf     fnDetConf     = (pDetConf)(void *)GetProcAddress(hcm, "CM_Detect_Resource_Conflict");
    pQryConf     fnQryConf     = (pQryConf)(void *)GetProcAddress(hcm, "CM_Query_Resource_Conflict_List");
    pFreeConf    fnFreeConf    = (pFreeConf)(void *)GetProcAddress(hcm, "CM_Free_Resource_Conflict_Handle");
    pSetDn       fnSetDn       = (pSetDn)(void *)GetProcAddress(hcm, "CM_Set_DevNode_PropertyW");
    pSetCls      fnSetCls      = (pSetCls)(void *)GetProcAddress(hcm, "CM_Set_Class_PropertyW");
    pSetIf       fnSetIf       = (pSetIf)(void *)GetProcAddress(hcm, "CM_Set_Device_Interface_PropertyW");
    pDevGetProps fnDevGetProps = (pDevGetProps)(void *)GetProcAddress(hcm, "DevGetObjectProperties");
    pDevFreeProps fnDevFreeProps = (pDevFreeProps)(void *)GetProcAddress(hcm, "DevFreeObjectProperties");
    CHECK(fnLoc && fnAddLc && fnFreeLc && fnFreeLcH && fnAddRd && fnModRd && fnGetRdSz && fnFreeRdH &&
          fnDetConf && fnQryConf && fnFreeConf && fnSetDn && fnSetCls && fnSetIf,
          "cfgmgr32 exports");
    if (!fnLoc || !fnAddLc || !fnAddRd || !fnSetDn) return;

    DWORD dn = 0;
    CHECK(fnLoc(&dn, NULL, 0) == 0 && dn != 0, "CM_Locate_DevNodeW root");

    /* > 16 MiB resource descriptor */
    const ULONG res_sz = (16u << 20) + 4096u;
    BYTE *big_res = (BYTE *)VirtualAlloc(NULL, res_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_res != NULL, "VirtualAlloc >16MiB resdes");
    if (big_res) {
        big_res[0] = 0x5A;
        big_res[res_sz - 1] = 0xA5;
        DWORD_PTR lc = 0, rd = 0, rd2 = 0, cl = 0;
        CHECK(fnAddLc(&lc, dn, 1000, 0) == 0 && lc != 0, "CM_Add_Empty_Log_Conf");
        if (lc) {
            DWORD cr = fnAddRd(&rd, lc, 1 /* ResType_Mem */, big_res, res_sz, 0);
            CHECK(cr == 0 && rd != 0, "H20-S5-34 CM_Add_Res_Des(>16MiB) cr=%lu", (unsigned long)cr);
            if (rd) {
                ULONG got_sz = 0;
                CHECK(fnGetRdSz(&got_sz, rd, 0) == 0 && got_sz == res_sz,
                      "H20-S5-34 CM_Get_Res_Des_Data_Size(>16MiB) got=%lu want=%lu", (unsigned long)got_sz, (unsigned long)res_sz);
                cr = fnModRd(&rd2, rd, 1, big_res, res_sz, 0);
                CHECK(cr == 0 && rd2 != 0, "H20-S5-34 CM_Modify_Res_Des(>16MiB) cr=%lu", (unsigned long)cr);
                if (rd2) fnFreeRdH(rd2);
                fnFreeRdH(rd);
            }
            BOOL conflict = TRUE;
            cr = fnDetConf(dn, 1, big_res, res_sz, &conflict, 0);
            CHECK(cr == 0, "H20-S5-34 CM_Detect_Resource_Conflict(>16MiB) cr=%lu", (unsigned long)cr);
            cr = fnQryConf(&cl, dn, 1, big_res, res_sz, 0, NULL);
            CHECK(cr == 0 && cl != 0, "H20-S5-34 CM_Query_Resource_Conflict_List(>16MiB) cr=%lu", (unsigned long)cr);
            if (cl) fnFreeConf(cl);

            /* Zero length still rejected with CR_INVALID_DATA (31); unmapped ptr -> CR_INVALID_POINTER (3) */
            CHECK(fnAddRd(&rd, lc, 1, big_res, 0, 0) == 31u, "CM_Add_Res_Des(0) -> CR_INVALID_DATA");
            CHECK(fnAddRd(&rd, lc, 1, (const void *)(uintptr_t)0x1000, res_sz, 0) == 3u,
                  "CM_Add_Res_Des(unmapped) -> CR_INVALID_POINTER");

            fnFreeLc(lc, 0);
            fnFreeLcH(lc);
        }
        VirtualFree(big_res, 0, MEM_RELEASE);
    }

    /* > 1 MiB device / class / interface properties */
    const ULONG prop_sz = (1u << 20) + 4096u;
    BYTE *big_prop = (BYTE *)VirtualAlloc(NULL, prop_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_prop != NULL, "VirtualAlloc >1MiB prop");
    if (big_prop) {
        big_prop[0] = 0x11;
        big_prop[prop_sz - 1] = 0xEE;
        T_DEVPROPKEY k = { { 0x20345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 34 };
        GUID cls = { 0x20876543, 0x3333, 0x4444, { 9, 8, 7, 6, 5, 4, 3, 2 } };
        const WCHAR *iface = L"\\\\?\\ROOT#H20S534#0000#{20876543-3333-4444-0908-070605040302}";

        CHECK(fnSetDn(dn, &k, 0x1003, big_prop, prop_sz, 0) == 0, "H20-S5-34 CM_Set_DevNode_PropertyW(>1MiB)");
        CHECK(fnSetCls(&cls, &k, 0x1003, big_prop, prop_sz, 0) == 0, "H20-S5-34 CM_Set_Class_PropertyW(>1MiB)");
        CHECK(fnSetIf(iface, &k, 0x1003, big_prop, prop_sz, 0) == 0, "H20-S5-34 CM_Set_Device_Interface_PropertyW(>1MiB)");

        if (fnDevGetProps && fnDevFreeProps) {
            ULONG cnt = 0;
            const T_DEVPROPERTY *props = NULL;
            HRESULT hr = fnDevGetProps(1 /* DevObjectTypeDeviceInterface */, iface, 2 /* DevQueryFlagAllProperties */,
                                       0, NULL, &cnt, &props);
            int found = 0;
            if (hr == S_OK && props) {
                for (ULONG i = 0; i < cnt; i++) {
                    if (props[i].CompKey.Key.pid == 34 && props[i].BufferSize == prop_sz && props[i].Buffer) {
                        const BYTE *pb = (const BYTE *)props[i].Buffer;
                        if (pb[0] == 0x11 && pb[prop_sz - 1] == 0xEE) found = 1;
                    }
                }
                fnDevFreeProps(cnt, props);
            }
            CHECK(found == 1, "H20-S5-34 DevGetObjectProperties(>1MiB) roundtrip hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
        }

        /* Clear stored properties to release memory */
        fnSetDn(dn, &k, 0, NULL, 0, 0);
        fnSetCls(&cls, &k, 0, NULL, 0, 0);
        fnSetIf(iface, &k, 0, NULL, 0, 0);
        VirtualFree(big_prop, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 3. H20-S5-35: fwpuclnt.cpp — >16 MiB payload & >65536 filter conditions
 * ============================================================================ */
typedef struct { WCHAR *name; WCHAR *description; } T_FWP_DISP;
typedef struct { UINT32 size; UINT8 *data; } T_FWP_BLOB;
typedef struct {
    GUID sessionKey;
    T_FWP_DISP displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    DWORD processId;
    void *sid;
    WCHAR *username;
    BOOL kernelMode;
} T_FWPM_SESSION0;
typedef struct {
    UINT32 type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        T_FWP_BLOB *byteBlob;
    };
} T_FWP_VAL0;
typedef struct {
    GUID fieldKey;
    UINT32 matchType;
    T_FWP_VAL0 conditionValue;
} T_FWPM_COND0;
typedef struct {
    UINT32 type;
    GUID calloutKey;
} T_FWPM_ACTION0;
typedef struct {
    GUID filterKey;
    T_FWP_DISP displayData;
    UINT32 flags;
    GUID *providerKey;
    T_FWP_BLOB providerData;
    GUID layerKey;
    GUID subLayerKey;
    T_FWP_VAL0 weight;
    UINT32 numFilterConditions;
    T_FWPM_COND0 *filterCondition;
    T_FWPM_ACTION0 action;
    UINT64 rawContext;
    GUID *reserved;
    UINT64 filterId;
    T_FWP_VAL0 effectiveWeight;
} T_FWPM_FILTER0;
typedef struct {
    FILETIME startTime;
    FILETIME endTime;
    UINT32 numFilterConditions;
    T_FWPM_COND0 *filterCondition;
} T_FWPM_NE_TMPL0;

static void test_h20_s5_35_fwpuclnt(void)
{
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(fwp != NULL, "load fwpuclnt.dll");
    if (!fwp) return;

    typedef DWORD (WINAPI *pOpen)(const WCHAR *, UINT32, void *, const T_FWPM_SESSION0 *, HANDLE *);
    typedef DWORD (WINAPI *pClose)(HANDLE);
    typedef DWORD (WINAPI *pAdd)(HANDLE, const T_FWPM_FILTER0 *, void *, UINT64 *);
    typedef DWORD (WINAPI *pGet)(HANDLE, const GUID *, T_FWPM_FILTER0 **);
    typedef DWORD (WINAPI *pDel)(HANDLE, const GUID *);
    typedef void  (WINAPI *pFree)(void **);
    typedef DWORD (WINAPI *pNeCreate)(HANDLE, const T_FWPM_NE_TMPL0 *, HANDLE *);
    typedef DWORD (WINAPI *pNeDestroy)(HANDLE, HANDLE);
    typedef struct { BYTE raw[28]; } T_IKE_PROP0;
    typedef struct {
        UINT32 softExpirationTime;
        UINT32 numAuthenticationMethods;
        void *authenticationMethods;
        UINT32 initiatorImpersonationType;
        UINT32 numIkeProposals;
        T_IKE_PROP0 *ikeProposals;
        UINT32 flags;
        UINT32 maxDynamicFilters;
    } T_IKE_POL0;
    typedef struct {
        GUID providerContextKey;
        T_FWP_DISP displayData;
        UINT32 flags;
        GUID *providerKey;
        T_FWP_BLOB providerData;
        UINT32 type;
        T_IKE_POL0 *ikeMmPolicy;
        UINT64 providerContextId;
    } T_FWPM_PC0;
    typedef DWORD (WINAPI *pPcAdd)(HANDLE, const T_FWPM_PC0 *, void *, UINT64 *);
    typedef DWORD (WINAPI *pPcDel)(HANDLE, const GUID *);

    pOpen      fnOpen      = (pOpen)(void *)GetProcAddress(fwp, "FwpmEngineOpen0");
    pClose     fnClose     = (pClose)(void *)GetProcAddress(fwp, "FwpmEngineClose0");
    pAdd       fnAdd       = (pAdd)(void *)GetProcAddress(fwp, "FwpmFilterAdd0");
    pGet       fnGet       = (pGet)(void *)GetProcAddress(fwp, "FwpmFilterGetByKey0");
    pDel       fnDel       = (pDel)(void *)GetProcAddress(fwp, "FwpmFilterDeleteByKey0");
    pFree      fnFree      = (pFree)(void *)GetProcAddress(fwp, "FwpmFreeMemory0");
    pNeCreate  fnNeCreate  = (pNeCreate)(void *)GetProcAddress(fwp, "FwpmNetEventCreateEnumHandle0");
    pNeDestroy fnNeDestroy = (pNeDestroy)(void *)GetProcAddress(fwp, "FwpmNetEventDestroyEnumHandle0");
    pPcAdd     fnPcAdd     = (pPcAdd)(void *)GetProcAddress(fwp, "FwpmProviderContextAdd0");
    pPcDel     fnPcDel     = (pPcDel)(void *)GetProcAddress(fwp, "FwpmProviderContextDeleteByKey0");
    CHECK(fnOpen && fnClose && fnAdd && fnGet && fnDel && fnFree && fnNeCreate && fnNeDestroy && fnPcAdd && fnPcDel, "fwpuclnt exports");
    if (!fnOpen || !fnClose || !fnAdd || !fnGet || !fnDel || !fnFree) return;

    T_FWPM_SESSION0 sess;
    memset(&sess, 0, sizeof(sess));
    sess.flags = 1u; /* FWPM_SESSION_FLAG_DYNAMIC */
    HANDLE eng = NULL;
    DWORD rc = fnOpen(NULL, 10u, NULL, &sess, &eng);
    CHECK(rc == 0 && eng != NULL, "FwpmEngineOpen0 rc=0x%08lx", (unsigned long)rc);
    if (!eng) return;

    /* FWPM_LAYER_ALE_AUTH_CONNECT_V4 */
    static const GUID kLayer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    static const GUID kField = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xdd, 0x67, 0x4b } };
    GUID fkey1 = { 0x20350001, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
    GUID fkey2 = { 0x20350002, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 2 } };

    /* 3a: > 16 MiB providerData */
    const UINT32 big_sz = (16u << 20) + 4096u;
    UINT8 *big_pd = (UINT8 *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_pd != NULL, "VirtualAlloc >16MiB providerData");
    if (big_pd) {
        big_pd[0] = 0x35;
        big_pd[big_sz - 1] = 0x53;
        T_FWPM_FILTER0 f;
        memset(&f, 0, sizeof(f));
        f.filterKey = fkey1;
        f.displayData.name = (WCHAR *)L"H20S535BigPD";
        f.layerKey = kLayer;
        f.action.type = 0x1002u; /* FWP_ACTION_PERMIT */
        f.providerData.size = big_sz;
        f.providerData.data = big_pd;
        UINT64 fid = 0;
        rc = fnAdd(eng, &f, NULL, &fid);
        CHECK(rc == 0 && fid != 0, "H20-S5-35 FwpmFilterAdd0(>16MiB providerData) rc=0x%08lx", (unsigned long)rc);
        if (rc == 0) {
            T_FWPM_FILTER0 *fo = NULL;
            rc = fnGet(eng, &fkey1, &fo);
            CHECK(rc == 0 && fo && fo->providerData.size == big_sz &&
                  fo->providerData.data[0] == 0x35 && fo->providerData.data[big_sz - 1] == 0x53,
                  "H20-S5-35 FwpmFilterGetByKey0(>16MiB) rc=0x%08lx", (unsigned long)rc);
            if (fo) fnFree((void **)&fo);
            fnDel(eng, &fkey1);
        }
        VirtualFree(big_pd, 0, MEM_RELEASE);
    }

    /* 3b: 65537 filter conditions (> old 65536 cap) */
    const UINT32 ncond = 65537u;
    T_FWPM_COND0 *conds = (T_FWPM_COND0 *)VirtualAlloc(NULL, (SIZE_T)ncond * sizeof(*conds), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(conds != NULL, "VirtualAlloc 65537 conditions");
    if (conds) {
        for (UINT32 i = 0; i < ncond; i++) {
            conds[i].fieldKey = kField;
            conds[i].matchType = 0; /* FWP_MATCH_EQUAL */
            conds[i].conditionValue.type = 2; /* FWP_UINT16 */
            conds[i].conditionValue.uint16 = (UINT16)(i & 0xFFFFu);
        }
        T_FWPM_FILTER0 f;
        memset(&f, 0, sizeof(f));
        f.filterKey = fkey2;
        f.displayData.name = (WCHAR *)L"H20S535Conds";
        f.layerKey = kLayer;
        f.action.type = 0x1002u; /* FWP_ACTION_PERMIT */
        f.numFilterConditions = ncond;
        f.filterCondition = conds;
        UINT64 fid = 0;
        rc = fnAdd(eng, &f, NULL, &fid);
        CHECK(rc == 0 && fid != 0, "H20-S5-35 FwpmFilterAdd0(65537 conds) rc=0x%08lx", (unsigned long)rc);
        if (rc == 0) fnDel(eng, &fkey2);

        if (fnNeCreate && fnNeDestroy) {
            T_FWPM_NE_TMPL0 nt;
            memset(&nt, 0, sizeof(nt));
            nt.numFilterConditions = ncond;
            nt.filterCondition = conds;
            HANDLE hne = NULL;
            rc = fnNeCreate(eng, &nt, &hne);
            CHECK(rc == 0 && hne != NULL, "H20-S5-35 FwpmNetEventCreateEnumHandle0(65537) rc=0x%08lx", (unsigned long)rc);
            if (hne) fnNeDestroy(eng, hne);
        }

        /* Overflow / unmapped count must still reject cleanly */
        f.numFilterConditions = 0x40000001u;
        rc = fnAdd(eng, &f, NULL, &fid);
        CHECK(rc == 0x80320035u, "FwpmFilterAdd0(overflow conds) rc=0x%08lx (want FWP_E_INVALID_PARAMETER)", (unsigned long)rc);

        VirtualFree(conds, 0, MEM_RELEASE);
    }

    /* 3c (R1 #5): FwpmProviderContextAdd0 IKE MM with numIkeProposals = 257 (> old 256 cap) */
    if (fnPcAdd && fnPcDel) {
        T_IKE_PROP0 *props = (T_IKE_PROP0 *)calloc(257, sizeof(T_IKE_PROP0));
        CHECK(props != NULL, "calloc 257 IKE proposals");
        if (props) {
            T_IKE_POL0 pol;
            memset(&pol, 0, sizeof(pol));
            pol.numIkeProposals = 257u;
            pol.ikeProposals = props;
            GUID pckey = { 0x20350003, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 3 } };
            T_FWPM_PC0 pc;
            memset(&pc, 0, sizeof(pc));
            pc.providerContextKey = pckey;
            pc.displayData.name = (WCHAR *)L"H20S535IkeMM";
            pc.type = 5u; /* FWPM_IPSEC_IKE_MM_CONTEXT */
            pc.ikeMmPolicy = &pol;
            UINT64 pcid = 0;
            rc = fnPcAdd(eng, &pc, NULL, &pcid);
            CHECK(rc == 0 && pcid != 0, "R1 #5 FwpmProviderContextAdd0(257 IKE proposals) rc=0x%08lx", (unsigned long)rc);
            if (rc == 0) fnPcDel(eng, &pckey);
            free(props);
        }
    }

    fnClose(eng);
}

/* ============================================================================
 * 4. H20-S5-36: wldap32.cpp — BER >64 MiB, STR >1 MiB, PTR_ARRAY >65536
 * ============================================================================ */
typedef struct { ULONG bv_len; char *bv_val; } T_BERVAL;

static void test_h20_s5_36_wldap32(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL, "load wldap32.dll");
    if (!m) return;

    typedef INT   (__cdecl *pU8ToW)(LPCSTR, INT, LPWSTR, INT);
    typedef INT   (__cdecl *pWToU8)(LPCWSTR, INT, LPSTR, INT);
    typedef ULONG (__cdecl *pCntA)(char **);
    typedef ULONG (__cdecl *pCntW)(WCHAR **);
    typedef ULONG (__cdecl *pCntL)(T_BERVAL **);
    typedef void *(__cdecl *pBerAlloc)(INT);
    typedef INT   (__cdecl *pBerPrintf)(void *, const char *, ...);
    typedef INT   (__cdecl *pBerFlatten)(void *, T_BERVAL **);
    typedef void  (__cdecl *pBerFree)(void *, INT);
    typedef void  (__cdecl *pBvFree)(T_BERVAL *);

    pU8ToW      fnU8ToW  = (pU8ToW)(void *)GetProcAddress(m, "LdapUTF8ToUnicode");
    pWToU8      fnWToU8  = (pWToU8)(void *)GetProcAddress(m, "LdapUnicodeToUTF8");
    pCntA       fnCntA   = (pCntA)(void *)GetProcAddress(m, "ldap_count_valuesA");
    pCntW       fnCntW   = (pCntW)(void *)GetProcAddress(m, "ldap_count_valuesW");
    pCntL       fnCntL   = (pCntL)(void *)GetProcAddress(m, "ldap_count_values_len");
    pBerAlloc   fnAlloc  = (pBerAlloc)(void *)GetProcAddress(m, "ber_alloc_t");
    pBerPrintf  fnPrintf = (pBerPrintf)(void *)GetProcAddress(m, "ber_printf");
    pBerFlatten fnFlat   = (pBerFlatten)(void *)GetProcAddress(m, "ber_flatten");
    pBerFree    fnFree   = (pBerFree)(void *)GetProcAddress(m, "ber_free");
    pBvFree     fnBvFree = (pBvFree)(void *)GetProcAddress(m, "ber_bvfree");
    CHECK(fnU8ToW && fnWToU8 && fnCntA && fnCntW && fnCntL && fnAlloc && fnPrintf && fnFlat && fnFree && fnBvFree,
          "wldap32 exports");
    if (!fnU8ToW || !fnWToU8 || !fnCntA || !fnAlloc) return;

    /* 4a: > 1 MiB UTF8<->Unicode (> old STR_MAX_UNITS = 1 MiB / 512 KiB) */
    const INT slen = (1024 * 1024) + 64;
    char *abuf = (char *)VirtualAlloc(NULL, (SIZE_T)slen + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WCHAR *wbuf = (WCHAR *)VirtualAlloc(NULL, ((SIZE_T)slen + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(abuf && wbuf, "VirtualAlloc >1MiB ldap str");
    if (abuf && wbuf) {
        memset(abuf, 'A', (SIZE_T)slen);
        abuf[slen] = '\0';
        INT wn = fnU8ToW(abuf, slen, wbuf, slen);
        CHECK(wn == slen && wbuf[0] == L'A' && wbuf[slen - 1] == L'A',
              "H20-S5-36 LdapUTF8ToUnicode(>1MiB) wn=%d (want %d)", wn, slen);
        wbuf[slen] = 0;
        INT an = fnWToU8(wbuf, slen, abuf, slen);
        CHECK(an == slen && abuf[0] == 'A' && abuf[slen - 1] == 'A',
              "H20-S5-36 LdapUnicodeToUTF8(>1MiB) an=%d (want %d)", an, slen);
    }
    if (abuf) VirtualFree(abuf, 0, MEM_RELEASE);
    if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);

    /* 4b: ldap_count_values{A,W,_len} > 65536 (> old MAX_PTR_ARRAY) */
    const ULONG nptr = 65537u;
    void **parr = (void **)VirtualAlloc(NULL, (SIZE_T)(nptr + 1) * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(parr != NULL, "VirtualAlloc 65537 ptr array");
    if (parr) {
        static char dummy_a[] = "x";
        static WCHAR dummy_w[] = L"x";
        static T_BERVAL dummy_bv = { 1, dummy_a };
        for (ULONG i = 0; i < nptr; i++) parr[i] = dummy_a;
        parr[nptr] = NULL;
        CHECK(fnCntA((char **)parr) == nptr, "H20-S5-36 ldap_count_valuesA(65537) got %lu", (unsigned long)fnCntA((char **)parr));
        for (ULONG i = 0; i < nptr; i++) parr[i] = dummy_w;
        CHECK(fnCntW((WCHAR **)parr) == nptr, "H20-S5-36 ldap_count_valuesW(65537)");
        for (ULONG i = 0; i < nptr; i++) parr[i] = &dummy_bv;
        CHECK(fnCntL((T_BERVAL **)parr) == nptr, "H20-S5-36 ldap_count_values_len(65537)");
        VirtualFree(parr, 0, MEM_RELEASE);
    }

    /* 4c: BER > 64 MiB (> old BER_MAX_BYTES) */
    const ULONG ber_sz = (64u << 20) + 4096u;
    char *big_ber = (char *)VirtualAlloc(NULL, ber_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_ber != NULL, "VirtualAlloc >64MiB BER");
    if (big_ber) {
        big_ber[0] = 'B';
        big_ber[ber_sz - 1] = 'Z';
        void *ber = fnAlloc(1 /* LBER_USE_DER */);
        CHECK(ber != NULL, "ber_alloc_t");
        if (ber) {
            INT pr = fnPrintf(ber, "{o}", big_ber, ber_sz);
            CHECK(pr >= 0, "H20-S5-36 ber_printf(>64MiB) pr=%d", pr);
            if (pr >= 0) {
                T_BERVAL *flat = NULL;
                INT fr = fnFlat(ber, &flat);
                CHECK(fr == 0 && flat != NULL && flat->bv_len > ber_sz,
                      "H20-S5-36 ber_flatten(>64MiB) fr=%d len=%lu", fr, flat ? (unsigned long)flat->bv_len : 0ul);
                if (flat) fnBvFree(flat);
            }
            fnFree(ber, 1);
        }
        VirtualFree(big_ber, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. H20-S5-37 (wlanapi.cpp): >1 MiB IE blob, >512 KiB SDDL, >4096 filter list
 * ============================================================================ */
typedef struct { ULONG len; BYTE ssid[32]; } T_DOT11_SSID;
typedef struct { T_DOT11_SSID ssid; ULONG bss_type; } T_DOT11_NET;
typedef struct { DWORD n; DWORD idx; T_DOT11_NET net[1]; } T_DOT11_NET_LIST;
typedef struct { DWORD total_sz; DWORD n; struct { DWORD off; DWORD sz; } items[1]; } T_WLAN_RAW_LIST;

static void test_h20_s5_37_wlanapi(void)
{
    HMODULE hw = LoadLibraryA("wlanapi.dll");
    CHECK(hw != NULL, "load wlanapi.dll");
    if (!hw) return;

    typedef DWORD (WINAPI *pOpen)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *pClose)(HANDLE, void *);
    typedef void  (WINAPI *pFree)(void *);
    typedef DWORD (WINAPI *pExtract)(HANDLE, DWORD, const BYTE *, const WCHAR *, void *, T_WLAN_RAW_LIST **);
    typedef DWORD (WINAPI *pSetSec)(HANDLE, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *pGetSec)(HANDLE, DWORD, DWORD *, WCHAR **, DWORD *);
    typedef DWORD (WINAPI *pSetFlt)(HANDLE, DWORD, const T_DOT11_NET_LIST *, void *);
    typedef DWORD (WINAPI *pSetProfList)(HANDLE, const GUID *, DWORD, const WCHAR **, void *);

    pOpen        fnOpen        = (pOpen)(void *)GetProcAddress(hw, "WlanOpenHandle");
    pClose       fnClose       = (pClose)(void *)GetProcAddress(hw, "WlanCloseHandle");
    pFree        fnFree        = (pFree)(void *)GetProcAddress(hw, "WlanFreeMemory");
    pExtract     fnExtract     = (pExtract)(void *)GetProcAddress(hw, "WlanExtractPsdIEDataList");
    pSetSec      fnSetSec      = (pSetSec)(void *)GetProcAddress(hw, "WlanSetSecuritySettings");
    pGetSec      fnGetSec      = (pGetSec)(void *)GetProcAddress(hw, "WlanGetSecuritySettings");
    pSetFlt      fnSetFlt      = (pSetFlt)(void *)GetProcAddress(hw, "WlanSetFilterList");
    pSetProfList fnSetProfList = (pSetProfList)(void *)GetProcAddress(hw, "WlanSetProfileList");
    CHECK(fnOpen && fnClose && fnFree && fnExtract && fnSetSec && fnGetSec && fnSetFlt && fnSetProfList, "wlanapi exports");
    if (!fnOpen || !fnClose || !fnFree) return;

    DWORD neg = 0;
    HANDLE cli = NULL;
    CHECK(fnOpen(2, NULL, &neg, &cli) == 0 && cli != NULL, "WlanOpenHandle");
    if (!cli) return;

    /* 5a: > 1 MiB PSD IE blob (> old WLAN_MAX_BLOB_SIZE) */
    const DWORD ie_sz = (1u << 20) + 4096u;
    BYTE *ie = (BYTE *)VirtualAlloc(NULL, ie_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ie != NULL, "VirtualAlloc >1MiB IE");
    if (ie) {
        /* Valid Microsoft PSD IE at offset 0: ID=0xDD, len=8, OUI 00:50:F2:06, payload "TEST" */
        ie[0] = 0xDD; ie[1] = 8;
        ie[2] = 0x00; ie[3] = 0x50; ie[4] = 0xF2; ie[5] = 0x06;
        ie[6] = 'T';  ie[7] = 'E';  ie[8] = 'S';  ie[9] = 'T';
        T_WLAN_RAW_LIST *out = NULL;
        DWORD rc = fnExtract(cli, ie_sz, ie, L"fmt", NULL, &out);
        CHECK(rc == 0 && out != NULL && out->n == 1 && out->items[0].sz == 4,
              "H20-S5-37 WlanExtractPsdIEDataList(>1MiB) rc=%lu out=%p", (unsigned long)rc, (void *)out);
        if (out) fnFree(out);
        VirtualFree(ie, 0, MEM_RELEASE);
    }

    /* 5b: > 512 KiB SDDL string (> old WLAN_MAX_STR_CHARS) */
    const DWORD sddl_chars = 512u * 1024u + 64u;
    WCHAR *sddl = (WCHAR *)VirtualAlloc(NULL, ((SIZE_T)sddl_chars + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(sddl != NULL, "VirtualAlloc >512KiB SDDL");
    if (sddl) {
        for (DWORD i = 0; i < sddl_chars; i++) sddl[i] = L'A';
        sddl[sddl_chars] = 0;
        DWORD rc = fnSetSec(cli, 0, sddl);
        CHECK(rc == 0, "H20-S5-37 WlanSetSecuritySettings(>512KiB) rc=%lu", (unsigned long)rc);
        if (rc == 0) {
            WCHAR *got = NULL;
            DWORD vtype = 0, granted = 0;
            rc = fnGetSec(cli, 0, &vtype, &got, &granted);
            CHECK(rc == 0 && got != NULL && wcslen(got) == sddl_chars,
                  "H20-S5-37 WlanGetSecuritySettings(>512KiB) rc=%lu len=%zu",
                  (unsigned long)rc, got ? wcslen(got) : (size_t)0);
            if (got) fnFree(got);
            /* Restore short SDDL */
            fnSetSec(cli, 0, L"D:(A;;GA;;;SY)");
        }
        VirtualFree(sddl, 0, MEM_RELEASE);
    }

    /* 5c: > 4096 filter list items (sibling cap in WlanSetFilterList) */
    const DWORD nflt = 4097u;
    SIZE_T flt_bytes = sizeof(DWORD) * 2 + (SIZE_T)nflt * sizeof(T_DOT11_NET);
    T_DOT11_NET_LIST *fl = (T_DOT11_NET_LIST *)VirtualAlloc(NULL, flt_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(fl != NULL, "VirtualAlloc 4097 filter list");
    if (fl) {
        fl->n = nflt;
        fl->idx = 0;
        for (DWORD i = 0; i < nflt; i++) {
            fl->net[i].ssid.len = 4;
            memcpy(fl->net[i].ssid.ssid, "Wifi", 4);
            fl->net[i].bss_type = 1;
        }
        DWORD rc = fnSetFlt(cli, 0, fl, NULL);
        CHECK(rc == 0, "H20-S5-37 WlanSetFilterList(4097) rc=%lu", (unsigned long)rc);
        fnSetFlt(cli, 0, NULL, NULL);
        VirtualFree(fl, 0, MEM_RELEASE);
    }

    /* 5d (R1 #5): WlanSetProfileList with dwItems = 4097 (> old 4096 cap) reaches interface lookup (ERROR_NOT_FOUND), not ERROR_INVALID_PARAMETER */
    if (fnSetProfList) {
        const DWORD np = 4097u;
        const WCHAR **pnames = (const WCHAR **)VirtualAlloc(NULL, (SIZE_T)np * sizeof(WCHAR *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pnames != NULL, "VirtualAlloc 4097 profile names");
        if (pnames) {
            for (DWORD i = 0; i < np; i++) pnames[i] = L"Prof";
            GUID bogus = { 0xdeadbeef, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 5 } };
            DWORD rc = fnSetProfList(cli, &bogus, np, pnames, NULL);
            CHECK(rc == ERROR_NOT_FOUND, "R1 #5 WlanSetProfileList(4097) rc=%lu (want ERROR_NOT_FOUND=1168)", (unsigned long)rc);
            VirtualFree(pnames, 0, MEM_RELEASE);
        }
    }

    fnClose(cli, NULL);
}

/* ============================================================================
 * 6. H20-S5-37 (security_access.cpp): OTL 65537 + LSA rights >4096 & >1 MiB
 * ============================================================================ */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } T_LSA_USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; T_LSA_USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } T_LSA_OA;

static void test_h20_s5_37_security_access(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    CHECK(adv != NULL && nt != NULL, "load advapi32/ntdll");
    if (!adv || !nt) return;

    /* 6a: AccessCheckByTypeResultList & NtAccessCheckByTypeResultList with nlist = 65537 */
    HANDLE proc_tok = NULL, imp_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc_tok) &&
          DuplicateTokenEx(proc_tok, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &imp_tok),
          "open/dup imp token");
    if (proc_tok) CloseHandle(proc_tok);
    if (imp_tok) {
        BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
        BYTE acl_buf[256];
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID wd = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &wd), "world sid");
        if (wd) {
            InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorOwner(sd_buf, wd, FALSE);
            SetSecurityDescriptorGroup(sd_buf, wd, FALSE);
            InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
            AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, 0x001F01FFu, wd);
            SetSecurityDescriptorDacl(sd_buf, TRUE, (PACL)acl_buf, FALSE);

            const DWORD big_n = 65537u;
            OBJECT_TYPE_LIST *otl = (OBJECT_TYPE_LIST *)VirtualAlloc(NULL, (SIZE_T)big_n * sizeof(*otl), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD *gr = (DWORD *)VirtualAlloc(NULL, (SIZE_T)big_n * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD *st = (DWORD *)VirtualAlloc(NULL, (SIZE_T)big_n * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(otl && gr && st, "VirtualAlloc 65537 OTL");
            if (otl && gr && st) {
                GUID g0 = { 1, 2, 3, { 4 } }, g1 = { 5, 6, 7, { 8 } };
                otl[0].Level = 0; otl[0].Sbz = 0; otl[0].ObjectType = &g0;
                for (DWORD i = 1; i < big_n; i++) {
                    otl[i].Level = 1; otl[i].Sbz = 0; otl[i].ObjectType = &g1;
                }
                GENERIC_MAPPING gm = { 1, 2, 4, 0x001F01FFu };
                BYTE priv_buf[256];
                DWORD priv_len = sizeof(priv_buf);
                BOOL ok = AccessCheckByTypeResultList(sd_buf, NULL, imp_tok, 0x00010001u, otl, big_n, &gm,
                                                      (PPRIVILEGE_SET)priv_buf, &priv_len, gr, st);
                CHECK(ok && st[0] == 0 && st[big_n - 1] == 0 && (gr[0] & 0x00010001u) == 0x00010001u,
                      "H20-S5-37 AccessCheckByTypeResultList(65537) ok=%d gle=%lu st0=%lu stLast=%lu",
                      ok, (unsigned long)GetLastError(), (unsigned long)st[0], (unsigned long)st[big_n - 1]);

                typedef LONG (WINAPI *pNtACRL)(PSECURITY_DESCRIPTOR, PSID, HANDLE, DWORD, POBJECT_TYPE_LIST, ULONG,
                                               PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, LPDWORD, LONG *);
                pNtACRL fnNtACRL = (pNtACRL)(void *)GetProcAddress(nt, "NtAccessCheckByTypeResultList");
                if (fnNtACRL) {
                    ULONG np = sizeof(priv_buf);
                    LONG ns = fnNtACRL(sd_buf, NULL, imp_tok, 0x00010001u, otl, big_n, &gm,
                                       (PPRIVILEGE_SET)priv_buf, &np, gr, (LONG *)st);
                    CHECK(ns == 0 && st[0] == 0 && st[big_n - 1] == 0,
                          "H20-S5-37 NtAccessCheckByTypeResultList(65537) ns=0x%08lx", (unsigned long)ns);
                }
            }
            if (otl) VirtualFree(otl, 0, MEM_RELEASE);
            if (gr) VirtualFree(gr, 0, MEM_RELEASE);
            if (st) VirtualFree(st, 0, MEM_RELEASE);
            FreeSid(wd);
        }
        CloseHandle(imp_tok);
    }

    /* 6b: LsaAddAccountRights / LsaEnumerateAccountRights > 4096 entries AND > 1 MiB bytes */
    typedef LONG (WINAPI *pLsaOpen)(T_LSA_USTR *, T_LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaAdd)(HANDLE, PSID, T_LSA_USTR *, ULONG);
    typedef LONG (WINAPI *pLsaEnum)(HANDLE, PSID, T_LSA_USTR **, ULONG *);
    typedef LONG (WINAPI *pLsaRem)(HANDLE, PSID, BOOLEAN, T_LSA_USTR *, ULONG);
    typedef LONG (WINAPI *pLsaFree)(void *);
    typedef LONG (WINAPI *pLsaClose)(HANDLE);

    pLsaOpen  fnLsaOpen  = (pLsaOpen)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    pLsaAdd   fnLsaAdd   = (pLsaAdd)(void *)GetProcAddress(adv, "LsaAddAccountRights");
    pLsaEnum  fnLsaEnum  = (pLsaEnum)(void *)GetProcAddress(adv, "LsaEnumerateAccountRights");
    pLsaRem   fnLsaRem   = (pLsaRem)(void *)GetProcAddress(adv, "LsaRemoveAccountRights");
    pLsaFree  fnLsaFree  = (pLsaFree)(void *)GetProcAddress(adv, "LsaFreeMemory");
    pLsaClose fnLsaClose = (pLsaClose)(void *)GetProcAddress(adv, "LsaClose");
    CHECK(fnLsaOpen && fnLsaAdd && fnLsaEnum && fnLsaRem && fnLsaFree && fnLsaClose, "LSA exports");
    if (fnLsaOpen && fnLsaAdd && fnLsaEnum && fnLsaRem && fnLsaFree && fnLsaClose) {
        T_LSA_OA oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        HANDLE pol = NULL;
        LONG st = fnLsaOpen(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &pol);
        CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%08lx", (unsigned long)st);
        if (pol) {
            BYTE test_sid[28] = {
                1, 5, 0, 0, 0, 0, 0, 5,
                21, 0, 0, 0, 20, 0, 0, 0, 5, 0, 0, 0, 37, 0, 0, 0, 0x40, 0x05, 0, 0
            };
            fnLsaRem(pol, test_sid, TRUE, NULL, 0);

            /* 4100 rights x 140 WCHARs (~282 bytes each) = ~1.15 MiB > 1 MiB & > 4096 */
            const ULONG nr = 4100u;
            const ULONG str_stride = 144u;
            T_LSA_USTR *rarr = (T_LSA_USTR *)VirtualAlloc(NULL, (SIZE_T)nr * sizeof(*rarr), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            WCHAR *spool = (WCHAR *)VirtualAlloc(NULL, (SIZE_T)nr * str_stride * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(rarr && spool, "VirtualAlloc 4100 LSA rights");
            if (rarr && spool) {
                for (ULONG i = 0; i < nr; i++) {
                    WCHAR *p = spool + (SIZE_T)i * str_stride;
                    int k = _snwprintf(p, str_stride, L"SeH20S537Right_%05lu_", (unsigned long)i);
                    for (int j = k; j < 140; j++) p[j] = L'X';
                    p[140] = 0;
                    rarr[i].Buffer = p;
                    rarr[i].Length = (USHORT)(140u * sizeof(WCHAR));
                    rarr[i].MaximumLength = (USHORT)(141u * sizeof(WCHAR));
                }
                st = fnLsaAdd(pol, test_sid, rarr, nr);
                CHECK(st == 0, "H20-S5-37 LsaAddAccountRights(4100, >1MiB) st=0x%08lx", (unsigned long)st);
                if (st == 0) {
                    T_LSA_USTR *out_r = NULL;
                    ULONG out_cnt = 0;
                    st = fnLsaEnum(pol, test_sid, &out_r, &out_cnt);
                    CHECK(st == 0 && out_r != NULL && out_cnt == nr,
                          "H20-S5-37 LsaEnumerateAccountRights(>1MiB) st=0x%08lx cnt=%lu (want %lu)",
                          (unsigned long)st, (unsigned long)out_cnt, (unsigned long)nr);
                    if (out_r) fnLsaFree(out_r);
                }
                fnLsaRem(pol, test_sid, TRUE, NULL, 0);
            }
            if (rarr) VirtualFree(rarr, 0, MEM_RELEASE);
            if (spool) VirtualFree(spool, 0, MEM_RELEASE);
            fnLsaClose(pol);
        }
    }
}

/* ============================================================================
 * 7 & 8. H20-S5-37: netapi32.cpp (65537 entries) & netapi32_ext.cpp (>16 MiB FTI)
 * ============================================================================ */
typedef struct {
    LPWSTR usri1_name;
    LPWSTR usri1_password;
    DWORD  usri1_password_age;
    DWORD  usri1_priv;
    LPWSTR usri1_home_dir;
    LPWSTR usri1_comment;
    DWORD  usri1_flags;
    LPWSTR usri1_script_path;
} T_USER_INFO_1;
typedef struct { LPWSTR name; } T_NAME_0;
typedef struct { PSID sid; } T_LGMI_0;
typedef struct { ULONG Length; BYTE *Buffer; } T_FT_BINDATA;
typedef struct {
    ULONG Flags;
    ULONG ForestTrustType;
    LONGLONG Time;
    union {
        T_LSA_USTR TopLevelName;
        struct { PSID Sid; T_LSA_USTR DnsName; T_LSA_USTR NetbiosName; } DomainInfo;
        T_FT_BINDATA Data;
    } ForestTrustData;
} T_FT_REC;
typedef struct { ULONG RecordCount; T_FT_REC **Entries; } T_FT_INFO;

static void test_h20_s5_37_netapi(void)
{
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "load netapi32.dll");
    if (!hnet) return;

    typedef DWORD (WINAPI *pAdd)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *pDel)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *pSetMem)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, DWORD);
    typedef DWORD (WINAPI *pBufFree)(void *);
    typedef DWORD (WINAPI *pMergeFT)(LPCWSTR, T_FT_INFO *, T_FT_INFO *, T_FT_INFO **);

    pAdd     fnUAdd   = (pAdd)(void *)GetProcAddress(hnet, "NetUserAdd");
    pDel     fnUDel   = (pDel)(void *)GetProcAddress(hnet, "NetUserDel");
    pAdd     fnGAdd   = (pAdd)(void *)GetProcAddress(hnet, "NetGroupAdd");
    pDel     fnGDel   = (pDel)(void *)GetProcAddress(hnet, "NetGroupDel");
    pAdd     fnLGAdd  = (pAdd)(void *)GetProcAddress(hnet, "NetLocalGroupAdd");
    pDel     fnLGDel  = (pDel)(void *)GetProcAddress(hnet, "NetLocalGroupDel");
    pSetMem  fnUSetG  = (pSetMem)(void *)GetProcAddress(hnet, "NetUserSetGroups");
    pSetMem  fnGSetU  = (pSetMem)(void *)GetProcAddress(hnet, "NetGroupSetUsers");
    pSetMem  fnLGSet  = (pSetMem)(void *)GetProcAddress(hnet, "NetLocalGroupSetMembers");
    pSetMem  fnLGAddM = (pSetMem)(void *)GetProcAddress(hnet, "NetLocalGroupAddMembers");
    pBufFree fnFree   = (pBufFree)(void *)GetProcAddress(hnet, "NetApiBufferFree");
    pMergeFT fnMerge  = (pMergeFT)(void *)GetProcAddress(hnet, "DsMergeForestTrustInformationW");
    CHECK(fnUAdd && fnUDel && fnGAdd && fnGDel && fnLGAdd && fnLGDel &&
          fnUSetG && fnGSetU && fnLGSet && fnLGAddM && fnFree && fnMerge, "netapi32 exports");
    if (!fnUAdd || !fnMerge) return;

    /* 7: netapi32.cpp — 65537 entries (> old MAX_NETAPI_MEMBER_ENTRIES_ = 65536) */
    const WCHAR *un = L"h20s537_u", *gn = L"h20s537_g", *lgn = L"h20s537_lg";
    fnUDel(NULL, un); fnGDel(NULL, gn); fnLGDel(NULL, lgn);

    T_USER_INFO_1 ui;
    memset(&ui, 0, sizeof(ui));
    ui.usri1_name = (LPWSTR)un;
    ui.usri1_password = (LPWSTR)L"Pass1234!";
    ui.usri1_priv = 1;
    ui.usri1_flags = 1;
    CHECK(fnUAdd(NULL, 1, (LPBYTE)&ui, NULL) == 0, "NetUserAdd");
    T_NAME_0 g0 = { (LPWSTR)gn }, lg0 = { (LPWSTR)lgn };
    CHECK(fnGAdd(NULL, 0, (LPBYTE)&g0, NULL) == 0, "NetGroupAdd");
    CHECK(fnLGAdd(NULL, 0, (LPBYTE)&lg0, NULL) == 0, "NetLocalGroupAdd");

    const DWORD over = 65537u;
    T_NAME_0 *narr = (T_NAME_0 *)VirtualAlloc(NULL, (SIZE_T)over * sizeof(*narr), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(narr != NULL, "VirtualAlloc 65537 names");
    if (narr) {
        for (DWORD i = 0; i < over; i++) narr[i].name = (LPWSTR)gn;
        DWORD rc = fnUSetG(NULL, un, 0, (LPBYTE)narr, over);
        CHECK(rc == 0, "H20-S5-37 NetUserSetGroups(65537) rc=%lu", (unsigned long)rc);
        for (DWORD i = 0; i < over; i++) narr[i].name = (LPWSTR)un;
        rc = fnGSetU(NULL, gn, 0, (LPBYTE)narr, over);
        CHECK(rc == 0, "H20-S5-37 NetGroupSetUsers(65537) rc=%lu", (unsigned long)rc);
        VirtualFree(narr, 0, MEM_RELEASE);
    }

    BYTE sid_bytes[28] = {
        1, 5, 0, 0, 0, 0, 0, 5,
        21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x37, 0x05, 0, 0
    };
    T_LGMI_0 *marr = (T_LGMI_0 *)VirtualAlloc(NULL, (SIZE_T)over * sizeof(*marr), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(marr != NULL, "VirtualAlloc 65537 SIDs");
    if (marr) {
        for (DWORD i = 0; i < over; i++) marr[i].sid = (PSID)sid_bytes;
        DWORD rc = fnLGSet(NULL, lgn, 0, (LPBYTE)marr, over);
        CHECK(rc == 0, "H20-S5-37 NetLocalGroupSetMembers(65537) rc=%lu", (unsigned long)rc);
        /* AddMembers with 65537 duplicate SIDs must hit ERROR_MEMBER_IN_ALIAS (1378), not old cap 87 */
        rc = fnLGAddM(NULL, lgn, 0, (LPBYTE)marr, over);
        CHECK(rc == 1378u, "H20-S5-37 NetLocalGroupAddMembers(65537) rc=%lu (want 1378)", (unsigned long)rc);
        VirtualFree(marr, 0, MEM_RELEASE);
    }
    fnUDel(NULL, un); fnGDel(NULL, gn); fnLGDel(NULL, lgn);

    /* 8: netapi32_ext.cpp — DsMergeForestTrustInformationW 20 MiB total + 2 MiB single record */
    const ULONG bsz = 1024u * 1024u;
    const ULONG nrecs = 20u;
    BYTE *blob = (BYTE *)VirtualAlloc(NULL, (SIZE_T)bsz * 2u + nrecs, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blob != NULL, "VirtualAlloc FTI blob");
    if (blob) {
        for (ULONG i = 0; i < nrecs; i++) blob[i] = (BYTE)(i + 1);
        T_FT_REC recs[20];
        T_FT_REC *ptrs[20];
        memset(recs, 0, sizeof(recs));
        for (ULONG i = 0; i < nrecs; i++) {
            recs[i].ForestTrustType = 3;
            recs[i].ForestTrustData.Data.Length = bsz;
            recs[i].ForestTrustData.Data.Buffer = blob + i;
            ptrs[i] = &recs[i];
        }
        T_FT_INFO fti = { nrecs, ptrs };
        T_FT_INFO *merged = NULL;
        DWORD rc = fnMerge(L"corp.h20s5", &fti, NULL, &merged);
        CHECK(rc == 0 && merged != NULL && merged->RecordCount == nrecs,
              "H20-S5-37 DsMergeForestTrustInformationW(20MiB) rc=%lu cnt=%lu",
              (unsigned long)rc, merged ? (unsigned long)merged->RecordCount : 0ul);
        if (merged) fnFree(merged);

        /* Single 2 MiB binary record (> old 1 MiB sibling cap) */
        recs[0].ForestTrustData.Data.Length = 2u * bsz;
        recs[0].ForestTrustData.Data.Buffer = blob;
        T_FT_INFO fti1 = { 1, ptrs };
        merged = NULL;
        rc = fnMerge(L"corp.h20s5", &fti1, NULL, &merged);
        CHECK(rc == 0 && merged != NULL && merged->RecordCount == 1 &&
              merged->Entries[0]->ForestTrustData.Data.Length == 2u * bsz,
              "H20-S5-37 DsMergeForestTrustInformationW(single 2MiB) rc=%lu", (unsigned long)rc);
        if (merged) fnFree(merged);

        VirtualFree(blob, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 9. H20-S5-37: winscard.cpp — SCardWriteCacheW > 16 MiB & > 1024 interfaces
 * ============================================================================ */
static void test_h20_s5_37_winscard(void)
{
    HMODULE hsc = LoadLibraryA("winscard.dll");
    CHECK(hsc != NULL, "load winscard.dll");
    if (!hsc) return;

    typedef LONG (WINAPI *pEst)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG (WINAPI *pRel)(ULONG_PTR);
    typedef LONG (WINAPI *pWCache)(ULONG_PTR, GUID *, DWORD, LPWSTR, PBYTE, DWORD);
    typedef LONG (WINAPI *pRCache)(ULONG_PTR, GUID *, DWORD, LPWSTR, PBYTE, LPDWORD);
    typedef LONG (WINAPI *pIntro)(ULONG_PTR, LPCWSTR, const GUID *, const GUID *, DWORD, const BYTE *, const BYTE *, DWORD);
    typedef LONG (WINAPI *pForget)(ULONG_PTR, LPCWSTR);

    pEst    fnEst    = (pEst)(void *)GetProcAddress(hsc, "SCardEstablishContext");
    pRel    fnRel    = (pRel)(void *)GetProcAddress(hsc, "SCardReleaseContext");
    pWCache fnWCache = (pWCache)(void *)GetProcAddress(hsc, "SCardWriteCacheW");
    pRCache fnRCache = (pRCache)(void *)GetProcAddress(hsc, "SCardReadCacheW");
    pIntro  fnIntro  = (pIntro)(void *)GetProcAddress(hsc, "SCardIntroduceCardTypeW");
    pForget fnForget = (pForget)(void *)GetProcAddress(hsc, "SCardForgetCardTypeW");
    CHECK(fnEst && fnRel && fnWCache && fnRCache && fnIntro && fnForget, "winscard exports");
    if (!fnEst || !fnRel || !fnWCache || !fnRCache) return;

    ULONG_PTR ctx = 0;
    CHECK(fnEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
    if (!ctx) return;

    /* 9a: > 16 MiB cache entry */
    const DWORD csz = (16u << 20) + 4096u;
    BYTE *cbuf = (BYTE *)VirtualAlloc(NULL, csz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cbuf != NULL, "VirtualAlloc >16MiB scard cache");
    if (cbuf) {
        cbuf[0] = 0x37;
        cbuf[csz - 1] = 0x73;
        GUID cid = { 0x20370001, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 9 } };
        WCHAR cname[] = L"H20S537BigCache";
        LONG r = fnWCache(ctx, &cid, 1, cname, cbuf, csz);
        CHECK(r == 0, "H20-S5-37 SCardWriteCacheW(>16MiB) r=0x%08lx", (unsigned long)r);
        if (r == 0) {
            BYTE *rbuf = (BYTE *)VirtualAlloc(NULL, csz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (rbuf) {
                DWORD rlen = csz;
                r = fnRCache(ctx, &cid, 1, cname, rbuf, &rlen);
                CHECK(r == 0 && rlen == csz && rbuf[0] == 0x37 && rbuf[csz - 1] == 0x73,
                      "H20-S5-37 SCardReadCacheW(>16MiB) r=0x%08lx len=%lu", (unsigned long)r, (unsigned long)rlen);
                VirtualFree(rbuf, 0, MEM_RELEASE);
            }
            /* Clear stored cache entry */
            fnWCache(ctx, &cid, 2, cname, NULL, 0);
        }
        VirtualFree(cbuf, 0, MEM_RELEASE);
    }

    /* 9b: > 1024 card interfaces (sibling cap kMaxInterfaces) */
    if (fnIntro && fnForget) {
        const DWORD nifs = 1025u;
        GUID *garr = (GUID *)VirtualAlloc(NULL, (SIZE_T)nifs * sizeof(GUID), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(garr != NULL, "VirtualAlloc 1025 GUIDs");
        if (garr) {
            for (DWORD i = 0; i < nifs; i++) garr[i].Data1 = i + 1;
            LONG r = fnIntro(ctx, L"H20S537Card", NULL, garr, nifs, NULL, NULL, 0);
            CHECK(r == 0, "H20-S5-37 SCardIntroduceCardTypeW(1025 ifaces) r=0x%08lx", (unsigned long)r);
            if (r == 0) fnForget(ctx, L"H20S537Card");
            VirtualFree(garr, 0, MEM_RELEASE);
        }
    }

    fnRel(ctx);
}

int main(void)
{
    test_h20_s5_33_activeds();
    test_h20_s5_34_cfgmgr32();
    test_h20_s5_35_fwpuclnt();
    test_h20_s5_36_wldap32();
    test_h20_s5_37_wlanapi();
    test_h20_s5_37_security_access();
    test_h20_s5_37_netapi();
    test_h20_s5_37_winscard();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H20_S5_NET_P2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H20_S5_NET_P2_1440 OK\n");
    return 0;
}
