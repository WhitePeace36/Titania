/*
 * Regression test for Wave 1434:
 * - rometadata: IMetaDataTables (#Strings padding trim, DeclSecurity.Action iSHORT,
 *   coded-token GetColumn decoding), full IMetaDataImport / IMetaDataImport2 /
 *   IMetaDataAssemblyImport, and built-in Windows.Foundation.winmd OpenScope.
 * - iphlpapi: GetBestInterfaceEx / GetBestRoute / GetBestRoute2 / GetUnicastIpAddressEntry
 *   pointer probing, loopback route lookups, and interface-vs-address error precedence.
 * - wldap32: loopback LDAP server parity for ldap_add* / ldap_modify* / ldap_compare*
 *   (sync & async, NULL dn/attrs/attr edge cases).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- rometadata COM vtables (minimal exact Win32 ABI) ---- */

static const GUID kCLSID_CorMetaDataDispenser =
    { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8 } };
static const GUID kIID_IMetaDataDispenser =
    { 0x809C652E, 0x7396, 0x11D2, { 0x97, 0x71, 0x00, 0xA0, 0xC9, 0xB4, 0xD5, 0x0C } };
static const GUID kIID_IMetaDataImport =
    { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B, 0x67, 0x92, 0x80, 0x1A, 0x49, 0x7D, 0x44 } };
static const GUID kIID_IMetaDataImport2 =
    { 0xFCE5EFA0, 0x8BBA, 0x4F8E, { 0xA0, 0x36, 0x8F, 0x20, 0x22, 0xB0, 0x84, 0x66 } };
static const GUID kIID_IMetaDataTables =
    { 0xD8F579AB, 0x402D, 0x4B8E, { 0x82, 0xD9, 0x5D, 0x63, 0xB1, 0x06, 0x5C, 0x68 } };
static const GUID kIID_IMetaDataAssemblyImport =
    { 0xEE62470B, 0xE94B, 0x424E, { 0x9B, 0x7C, 0x2F, 0x00, 0xC9, 0x24, 0x9F, 0x93 } };

typedef struct {
    USHORT usMajorVersion, usMinorVersion, usBuildNumber, usRevisionNumber;
    WCHAR *szLocale; ULONG cbLocale;
    ULONG *rProcessor; ULONG ulProcessor;
    void *rOS; ULONG ulOS;
} ASM_META;

typedef struct DispVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *DefineScope)(void *, const GUID *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *OpenScope)(void *, const WCHAR *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, const GUID *, void **);
} DispVtbl;

typedef struct TblVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStringHeapSize)(void *, ULONG *);
    HRESULT (WINAPI *GetBlobHeapSize)(void *, ULONG *);
    HRESULT (WINAPI *GetGuidHeapSize)(void *, ULONG *);
    HRESULT (WINAPI *GetUserStringHeapSize)(void *, ULONG *);
    HRESULT (WINAPI *GetNumTables)(void *, ULONG *);
    HRESULT (WINAPI *GetTableIndex)(void *, ULONG, ULONG *);
    HRESULT (WINAPI *GetTableInfo)(void *, ULONG, ULONG *, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (WINAPI *GetColumnInfo)(void *, ULONG, ULONG, ULONG *, ULONG *, ULONG *, const char **);
    HRESULT (WINAPI *GetCodedTokenInfo)(void *, ULONG, ULONG *, const ULONG **, const char **);
    HRESULT (WINAPI *GetRow)(void *, ULONG, ULONG, const BYTE **);
    HRESULT (WINAPI *GetColumn)(void *, ULONG, ULONG, ULONG, ULONG *);
} TblVtbl;

typedef struct AsmImpVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAssemblyProps)(void *, uint32_t, const void **, ULONG *, ULONG *, WCHAR *, ULONG, ULONG *, ASM_META *, DWORD *);
    HRESULT (WINAPI *GetAssemblyRefProps)(void *, uint32_t, const void **, ULONG *, WCHAR *, ULONG, ULONG *, ASM_META *, const void **, ULONG *, DWORD *);
} AsmImpVtbl;

typedef struct Imp2Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);                       /* 0 */
    ULONG (WINAPI *AddRef)(void *);                                             /* 1 */
    ULONG (WINAPI *Release)(void *);                                            /* 2 */
    void (WINAPI *CloseEnum)(void *, void *);                                   /* 3 */
    HRESULT (WINAPI *CountEnum)(void *, void *, ULONG *);                       /* 4 */
    HRESULT (WINAPI *ResetEnum)(void *, void *, ULONG);                         /* 5 */
    HRESULT (WINAPI *EnumTypeDefs)(void *, void **, uint32_t *, ULONG, ULONG *);/* 6 */
    HRESULT (WINAPI *EnumInterfaceImpls)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 7 */
    HRESULT (WINAPI *EnumTypeRefs)(void *, void **, uint32_t *, ULONG, ULONG *);/* 8 */
    HRESULT (WINAPI *FindTypeDefByName)(void *, const WCHAR *, uint32_t, uint32_t *); /* 9 */
    HRESULT (WINAPI *GetScopeProps)(void *, WCHAR *, ULONG, ULONG *, GUID *);   /* 10 */
    HRESULT (WINAPI *GetModuleFromScope)(void *, uint32_t *);                   /* 11 */
    HRESULT (WINAPI *GetTypeDefProps)(void *, uint32_t, WCHAR *, ULONG, ULONG *, DWORD *, uint32_t *); /* 12 */
    HRESULT (WINAPI *GetInterfaceImplProps)(void *, uint32_t, uint32_t *, uint32_t *); /* 13 */
    HRESULT (WINAPI *GetTypeRefProps)(void *, uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *); /* 14 */
    void *ResolveTypeRef;                                                       /* 15 */
    HRESULT (WINAPI *EnumMembers)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 16 */
    HRESULT (WINAPI *EnumMembersWithName)(void *, void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *); /* 17 */
    HRESULT (WINAPI *EnumMethods)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 18 */
    HRESULT (WINAPI *EnumMethodsWithName)(void *, void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *); /* 19 */
    HRESULT (WINAPI *EnumFields)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 20 */
    HRESULT (WINAPI *EnumFieldsWithName)(void *, void **, uint32_t, const WCHAR *, uint32_t *, ULONG, ULONG *); /* 21 */
    void *EnumParams, *EnumMemberRefs, *EnumMethodImpls, *EnumPermissionSets;   /* 22-25 */
    HRESULT (WINAPI *FindMember)(void *, uint32_t, const WCHAR *, const BYTE *, ULONG, uint32_t *); /* 26 */
    HRESULT (WINAPI *FindMethod)(void *, uint32_t, const WCHAR *, const BYTE *, ULONG, uint32_t *); /* 27 */
    HRESULT (WINAPI *FindField)(void *, uint32_t, const WCHAR *, const BYTE *, ULONG, uint32_t *);  /* 28 */
    void *FindMemberRef;                                                        /* 29 */
    HRESULT (WINAPI *GetMethodProps)(void *, uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *, DWORD *, const BYTE **, ULONG *, ULONG *, DWORD *); /* 30 */
    void *GetMemberRefProps;                                                    /* 31 */
    HRESULT (WINAPI *EnumProperties)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 32 */
    void *EnumEvents, *GetEventProps, *EnumMethodSemantics, *GetMethodSemantics;/* 33-36 */
    void *GetClassLayout, *GetFieldMarshal, *GetRVA, *GetPermissionSetProps;    /* 37-40 */
    void *GetSigFromToken, *GetModuleRefProps, *EnumModuleRefs;                 /* 41-43 */
    HRESULT (WINAPI *GetTypeSpecFromToken)(void *, uint32_t, const BYTE **, ULONG *); /* 44 */
    HRESULT (WINAPI *GetNameFromToken)(void *, uint32_t, const char **);        /* 45 */
    void *EnumUnresolvedMethods, *GetUserString, *GetPinvokeMap;                /* 46-48 */
    void *EnumSignatures, *EnumTypeSpecs, *EnumUserStrings, *GetParamForMethodIndex; /* 49-52 */
    HRESULT (WINAPI *EnumCustomAttributes)(void *, void **, uint32_t, uint32_t, uint32_t *, ULONG, ULONG *); /* 53 */
    HRESULT (WINAPI *GetCustomAttributeProps)(void *, uint32_t, uint32_t *, uint32_t *, const void **, ULONG *); /* 54 */
    HRESULT (WINAPI *FindTypeRef)(void *, uint32_t, const WCHAR *, uint32_t *); /* 55 */
    void *GetMemberProps;                                                       /* 56 */
    HRESULT (WINAPI *GetFieldProps)(void *, uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *, DWORD *, const BYTE **, ULONG *, DWORD *, const void **, ULONG *); /* 57 */
    HRESULT (WINAPI *GetPropertyProps)(void *, uint32_t, uint32_t *, WCHAR *, ULONG, ULONG *, DWORD *, const BYTE **, ULONG *, DWORD *, const void **, ULONG *, uint32_t *, uint32_t *, uint32_t *, ULONG, ULONG *); /* 58 */
    void *GetParamProps;                                                        /* 59 */
    HRESULT (WINAPI *GetCustomAttributeByName)(void *, uint32_t, const WCHAR *, const void **, ULONG *); /* 60 */
    BOOL (WINAPI *IsValidToken)(void *, uint32_t);                              /* 61 */
    void *GetNestedClassProps;                                                  /* 62 */
    HRESULT (WINAPI *GetNativeCallConvFromSig)(void *, const void *, ULONG, ULONG *); /* 63 */
    void *IsGlobal;                                                             /* 64 */
    HRESULT (WINAPI *EnumGenericParams)(void *, void **, uint32_t, uint32_t *, ULONG, ULONG *); /* 65 */
    HRESULT (WINAPI *GetGenericParamProps)(void *, uint32_t, ULONG *, DWORD *, uint32_t *, DWORD *, WCHAR *, ULONG, ULONG *); /* 66 */
} Imp2Vtbl;

typedef struct { BYTE b[4096]; size_t n; } Buf;
static void b_u8(Buf *x, BYTE v) { x->b[x->n++] = v; }
static void b_u16(Buf *x, uint16_t v) { b_u8(x, (BYTE)v); b_u8(x, (BYTE)(v >> 8)); }
static void b_u32(Buf *x, uint32_t v) { b_u16(x, (uint16_t)v); b_u16(x, (uint16_t)(v >> 16)); }
static void b_u64(Buf *x, uint64_t v) { b_u32(x, (uint32_t)v); b_u32(x, (uint32_t)(v >> 32)); }
static void b_bytes(Buf *x, const void *p, size_t n) { memcpy(x->b + x->n, p, n); x->n += n; }
static uint16_t b_str(Buf *x, const char *s) { uint16_t off = (uint16_t)x->n; b_bytes(x, s, strlen(s) + 1); return off; }
static uint16_t b_blob(Buf *x, const void *p, size_t n) { uint16_t off = (uint16_t)x->n; b_u8(x, (BYTE)n); b_bytes(x, p, n); return off; }

static size_t build_test_bsjb(BYTE *out, ULONG *exp_unpadded_str_sz)
{
    Buf strs = {{0}, 1}, blobs = {{0}, 1}, guids = {{0}, 16}, tbls = {{0}, 0}, img = {{0}, 0};
    guids.b[0] = 0xAA; guids.b[15] = 0x55;

    uint16_t s_mod = b_str(&strs, "t.winmd");
    uint16_t s_gmod = b_str(&strs, "<Module>");
    uint16_t s_ns = b_str(&strs, "Demo");
    uint16_t s_cls = b_str(&strs, "Widget");
    uint16_t s_m1 = b_str(&strs, "get_Val");
    uint16_t s_f1 = b_str(&strs, "Count");
    uint16_t s_p1 = b_str(&strs, "Val");
    uint16_t s_ctor = b_str(&strs, ".ctor");
    uint16_t s_attr = b_str(&strs, "TagAttr");
    uint16_t s_asm = b_str(&strs, "mscorlib");
    *exp_unpadded_str_sz = (ULONG)strs.n;
    /* Add 3 explicit trailing padding NULs (rounded up to 4B + extra padding) */
    b_u8(&strs, 0); b_u8(&strs, 0); b_u8(&strs, 0);
    while (strs.n & 3) b_u8(&strs, 0);

    static const BYTE msig[3] = { 0x20, 0x00, 0x08 };
    static const BYTE fsig[2] = { 0x06, 0x08 };
    static const BYTE psig[3] = { 0x28, 0x00, 0x08 };
    static const BYTE cval[4] = { 42, 0, 0, 0 };
    static const BYTE ca_blob[4] = { 0x01, 0x00, 0x33, 0x44 };
    static const BYTE pkt[4] = { 0x11, 0x22, 0x33, 0x44 };
    uint16_t b_msig = b_blob(&blobs, msig, sizeof(msig));
    uint16_t b_fsig = b_blob(&blobs, fsig, sizeof(fsig));
    uint16_t b_psig = b_blob(&blobs, psig, sizeof(psig));
    uint16_t b_cval = b_blob(&blobs, cval, sizeof(cval));
    uint16_t b_ca = b_blob(&blobs, ca_blob, sizeof(ca_blob));
    uint16_t b_pkt = b_blob(&blobs, pkt, sizeof(pkt));
    while (blobs.n & 3) b_u8(&blobs, 0);

    /* Tables: 0 Module, 1 TypeRef, 2 TypeDef, 4 Field, 6 Method, 10 MemberRef, 11 Constant,
       12 CustomAttribute, 21 PropertyMap, 23 Property, 24 MethodSemantics, 35 AssemblyRef */
    uint64_t valid = (1ULL<<0)|(1ULL<<1)|(1ULL<<2)|(1ULL<<4)|(1ULL<<6)|(1ULL<<10)|
                     (1ULL<<11)|(1ULL<<12)|(1ULL<<21)|(1ULL<<23)|(1ULL<<24)|(1ULL<<35);
    b_u32(&tbls, 0); b_u8(&tbls, 2); b_u8(&tbls, 0); b_u8(&tbls, 0); b_u8(&tbls, 1);
    b_u64(&tbls, valid); b_u64(&tbls, valid);
    b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 2); b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 1);
    b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 1); b_u32(&tbls, 2);
    /* 0 Module */
    b_u16(&tbls, 0); b_u16(&tbls, s_mod); b_u16(&tbls, 1); b_u16(&tbls, 0); b_u16(&tbls, 0);
    /* 1 TypeRef: ResolutionScope = AssemblyRef|1 -> (1<<2)|2 = 6 */
    b_u16(&tbls, 6); b_u16(&tbls, s_attr); b_u16(&tbls, s_ns);
    /* 2 TypeDef: <Module> (no members), Demo.Widget (Field 1, Method 1, Extends=0) */
    b_u32(&tbls, 0); b_u16(&tbls, s_gmod); b_u16(&tbls, 0); b_u16(&tbls, 0); b_u16(&tbls, 1); b_u16(&tbls, 1);
    b_u32(&tbls, 0x4001); b_u16(&tbls, s_cls); b_u16(&tbls, s_ns); b_u16(&tbls, 0); b_u16(&tbls, 1); b_u16(&tbls, 1);
    /* 4 Field */
    b_u16(&tbls, 0x8056); b_u16(&tbls, s_f1); b_u16(&tbls, b_fsig);
    /* 6 Method */
    b_u32(&tbls, 0); b_u16(&tbls, 0); b_u16(&tbls, 0x0806); b_u16(&tbls, s_m1); b_u16(&tbls, b_msig); b_u16(&tbls, 1);
    /* 10 MemberRef: Class = TypeRef|1 -> (1<<3)|1 = 9 */
    b_u16(&tbls, 9); b_u16(&tbls, s_ctor); b_u16(&tbls, b_msig);
    /* 11 Constant: Type=8(I4), Parent=Field|1 -> (1<<2)|0 = 4 */
    b_u8(&tbls, 8); b_u8(&tbls, 0); b_u16(&tbls, 4); b_u16(&tbls, b_cval);
    /* 12 CustomAttribute: Parent=TypeDef|2 -> (2<<5)|3 = 67, Type=MemberRef|1 -> (1<<3)|3 = 11 */
    b_u16(&tbls, 67); b_u16(&tbls, 11); b_u16(&tbls, b_ca);
    /* 21 PropertyMap: Parent=TypeDef 2, PropertyList=1 */
    b_u16(&tbls, 2); b_u16(&tbls, 1);
    /* 23 Property */
    b_u16(&tbls, 0); b_u16(&tbls, s_p1); b_u16(&tbls, b_psig);
    /* 24 MethodSemantics: Getter(2), Method=1, Association=Property|1 -> (1<<1)|1 = 3 */
    b_u16(&tbls, 2); b_u16(&tbls, 1); b_u16(&tbls, 3);
    /* 35 AssemblyRef: row 1 with pkt, row 2 with empty blob 0 */
    b_u16(&tbls, 4); b_u16(&tbls, 0); b_u16(&tbls, 0); b_u16(&tbls, 0); b_u32(&tbls, 0); b_u16(&tbls, b_pkt); b_u16(&tbls, s_asm); b_u16(&tbls, 0); b_u16(&tbls, 0);
    b_u16(&tbls, 1); b_u16(&tbls, 2); b_u16(&tbls, 3); b_u16(&tbls, 4); b_u32(&tbls, 0); b_u16(&tbls, 0); b_u16(&tbls, s_asm); b_u16(&tbls, 0); b_u16(&tbls, 0);
    while (tbls.n & 3) b_u8(&tbls, 0);

    b_u32(&img, 0x424A5342u); b_u16(&img, 1); b_u16(&img, 1); b_u32(&img, 0);
    b_u32(&img, 12); b_bytes(&img, "v4.0.30319\0\0", 12);
    b_u16(&img, 0); b_u16(&img, 4);
    const char *names[4] = { "#~", "#Strings", "#GUID", "#Blob" };
    Buf *stms[4] = { &tbls, &strs, &guids, &blobs };
    size_t hdr_sz = img.n;
    for (int i = 0; i < 4; ++i) hdr_sz += 8 + ((strlen(names[i]) + 4) & ~(size_t)3);
    uint32_t off = (uint32_t)hdr_sz;
    for (int i = 0; i < 4; ++i) {
        b_u32(&img, off); b_u32(&img, (uint32_t)stms[i]->n);
        b_bytes(&img, names[i], strlen(names[i]) + 1);
        while (img.n & 3) b_u8(&img, 0);
        off += (uint32_t)stms[i]->n;
    }
    for (int i = 0; i < 4; ++i) b_bytes(&img, stms[i]->b, stms[i]->n);
    memcpy(out, img.b, img.n);
    return img.n;
}

static void test_rometadata(void)
{
    HMODULE h = LoadLibraryA("rometadata.dll");
    CHECK(h != NULL, "LoadLibraryA(rometadata) failed");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_mdd)(const GUID *, const GUID *, void **);
    fn_mdd pMDD = (fn_mdd)GetProcAddress(h, "MetaDataGetDispenser");
    CHECK(pMDD != NULL, "MetaDataGetDispenser missing");
    if (!pMDD) return;

    void *disp = NULL;
    HRESULT hr = pMDD(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenser, &disp);
    CHECK(hr == S_OK && disp != NULL, "MetaDataGetDispenser hr=0x%lx", (unsigned long)hr);
    DispVtbl *dv = *(DispVtbl **)disp;

    BYTE bsjb[4096];
    ULONG exp_str_sz = 0;
    size_t bsz = build_test_bsjb(bsjb, &exp_str_sz);

    void *tbl_obj = NULL;
    hr = dv->OpenScopeOnMemory(disp, bsjb, (ULONG)bsz, 0, &kIID_IMetaDataTables, &tbl_obj);
    CHECK(hr == S_OK && tbl_obj != NULL, "OpenScopeOnMemory(Tables) hr=0x%lx", (unsigned long)hr);
    TblVtbl *tv = *(TblVtbl **)tbl_obj;

    ULONG str_sz = 0, col_ty = 0, col_val = 0;
    hr = tv->GetStringHeapSize(tbl_obj, &str_sz);
    CHECK(hr == S_OK && str_sz == exp_str_sz, "GetStringHeapSize=%lu exp=%lu", (unsigned long)str_sz, (unsigned long)exp_str_sz);
    hr = tv->GetColumnInfo(tbl_obj, 14, 0, NULL, NULL, &col_ty, NULL);
    CHECK(hr == S_OK && col_ty == 96, "DeclSecurity.Action type=%lu exp=96", (unsigned long)col_ty);
    hr = tv->GetColumn(tbl_obj, 10, 0, 1, &col_val);
    CHECK(hr == S_OK && col_val == 0x01000001u, "MemberRef.Class decoded=0x%lx exp=0x01000001", (unsigned long)col_val);

    void *imp = NULL;
    hr = tv->QI(tbl_obj, &kIID_IMetaDataImport2, &imp);
    CHECK(hr == S_OK && imp != NULL, "QI IMetaDataImport2 hr=0x%lx", (unsigned long)hr);
    Imp2Vtbl *iv = *(Imp2Vtbl **)imp;

    /* EnumTypeDefs cMax=0 creates non-NULL henum, omits <Module> */
    void *henum = NULL;
    ULONG cnt = 99, total = 0;
    uint32_t td = 0;
    hr = iv->EnumTypeDefs(imp, &henum, NULL, 0, &cnt);
    CHECK(hr == S_FALSE && henum != NULL && cnt == 0, "EnumTypeDefs(0) hr=0x%lx henum=%p cnt=%lu", (unsigned long)hr, henum, (unsigned long)cnt);
    hr = iv->CountEnum(imp, henum, &total);
    CHECK(hr == S_OK && total == 1, "CountEnum=%lu exp=1", (unsigned long)total);
    hr = iv->EnumTypeDefs(imp, &henum, &td, 1, &cnt);
    CHECK(hr == S_OK && cnt == 1 && td == 0x02000002u, "EnumTypeDefs(1) hr=0x%lx td=0x%lx", (unsigned long)hr, (unsigned long)td);
    CHECK(iv->IsValidToken(imp, td) == TRUE && iv->IsValidToken(imp, 0x02000099u) == FALSE, "IsValidToken");
    iv->CloseEnum(imp, henum);

    /* GetTypeDefProps truncation + nil Extends -> mdTypeRefNil (0x01000000) */
    WCHAR wbuf[32];
    ULONG wreq = 0;
    DWORD tflags = 0;
    uint32_t ext = 0;
    hr = iv->GetTypeDefProps(imp, td, wbuf, 5, &wreq, &tflags, &ext);
    CHECK(hr == 0x00131106 /* CLDB_S_TRUNCATION */ && wreq == 12 && wcscmp(wbuf, L"Demo") == 0 && ext == 0x01000000u,
          "GetTypeDefProps trunc hr=0x%lx req=%lu ext=0x%lx", (unsigned long)hr, (unsigned long)wreq, (unsigned long)ext);

    /* FindTypeDefByName NULL -> E_INVALIDARG */
    uint32_t td2 = 0;
    CHECK(iv->FindTypeDefByName(imp, NULL, 0, &td2) == E_INVALIDARG, "FindTypeDefByName(NULL)");
    CHECK(iv->FindTypeDefByName(imp, L"Demo.Widget", 0, &td2) == S_OK && td2 == td, "FindTypeDefByName(Demo.Widget)");

    /* Method + Field + Constant + Property + CustomAttribute + CallConv */
    uint32_t mb = 0, fb = 0;
    CHECK(iv->FindMethod(imp, td, NULL, NULL, 0, &mb) == E_INVALIDARG, "FindMethod(NULL)");
    CHECK(iv->FindMethod(imp, td, L"get_Val", NULL, 0, &mb) == S_OK && mb == 0x06000001u, "FindMethod");
    const BYTE *sig = NULL; ULONG siglen = 0, cc = 0;
    CHECK(iv->GetMethodProps(imp, mb, NULL, NULL, 0, NULL, NULL, &sig, &siglen, NULL, NULL) == S_OK && siglen == 3, "GetMethodProps");
    CHECK(iv->GetNativeCallConvFromSig(imp, sig, siglen, &cc) == S_OK && cc == 0x0100u, "GetNativeCallConvFromSig=0x%lx", (unsigned long)cc);

    CHECK(iv->FindField(imp, td, NULL, NULL, 0, &fb) == E_INVALIDARG, "FindField(NULL)");
    CHECK(iv->FindField(imp, td, L"Count", NULL, 0, &fb) == S_OK && fb == 0x04000001u, "FindField");
    DWORD cty = 0; const void *cval_p = NULL; ULONG cval_len = 99;
    CHECK(iv->GetFieldProps(imp, fb, NULL, NULL, 0, NULL, NULL, NULL, NULL, &cty, &cval_p, &cval_len) == S_OK &&
          cty == 8 && cval_p != NULL && *(const uint32_t *)cval_p == 42u && cval_len == 0,
          "GetFieldProps constant cty=%lu len=%lu", (unsigned long)cty, (unsigned long)cval_len);

    uint32_t prop = 0, setter = 0, getter = 0;
    henum = NULL;
    CHECK(iv->EnumProperties(imp, &henum, td, &prop, 1, &cnt) == S_OK && prop == 0x17000001u, "EnumProperties");
    iv->CloseEnum(imp, henum);
    CHECK(iv->GetPropertyProps(imp, prop, NULL, wbuf, 32, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &setter, &getter, NULL, 0, NULL) == S_OK &&
          wcscmp(wbuf, L"Val") == 0 && setter == 0x06000000u && getter == mb, "GetPropertyProps");

    /* Stale closed henum + nil token -> S_FALSE */
    uint32_t ca = 0;
    CHECK(iv->EnumCustomAttributes(imp, &henum, 0, 0, &ca, 1, NULL) == S_FALSE, "EnumCustomAttributes(nil)");
    const void *cadata = NULL; ULONG calen = 0;
    CHECK(iv->GetCustomAttributeByName(imp, td, L"Demo.TagAttr", &cadata, &calen) == S_OK && calen == 4, "GetCustomAttributeByName");
    CHECK(iv->GetCustomAttributeByName(imp, td, L"Demo.TagAttr", NULL, NULL) == S_OK, "GetCustomAttributeByName(NULL outs)");
    CHECK(iv->GetCustomAttributeByName(imp, td, NULL, &cadata, &calen) == S_FALSE, "GetCustomAttributeByName(NULL name)");
    const char *nm8 = NULL;
    CHECK(iv->GetNameFromToken(imp, 0x0A000001u, &nm8) == S_OK && nm8 && strcmp(nm8, ".ctor") == 0, "GetNameFromToken");

    /* IMetaDataAssemblyImport */
    void *aimp = NULL;
    CHECK(iv->QI(imp, &kIID_IMetaDataAssemblyImport, &aimp) == S_OK && aimp != NULL, "QI IMetaDataAssemblyImport");
    if (aimp) {
        AsmImpVtbl *av = *(AsmImpVtbl **)aimp;
        const void *pk = NULL; ULONG pklen = 99; ASM_META am; memset(&am, 0, sizeof(am));
        CHECK(av->GetAssemblyRefProps(aimp, 0x23000001u, &pk, &pklen, wbuf, 32, NULL, &am, NULL, NULL, NULL) == S_OK &&
              pk != NULL && pklen == 4 && am.usMajorVersion == 4 && wcscmp(wbuf, L"mscorlib") == 0, "GetAssemblyRefProps(1)");
        pk = NULL; pklen = 99;
        CHECK(av->GetAssemblyRefProps(aimp, 0x23000002u, &pk, &pklen, wbuf, 32, NULL, &am, NULL, NULL, NULL) == S_OK &&
              pk != NULL && pklen == 0 && am.usMajorVersion == 1 && am.usMinorVersion == 2, "GetAssemblyRefProps(2)");
        av->Release(aimp);
    }

    iv->Release(imp);
    tv->Release(tbl_obj);

    /* Built-in Windows.Foundation.winmd via OpenScope */
    void *wf = NULL;
    hr = dv->OpenScope(disp, L"c:\\windows\\system32\\winmetadata\\windows.foundation.winmd", 0, &kIID_IMetaDataImport2, &wf);
    CHECK(hr == S_OK && wf != NULL, "OpenScope(Windows.Foundation.winmd) hr=0x%lx", (unsigned long)hr);
    if (wf) {
        Imp2Vtbl *wv = *(Imp2Vtbl **)wf;
        uint32_t pset = 0, kvp = 0, gps[2] = {0, 0};
        CHECK(wv->FindTypeDefByName(wf, L"Windows.Foundation.Collections.IPropertySet", 0, &pset) == S_OK && pset != 0, "Find IPropertySet");
        CHECK(wv->FindTypeDefByName(wf, L"Windows.Foundation.Collections.IKeyValuePair`2", 0, &kvp) == S_OK && kvp != 0, "Find IKeyValuePair`2");
        henum = NULL;
        CHECK(wv->EnumGenericParams(wf, &henum, kvp, gps, 2, &cnt) == S_OK && cnt == 2, "EnumGenericParams=%lu", (unsigned long)cnt);
        wv->CloseEnum(wf, henum);
        ULONG seq = 99; DWORD gflags = 99, resv = 0xdeadbeef; uint32_t own = 0;
        CHECK(wv->GetGenericParamProps(wf, gps[0], &seq, &gflags, &own, &resv, wbuf, 32, NULL) == S_OK &&
              seq == 0 && gflags == 0 && own == kvp && resv == 0xdeadbeef && wcscmp(wbuf, L"K") == 0, "GetGenericParamProps(K)");
        CHECK(wv->GetGenericParamProps(wf, gps[1], &seq, &gflags, &own, &resv, wbuf, 32, NULL) == S_OK &&
              seq == 1 && own == kvp && resv == 0xdeadbeef && wcscmp(wbuf, L"V") == 0, "GetGenericParamProps(V)");
        wv->Release(wf);
    }
    dv->Release(disp);
}

/* ---- iphlpapi pointer probing & loopback route checks ---- */

static void test_iphlpapi(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibraryA(iphlpapi)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_gbi_ex)(const void *, DWORD *);
    typedef DWORD (WINAPI *fn_gbr)(DWORD, DWORD, void *);
    typedef DWORD (WINAPI *fn_gbr2)(const ULONG64 *, DWORD, const void *, const void *, ULONG, void *, void *);
    typedef DWORD (WINAPI *fn_guie)(void *);
    fn_gbi_ex pGbiEx = (fn_gbi_ex)GetProcAddress(h, "GetBestInterfaceEx");
    fn_gbr pGbr = (fn_gbr)GetProcAddress(h, "GetBestRoute");
    fn_gbr2 pGbr2 = (fn_gbr2)GetProcAddress(h, "GetBestRoute2");
    fn_guie pGuie = (fn_guie)GetProcAddress(h, "GetUnicastIpAddressEntry");

    DWORD idx = 0;
    CHECK(pGbiEx((void *)(uintptr_t)0x1000, &idx) == ERROR_INVALID_PARAMETER, "GetBestInterfaceEx bad dst");
    CHECK(pGbr(htonl(INADDR_LOOPBACK), 0, (void *)(uintptr_t)0x1000) == ERROR_INVALID_PARAMETER, "GetBestRoute bad row");
    CHECK(pGuie((void *)(uintptr_t)0x1000) == ERROR_INVALID_PARAMETER, "GetUnicastIpAddressEntry bad row");

    struct sockaddr_in6 lo6;
    memset(&lo6, 0, sizeof(lo6));
    lo6.sin6_family = AF_INET6;
    lo6.sin6_addr.s6_addr[15] = 1;
    BYTE fwd[104], best[28];
    CHECK(pGbr2(NULL, 0, NULL, (void *)(uintptr_t)0x1000, 0, fwd, best) == ERROR_INVALID_PARAMETER, "GetBestRoute2 bad dst");
    CHECK(pGbr2(NULL, 0, NULL, &lo6, 0, fwd, best) == NO_ERROR, "GetBestRoute2(::1)");
    DWORD lo_idx = *(DWORD *)(fwd + 8);
    CHECK(lo_idx != 0, "GetBestRoute2(::1) lo_idx=%lu", (unsigned long)lo_idx);

    /* GetUnicastIpAddressEntry: valid loopback iface + missing addr -> ERROR_NOT_FOUND; bad iface -> ERROR_FILE_NOT_FOUND */
    BYTE uni[80];
    memset(uni, 0, sizeof(uni));
    ((struct sockaddr_in *)uni)->sin_family = AF_INET;
    ((struct sockaddr_in *)uni)->sin_addr.s_addr = 0x01020304u;
    *(DWORD *)(uni + 40) = lo_idx;
    CHECK(pGuie(uni) == ERROR_NOT_FOUND, "GetUnicastIpAddressEntry valid if missing ip");
    *(DWORD *)(uni + 40) = 0xdeadbeefu;
    CHECK(pGuie(uni) == ERROR_FILE_NOT_FOUND, "GetUnicastIpAddressEntry invalid if");
}

/* ---- wldap32 loopback LDAP server parity (add / modify / compare) ---- */

static DWORD WINAPI mock_ldap_server(void *arg)
{
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    BYTE buf[512];
    for (;;) {
        int n = recv(cs, (char *)buf, sizeof(buf), 0);
        if (n <= 0) break;
        /* Parse BER SEQUENCE { INTEGER msgid, [APP tag] ... } */
        if (n < 7 || buf[0] != 0x30) break;
        int pos = (buf[1] & 0x80) ? (2 + (buf[1] & 0x7f)) : 2;
        if (pos + 3 >= n || buf[pos] != 0x02) break;
        int idlen = buf[pos + 1];
        BYTE id_bytes[4];
        if (idlen < 1 || idlen > 4 || pos + 2 + idlen >= n) break;
        memcpy(id_bytes, buf + pos + 2, (size_t)idlen);
        pos += 2 + idlen;
        BYTE op = buf[pos];
        if (op == 0x42) break; /* UnbindRequest */
        BYTE rtag = 0x69, rcode = 0;
        if (op == 0x68) { rtag = 0x69; rcode = 68; /* LDAP_ALREADY_EXISTS */ }
        else if (op == 0x66) { rtag = 0x67; rcode = 17; /* LDAP_UNDEFINED_TYPE */ }
        else if (op == 0x6E) { rtag = 0x6F; rcode = 17; /* LDAP_UNDEFINED_TYPE */ }
        BYTE resp[32];
        int p = 0;
        resp[p++] = 0x30;
        resp[p++] = (BYTE)(2 + idlen + 9);
        resp[p++] = 0x02; resp[p++] = (BYTE)idlen;
        memcpy(resp + p, id_bytes, (size_t)idlen); p += idlen;
        resp[p++] = rtag; resp[p++] = 7;
        resp[p++] = 0x0A; resp[p++] = 1; resp[p++] = rcode;
        resp[p++] = 0x04; resp[p++] = 0;
        resp[p++] = 0x04; resp[p++] = 0;
        send(cs, (const char *)resp, p, 0);
    }
    closesocket(cs);
    return 0;
}

static void test_wldap32_loopback(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL, "LoadLibraryA(wldap32)");
    if (!h) return;
    typedef void *(CDECL *fn_initA)(char *, ULONG);
    typedef ULONG (CDECL *fn_unbind)(void *);
    typedef ULONG (CDECL *fn_addA)(void *, char *, void **);
    typedef ULONG (CDECL *fn_add_extA)(void *, char *, void **, void **, void **, ULONG *);
    typedef ULONG (CDECL *fn_cmpA)(void *, char *, char *, char *);
    typedef ULONG (CDECL *fn_cmp_extA)(void *, char *, char *, char *, void *, void **, void **, ULONG *);
    fn_initA pInit = (fn_initA)GetProcAddress(h, "ldap_initA");
    fn_unbind pUnbind = (fn_unbind)GetProcAddress(h, "ldap_unbind");
    fn_addA pAdd = (fn_addA)GetProcAddress(h, "ldap_addA");
    fn_addA pAddS = (fn_addA)GetProcAddress(h, "ldap_add_sA");
    fn_add_extA pAddExt = (fn_add_extA)GetProcAddress(h, "ldap_add_extA");
    fn_addA pMod = (fn_addA)GetProcAddress(h, "ldap_modifyA");
    fn_addA pModS = (fn_addA)GetProcAddress(h, "ldap_modify_sA");
    fn_cmpA pCmp = (fn_cmpA)GetProcAddress(h, "ldap_compareA");
    fn_cmpA pCmpS = (fn_cmpA)GetProcAddress(h, "ldap_compare_sA");
    fn_cmp_extA pCmpExt = (fn_cmp_extA)GetProcAddress(h, "ldap_compare_extA");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 1) == 0, "listen");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    HANDLE th = CreateThread(NULL, 0, mock_ldap_server, (void *)(uintptr_t)ls, 0, NULL);

    void *ld = pInit((char *)"127.0.0.1", ntohs(sa.sin_port));
    CHECK(ld != NULL, "ldap_initA");
    if (ld) {
        ULONG num = 0;
        CHECK(pAdd(ld, NULL, NULL) != (ULONG)-1, "ldap_addA(NULL,NULL)");
        CHECK(pAddS(ld, (char *)"", NULL) == 68 /* LDAP_ALREADY_EXISTS */, "ldap_add_sA");
        CHECK(pAddExt(ld, NULL, NULL, NULL, NULL, &num) == 0 && num != 0, "ldap_add_extA");
        CHECK(pMod(ld, NULL, NULL) != (ULONG)-1, "ldap_modifyA");
        CHECK(pModS(ld, (char *)"", NULL) == 17 /* LDAP_UNDEFINED_TYPE */, "ldap_modify_sA");
        CHECK(pCmp(ld, (char *)"", NULL, (char *)"") == (ULONG)-1, "ldap_compareA(NULL attr)");
        CHECK(pCmp(ld, NULL, (char *)"", (char *)"") != (ULONG)-1, "ldap_compareA(NULL dn)");
        CHECK(pCmpS(ld, (char *)"", NULL, (char *)"") == 17 /* LDAP_UNDEFINED_TYPE */, "ldap_compare_sA(NULL attr)");
        CHECK(pCmpExt(ld, (char *)"", NULL, (char *)"", NULL, NULL, NULL, &num) == 0x5a /* LDAP_NO_MEMORY */, "ldap_compare_extA(NULL attr)");
        CHECK(pCmpExt(ld, (char *)"", (char *)"", NULL, NULL, NULL, NULL, &num) == 0 && num != 0, "ldap_compare_extA(ok)");
        pUnbind(ld);
    }
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    closesocket(ls);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    test_rometadata();
    test_iphlpapi();
    test_wldap32_loopback();
    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "TEST_CONF_NET_LDAP_META_1434 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_CONF_NET_LDAP_META_1434 OK\n");
    return 0;
}
