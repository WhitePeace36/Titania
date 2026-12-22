/*
 * Dual-arch regression test for Phase 2 Wave 2K (w1440-p2-p4-tail-w3):
 *   - mapi32.dll (95 newly added exports) & mapistub.dll (98 newly added exports)
 *   - dx8vb.dll (135 math, color, buffer & vertex/index buffer helper exports)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define NEARF(a, b, eps) (fabsf((a) - (b)) <= (eps))

/* ---- Minimal MAPI ABI structs ---- */
typedef struct { ULONG cb; BYTE *lpb; } M_SBinary;
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        USHORT b;
        LPSTR lpszA;
        LPWSTR lpszW;
        M_SBinary bin;
        GUID *lpguid;
        LONGLONG li;
        struct { ULONG cValues; LPSTR *lppszA; } MVszA;
    } Value;
} M_SPropValue;
typedef struct { ULONG ulAdrEntryPad; ULONG cValues; M_SPropValue *lpProps; } M_SRow;
typedef struct { ULONG cRows; M_SRow aRow[1]; } M_SRowSet;
typedef struct { ULONG cValues; ULONG aulPropTag[4]; } M_SPropTagArray;
typedef struct { ULONG ulPropTag; ULONG ulOrder; } M_SSortOrder;
typedef struct { ULONG cSorts; ULONG cCategories; ULONG cExpanded; M_SSortOrder aSort[2]; } M_SSortOrderSet;
typedef struct { GUID *lpguid; ULONG ulKind; union { LONG lID; LPWSTR lpwstrName; } Kind; } M_MAPINAMEID;
typedef struct M_SRestriction M_SRestriction;
struct M_SRestriction {
    ULONG rt;
    union {
        struct { ULONG cRes; M_SRestriction *lpRes; } resAnd;
        struct { ULONG relBMR; ULONG ulPropTag; ULONG ulMask; } resBitMask;
        struct { ULONG ulReserved1; ULONG ulPropTag; ULONG ulReserved2; } resExist;
        struct { ULONG ulReserved; M_SRestriction *lpRes; } resNot;
        struct { ULONG relop; ULONG ulPropTag; M_SPropValue *lpProp; } resProperty;
    } res;
};
typedef struct {
    ULONG ulEventType;
    ULONG ulAlignPad;
    union {
        struct {
            ULONG cbEntryID; BYTE *lpEntryID;
            ULONG cbParentID; BYTE *lpParentID;
            ULONG ulFlags; LPSTR lpszMessageClass; ULONG ulMessageFlags;
        } newmail;
        struct {
            ULONG ulTableEvent; HRESULT hResult;
            M_SPropValue propIndex; M_SPropValue propPrior;
            M_SRow row; ULONG ulPad;
        } tab;
        struct { ULONG ulEvent; ULONG cb; BYTE *pbEventParameters; } ext;
    } info;
} M_NOTIFICATION;
typedef struct {
    ULONG ulReserved; LPSTR lpszSubject; LPSTR lpszNoteText; LPSTR lpszMessageType;
    LPSTR lpszDateReceived; LPSTR lpszConversationID; ULONG flFlags;
    void *lpOriginator; ULONG nRecipCount; void *lpRecips; ULONG nFileCount; void *lpFiles;
} M_MapiMessageA;
typedef struct {
    ULONG ulReserved; ULONG ulRecipClass; LPSTR lpszName; LPSTR lpszAddress; ULONG ulEIDSize; LPVOID lpEntryID;
} M_MapiRecipDescA;
typedef struct { ULONG length; char string[64]; } M_CMC_counted;
typedef struct { int8_t f[8]; int16_t tz[2]; } M_CMC_time;
typedef struct { LPSTR name; LONG name_type; LPSTR address; LONG role; ULONG flags; LPVOID ext; } M_CMC_recip;
typedef struct {
    M_CMC_counted *msg_ref; LPSTR msg_type; LPSTR subject; M_CMC_time ts;
    LPSTR text_note; M_CMC_recip *recips; LPVOID atts; ULONG flags; LPVOID ext;
} M_CMC_msg;
typedef struct {
    M_CMC_counted *msg_ref; LPSTR msg_type; LPSTR subject; M_CMC_time ts;
    ULONG byte_length; M_CMC_recip *orig; ULONG flags; LPVOID ext;
} M_CMC_sum;

static int g_advise_hits = 0;
static LONG WINAPI test_advise_cb(LPVOID ctx, ULONG cNotif, void *lpNotif)
{
    (void)lpNotif;
    if (ctx == (LPVOID)(uintptr_t)0x55AAu && cNotif == 2) g_advise_hits++;
    return 0;
}

static int g_filter_hits = 0;
static void test_filter_cols(M_SPropTagArray *arr)
{
    if (arr && arr->cValues >= 2) g_filter_hits++;
}

static int g_view_rel_hits = 0;
static void WINAPI test_view_release_cb(ULONG data, void *tbl, void *view)
{
    (void)tbl;
    if (data == 0x7788u && view) {
        /* Re-entrant AddRef/Release while pinned must not double-free */
        void **vt = *(void ***)view;
        ((ULONG (WINAPI *)(void *))vt[1])(view);
        ((ULONG (WINAPI *)(void *))vt[2])(view);
        g_view_rel_hits++;
    }
}

static int g_msg_rel_hits = 0;
static void WINAPI test_msg_release_cb(ULONG data, void *msg)
{
    if (data == 0x3344u && msg) {
        void **vt = *(void ***)msg;
        ((ULONG (WINAPI *)(void *))vt[1])(msg);
        ((ULONG (WINAPI *)(void *))vt[2])(msg);
        g_msg_rel_hits++;
    }
}

static HRESULT WINAPI test_stub_qi(void *p, const GUID *r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI test_stub_ar(void *p) { (void)p; return 1; }
static void *g_min_unk_vtbl[4] = { (void *)test_stub_qi, (void *)test_stub_ar, (void *)test_stub_ar, NULL };

static void test_mapi_surface(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    HMODULE hs = LoadLibraryA("mapistub.dll");
    CHK(hm != NULL, "LoadLibrary(mapi32.dll)");
    CHK(hs != NULL, "LoadLibrary(mapistub.dll)");
    if (!hm || !hs) return;

    static const char *const kMapi95[] = {
        "BMAPIAddress", "BMAPIDetails", "BMAPIFindNext", "BMAPIGetAddress", "BMAPIGetReadMail",
        "BMAPIReadMail", "BMAPIResolveName", "BMAPISaveMail", "BMAPISendMail",
        "BuildDisplayTable@40", "CchOfEncoding@4", "ChangeIdleRoutine@28", "CloseIMsgSession@4",
        "CreateTable@36", "DeregisterIdleRoutine@4", "EnableIdleRoutine@8", "EncodeID@12",
        "FBadRestriction@4", "FBadRglpNameID@8", "FBadSortOrderSet@4", "FDecodeID@12",
        "FixMAPI", "FixMAPI@0", "FtAdcFt@20", "FtDivFtBogus@20", "FtgRegisterIdleRoutine@20",
        "GetAttribIMsgOnIStg@12", "GetOutlookVersion", "GetOutlookVersion@0",
        "GetTnefStreamCodepage", "GetTnefStreamCodepage@12",
        "HrAddColumns@16", "HrAddColumnsEx@20", "HrAllocAdviseSink@12",
        "HrComposeEID@28", "HrComposeMsgID@24", "HrDecomposeEID@28", "HrDecomposeMsgID@24",
        "HrEntryIDFromSz@12", "HrGetOmiProvidersFlags", "HrGetOmiProvidersFlags@8",
        "HrIStorageFromStream@16", "HrSetOmiProvidersFlagsInvalid", "HrSetOmiProvidersFlagsInvalid@4",
        "HrSzFromEntryID@12", "HrValidateIPMSubtree@20", "HrValidateParameters@8",
        "InstallFilterHook@4", "LAUNCHWIZARD", "LaunchWizard@20",
        "MAPIDeinitIdle@0", "MAPIInitIdle@4", "MAPIOpenFormMgr", "MAPIOpenFormMgr@8",
        "MapStorageSCode@4", "OpenIMsgOnIStg@44", "OpenIMsgSession@12",
        "OpenTnefStream", "OpenTnefStream@28", "OpenTnefStreamEx", "OpenTnefStreamEx@32",
        "PRProviderInit", "RTFSync", "RTFSync@12",
        "ScBinFromHexBounded@12", "ScCopyNotifications@16", "ScCountNotifications@12",
        "ScCreateConversationIndex@16", "ScGenerateMuid@4", "ScLocalPathFromUNC@12",
        "ScMAPIXFromCMC", "ScMAPIXFromSMAPI", "ScRelocNotifications@20", "ScUNCFromLocalPath@12",
        "SetAttribIMsgOnIStg@16", "UNKOBJ_COFree@8", "UNKOBJ_Free@8", "UNKOBJ_FreeRows@8",
        "UNKOBJ_ScAllocate@12", "UNKOBJ_ScAllocateMore@16", "UNKOBJ_ScCOAllocate@12",
        "UNKOBJ_ScCOReallocate@12", "UNKOBJ_ScSzFromIdsAlloc@20", "WrapStoreEntryID@24",
        "__CPPValidateParameters@8", "__ValidateParameters@8",
        "cmc_act_on", "cmc_free", "cmc_list", "cmc_logoff", "cmc_logon",
        "cmc_look_up", "cmc_read", "cmc_send", "cmc_send_documents"
    };
    for (size_t i = 0; i < sizeof(kMapi95) / sizeof(kMapi95[0]); i++) {
        CHK(GetProcAddress(hm, kMapi95[i]) != NULL, "mapi32 missing %s", kMapi95[i]);
        CHK(GetProcAddress(hs, kMapi95[i]) != NULL, "mapistub missing %s", kMapi95[i]);
    }
    CHK(GetProcAddress(hs, "WrapCompressedRTFStream") != NULL, "mapistub WrapCompressedRTFStream");
    CHK(GetProcAddress(hs, "WrapCompressedRTFStream@12") != NULL, "mapistub WrapCompressedRTFStream@12");
    CHK(GetProcAddress(hs, "HrDispatchNotifications@4") != NULL, "mapistub HrDispatchNotifications@4");

    typedef ULONG (WINAPI *fn_free_t)(LPVOID);
    fn_free_t pFree = (fn_free_t)GetProcAddress(hm, "MAPIFreeBuffer");
    CHK(pFree != NULL, "MAPIFreeBuffer");

    /* 1. FtAdcFt & FtDivFtBogus */
    typedef uint64_t (WINAPI *fn_ftadc_t)(uint64_t, uint64_t, WORD *);
    typedef uint64_t (WINAPI *fn_ftdiv_t)(uint64_t, uint64_t, WORD *);
    fn_ftadc_t pAdc = (fn_ftadc_t)GetProcAddress(hm, "FtAdcFt@20");
    fn_ftdiv_t pDiv = (fn_ftdiv_t)GetProcAddress(hm, "FtDivFtBogus@20");
    WORD carry = 1;
    uint64_t sum = pAdc(0xFFFFFFFFFFFFFFFFULL, 5ULL, &carry);
    CHK(sum == 5ULL && carry == 1, "FtAdcFt overflow: sum=%llu carry=%u", (unsigned long long)sum, carry);
    WORD rem = 0xFFFF;
    CHK(pDiv(100ULL, 7ULL, &rem) == 14ULL && rem == 2, "FtDivFtBogus normal");
    CHK(pDiv(100ULL, 0ULL, &rem) == 0ULL && rem == 0, "FtDivFtBogus div0");

    /* 2. ScBinFromHexBounded, EncodeID/FDecodeID/CchOfEncoding, HrSzFromEntryID/HrEntryIDFromSz */
    typedef LONG (WINAPI *fn_binhex_t)(LPSTR, BYTE *, ULONG);
    typedef ULONG (WINAPI *fn_cch_t)(ULONG);
    typedef BOOL (WINAPI *fn_enc_t)(ULONG, const BYTE *, LPSTR);
    typedef BOOL (WINAPI *fn_dec_t)(LPSTR, ULONG *, BYTE *);
    typedef HRESULT (WINAPI *fn_sz_eid_t)(ULONG, const BYTE *, LPSTR *);
    typedef HRESULT (WINAPI *fn_eid_sz_t)(LPSTR, ULONG *, LPVOID *);
    fn_binhex_t pBinHex = (fn_binhex_t)GetProcAddress(hm, "ScBinFromHexBounded@12");
    fn_cch_t pCch = (fn_cch_t)GetProcAddress(hm, "CchOfEncoding@4");
    fn_enc_t pEnc = (fn_enc_t)GetProcAddress(hm, "EncodeID@12");
    fn_dec_t pDec = (fn_dec_t)GetProcAddress(hm, "FDecodeID@12");
    fn_sz_eid_t pSzEid = (fn_sz_eid_t)GetProcAddress(hm, "HrSzFromEntryID@12");
    fn_eid_sz_t pEidSz = (fn_eid_sz_t)GetProcAddress(hm, "HrEntryIDFromSz@12");

    BYTE out4[4] = {};
    CHK(pBinHex("DEADBEEF", out4, 4) == S_OK && out4[0] == 0xDE && out4[3] == 0xEF, "ScBinFromHexBounded ok");
    CHK(pBinHex("DEADBEEF", out4, 2) == (LONG)0x80040105, "ScBinFromHexBounded too long");
    CHK(pBinHex("ABC", out4, 4) == (LONG)0x80070057, "ScBinFromHexBounded odd");

    const BYTE payload[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    ULONG enc_cch = pCch(5);
    CHK(enc_cch >= 9, "CchOfEncoding(5)=%lu", enc_cch);
    char enc_buf[32] = {};
    CHK(pEnc(5, payload, enc_buf), "EncodeID");
    BYTE dec_buf[16] = {};
    ULONG dec_cb = 0;
    CHK(pDec(enc_buf, &dec_cb, dec_buf) && dec_cb == 5 && memcmp(dec_buf, payload, 5) == 0, "FDecodeID round-trip");

    LPSTR eid_hex = NULL;
    CHK(pSzEid(5, payload, &eid_hex) == S_OK && eid_hex && strcmp(eid_hex, "1122334455") == 0, "HrSzFromEntryID");
    ULONG back_cb = 0; LPVOID back_eid = NULL;
    CHK(pEidSz(eid_hex, &back_cb, &back_eid) == S_OK && back_cb == 5 && memcmp(back_eid, payload, 5) == 0, "HrEntryIDFromSz");
    pFree(eid_hex); pFree(back_eid);

    /* 3. WrapStoreEntryID, HrComposeEID/HrDecomposeEID, HrComposeMsgID/HrDecomposeMsgID */
    typedef HRESULT (WINAPI *fn_wrap_t)(ULONG, LPSTR, ULONG, const BYTE *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_comp_t)(void *, ULONG, const BYTE *, ULONG, const BYTE *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_decomp_t)(void *, ULONG, const BYTE *, ULONG *, LPVOID *, ULONG *, LPVOID *);
    typedef HRESULT (WINAPI *fn_comp_m_t)(void *, ULONG, const BYTE *, ULONG, const BYTE *, LPSTR *);
    typedef HRESULT (WINAPI *fn_decomp_m_t)(void *, LPSTR, ULONG *, LPVOID *, ULONG *, LPVOID *);
    fn_wrap_t pWrap = (fn_wrap_t)GetProcAddress(hm, "WrapStoreEntryID@24");
    fn_comp_t pComp = (fn_comp_t)GetProcAddress(hm, "HrComposeEID@28");
    fn_decomp_t pDecomp = (fn_decomp_t)GetProcAddress(hm, "HrDecomposeEID@28");
    fn_comp_m_t pCompM = (fn_comp_m_t)GetProcAddress(hm, "HrComposeMsgID@24");
    fn_decomp_m_t pDecompM = (fn_decomp_m_t)GetProcAddress(hm, "HrDecomposeMsgID@24");

    ULONG wcb = 0; LPVOID weid = NULL;
    CHK(pWrap(0, "pstprx.dll", 5, payload, &wcb, &weid) == S_OK && wcb == 22 + 11 + 5 && weid != NULL, "WrapStoreEntryID");
    if (weid) {
        CHK(memcmp((BYTE *)weid + 22, "pstprx.dll", 11) == 0 && memcmp((BYTE *)weid + 33, payload, 5) == 0, "WrapStoreEntryID payload");
        pFree(weid);
    }
    const BYTE skey[3] = { 1, 2, 3 };
    ULONG ccb = 0; LPVOID ceid = NULL;
    CHK(pComp(NULL, 3, skey, 5, payload, &ccb, &ceid) == S_OK && ccb == 20, "HrComposeEID");
    ULONG d_scb = 0, d_mcb = 0; LPVOID d_s = NULL, d_m = NULL;
    CHK(pDecomp(NULL, ccb, (BYTE *)ceid, &d_scb, &d_s, &d_mcb, &d_m) == S_OK &&
        d_scb == 3 && memcmp(d_s, skey, 3) == 0 && d_mcb == 5 && memcmp(d_m, payload, 5) == 0, "HrDecomposeEID");
    pFree(ceid); pFree(d_s); pFree(d_m);

    LPSTR msgid_s = NULL;
    CHK(pCompM(NULL, 3, skey, 5, payload, &msgid_s) == S_OK && msgid_s != NULL, "HrComposeMsgID");
    CHK(pDecompM(NULL, msgid_s, &d_scb, &d_s, &d_mcb, &d_m) == S_OK && d_scb == 3 && d_mcb == 5, "HrDecomposeMsgID");
    pFree(msgid_s); pFree(d_s); pFree(d_m);

    /* 4. ScGenerateMuid & ScCreateConversationIndex */
    typedef LONG (WINAPI *fn_muid_t)(GUID *);
    typedef LONG (WINAPI *fn_conv_t)(ULONG, const BYTE *, ULONG *, BYTE **);
    fn_muid_t pMuid = (fn_muid_t)GetProcAddress(hm, "ScGenerateMuid@4");
    fn_conv_t pConv = (fn_conv_t)GetProcAddress(hm, "ScCreateConversationIndex@16");
    GUID g1 = {}, g2 = {};
    CHK(pMuid(&g1) == S_OK && pMuid(&g2) == S_OK && memcmp(&g1, &g2, sizeof(GUID)) != 0, "ScGenerateMuid unique");
    ULONG ci1_cb = 0, ci2_cb = 0; BYTE *ci1 = NULL, *ci2 = NULL;
    CHK(pConv(0, NULL, &ci1_cb, &ci1) == S_OK && ci1_cb == 22 && ci1[0] == 1, "ScCreateConversationIndex root");
    CHK(pConv(ci1_cb, ci1, &ci2_cb, &ci2) == S_OK && ci2_cb == 27 && memcmp(ci1, ci2, 22) == 0, "ScCreateConversationIndex child");
    pFree(ci1); pFree(ci2);

    /* 5. Validators: FBadRglpNameID, FBadSortOrderSet, FBadRestriction */
    typedef BOOL (WINAPI *fn_bad_nid_t)(M_MAPINAMEID **, ULONG);
    typedef ULONG (WINAPI *fn_bad_sort_t)(const M_SSortOrderSet *);
    typedef ULONG (WINAPI *fn_bad_res_t)(const M_SRestriction *);
    fn_bad_nid_t pBadNid = (fn_bad_nid_t)GetProcAddress(hm, "FBadRglpNameID@8");
    fn_bad_sort_t pBadSort = (fn_bad_sort_t)GetProcAddress(hm, "FBadSortOrderSet@4");
    fn_bad_res_t pBadRes = (fn_bad_res_t)GetProcAddress(hm, "FBadRestriction@4");

    M_MAPINAMEID nid = { &g1, 0, { 42 } };
    M_MAPINAMEID *nids[1] = { &nid };
    CHK(pBadNid(nids, 1) == FALSE, "FBadRglpNameID valid");
    CHK(pBadNid((M_MAPINAMEID **)0x1234, 1) == TRUE, "FBadRglpNameID bad ptr");

    M_SSortOrderSet ss = { 1, 0, 0, { { 0x0037001Eu, 0 } } };
    CHK(pBadSort(&ss) == FALSE, "FBadSortOrderSet valid");
    ss.cCategories = 5;
    CHK(pBadSort(&ss) == TRUE, "FBadSortOrderSet bad categories");

    M_SPropValue pv = {}; pv.ulPropTag = 0x001A001Eu; pv.Value.lpszA = "IPM.Note";
    M_SRestriction r_leaf = {}; r_leaf.rt = 4; r_leaf.res.resProperty.relop = 4;
    r_leaf.res.resProperty.ulPropTag = 0x001A001Eu; r_leaf.res.resProperty.lpProp = &pv;
    M_SRestriction r_and = {}; r_and.rt = 0; r_and.res.resAnd.cRes = 1; r_and.res.resAnd.lpRes = &r_leaf;
    CHK(pBadRes(&r_and) == FALSE, "FBadRestriction valid");
    CHK(pBadRes((M_SRestriction *)0x1234) == TRUE, "FBadRestriction bad ptr");

    /* 6. ScCountNotifications, ScCopyNotifications, ScRelocNotifications (+ MV_FLAG & bad lpcb) */
    typedef LONG (WINAPI *fn_cnt_n_t)(int, const M_NOTIFICATION *, ULONG *);
    typedef LONG (WINAPI *fn_cpy_n_t)(int, const M_NOTIFICATION *, LPVOID, ULONG *);
    typedef LONG (WINAPI *fn_rel_n_t)(int, M_NOTIFICATION *, LPVOID, LPVOID, ULONG *);
    fn_cnt_n_t pCntN = (fn_cnt_n_t)GetProcAddress(hm, "ScCountNotifications@12");
    fn_cpy_n_t pCpyN = (fn_cpy_n_t)GetProcAddress(hm, "ScCopyNotifications@16");
    fn_rel_n_t pRelN = (fn_rel_n_t)GetProcAddress(hm, "ScRelocNotifications@20");

    M_NOTIFICATION n_in = {};
    n_in.ulEventType = 2; /* fnevNewMail */
    n_in.info.newmail.cbEntryID = 5; n_in.info.newmail.lpEntryID = (BYTE *)payload;
    n_in.info.newmail.lpszMessageClass = "IPM.Note";
    ULONG ncb = 0;
    CHK(pCntN(1, &n_in, &ncb) == S_OK && ncb > sizeof(M_NOTIFICATION), "ScCountNotifications");
    BYTE *nbuf1 = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ncb);
    BYTE *nbuf2 = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ncb);
    CHK(pCpyN(1, &n_in, nbuf1, (ULONG *)0x1234) == (LONG)0x80070057, "ScCopyNotifications bad lpcb");
    CHK(pCpyN(1, &n_in, nbuf1, &ncb) == S_OK, "ScCopyNotifications");
    memcpy(nbuf2, nbuf1, ncb);
    CHK(pRelN(1, (M_NOTIFICATION *)nbuf2, nbuf1, nbuf2, NULL) == S_OK, "ScRelocNotifications");
    M_NOTIFICATION *n2 = (M_NOTIFICATION *)nbuf2;
    CHK(n2->info.newmail.lpszMessageClass && strcmp(n2->info.newmail.lpszMessageClass, "IPM.Note") == 0 &&
        memcmp(n2->info.newmail.lpEntryID, payload, 5) == 0, "ScRelocNotifications data intact");
    HeapFree(GetProcessHeap(), 0, nbuf1);
    HeapFree(GetProcessHeap(), 0, nbuf2);

    /* Finding 7: fnevTableModified with PT_MV_STRING8 propIndex copy + reloc */
    LPSTR mv_strs[2] = { "alpha", "beta" };
    M_NOTIFICATION nt_in = {};
    nt_in.ulEventType = 0x100u; /* fnevTableModified */
    nt_in.info.tab.propIndex.ulPropTag = 0x101Eu; /* PT_MV_STRING8 */
    nt_in.info.tab.propIndex.Value.MVszA.cValues = 2;
    nt_in.info.tab.propIndex.Value.MVszA.lppszA = mv_strs;
    nt_in.info.tab.propPrior.ulPropTag = 1; /* PT_NULL */
    ULONG ntcb = 0;
    CHK(pCntN(1, &nt_in, &ntcb) == S_OK && ntcb > sizeof(M_NOTIFICATION), "ScCountNotifications MV_STRING8");
    BYTE *ntb1 = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ntcb);
    BYTE *ntb2 = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ntcb);
    CHK(pCpyN(1, &nt_in, ntb1, &ntcb) == S_OK, "ScCopyNotifications MV_STRING8");
    memcpy(ntb2, ntb1, ntcb);
    memset(ntb1, 0xCC, ntcb);
    CHK(pRelN(1, (M_NOTIFICATION *)ntb2, ntb1, ntb2, NULL) == S_OK, "ScRelocNotifications MV_STRING8");
    M_NOTIFICATION *nt2 = (M_NOTIFICATION *)ntb2;
    CHK(nt2->info.tab.propIndex.Value.MVszA.cValues == 2 &&
        strcmp(nt2->info.tab.propIndex.Value.MVszA.lppszA[0], "alpha") == 0 &&
        strcmp(nt2->info.tab.propIndex.Value.MVszA.lppszA[1], "beta") == 0, "ScRelocNotifications MV_STRING8 intact");
    HeapFree(GetProcessHeap(), 0, ntb1);
    HeapFree(GetProcessHeap(), 0, ntb2);

    /* Finding 9: CchOfEncoding overflow & cmc_query_configuration bad ptr */
    CHK(pCch(0xFFFFFFFEu) == 0, "CchOfEncoding overflow");
    typedef ULONG (WINAPI *fn_cqc_t)(ULONG_PTR, ULONG, LPVOID, LPVOID);
    CHK(((fn_cqc_t)GetProcAddress(hm, "cmc_query_configuration"))(0, 8, (LPVOID)0x1234, NULL) == 16, "cmc_query_configuration bad ptr");

    /* 7. CreateTable (IID_IMAPITableData = 0x20316) + ITableData + IMAPITable + HrAddColumnsEx (__cdecl) + BuildDisplayTable + HrAllocAdviseSink */
    typedef LONG (WINAPI *fn_ctbl_t)(const GUID *, void *, void *, void *, void *, ULONG, ULONG, M_SPropTagArray *, void **);
    typedef HRESULT (WINAPI *fn_addc_ex_t)(void *, M_SPropTagArray *, void *, void *, void (*)(M_SPropTagArray *));
    typedef HRESULT (WINAPI *fn_bdt_t)(void *, void *, void *, void *, HINSTANCE, UINT, LPVOID, ULONG, void **, void **);
    typedef HRESULT (WINAPI *fn_adv_t)(LONG (WINAPI *)(LPVOID, ULONG, void *), LPVOID, void **);
    fn_ctbl_t pCTbl = (fn_ctbl_t)GetProcAddress(hm, "CreateTable@36");
    fn_addc_ex_t pAddC = (fn_addc_ex_t)GetProcAddress(hm, "HrAddColumnsEx@20");
    fn_bdt_t pBDT = (fn_bdt_t)GetProcAddress(hm, "BuildDisplayTable@40");
    fn_adv_t pAdv = (fn_adv_t)GetProcAddress(hm, "HrAllocAdviseSink@12");

    static const GUID kIID_IMAPITableData = { 0x00020316, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const GUID kIID_IMessage       = { 0x00020307, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

    M_SPropTagArray init_cols = { 1, { 0x3E000003u } };
    void *td = NULL;
    CHK(pCTbl(&kIID_IMAPITableData, NULL, NULL, NULL, NULL, 2, 0x3E000003u, &init_cols, &td) == S_OK && td != NULL, "CreateTable IID_IMAPITableData");
    if (td) {
        void **vt = *(void ***)td;
        typedef HRESULT (WINAPI *fn_qi_t)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_mod_t)(void *, M_SRow *);
        typedef HRESULT (WINAPI *fn_del_t)(void *, M_SPropValue *);
        typedef HRESULT (WINAPI *fn_qrow_t)(void *, M_SPropValue *, M_SRow **, ULONG *);
        typedef HRESULT (WINAPI *fn_view_t)(void *, void *, void (WINAPI *)(ULONG, void *, void *), ULONG, void **);
        typedef ULONG (WINAPI *fn_rel_t)(void *);
        void *td_qi = NULL;
        CHK(((fn_qi_t)vt[0])(td, &kIID_IMAPITableData, &td_qi) == S_OK && td_qi == td, "ITableData QI(IID_IMAPITableData)");
        if (td_qi) ((fn_rel_t)vt[2])(td_qi);

        M_SPropValue rprops[2] = {};
        rprops[0].ulPropTag = 0x3E000003u; rprops[0].Value.l = 77;
        rprops[1].ulPropTag = 0x0037001Eu; rprops[1].Value.lpszA = "Hello";
        M_SRow row = { 0, 2, rprops };
        CHK(((fn_mod_t)vt[4])(td, &row) == S_OK, "ITableData::HrModifyRow");

        /* Finding 5: bad nested pointer in lpKey fails safely before lock */
        M_SPropValue bad_key = {}; bad_key.ulPropTag = 0x0037001Eu; bad_key.Value.lpszA = (LPSTR)0x1234;
        CHK(((fn_del_t)vt[5])(td, &bad_key) == (HRESULT)0x80070057, "HrDeleteRow bad nested ptr");
        M_SRow *qrow = NULL;
        CHK(((fn_qrow_t)vt[6])(td, &bad_key, &qrow, NULL) == (HRESULT)0x80070057, "HrQueryRow bad nested ptr");

        /* Finding 6: HrQueryRow links lpProps so single MAPIFreeBuffer frees both */
        M_SPropValue good_key = {}; good_key.ulPropTag = 0x3E000003u; good_key.Value.l = 77;
        ULONG rnum = 99;
        CHK(((fn_qrow_t)vt[6])(td, &good_key, &qrow, &rnum) == S_OK && qrow && rnum == 0 && qrow->lpProps, "HrQueryRow linked");
        if (qrow) {
            typedef void *(WINAPI *fn_dm_t)(void);
            void *dm = ((fn_dm_t)GetProcAddress(hm, "MAPIGetDefaultMalloc@0"))();
            void *pptr = qrow->lpProps;
            pFree(qrow);
            int did = ((int (WINAPI *)(void *, void *))(*(void ***)dm)[7])(dm, pptr);
            CHK(did == 0, "HrQueryRow single MAPIFreeBuffer freed linked lpProps (did=%d)", did);
        }

        void *view = NULL;
        CHK(((fn_view_t)vt[3])(td, NULL, test_view_release_cb, 0x7788u, &view) == S_OK && view != NULL, "ITableData::HrGetView");
        if (view) {
            void **vvt = *(void ***)view;
            typedef HRESULT (WINAPI *fn_cnt_t)(void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *fn_seek_t)(void *, ULONG, LONG, LONG *);
            typedef HRESULT (WINAPI *fn_qrows_t)(void *, LONG, ULONG, M_SRowSet **);
            ULONG rcnt = 0;
            CHK(((fn_cnt_t)vvt[9])(view, 0, &rcnt) == S_OK && rcnt == 1, "IMAPITable::GetRowCount=%lu", rcnt);
            /* Finding 6: SeekRow signed overflow with LONG_MAX */
            LONG sought = -1;
            CHK(((fn_seek_t)vvt[10])(view, 1 /* BOOKMARK_CURRENT */, 0x7FFFFFFF, &sought) == S_OK && sought == 1, "SeekRow LONG_MAX=%ld", sought);
            CHK(((fn_seek_t)vvt[10])(view, 0 /* BOOKMARK_BEGINNING */, 0, &sought) == S_OK, "SeekRow rewind");
            /* Finding 3 & 4: __cdecl filter callback + bad ptr rejection */
            M_SPropTagArray extra = { 1, { 0x0037001Eu } };
            CHK(pAddC((void *)0x1234, &extra, NULL, NULL, NULL) == (HRESULT)0x80070057, "HrAddColumnsEx bad COM ptr");
            CHK(pAddC(view, &extra, NULL, NULL, (void (*)(M_SPropTagArray *))0x1234) == (HRESULT)0x80070057, "HrAddColumnsEx bad cb");
            CHK(pAddC(view, &extra, NULL, NULL, test_filter_cols) == S_OK && g_filter_hits == 1, "HrAddColumnsEx __cdecl");
            M_SRowSet *rs = NULL;
            CHK(((fn_qrows_t)vvt[19])(view, 10, 0, &rs) == S_OK && rs && rs->cRows == 1 && rs->aRow[0].cValues == 2, "IMAPITable::QueryRows");
            if (rs) {
                typedef void (WINAPI *fn_fp_t)(M_SRowSet *);
                ((fn_fp_t)GetProcAddress(hm, "FreeProws@4"))(rs);
            }
            ((fn_rel_t)vvt[2])(view);
            CHK(g_view_rel_hits == 1, "MapiTableViewImpl pinned CALLERRELEASE");
        }
        ((fn_rel_t)vt[2])(td);
    }

    /* Finding 1: OpenIMsgOnIStg 22-slot IMessage + QI(IID_IMessage) + lpfRelease + g_imsg_attrs cleanup */
    typedef LONG (WINAPI *fn_oim_t)(void *, void *, void *, void *, void *, LPVOID, void *, void (WINAPI *)(ULONG, void *), ULONG, ULONG, void **);
    fn_oim_t pOim = (fn_oim_t)GetProcAddress(hm, "OpenIMsgOnIStg@44");
    void *fake_stg_obj = &g_min_unk_vtbl;
    void *imsg = NULL;
    CHK(pOim(NULL, NULL, NULL, NULL, NULL, NULL, (void *)0x1234, NULL, 0, 0, &imsg) == (LONG)0x80070057, "OpenIMsgOnIStg bad stg");
    CHK(pOim(NULL, NULL, NULL, NULL, NULL, NULL, &fake_stg_obj, test_msg_release_cb, 0x3344u, 0, &imsg) == S_OK && imsg != NULL, "OpenIMsgOnIStg");
    if (imsg) {
        void **mvt = *(void ***)imsg;
        void *qi_msg = NULL;
        CHK(((HRESULT (WINAPI *)(void *, const GUID *, void **))mvt[0])(imsg, &kIID_IMessage, &qi_msg) == S_OK && qi_msg == imsg, "IMessage QI");
        if (qi_msg) ((ULONG (WINAPI *)(void *))mvt[2])(qi_msg);
        ULONG att_num = 99; void *att = NULL;
        CHK(((HRESULT (WINAPI *)(void *, const GUID *, ULONG, ULONG *, void **))mvt[16])(imsg, NULL, 0, &att_num, &att) == S_OK && att && att_num == 0, "IMessage::CreateAttach");
        if (att) ((ULONG (WINAPI *)(void *))(*(void ***)att)[2])(att);
        void *atbl = NULL;
        CHK(((HRESULT (WINAPI *)(void *, ULONG, void **))mvt[14])(imsg, 0, &atbl) == S_OK && atbl, "IMessage::GetAttachmentTable");
        if (atbl) {
            ULONG acnt = 0;
            CHK(((HRESULT (WINAPI *)(void *, ULONG, ULONG *))(*(void ***)atbl)[9])(atbl, 0, &acnt) == S_OK && acnt == 1, "IMessage attachment count=1");
            ((ULONG (WINAPI *)(void *))(*(void ***)atbl)[2])(atbl);
        }
        CHK(((HRESULT (WINAPI *)(void *, ULONG))mvt[21])(imsg, 0) == S_OK, "IMessage::SetReadFlag");
        ((ULONG (WINAPI *)(void *))mvt[2])(imsg);
        CHK(g_msg_rel_hits == 1, "IMsgOnIStg lpfRelease invoked safely");
    }

    void *dtbl = NULL;
    CHK(pBDT(NULL, NULL, NULL, NULL, NULL, 0, NULL, 0, &dtbl, NULL) == S_OK && dtbl != NULL, "BuildDisplayTable");
    if (dtbl) ((ULONG (WINAPI *)(void *))(*(void ***)dtbl)[2])(dtbl);

    void *sink = NULL;
    CHK(pAdv((LONG (WINAPI *)(LPVOID, ULONG, void *))0x1234, NULL, &sink) == (HRESULT)0x80070057, "HrAllocAdviseSink bad cb");
    CHK(pAdv(test_advise_cb, (LPVOID)(uintptr_t)0x55AAu, &sink) == S_OK && sink != NULL, "HrAllocAdviseSink");
    if (sink) {
        void **svt = *(void ***)sink;
        ((ULONG (WINAPI *)(void *, ULONG, void *))svt[3])(sink, 2, &n_in);
        CHK(g_advise_hits == 1, "HrAllocAdviseSink OnNotify callback");
        ((ULONG (WINAPI *)(void *))svt[2])(sink);
    }

    /* 8. Idle Engine, MapStorageSCode, IMsgSession, OpenTnefStreamEx + GetTnefStreamCodepage, UNKOBJ */
    typedef LONG (WINAPI *fn_ii_t)(LPVOID);
    typedef LPVOID (WINAPI *fn_ftg_t)(void *, LPVOID, short, ULONG, USHORT);
    typedef void (WINAPI *fn_en_t)(LPVOID, BOOL);
    typedef void (WINAPI *fn_ch_t)(LPVOID, void *, LPVOID, short, ULONG, USHORT, USHORT);
    typedef void (WINAPI *fn_dr_t)(LPVOID);
    typedef void (WINAPI *fn_di_t)(void);
    CHK(((fn_ii_t)GetProcAddress(hm, "MAPIInitIdle@4"))(NULL) == 0, "MAPIInitIdle");
    LPVOID ftg = ((fn_ftg_t)GetProcAddress(hm, "FtgRegisterIdleRoutine@20"))((void *)test_advise_cb, NULL, 1, 100, 0);
    CHK(ftg != NULL, "FtgRegisterIdleRoutine");
    ((fn_en_t)GetProcAddress(hm, "EnableIdleRoutine@8"))(ftg, FALSE);
    ((fn_ch_t)GetProcAddress(hm, "ChangeIdleRoutine@28"))(ftg, (void *)test_advise_cb, NULL, 2, 200, 0, 0x0Cu);
    ((fn_dr_t)GetProcAddress(hm, "DeregisterIdleRoutine@4"))(ftg);
    ((fn_di_t)GetProcAddress(hm, "MAPIDeinitIdle@0"))();

    typedef LONG (WINAPI *fn_mapsc_t)(LONG);
    fn_mapsc_t pMapSc = (fn_mapsc_t)GetProcAddress(hm, "MapStorageSCode@4");
    CHK(pMapSc((LONG)0x80030002) == (LONG)0x8004010F, "MapStorageSCode FILENOTFOUND");
    CHK(pMapSc((LONG)0x80030005) == (LONG)0x80070005, "MapStorageSCode ACCESSDENIED");
    CHK(pMapSc((LONG)0x80030109) == (LONG)0x8004011B, "MapStorageSCode CORRUPT");

    /* TNEF write + parse OEM codepage */
    typedef HRESULT (WINAPI *fn_osf_t)(void *, void *, ULONG, LPCSTR, LPCSTR, void **);
    typedef HRESULT (WINAPI *fn_tnef_t)(LPVOID, void *, LPSTR, ULONG, void *, WORD, void *, void **);
    typedef HRESULT (WINAPI *fn_tcp_t)(void *, ULONG *, ULONG *);
    void *stm = NULL, *tnef = NULL;
    CHK(((fn_osf_t)GetProcAddress(hm, "OpenStreamOnFile"))(NULL, NULL, 0, NULL, NULL, &stm) == S_OK && stm, "OpenStreamOnFile mem");
    if (stm) {
        CHK(((fn_tnef_t)GetProcAddress(hm, "OpenTnefStreamEx"))(NULL, stm, "winmail.dat", 1, NULL, 7, NULL, &tnef) == S_OK && tnef, "OpenTnefStreamEx");
        if (tnef) {
            WORD k = 0;
            void **tvt = *(void ***)tnef;
            CHK(((HRESULT (WINAPI *)(void *, ULONG, WORD *, void **))tvt[5])(tnef, 0, &k, NULL) == S_OK && k == 7, "ITnef::Finish");
            ((ULONG (WINAPI *)(void *))tvt[2])(tnef);
        }
        /* Rewind stream to 0 and parse codepage */
        void **svt = *(void ***)stm;
        ((HRESULT (WINAPI *)(void *, LONGLONG, DWORD, ULONGLONG *))svt[5])(stm, 0, 0, NULL);
        ULONG cp = 0, sub = 99;
        CHK(((fn_tcp_t)GetProcAddress(hm, "GetTnefStreamCodepage"))(stm, &cp, &sub) == S_OK && cp == 1252 && sub == 0, "GetTnefStreamCodepage=%lu", cp);
        ((ULONG (WINAPI *)(void *))svt[2])(stm);
    }

    /* 9. BMAPI + CMC end-to-end */
    typedef ULONG (WINAPI *fn_bsave_t)(ULONG_PTR, ULONG_PTR, M_MapiMessageA *, LPVOID, LPVOID, ULONG, ULONG, LPSTR);
    typedef ULONG (WINAPI *fn_bread_t)(ULONG_PTR *, ULONG *, ULONG *, ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG);
    typedef ULONG (WINAPI *fn_bgread_t)(ULONG_PTR, M_MapiMessageA *, LPVOID, LPVOID, M_MapiRecipDescA *);
    typedef ULONG (WINAPI *fn_clog_t)(LPSTR, LPSTR, LPSTR, LPSTR, ULONG, USHORT, ULONG, ULONG *, LPVOID);
    typedef ULONG (WINAPI *fn_cloff_t)(ULONG, ULONG, ULONG, LPVOID);
    typedef ULONG (WINAPI *fn_clist_t)(ULONG, LPSTR, ULONG, M_CMC_counted *, ULONG *, ULONG, M_CMC_sum **, LPVOID);
    typedef ULONG (WINAPI *fn_cread_t)(ULONG, M_CMC_counted *, ULONG, M_CMC_msg **, ULONG, LPVOID);
    typedef ULONG (WINAPI *fn_cact_t)(ULONG, M_CMC_counted *, LONG, ULONG, ULONG, LPVOID);
    typedef ULONG (WINAPI *fn_cfree_t)(LPVOID);

    M_MapiMessageA msg = {}; msg.lpszSubject = "Wave2K"; msg.lpszNoteText = "Body123"; msg.flFlags = 4;
    char idbuf[64] = {};
    CHK(((fn_bsave_t)GetProcAddress(hm, "BMAPISaveMail"))(0, 0, &msg, NULL, NULL, 0, 0, idbuf) == 0 && idbuf[0], "BMAPISaveMail");
    ULONG_PTR bh = 0; ULONG nr = 9, nf = 9;
    CHK(((fn_bread_t)GetProcAddress(hm, "BMAPIReadMail"))(&bh, &nr, &nf, 0, 0, idbuf, 0, 0) == 0 && bh != 0, "BMAPIReadMail");
    M_MapiMessageA outm = {};
    CHK(((fn_bgread_t)GetProcAddress(hm, "BMAPIGetReadMail"))(bh, &outm, NULL, NULL, NULL) == 0 && outm.flFlags == 4, "BMAPIGetReadMail");

    ULONG csess = 0;
    CHK(((fn_clog_t)GetProcAddress(hm, "cmc_logon"))(NULL, NULL, NULL, NULL, 0, 100, 0, &csess, NULL) == 0 && csess != 0, "cmc_logon");
    ULONG ccnt = 0; M_CMC_sum *sums = NULL;
    CHK(((fn_clist_t)GetProcAddress(hm, "cmc_list"))(csess, NULL, 0, NULL, &ccnt, 0, &sums, NULL) == 0 && ccnt >= 1 && sums, "cmc_list");
    if (sums) {
        M_CMC_msg *cm = NULL;
        CHK(((fn_cread_t)GetProcAddress(hm, "cmc_read"))(csess, sums[0].msg_ref, 0, &cm, 0, NULL) == 0 && cm && cm->subject, "cmc_read");
        if (cm) ((fn_cfree_t)GetProcAddress(hm, "cmc_free"))(cm);
        CHK(((fn_cact_t)GetProcAddress(hm, "cmc_act_on"))(csess, sums[0].msg_ref, 1, 0, 0, NULL) == 0, "cmc_act_on delete");
        ((fn_cfree_t)GetProcAddress(hm, "cmc_free"))(sums);
    }
    CHK(((fn_cloff_t)GetProcAddress(hm, "cmc_logoff"))(csess, 0, 0, NULL) == 0, "cmc_logoff");

    FreeLibrary(hs);
    FreeLibrary(hm);
}

/* ---- Minimal DX8VB math structs & mock D3D8 COM buffer ---- */
typedef struct { float x, y; } V2;
typedef struct { float x, y, z; } V3;
typedef struct { float x, y, z, w; } V4;
typedef struct { float m[4][4]; } M4;
typedef struct { float x, y, z, w; } Q4;
typedef struct { float a, b, c, d; } PL;
typedef struct { float r, g, b, a; } CL;
typedef struct { DWORD X, Y, Width, Height; float MinZ, MaxZ; } VP8;

typedef struct MockBuf MockBuf;
struct MockBufVtbl {
    HRESULT (WINAPI *QI)(MockBuf *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(MockBuf *);
    ULONG   (WINAPI *Release)(MockBuf *);
    HRESULT (WINAPI *GetDevice)(MockBuf *, void **);
    HRESULT (WINAPI *SetPD)(MockBuf *, const GUID *, const void *, DWORD, DWORD);
    HRESULT (WINAPI *GetPD)(MockBuf *, const GUID *, void *, DWORD *);
    HRESULT (WINAPI *FreePD)(MockBuf *, const GUID *);
    DWORD   (WINAPI *SetPri)(MockBuf *, DWORD);
    DWORD   (WINAPI *GetPri)(MockBuf *);
    void    (WINAPI *PreLoad)(MockBuf *);
    DWORD   (WINAPI *GetType)(MockBuf *);
    HRESULT (WINAPI *Lock)(MockBuf *, UINT, UINT, BYTE **, DWORD);
    HRESULT (WINAPI *Unlock)(MockBuf *);
};
struct MockBuf { const struct MockBufVtbl *vtbl; BYTE data[64]; int locks; };
static HRESULT WINAPI mb_lock(MockBuf *b, UINT off, UINT sz, BYTE **pp, DWORD fl) {
    (void)sz; (void)fl; b->locks++; *pp = b->data + off; return S_OK;
}
static HRESULT WINAPI mb_unlock(MockBuf *b) { b->locks--; return S_OK; }
static HRESULT WINAPI mb_bad_lock(MockBuf *b, UINT off, UINT sz, BYTE **pp, DWORD fl) {
    (void)off; (void)sz; (void)fl; b->locks++; *pp = (BYTE *)0x1234; return S_OK;
}
static HRESULT WINAPI mb_stub_hr(void) { return E_NOTIMPL; }
static const struct MockBufVtbl g_mb_vtbl = {
    (void *)test_stub_qi, (void *)test_stub_ar, (void *)test_stub_ar,
    (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr,
    (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr,
    mb_lock, mb_unlock
};
static const struct MockBufVtbl g_mb_bad_vtbl = {
    (void *)test_stub_qi, (void *)test_stub_ar, (void *)test_stub_ar,
    (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr,
    (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr, (void *)mb_stub_hr,
    mb_bad_lock, mb_unlock
};

static void test_dx8vb_surface(void)
{
    HMODULE hd = LoadLibraryA("dx8vb.dll");
    CHK(hd != NULL, "LoadLibrary(dx8vb.dll)");
    if (!hd) return;

    static const char *const kDx8vb135[] = {
        "D3DIndexBuffer8GetData", "D3DIndexBuffer8SetData", "D3DVertexBuffer8GetData", "D3DVertexBuffer8SetData",
        "D3DXMeshIndexBuffer8GetData", "D3DXMeshIndexBuffer8SetData", "D3DXMeshVertexBuffer8GetData", "D3DXMeshVertexBuffer8SetData",
        "DXCopyMemory", "DXLockArray8", "DXUnlockArray8",
        "VB_AddDataToBuffer", "VB_AddStringToBuffer", "VB_GetDataFromBuffer", "VB_GetStringFromBuffer", "VB_NewBuffer",
        "VB_D3DColorARGB", "VB_D3DColorMake", "VB_D3DColorRGBA", "VB_D3DColorXRGB",
        "VB_D3DXColorAdd", "VB_D3DXColorAdjustContrast", "VB_D3DXColorAdjustSaturation", "VB_D3DXColorLerp",
        "VB_D3DXColorModulate", "VB_D3DXColorNegative", "VB_D3DXColorScale", "VB_D3DXColorSubtract",
        "VB_D3DXMatrixAffineTransformation", "VB_D3DXMatrixIdentity", "VB_D3DXMatrixInverse", "VB_D3DXMatrixIsIdentity",
        "VB_D3DXMatrixLookAtLH", "VB_D3DXMatrixLookAtRH", "VB_D3DXMatrixMultiply",
        "VB_D3DXMatrixOrthoLH", "VB_D3DXMatrixOrthoOffCenterLH", "VB_D3DXMatrixOrthoOffCenterRH", "VB_D3DXMatrixOrthoRH",
        "VB_D3DXMatrixPerspectiveFovLH", "VB_D3DXMatrixPerspectiveFovRH", "VB_D3DXMatrixPerspectiveLH",
        "VB_D3DXMatrixPerspectiveOffCenterLH", "VB_D3DXMatrixPerspectiveOffCenterRH", "VB_D3DXMatrixPerspectiveRH",
        "VB_D3DXMatrixReflect", "VB_D3DXMatrixRotationAxis", "VB_D3DXMatrixRotationQuaternion",
        "VB_D3DXMatrixRotationX", "VB_D3DXMatrixRotationY", "VB_D3DXMatrixRotationYawPitchRoll", "VB_D3DXMatrixRotationZ",
        "VB_D3DXMatrixScaling", "VB_D3DXMatrixShadow", "VB_D3DXMatrixTransformation",
        "VB_D3DXMatrixTranslation", "VB_D3DXMatrixTranspose", "VB_D3DXMatrixfDeterminant",
        "VB_D3DXPlaneDot", "VB_D3DXPlaneDotCoord", "VB_D3DXPlaneDotNormal", "VB_D3DXPlaneFromPointNormal",
        "VB_D3DXPlaneFromPoints", "VB_D3DXPlaneIntersectLine", "VB_D3DXPlaneNormalize", "VB_D3DXPlaneTransform",
        "VB_D3DXQuaternionBaryCentric", "VB_D3DXQuaternionConjugate", "VB_D3DXQuaternionDot", "VB_D3DXQuaternionExp",
        "VB_D3DXQuaternionIdentity", "VB_D3DXQuaternionInverse", "VB_D3DXQuaternionIsIdentity",
        "VB_D3DXQuaternionLength", "VB_D3DXQuaternionLengthSq", "VB_D3DXQuaternionLn", "VB_D3DXQuaternionMultiply",
        "VB_D3DXQuaternionNormalize", "VB_D3DXQuaternionRotationAxis", "VB_D3DXQuaternionRotationMatrix",
        "VB_D3DXQuaternionRotationYawPitchRoll", "VB_D3DXQuaternionSlerp", "VB_D3DXQuaternionSquad", "VB_D3DXQuaternionToAxisAngle",
        "VB_D3DXVec2Add", "VB_D3DXVec2BaryCentric", "VB_D3DXVec2CCW", "VB_D3DXVec2CatmullRom", "VB_D3DXVec2Dot",
        "VB_D3DXVec2Hermite", "VB_D3DXVec2Length", "VB_D3DXVec2LengthSq", "VB_D3DXVec2Lerp",
        "VB_D3DXVec2Maximize", "VB_D3DXVec2Minimize", "VB_D3DXVec2Normalize", "VB_D3DXVec2Scale", "VB_D3DXVec2Subtract",
        "VB_D3DXVec2Transform", "VB_D3DXVec2TransformCoord", "VB_D3DXVec2TransformNormal",
        "VB_D3DXVec3Add", "VB_D3DXVec3BaryCentric", "VB_D3DXVec3CatmullRom", "VB_D3DXVec3Cross", "VB_D3DXVec3Dot",
        "VB_D3DXVec3Hermite", "VB_D3DXVec3Length", "VB_D3DXVec3LengthSq", "VB_D3DXVec3Lerp",
        "VB_D3DXVec3Maximize", "VB_D3DXVec3Minimize", "VB_D3DXVec3Normalize", "VB_D3DXVec3Project", "VB_D3DXVec3Scale",
        "VB_D3DXVec3Subtract", "VB_D3DXVec3Transform", "VB_D3DXVec3TransformCoord", "VB_D3DXVec3TransformNormal", "VB_D3DXVec3Unproject",
        "VB_D3DXVec4Add", "VB_D3DXVec4BaryCentric", "VB_D3DXVec4CatmullRom", "VB_D3DXVec4Cross", "VB_D3DXVec4Dot",
        "VB_D3DXVec4Hermite", "VB_D3DXVec4Length", "VB_D3DXVec4LengthSq", "VB_D3DXVec4Lerp",
        "VB_D3DXVec4Maximize", "VB_D3DXVec4Minimize", "VB_D3DXVec4Normalize", "VB_D3DXVec4Scale", "VB_D3DXVec4Subtract", "VB_D3DXVec4Transform"
    };
    for (size_t i = 0; i < sizeof(kDx8vb135) / sizeof(kDx8vb135[0]); i++)
        CHK(GetProcAddress(hd, kDx8vb135[i]) != NULL, "dx8vb missing %s", kDx8vb135[i]);

    /* Vec2 & Vec3 math + aliasing + bad-pointer safety */
    typedef float (WINAPI *fn_v2len_t)(const V2 *);
    typedef float (WINAPI *fn_v2dot_t)(const V2 *, const V2 *);
    typedef V2 *(WINAPI *fn_v2bin_t)(V2 *, const V2 *, const V2 *);
    typedef V3 *(WINAPI *fn_v3bin_t)(V3 *, const V3 *, const V3 *);
    typedef V3 *(WINAPI *fn_proj_t)(V3 *, const V3 *, const VP8 *, const M4 *, const M4 *, const M4 *);
    V2 a2 = { 3.0f, 4.0f }, b2 = { 1.0f, 2.0f };
    CHK(NEARF(((fn_v2len_t)GetProcAddress(hd, "VB_D3DXVec2Length"))(&a2), 5.0f, 1e-5f), "Vec2Length");
    CHK(NEARF(((fn_v2dot_t)GetProcAddress(hd, "VB_D3DXVec2CCW"))(&a2, &b2), 2.0f, 1e-5f), "Vec2CCW");
    CHK(((fn_v2bin_t)GetProcAddress(hd, "VB_D3DXVec2Add"))(&a2, &a2, &b2) == &a2 && NEARF(a2.x, 4.0f, 1e-5f) && NEARF(a2.y, 6.0f, 1e-5f), "Vec2Add aliasing");
    CHK(((fn_v2bin_t)GetProcAddress(hd, "VB_D3DXVec2Add"))((V2 *)0x1234, &a2, &b2) == NULL, "Vec2Add bad ptr");

    V3 ux = { 1, 0, 0 }, uy = { 0, 1, 0 }, uz = {};
    CHK(((fn_v3bin_t)GetProcAddress(hd, "VB_D3DXVec3Cross"))(&uz, &ux, &uy) == &uz && NEARF(uz.z, 1.0f, 1e-5f), "Vec3Cross");

    /* Matrix: Identity, Rotation, Translation, Multiply, Inverse, Determinant, LookAtLH, PerspectiveFovLH, Project/Unproject */
    typedef M4 *(WINAPI *fn_mid_t)(M4 *);
    typedef BOOL (WINAPI *fn_mis_t)(const M4 *);
    typedef M4 *(WINAPI *fn_m3f_t)(M4 *, float, float, float);
    typedef M4 *(WINAPI *fn_m4f_t)(M4 *, float, float, float, float);
    typedef M4 *(WINAPI *fn_mmul_t)(M4 *, const M4 *, const M4 *);
    typedef M4 *(WINAPI *fn_minv_t)(M4 *, float *, const M4 *);
    typedef M4 *(WINAPI *fn_look_t)(M4 *, const V3 *, const V3 *, const V3 *);
    M4 id, tr, rot, m, inv, prod, view, proj;
    ((fn_mid_t)GetProcAddress(hd, "VB_D3DXMatrixIdentity"))(&id);
    CHK(((fn_mis_t)GetProcAddress(hd, "VB_D3DXMatrixIsIdentity"))(&id) == TRUE, "MatrixIsIdentity");
    ((fn_m3f_t)GetProcAddress(hd, "VB_D3DXMatrixTranslation"))(&tr, 2.0f, -3.0f, 5.0f);
    ((fn_m3f_t)GetProcAddress(hd, "VB_D3DXMatrixRotationYawPitchRoll"))(&rot, 0.3f, 0.5f, 0.7f);
    ((fn_mmul_t)GetProcAddress(hd, "VB_D3DXMatrixMultiply"))(&m, &rot, &tr);
    float det = 0.0f;
    CHK(((fn_minv_t)GetProcAddress(hd, "VB_D3DXMatrixInverse"))(&inv, &det, &m) == &inv && NEARF(det, 1.0f, 1e-4f), "MatrixInverse det=%f", det);
    ((fn_mmul_t)GetProcAddress(hd, "VB_D3DXMatrixMultiply"))(&prod, &m, &inv);
    CHK(NEARF(prod.m[0][0], 1.0f, 1e-4f) && NEARF(prod.m[3][0], 0.0f, 1e-4f) && NEARF(prod.m[3][3], 1.0f, 1e-4f), "M * M^-1 == I");

    V3 eye = { 0, 0, -5 }, at = { 0, 0, 0 }, up = { 0, 1, 0 };
    ((fn_look_t)GetProcAddress(hd, "VB_D3DXMatrixLookAtLH"))(&view, &eye, &at, &up);
    ((fn_m4f_t)GetProcAddress(hd, "VB_D3DXMatrixPerspectiveFovLH"))(&proj, 1.0f, 1.333333f, 0.1f, 100.0f);
    VP8 vp = { 0, 0, 800, 600, 0.0f, 1.0f };
    V3 pt = { 1.0f, 0.5f, 2.0f }, scr = {}, back = {};
    ((fn_proj_t)GetProcAddress(hd, "VB_D3DXVec3Project"))(&scr, &pt, &vp, &proj, &view, &id);
    ((fn_proj_t)GetProcAddress(hd, "VB_D3DXVec3Unproject"))(&back, &scr, &vp, &proj, &view, &id);
    CHK(NEARF(back.x, pt.x, 1e-3f) && NEARF(back.y, pt.y, 1e-3f) && NEARF(back.z, pt.z, 1e-3f), "Project/Unproject round-trip");

    /* Quaternion & Plane & Color */
    typedef Q4 *(WINAPI *fn_qax_t)(Q4 *, const V3 *, float);
    typedef Q4 *(WINAPI *fn_qop_t)(Q4 *, const Q4 *);
    typedef Q4 *(WINAPI *fn_qmul_t)(Q4 *, const Q4 *, const Q4 *);
    typedef M4 *(WINAPI *fn_mrotq_t)(M4 *, const Q4 *);
    typedef Q4 *(WINAPI *fn_qrotm_t)(Q4 *, const M4 *);
    Q4 q, qinv, qid, qback; M4 qm;
    ((fn_qax_t)GetProcAddress(hd, "VB_D3DXQuaternionRotationAxis"))(&q, &uy, 1.2f);
    ((fn_qop_t)GetProcAddress(hd, "VB_D3DXQuaternionInverse"))(&qinv, &q);
    ((fn_qmul_t)GetProcAddress(hd, "VB_D3DXQuaternionMultiply"))(&qid, &q, &qinv);
    CHK(NEARF(qid.w, 1.0f, 1e-4f) && NEARF(qid.x, 0.0f, 1e-4f) && NEARF(qid.y, 0.0f, 1e-4f), "Quaternion q*q^-1 == I");
    ((fn_mrotq_t)GetProcAddress(hd, "VB_D3DXMatrixRotationQuaternion"))(&qm, &q);
    ((fn_qrotm_t)GetProcAddress(hd, "VB_D3DXQuaternionRotationMatrix"))(&qback, &qm);
    CHK(NEARF(fabsf(qback.w), fabsf(q.w), 1e-4f) && NEARF(fabsf(qback.y), fabsf(q.y), 1e-4f), "Quaternion<->Matrix round-trip");

    typedef PL *(WINAPI *fn_plpn_t)(PL *, const V3 *, const V3 *);
    typedef V3 *(WINAPI *fn_plint_t)(V3 *, const PL *, const V3 *, const V3 *);
    PL pl; V3 p0 = { 0, 2, 0 }, l1 = { 1, 0, 0 }, l2 = { 1, 4, 0 }, hit = {};
    ((fn_plpn_t)GetProcAddress(hd, "VB_D3DXPlaneFromPointNormal"))(&pl, &p0, &uy);
    CHK(((fn_plint_t)GetProcAddress(hd, "VB_D3DXPlaneIntersectLine"))(&hit, &pl, &l1, &l2) == &hit && NEARF(hit.y, 2.0f, 1e-4f), "PlaneIntersectLine");

    typedef DWORD (WINAPI *fn_rgba_t)(LONG, LONG, LONG, LONG);
    typedef DWORD (WINAPI *fn_make_t)(float, float, float, float);
    CHK(((fn_rgba_t)GetProcAddress(hd, "VB_D3DColorRGBA"))(0x11, 0x22, 0x33, 0x44) == 0x44112233u, "D3DColorRGBA");
    CHK(((fn_make_t)GetProcAddress(hd, "VB_D3DColorMake"))(1.0f, 0.0f, 0.0f, 1.0f) == 0xFFFF0000u, "D3DColorMake");
    CHK(((fn_make_t)GetProcAddress(hd, "VB_D3DColorMake"))(NAN, 0.5f, 0.0f, 1.0f) == 0xFF008000u, "D3DColorMake NaN");

    /* DXCopyMemory, VB_NewBuffer / AddData / AddString / GetData / GetString, D3DVertexBuffer8SetData/GetData */
    typedef HRESULT (WINAPI *fn_cpy_t)(void *, const void *, LONG);
    typedef HRESULT (WINAPI *fn_nb_t)(SAFEARRAY **, LONG *);
    typedef HRESULT (WINAPI *fn_adb_t)(SAFEARRAY **, const void *, LONG, LONG *);
    typedef HRESULT (WINAPI *fn_gdb_t)(SAFEARRAY **, void *, LONG, LONG *);
    typedef HRESULT (WINAPI *fn_asb_t)(SAFEARRAY **, BSTR, LONG *);
    typedef HRESULT (WINAPI *fn_gsb_t)(SAFEARRAY **, LONG *, BSTR *);
    typedef HRESULT (WINAPI *fn_vb_t)(void *, LONG, LONG, DWORD, void *);

    char cbuf[8] = "ABCDEFG", cbuf2[8] = {};
    CHK(((fn_cpy_t)GetProcAddress(hd, "DXCopyMemory"))(cbuf2, cbuf, 8) == S_OK && memcmp(cbuf, cbuf2, 8) == 0, "DXCopyMemory");
    CHK(((fn_cpy_t)GetProcAddress(hd, "DXCopyMemory"))((void *)0x1234, cbuf, 8) == E_POINTER, "DXCopyMemory bad ptr");

    SAFEARRAY *sa = NULL; LONG off = 99;
    CHK(((fn_nb_t)GetProcAddress(hd, "VB_NewBuffer"))(&sa, &off) == S_OK && sa != NULL && off == 0, "VB_NewBuffer");
    DWORD val_in = 0x12345678u, val_out = 0;
    CHK(((fn_adb_t)GetProcAddress(hd, "VB_AddDataToBuffer"))(&sa, &val_in, 4, &off) == S_OK && off == 4, "VB_AddDataToBuffer");
    /* Finding 8: bad BSTR, >0x7FFFFFFF offset wrap, and failed GetString must not advance offset */
    LONG bad_off = 0x7FFFFFFE;
    CHK(((fn_adb_t)GetProcAddress(hd, "VB_AddDataToBuffer"))(&sa, &val_in, 4, &bad_off) == E_INVALIDARG && bad_off == 0x7FFFFFFE, "VB_AddDataToBuffer signed wrap");
    LONG pre_off = off;
    CHK(((fn_asb_t)GetProcAddress(hd, "VB_AddStringToBuffer"))(&sa, (BSTR)0x1234, &off) == E_POINTER && off == pre_off, "VB_AddStringToBuffer bad bstr");
    BSTR sin = SysAllocString(L"DX8VB!");
    BSTR sout = NULL;
    CHK(((fn_asb_t)GetProcAddress(hd, "VB_AddStringToBuffer"))(&sa, sin, &off) == S_OK && off == 4 + 4 + 12, "VB_AddStringToBuffer");
    LONG roff = 0;
    CHK(((fn_gdb_t)GetProcAddress(hd, "VB_GetDataFromBuffer"))(&sa, &val_out, 4, &roff) == S_OK && val_out == val_in, "VB_GetDataFromBuffer");
    CHK(((fn_gsb_t)GetProcAddress(hd, "VB_GetStringFromBuffer"))(&sa, &roff, &sout) == S_OK && sout && wcscmp(sout, L"DX8VB!") == 0, "VB_GetStringFromBuffer");
    /* Truncated string read must fail and keep offset untouched */
    LONG trunc_off = 4;
    DWORD fake_len = 500;
    CHK(((fn_adb_t)GetProcAddress(hd, "VB_AddDataToBuffer"))(&sa, &fake_len, 4, &trunc_off) == S_OK, "overwrite len");
    LONG try_off = 4; BSTR sout2 = NULL;
    CHK(((fn_gsb_t)GetProcAddress(hd, "VB_GetStringFromBuffer"))(&sa, &try_off, &sout2) == E_INVALIDARG && try_off == 4 && sout2 == NULL, "VB_GetStringFromBuffer truncated keeps offset");
    SysFreeString(sin); if (sout) SysFreeString(sout);
    if (sa) SafeArrayDestroy(sa);

    MockBuf mb = { &g_mb_vtbl, {}, 0 };
    DWORD vtx_in[2] = { 0xCAFEBABEu, 0xDEADC0DEu }, vtx_out[2] = {};
    CHK(((fn_vb_t)GetProcAddress(hd, "D3DVertexBuffer8SetData"))(&mb, 8, 8, 0, vtx_in) == S_OK && mb.locks == 0, "D3DVertexBuffer8SetData");
    CHK(((fn_vb_t)GetProcAddress(hd, "D3DVertexBuffer8GetData"))(&mb, 8, 8, 0, vtx_out) == S_OK &&
        vtx_out[0] == vtx_in[0] && vtx_out[1] == vtx_in[1] && mb.locks == 0, "D3DVertexBuffer8GetData");
    /* Finding 4: bad COM ptr + unwritable locked ptr still unlocks cleanly */
    CHK(((fn_vb_t)GetProcAddress(hd, "D3DVertexBuffer8SetData"))((void *)0x1234, 0, 8, 0, vtx_in) == E_INVALIDARG, "D3DVertexBuffer8SetData bad COM");
    MockBuf bad_mb = { &g_mb_bad_vtbl, {}, 0 };
    CHK(((fn_vb_t)GetProcAddress(hd, "D3DVertexBuffer8SetData"))(&bad_mb, 0, 8, 0, vtx_in) == E_POINTER && bad_mb.locks == 0, "D3DVertexBuffer8SetData bad locked ptr unlocks");

    FreeLibrary(hd);
}

int main(void)
{
    test_mapi_surface();
    test_dx8vb_surface();
    if (g_fail) {
        printf("TEST_P2_P4_TAIL_W3_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_P4_TAIL_W3_1440 OK\n");
    return 0;
}
