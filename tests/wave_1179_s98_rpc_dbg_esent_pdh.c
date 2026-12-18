/*
 * Wave 1179: Win11 26100 parity regression test for sweep98 Domain 4 (s98_rpc_dbg_esent_pdh).
 * Covers every real behavioral/error-code/exception fix across dbghelp, pdh, esent, and rpcrt4.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <midles.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GPA(m, n) ((void *)GetProcAddress((m), (n)))

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_veh_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed || GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (c == EXCEPTION_ACCESS_VIOLATION || ((c & 0xE0000000u) == 0xC0000000u) || (c >= 1u && c <= 0xFFFFu)) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_EXC(out_code, expr) do { \
    (out_code) = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        (void)(expr); \
        g_veh_armed = 0; \
    } else { \
        (out_code) = g_veh_code; \
    } \
} while (0)

/* 1. dbghelp: dbghelp command returns S_OK for NULL/any args with no lpOutputRoutine call */
static size_t g_wdbg_out_count = 0;
static void __cdecl cap_out(const char *fmt, ...) { (void)fmt; g_wdbg_out_count++; }

static void test_dbghelp(void)
{
    HMODULE h = LoadLibraryA("dbghelp.dll");
    CHECK(h != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!h) return;

    typedef void (WINAPI *fn_Init)(void *, WORD, WORD);
    typedef HRESULT (WINAPI *fn_DbgCmd)(void *, const char *);
    fn_Init pInit = (fn_Init)GPA(h, "WinDbgExtensionDllInit");
    fn_DbgCmd pCmd = (fn_DbgCmd)GPA(h, "dbghelp");
    CHECK(pInit && pCmd, "dbghelp exports");
    if (!pInit || !pCmd) return;

    struct { ULONG nSize; void (__cdecl *out)(const char *, ...); void *pad[8]; } apis = { sizeof(apis), cap_out, {0} };
    pInit(&apis, 10, 0);
    g_wdbg_out_count = 0;
    CHECK(pCmd(NULL, NULL) == S_OK, "dbghelp(NULL, NULL) == S_OK");
    CHECK(pCmd(&apis, "help") == S_OK, "dbghelp(&apis, \"help\") == S_OK");
    CHECK(g_wdbg_out_count == 0, "dbghelp emits no lpOutputRoutine output (got %zu)", g_wdbg_out_count);
    pInit(NULL, 0, 0);
}

/* 2. pdh: PdhVbGetCounterPathElements buffer pre-initialization + PDH_MORE_DATA parity */
static void test_pdh(void)
{
    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "LoadLibraryA(pdh.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_VbElems)(const char *, char *, char *, char *, char *, char *, DWORD);
    fn_VbElems pVb = (fn_VbElems)GPA(h, "PdhVbGetCounterPathElements");
    CHECK(pVb != NULL, "PdhVbGetCounterPathElements export");
    if (!pVb) return;

    char ma[65], ob[65], in[65], pa[65], ct[65];
    memset(ma, 0, sizeof(ma)); memset(ob, 0, sizeof(ob));
    memset(in, 0, sizeof(in)); memset(pa, 0, sizeof(pa)); memset(ct, 0, sizeof(ct));
    CHECK(pVb("\\Processor(_Total)\\% Processor Time", ma, ob, in, pa, ct, 64) == (LONG)0xC0000BBDu,
          "zeroed buffers -> PDH_INVALID_ARGUMENT");
    CHECK(pVb("invalid", ma, ob, in, pa, ct, 64) == (LONG)0xC0000BBDu,
          "zeroed buffers + invalid path -> PDH_INVALID_ARGUMENT");

    /* Pre-filled buffers (VB Space$(64)): valid path succeeds, invalid path -> PDH_INVALID_PATH */
    memset(ma, ' ', 64); ma[64] = '\0';
    memset(ob, ' ', 64); ob[64] = '\0';
    memset(in, ' ', 64); in[64] = '\0';
    memset(pa, ' ', 64); pa[64] = '\0';
    memset(ct, ' ', 64); ct[64] = '\0';
    CHECK(pVb("\\Processor(_Total)\\% Processor Time", ma, ob, in, pa, ct, 64) == 0 &&
          strcmp(ob, "Processor") == 0 && strcmp(in, "_Total") == 0 && strcmp(ct, "% Processor Time") == 0,
          "space-filled buffers parse correctly");

    /* Too-small pre-filled buffer -> PDH_MORE_DATA (0x800007D2) */
    memset(ma, ' ', 4); ma[4] = '\0';
    memset(ob, ' ', 4); ob[4] = '\0';
    memset(in, ' ', 4); in[4] = '\0';
    memset(pa, ' ', 4); pa[4] = '\0';
    memset(ct, ' ', 4); ct[4] = '\0';
    CHECK(pVb("\\Processor(_Total)\\% Processor Time", ma, ob, in, pa, ct, 4) == (LONG)0x800007D2u,
          "too-small pre-filled buffers -> PDH_MORE_DATA");

    memset(ma, ' ', 64); ma[64] = '\0';
    memset(ob, ' ', 64); ob[64] = '\0';
    memset(in, ' ', 64); in[64] = '\0';
    memset(pa, ' ', 64); pa[64] = '\0';
    memset(ct, ' ', 64); ct[64] = '\0';
    CHECK(pVb("invalid", ma, ob, in, pa, ct, 64) == (LONG)0xC0000BC4u,
          "space-filled buffers + invalid path -> PDH_INVALID_PATH");
}

/* 3. esent: Win11 26100 backup/restore/snapshot/resource/compact parity */
static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibraryA(esent.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_CrInstW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_SetSysW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *fn_Init)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_Term)(ULONG_PTR);
    typedef LONG (WINAPI *fn_BegSesW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_EndSes)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_BkpInstW)(ULONG_PTR, const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *fn_RstW)(const WCHAR *, void *);
    typedef LONG (WINAPI *fn_BegExtI)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_EndExtI)(ULONG_PTR);
    typedef LONG (WINAPI *fn_EndExtI2)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_BegSur)(ULONG_PTR, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *fn_EndSur)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_OsPrep)(ULONG_PTR *, ULONG);
    typedef LONG (WINAPI *fn_OsPrepI)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_OsFrzW)(ULONG_PTR, ULONG *, void **, ULONG);
    typedef LONG (WINAPI *fn_OsSimple)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_CompactW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
    typedef LONG (WINAPI *fn_GetRes)(ULONG_PTR, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_SetRes)(ULONG_PTR, ULONG, ULONG, ULONG_PTR);
    typedef LONG (WINAPI *fn_FreeBuf)(char *);

    fn_CrInstW pCr = (fn_CrInstW)GPA(h, "JetCreateInstanceW");
    fn_SetSysW pSetSys = (fn_SetSysW)GPA(h, "JetSetSystemParameterW");
    fn_Init pInit = (fn_Init)GPA(h, "JetInit");
    fn_Term pTerm = (fn_Term)GPA(h, "JetTerm");
    fn_BegSesW pBegSes = (fn_BegSesW)GPA(h, "JetBeginSessionW");
    fn_EndSes pEndSes = (fn_EndSes)GPA(h, "JetEndSession");
    fn_BkpInstW pBkpI = (fn_BkpInstW)GPA(h, "JetBackupInstanceW");
    fn_RstW pRstW = (fn_RstW)GPA(h, "JetRestoreW");
    fn_BegExtI pBegExt = (fn_BegExtI)GPA(h, "JetBeginExternalBackupInstance");
    fn_EndExtI pEndExt = (fn_EndExtI)GPA(h, "JetEndExternalBackupInstance");
    fn_EndExtI2 pEndExt2 = (fn_EndExtI2)GPA(h, "JetEndExternalBackupInstance2");
    fn_BegSur pBegSur = (fn_BegSur)GPA(h, "JetBeginSurrogateBackup");
    fn_EndSur pEndSur = (fn_EndSur)GPA(h, "JetEndSurrogateBackup");
    fn_OsPrep pOsPrep = (fn_OsPrep)GPA(h, "JetOSSnapshotPrepare");
    fn_OsPrepI pOsPrepI = (fn_OsPrepI)GPA(h, "JetOSSnapshotPrepareInstance");
    fn_OsFrzW pOsFrz = (fn_OsFrzW)GPA(h, "JetOSSnapshotFreezeW");
    fn_OsSimple pOsThaw = (fn_OsSimple)GPA(h, "JetOSSnapshotThaw");
    fn_OsSimple pOsAbort = (fn_OsSimple)GPA(h, "JetOSSnapshotAbort");
    fn_OsSimple pOsEnd = (fn_OsSimple)GPA(h, "JetOSSnapshotEnd");
    fn_CompactW pCmpW = (fn_CompactW)GPA(h, "JetCompactW");
    fn_GetRes pGetRes = (fn_GetRes)GPA(h, "JetGetResourceParam");
    fn_SetRes pSetRes = (fn_SetRes)GPA(h, "JetSetResourceParam");
    fn_FreeBuf pFreeBuf = (fn_FreeBuf)GPA(h, "JetFreeBuffer");
    CHECK(pCr && pSetSys && pInit && pTerm && pBegSes && pEndSes && pBkpI && pRstW &&
          pBegExt && pEndExt && pEndExt2 && pBegSur && pEndSur &&
          pOsPrep && pOsPrepI && pOsFrz && pOsThaw && pOsAbort && pOsEnd &&
          pCmpW && pGetRes && pSetRes && pFreeBuf, "esent exports");
    if (!pCr || !pInit || !pTerm || !pBegSes) return;

    WCHAR tmp[MAX_PATH] = {}, bkp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(bkp, MAX_PATH - 1, L"%stt_ese1179_bkp_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(bkp, NULL);

    ULONG_PTR inst = 0, ses = 0;
    CHECK(pCr(&inst, L"Inst1179") == 0 && inst != 0, "JetCreateInstanceW");
    CHECK(pSetSys(&inst, 0, 17 /* JET_paramCircularLog */, 1, NULL) == 0, "CircularLog=1");
    CHECK(pInit(&inst) == 0, "JetInit");
    CHECK(pBegSes(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSessionW");

    /* JetBackupInstanceW(0, ...) -> -1003; JetRestoreW in multi-instance mode -> -1081 */
    CHECK(pBkpI(0, bkp, 0, NULL) == -1003, "JetBackupInstanceW(0) -> -1003");
    CHECK(pRstW(L"C:\\SW98_NoSuchBkp_1179", NULL) == -1081, "JetRestoreW multi-instance -> -1081");

    /* External backup: Begin(0), End1, End2(0) -> 0, 0, -1003 */
    CHECK(pBegExt(inst, 0) == 0, "JetBeginExternalBackupInstance");
    CHECK(pEndExt(inst) == 0, "JetEndExternalBackupInstance");
    CHECK(pEndExt2(inst, 0) == -1003, "JetEndExternalBackupInstance2(grbit=0) -> -1003");
    CHECK(pEndExt2(inst, 1) == -520, "JetEndExternalBackupInstance2(Normal, no backup) -> -520");

    /* Surrogate backup: grbit=0 -> -1003 for both Begin and End */
    CHECK(pBegSur(inst, 5, 2, 0) == -1003, "JetBeginSurrogateBackup bad range -> -1003");
    CHECK(pBegSur(inst, 1, 5, 0) == -1003, "JetBeginSurrogateBackup grbit=0 -> -1003");
    CHECK(pEndSur(inst, 0) == -1003, "JetEndSurrogateBackup grbit=0 -> -1003");

    /* OS Snapshot with CircularLog=1: PrepareInstance -> -2403 (unless CopySnapshot); Thaw without ContinueAfterThaw ends session */
    ULONG_PTR sid = 0;
    ULONG cnt = 0;
    void *info = NULL;
    CHECK(pOsPrep(&sid, 0) == 0, "JetOSSnapshotPrepare(0)");
    CHECK(pOsPrepI(sid, inst, 0) == -2403, "JetOSSnapshotPrepareInstance(CircularLog, !Copy) -> -2403");
    CHECK(pOsFrz(sid, &cnt, &info, 0) == 0, "JetOSSnapshotFreezeW");
    CHECK(pOsThaw(sid, 0) == 0, "JetOSSnapshotThaw");
    CHECK(pOsEnd(sid, 0) == -2404, "JetOSSnapshotEnd after non-ContinueAfterThaw Thaw -> -2404");

    /* CopySnapshot (0x2) | ContinueAfterThaw (0x4) allows CircularLog instance and keeps session past Thaw */
    CHECK(pOsPrep(&sid, 0x2 | 0x4) == 0, "JetOSSnapshotPrepare(Copy|Continue)");
    CHECK(pOsPrepI(sid, inst, 0) == 0, "JetOSSnapshotPrepareInstance(CircularLog, Copy) -> 0");
    CHECK(pOsFrz(sid, &cnt, &info, 0) == 0, "JetOSSnapshotFreezeW copy");
    CHECK(pOsThaw(sid, 0) == 0, "JetOSSnapshotThaw copy");
    CHECK(pOsEnd(sid, 0) == 0, "JetOSSnapshotEnd after ContinueAfterThaw -> 0");

    /* ResourceParam(resoper=0, resid=0) -> -1003; JetFreeBuffer(NULL) -> 0 */
    ULONG_PTR rv = 0;
    CHECK(pGetRes(inst, 0, 0, &rv) == -1003, "JetGetResourceParam(0,0) -> -1003");
    CHECK(pSetRes(inst, 0, 0, 0) == -1003, "JetSetResourceParam(0,0) -> -1003");
    CHECK(pFreeBuf(NULL) == 0, "JetFreeBuffer(NULL) -> 0");

    /* JetCompactW missing source db -> -1203 (JET_errDatabaseNotFound) */
    CHECK(pCmpW(ses, L"C:\\SW98_NoSuch_1179.edb", L"C:\\SW98_Out_1179.edb", NULL, NULL, 0) == -1203,
          "JetCompactW missing db -> -1203");

    pEndSes(ses, 0);
    pTerm(inst);
    RemoveDirectoryW(bkp);
}

/* 4. rpcrt4: Win11 26100 NDR / Mes3 / DCE / ServerTestCancel / Ns / SystemFunction001 parity */
static void *WINAPI alloc_cb(size_t n) { return malloc(n); }
static void WINAPI free_cb(void *p) { free(p); }

static void test_rpcrt4(void)
{
    HMODULE h = LoadLibraryA("rpcrt4.dll");
    CHECK(h != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!h) return;

    typedef unsigned char *(WINAPI *fn_UmConv)(ULONG *, unsigned char *, unsigned char);
    typedef SIZE_T (WINAPI *fn_MesAl3)(void *, const void *, const void *, const void **, ULONG, const void *);
    typedef void (WINAPI *fn_DceSize)(void *, PRPC_MESSAGE, char *, unsigned char);
    typedef LONG (WINAPI *fn_SrvTC)(void *);
    typedef LONG (WINAPI *fn_NsA)(void *, ULONG, char *);
    typedef LONG (WINAPI *fn_NsW)(void *, ULONG, WCHAR *);
    typedef LONG (WINAPI *fn_Sf1)(unsigned char *, unsigned char *, unsigned char *);

    fn_UmConv pUmConv = (fn_UmConv)GPA(h, "NdrUserMarshalSimpleTypeConvert");
    fn_MesAl3 pMesAl3 = (fn_MesAl3)GPA(h, "NdrMesTypeAlignSize3");
    fn_DceSize pDSize = (fn_DceSize)GPA(h, "data_size_ndr");
    fn_DceSize pTSize = (fn_DceSize)GPA(h, "tree_size_ndr");
    fn_SrvTC pTC = (fn_SrvTC)GPA(h, "RpcServerTestCancel");
    fn_NsA pNsA = (fn_NsA)GPA(h, "I_RpcNsBindingSetEntryNameA");
    fn_NsW pNsW = (fn_NsW)GPA(h, "I_RpcNsBindingSetEntryNameW");
    fn_Sf1 pSf1 = (fn_Sf1)GPA(h, "I_RpcSystemFunction001");
    CHECK(pUmConv && pMesAl3 && pDSize && pTSize && pTC && pNsA && pNsW && pSf1, "rpcrt4 exports");
    if (!pUmConv || !pMesAl3 || !pTC || !pNsA || !pNsW || !pSf1) return;

    /* NdrUserMarshalSimpleTypeConvert with bare ULONG raises 0xC0000005 */
    struct { ULONG flags; unsigned char pad[64]; } bare;
    memset(&bare, 0, sizeof(bare));
    bare.flags = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
    unsigned char buf[16] = {0};
    DWORD exc = 0;
    EXPECT_EXC(exc, pUmConv(&bare.flags, buf, 0x08));
    CHECK(exc == EXCEPTION_ACCESS_VIOLATION, "NdrUserMarshalSimpleTypeConvert bare ULONG -> 0xC0000005 (got 0x%lx)", (unsigned long)exc);

    /* NdrMesTypeAlignSize3 with NULL handle / OOB index raises 0xC0000005 */
    MIDL_STUB_DESC desc = {};
    desc.pfnAllocate = alloc_cb;
    desc.pfnFree = free_cb;
    unsigned char fmt_u32[2] = { 0x09, 0x5b };
    const void *tbl[1] = { fmt_u32 };
    ULONG val = 0x12345678u;
    EXPECT_EXC(exc, pMesAl3(NULL, NULL, &desc, tbl, 0xFFFFFFFFu, &val));
    CHECK(exc == EXCEPTION_ACCESS_VIOLATION, "NdrMesTypeAlignSize3(NULL) -> 0xC0000005 (got 0x%lx)", (unsigned long)exc);

    /* data_size_ndr vs tree_size_ndr on scalar format "ll": 8, 0 */
    if (pDSize && pTSize) {
        RPC_MESSAGE rm = {};
        struct { ULONG x, y; } src = { 1, 2 };
        unsigned char wire[32] = {0};
        rm.Buffer = wire; rm.BufferLength = 0;
        pDSize(&src, &rm, "ll", 0);
        CHECK(rm.BufferLength == 8, "data_size_ndr('ll') == 8 (got %lu)", (unsigned long)rm.BufferLength);
        rm.BufferLength = 0;
        pTSize(&src, &rm, "ll", 0);
        CHECK(rm.BufferLength == 0, "tree_size_ndr('ll') == 0 (got %lu)", (unsigned long)rm.BufferLength);
    }

    /* RpcServerTestCancel(NULL) -> 1725 (RPC_S_NO_CALL_ACTIVE) */
    CHECK(pTC(NULL) == 1725, "RpcServerTestCancel(NULL) == 1725");

    /* I_RpcNsBindingSetEntryNameA/W -> 1764 (RPC_S_CANNOT_SUPPORT) */
    CHECK(pNsA(NULL, 0, "sw98") == 1764, "I_RpcNsBindingSetEntryNameA -> 1764");
    CHECK(pNsW(NULL, 0, (WCHAR *)L"sw98") == 1764, "I_RpcNsBindingSetEntryNameW -> 1764");

    /* I_RpcSystemFunction001 -> 0x6E4 (1764) without touching out */
    unsigned char data[8] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
    unsigned char key[7]  = { 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD };
    unsigned char out[8]  = { 0,0,0,0,0,0,0,0 };
    unsigned char zeros[8] = { 0 };
    CHECK(pSf1(data, key, out) == 0x6E4 && memcmp(out, zeros, 8) == 0,
          "I_RpcSystemFunction001 -> 0x6E4, out untouched");
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    test_dbghelp();
    test_pdh();
    test_esent();
    test_rpcrt4();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "WAVE_1179 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_1179 OK\n");
    return 0;
}
