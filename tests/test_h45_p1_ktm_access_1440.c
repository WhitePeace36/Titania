/*
 * Regression test for:
 *   1. Hunt 45 P1 H45-NFI-02 (src/ktm.cpp): Win11 KTM handle access-right enforcement across
 *      all Win32 ktmw32 exports (TM, RM, TX, Enlistment) + IO_COMPLETION_MODIFY_STATE (0x2)
 *      on SetResourceManagerCompletionPort + Open* storing mapped rights even without SD.
 *   2. Hunt 46 P1 H46-UNI-07 (src/ntdll_ktm_syscalls.cpp): removal of the artificial 64 MiB
 *      cap on KTM crash-recovery journals in tx_recover().
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* Win11 KTM access masks (winnt.h) */
#define TM_QUERY_INFO          0x00000001u
#define TM_SET_INFO            0x00000002u
#define TM_RECOVER             0x00000004u
#define TM_RENAME              0x00000008u
#define TM_CREATE_RM           0x00000010u
#define TM_BIND_TX             0x00000020u
#define TM_ALL                 0x000F003Fu

#define TX_QUERY_INFO          0x00000001u
#define TX_SET_INFO            0x00000002u
#define TX_ENLIST              0x00000004u
#define TX_COMMIT              0x00000008u
#define TX_ROLLBACK            0x00000010u
#define TX_PROPAGATE           0x00000020u
#define TX_ALL                 0x001F003Fu

#define RM_QUERY_INFO          0x00000001u
#define RM_SET_INFO            0x00000002u
#define RM_RECOVER             0x00000004u
#define RM_ENLIST              0x00000008u
#define RM_GET_NOTIF           0x00000010u
#define RM_REG_PROTO           0x00000020u
#define RM_COMPLETE_PROP       0x00000040u
#define RM_ALL                 0x001F007Fu

#define EN_QUERY_INFO          0x00000001u
#define EN_SET_INFO            0x00000002u
#define EN_RECOVER             0x00000004u
#define EN_SUBORDINATE         0x00000008u
#define EN_SUPERIOR            0x00000010u
#define EN_ALL                 0x000F001Fu

#define IOCP_QUERY_STATE       0x00000001u
#define IOCP_MODIFY_STATE      0x00000002u

typedef HANDLE (WINAPI *pCreateTx_t)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef HANDLE (WINAPI *pOpenTx_t)(DWORD, void *);
typedef BOOL   (WINAPI *pTxOp_t)(HANDLE);
typedef BOOL   (WINAPI *pGetId_t)(HANDLE, void *);
typedef BOOL   (WINAPI *pGetTxInfo_t)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
typedef BOOL   (WINAPI *pSetTxInfo_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);

typedef HANDLE (WINAPI *pCreateTM_t)(void *, LPWSTR, ULONG, ULONG);
typedef HANDLE (WINAPI *pOpenTM_t)(LPWSTR, DWORD, ULONG);
typedef HANDLE (WINAPI *pOpenTMById_t)(void *, DWORD, ULONG);
typedef BOOL   (WINAPI *pTmClock_t)(HANDLE, LARGE_INTEGER *);
typedef BOOL   (WINAPI *pTmOp_t)(HANDLE);

typedef HANDLE (WINAPI *pCreateRM_t)(void *, void *, DWORD, HANDLE, LPWSTR);
typedef HANDLE (WINAPI *pOpenRM_t)(DWORD, HANDLE, void *);
typedef BOOL   (WINAPI *pRmOp_t)(HANDLE);
typedef BOOL   (WINAPI *pSetRmCp_t)(HANDLE, HANDLE, ULONG_PTR);
typedef BOOL   (WINAPI *pGetNotifRM_t)(HANDLE, void *, ULONG, DWORD, ULONG *);
typedef BOOL   (WINAPI *pGetNotifRMA_t)(HANDLE, void *, ULONG, ULONG *, OVERLAPPED *);
typedef BOOL   (WINAPI *pPropComp_t)(HANDLE, ULONG, ULONG, void *);
typedef BOOL   (WINAPI *pPropFail_t)(HANDLE, ULONG);
typedef BOOL   (WINAPI *pRegProto_t)(HANDLE, void *, ULONG, void *, ULONG);

typedef HANDLE (WINAPI *pCreateEn_t)(void *, HANDLE, HANDLE, DWORD, DWORD, void *);
typedef HANDLE (WINAPI *pOpenEn_t)(DWORD, HANDLE, void *);
typedef BOOL   (WINAPI *pSetEnRec_t)(HANDLE, ULONG, void *);
typedef BOOL   (WINAPI *pGetEnRec_t)(HANDLE, ULONG, void *, ULONG *);
typedef BOOL   (WINAPI *pRecEn_t)(HANDLE, void *);
typedef BOOL   (WINAPI *pEnPhase_t)(HANDLE, LARGE_INTEGER *);

static HANDLE dup_rights(HANDLE src, DWORD rights)
{
    HANDLE dst = NULL;
    BOOL ok = DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dst, rights, FALSE, 0);
    CHECK(ok && dst != NULL, "DuplicateHandle(rights=0x%08lx) err=%lu", (unsigned long)rights, (unsigned long)GetLastError());
    return ok ? dst : INVALID_HANDLE_VALUE;
}

static void check_denied(BOOL ok, const char *what)
{
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_ACCESS_DENIED, "%s expected ERROR_ACCESS_DENIED(5) got ok=%d err=%lu",
          what, ok, (unsigned long)e);
}

static void check_invalid(BOOL ok, const char *what)
{
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_HANDLE, "%s expected ERROR_INVALID_HANDLE(6) got ok=%d err=%lu",
          what, ok, (unsigned long)e);
}

static void test_ktm_access(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    CHECK(ktm != NULL, "LoadLibrary(ktmw32.dll)");
    if (!ktm) return;

#define LOAD(var, type, name) type var = (type)(void *)GetProcAddress(ktm, name); CHECK(var != NULL, "export %s", name)
    LOAD(fCreateTx, pCreateTx_t, "CreateTransaction");
    LOAD(fOpenTx, pOpenTx_t, "OpenTransaction");
    LOAD(fCommitTx, pTxOp_t, "CommitTransaction");
    LOAD(fCommitTxA, pTxOp_t, "CommitTransactionAsync");
    LOAD(fRollbackTx, pTxOp_t, "RollbackTransaction");
    LOAD(fRollbackTxA, pTxOp_t, "RollbackTransactionAsync");
    LOAD(fGetTxId, pGetId_t, "GetTransactionId");
    LOAD(fGetTxInfo, pGetTxInfo_t, "GetTransactionInformation");
    LOAD(fSetTxInfo, pSetTxInfo_t, "SetTransactionInformation");

    LOAD(fCreateTM, pCreateTM_t, "CreateTransactionManager");
    LOAD(fOpenTM, pOpenTM_t, "OpenTransactionManager");
    LOAD(fOpenTMById, pOpenTMById_t, "OpenTransactionManagerById");
    LOAD(fGetTMId, pGetId_t, "GetTransactionManagerId");
    LOAD(fGetTMClock, pTmClock_t, "GetCurrentClockTransactionManager");
    LOAD(fRecoverTM, pTmOp_t, "RecoverTransactionManager");
    LOAD(fRollfwdTM, pTmClock_t, "RollforwardTransactionManager");
    LOAD(fIsLogWrTM, pTmOp_t, "PrivIsLogWritableTransactionManager");

    LOAD(fCreateRM, pCreateRM_t, "CreateResourceManager");
    LOAD(fOpenRM, pOpenRM_t, "OpenResourceManager");
    LOAD(fRecoverRM, pRmOp_t, "RecoverResourceManager");
    LOAD(fSetRmCp, pSetRmCp_t, "SetResourceManagerCompletionPort");
    LOAD(fGetNotifRM, pGetNotifRM_t, "GetNotificationResourceManager");
    LOAD(fGetNotifRMA, pGetNotifRMA_t, "GetNotificationResourceManagerAsync");
    LOAD(fPropComp, pPropComp_t, "PrivPropagationComplete");
    LOAD(fPropFail, pPropFail_t, "PrivPropagationFailed");
    LOAD(fRegProto, pRegProto_t, "PrivRegisterProtocolAddressInformation");

    LOAD(fCreateEn, pCreateEn_t, "CreateEnlistment");
    LOAD(fOpenEn, pOpenEn_t, "OpenEnlistment");
    LOAD(fGetEnId, pGetId_t, "GetEnlistmentId");
    LOAD(fSetEnRec, pSetEnRec_t, "SetEnlistmentRecoveryInformation");
    LOAD(fGetEnRec, pGetEnRec_t, "GetEnlistmentRecoveryInformation");
    LOAD(fRecoverEn, pRecEn_t, "RecoverEnlistment");
    LOAD(fPrePrepEn, pEnPhase_t, "PrePrepareEnlistment");
    LOAD(fPrepEn, pEnPhase_t, "PrepareEnlistment");
    LOAD(fCommitEn, pEnPhase_t, "CommitEnlistment");
    LOAD(fRollbackEn, pEnPhase_t, "RollbackEnlistment");
    LOAD(fReadOnlyEn, pEnPhase_t, "ReadOnlyEnlistment");
    LOAD(fPrePrepCmp, pEnPhase_t, "PrePrepareComplete");
    LOAD(fPrepCmp, pEnPhase_t, "PrepareComplete");
    LOAD(fCommitCmp, pEnPhase_t, "CommitComplete");
    LOAD(fRollbackCmp, pEnPhase_t, "RollbackComplete");
    LOAD(fSingleRej, pEnPhase_t, "SinglePhaseReject");
#undef LOAD

    HANDLE hEv = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(hEv != NULL, "CreateEvent");

    /* ==== 1. Transaction Manager ==== */
    WCHAR log_name[64];
    swprintf(log_name, 64, L"C:\\h45_ktm_tm_%lu.blf", (unsigned long)GetCurrentProcessId());
    HANDLE hTM = fCreateTM(NULL, log_name, 0, 0);
    CHECK(hTM != INVALID_HANDLE_VALUE && hTM != NULL, "CreateTransactionManager");
    GUID tm_id = {0};
    CHECK(fGetTMId(hTM, &tm_id), "GetTransactionManagerId(full)");

    SetLastError(0); check_denied(fOpenTMById(&tm_id, 0, 0) != INVALID_HANDLE_VALUE, "OpenTMById(0)");
    HANDLE tm_zero = dup_rights(hTM, 0);
    HANDLE tm_q_name = fOpenTM(log_name, TM_QUERY_INFO, 0);
    HANDLE tm_q_dup = dup_rights(hTM, TM_QUERY_INFO);
    HANDLE tm_rec = fOpenTMById(&tm_id, TM_RECOVER, 0);
    HANDLE tm_crm = fOpenTMById(&tm_id, TM_CREATE_RM, 0);
    CHECK(tm_zero != INVALID_HANDLE_VALUE && tm_q_name != INVALID_HANDLE_VALUE &&
          tm_q_dup != INVALID_HANDLE_VALUE && tm_rec != INVALID_HANDLE_VALUE &&
          tm_crm != INVALID_HANDLE_VALUE, "Open/Dup TM handles");

    GUID tmp_id = {0};
    LARGE_INTEGER clk = {{0, 0}};
    /* Zero-access TM denied on every TM op */
    SetLastError(0); check_denied(fGetTMId(tm_zero, &tmp_id), "GetTMId(zero)");
    SetLastError(0); check_denied(fGetTMClock(tm_zero, &clk), "GetTMClock(zero)");
    SetLastError(0); check_denied(fIsLogWrTM(tm_zero), "PrivIsLogWritableTM(zero)");
    SetLastError(0); check_denied(fRecoverTM(tm_zero), "RecoverTM(zero)");
    SetLastError(0); check_denied(fRollfwdTM(tm_zero, &clk), "RollforwardTM(zero)");
    SetLastError(0);
    HANDLE bad_rm = fCreateRM(NULL, NULL, 1, tm_zero, NULL);
    check_denied(bad_rm != INVALID_HANDLE_VALUE, "CreateRM(tm_zero)");

    /* Query-only TM (both OpenTransactionManager and DuplicateHandle) */
    HANDLE q_tms[2] = { tm_q_name, tm_q_dup };
    for (int i = 0; i < 2; i++) {
        CHECK(fGetTMId(q_tms[i], &tmp_id) && memcmp(&tmp_id, &tm_id, sizeof(GUID)) == 0, "GetTMId(query %d)", i);
        CHECK(fGetTMClock(q_tms[i], &clk), "GetTMClock(query %d)", i);
        CHECK(fIsLogWrTM(q_tms[i]) == TRUE, "PrivIsLogWritableTM(query %d)", i);
        SetLastError(0); check_denied(fRecoverTM(q_tms[i]), "RecoverTM(query)");
        SetLastError(0); check_denied(fRollfwdTM(q_tms[i], &clk), "RollforwardTM(query)");
        SetLastError(0);
        bad_rm = fCreateRM(NULL, NULL, 1, q_tms[i], NULL);
        check_denied(bad_rm != INVALID_HANDLE_VALUE, "CreateRM(tm_query)");
    }

    /* Recover-only TM */
    SetLastError(0); check_denied(fGetTMId(tm_rec, &tmp_id), "GetTMId(tm_rec)");
    SetLastError(0); check_denied(fGetTMClock(tm_rec, &clk), "GetTMClock(tm_rec)");
    SetLastError(0); check_denied(fIsLogWrTM(tm_rec), "PrivIsLogWritableTM(tm_rec)");
    CHECK(fRecoverTM(tm_rec), "RecoverTM(TM_RECOVER)");
    clk.QuadPart = 10;
    CHECK(fRollfwdTM(tm_rec, &clk), "RollforwardTM(TM_RECOVER)");
    SetLastError(0);
    bad_rm = fCreateRM(NULL, NULL, 1, tm_rec, NULL);
    check_denied(bad_rm != INVALID_HANDLE_VALUE, "CreateRM(tm_rec)");

    /* CreateRM-only TM */
    SetLastError(0); check_denied(fRecoverTM(tm_crm), "RecoverTM(tm_crm)");
    GUID rm_id = { 0x45450001u ^ GetCurrentProcessId(), 0x1440, 0x4000, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE hRM = fCreateRM(NULL, &rm_id, 1 /* VOLATILE */, tm_crm, L"H45RM");
    CHECK(hRM != INVALID_HANDLE_VALUE && hRM != NULL, "CreateRM(TM_CREATE_RM) err=%lu", (unsigned long)GetLastError());

    /* Invalid / wrong-type handles -> ERROR_INVALID_HANDLE */
    SetLastError(0); check_invalid(fGetTMId(hEv, &tmp_id), "GetTMId(Event)");
    SetLastError(0); check_invalid(fRecoverTM((HANDLE)(LONG_PTR)-1), "RecoverTM(-1)");
    SetLastError(0); check_invalid(fCreateRM(NULL, NULL, 1, hEv, NULL) != INVALID_HANDLE_VALUE, "CreateRM(Event)");

    /* ==== 2. Transaction ==== */
    HANDLE hTx = fCreateTx(NULL, NULL, 0, 0, 0, 5000, L"H45Tx");
    CHECK(hTx != INVALID_HANDLE_VALUE && hTx != NULL, "CreateTransaction");
    GUID tx_id = {0};
    CHECK(fGetTxId(hTx, &tx_id), "GetTransactionId(full)");

    SetLastError(0); check_denied(fOpenTx(0, &tx_id) != INVALID_HANDLE_VALUE, "OpenTx(0)");
    HANDLE tx_zero = dup_rights(hTx, 0);
    HANDLE tx_q = fOpenTx(TX_QUERY_INFO, &tx_id);
    HANDLE tx_q_dup = dup_rights(hTx, TX_QUERY_INFO);
    HANDLE tx_set = fOpenTx(TX_SET_INFO, &tx_id);
    HANDLE tx_enl = fOpenTx(TX_ENLIST, &tx_id);
    HANDLE tx_com = fOpenTx(TX_COMMIT, &tx_id);
    HANDLE tx_rb = fOpenTx(TX_ROLLBACK, &tx_id);
    CHECK(tx_zero != INVALID_HANDLE_VALUE && tx_q != INVALID_HANDLE_VALUE &&
          tx_q_dup != INVALID_HANDLE_VALUE && tx_set != INVALID_HANDLE_VALUE &&
          tx_enl != INVALID_HANDLE_VALUE && tx_com != INVALID_HANDLE_VALUE &&
          tx_rb != INVALID_HANDLE_VALUE, "Open/Dup TX handles");

    DWORD outcome = 0, iso = 0, isof = 0, to = 0;
    WCHAR desc[32] = {0};
    /* Zero-access TX */
    SetLastError(0); check_denied(fGetTxId(tx_zero, &tmp_id), "GetTxId(zero)");
    SetLastError(0); check_denied(fGetTxInfo(tx_zero, &outcome, &iso, &isof, &to, 32, desc), "GetTxInfo(zero)");
    SetLastError(0); check_denied(fSetTxInfo(tx_zero, 1, 0, 1000, L"x"), "SetTxInfo(zero)");
    SetLastError(0); check_denied(fCommitTx(tx_zero), "CommitTx(zero)");
    SetLastError(0); check_denied(fCommitTxA(tx_zero), "CommitTxA(zero)");
    SetLastError(0); check_denied(fRollbackTx(tx_zero), "RollbackTx(zero)");
    SetLastError(0); check_denied(fRollbackTxA(tx_zero), "RollbackTxA(zero)");
    SetLastError(0); check_denied(fCreateEn(NULL, hRM, tx_zero, 0xF, 0, NULL) != INVALID_HANDLE_VALUE, "CreateEn(tx_zero)");

    /* Query-only TX */
    HANDLE q_txs[2] = { tx_q, tx_q_dup };
    for (int i = 0; i < 2; i++) {
        CHECK(fGetTxId(q_txs[i], &tmp_id) && memcmp(&tmp_id, &tx_id, sizeof(GUID)) == 0, "GetTxId(query %d)", i);
        CHECK(fGetTxInfo(q_txs[i], &outcome, &iso, &isof, &to, 32, desc), "GetTxInfo(query %d)", i);
        SetLastError(0); check_denied(fSetTxInfo(q_txs[i], 1, 0, 1000, L"x"), "SetTxInfo(query)");
        SetLastError(0); check_denied(fCommitTx(q_txs[i]), "CommitTx(query)");
        SetLastError(0); check_denied(fCommitTxA(q_txs[i]), "CommitTxA(query)");
        SetLastError(0); check_denied(fRollbackTx(q_txs[i]), "RollbackTx(query)");
        SetLastError(0); check_denied(fRollbackTxA(q_txs[i]), "RollbackTxA(query)");
        SetLastError(0); check_denied(fCreateEn(NULL, hRM, q_txs[i], 0xF, 0, NULL) != INVALID_HANDLE_VALUE, "CreateEn(tx_query)");
    }

    /* Set-only TX */
    SetLastError(0); check_denied(fGetTxId(tx_set, &tmp_id), "GetTxId(set)");
    SetLastError(0); check_denied(fCommitTx(tx_set), "CommitTx(set)");
    CHECK(fSetTxInfo(tx_set, 2, 0, 2000, L"Updated"), "SetTxInfo(TX_SET_INFO)");

    /* Commit-only vs Rollback-only TX */
    SetLastError(0); check_denied(fRollbackTx(tx_com), "RollbackTx(TX_COMMIT)");
    SetLastError(0); check_denied(fRollbackTxA(tx_com), "RollbackTxA(TX_COMMIT)");
    SetLastError(0); check_denied(fCommitTx(tx_rb), "CommitTx(TX_ROLLBACK)");
    SetLastError(0); check_denied(fCommitTxA(tx_rb), "CommitTxA(TX_ROLLBACK)");

    /* Wrong-type / invalid handles -> ERROR_INVALID_HANDLE */
    SetLastError(0); check_invalid(fCommitTx(hTM), "CommitTx(TM handle)");
    SetLastError(0); check_invalid(fGetTxId(hEv, &tmp_id), "GetTxId(Event)");

    /* ==== 3. Resource Manager + IOCP IO_COMPLETION_MODIFY_STATE ==== */
    /* OpenRM accepts TM handle with zero rights (validates TM type only), rejects Event */
    SetLastError(0); check_invalid(fOpenRM(RM_ALL, hEv, &rm_id) != INVALID_HANDLE_VALUE, "OpenRM(Event)");
    SetLastError(0); check_denied(fOpenRM(0, tm_zero, &rm_id) != INVALID_HANDLE_VALUE, "OpenRM(0, tm_zero)");
    HANDLE rm_zero = dup_rights(hRM, 0);
    HANDLE rm_q = fOpenRM(RM_QUERY_INFO, tm_zero, &rm_id);
    HANDLE rm_set = fOpenRM(RM_SET_INFO, hTM, &rm_id);
    HANDLE rm_rec = fOpenRM(RM_RECOVER, hTM, &rm_id);
    HANDLE rm_enl = fOpenRM(RM_ENLIST, hTM, &rm_id);
    HANDLE rm_not = fOpenRM(RM_GET_NOTIF, hTM, &rm_id);
    HANDLE rm_reg = fOpenRM(RM_REG_PROTO, hTM, &rm_id);
    HANDLE rm_prp = dup_rights(hRM, RM_COMPLETE_PROP);
    CHECK(rm_zero != INVALID_HANDLE_VALUE && rm_q != INVALID_HANDLE_VALUE &&
          rm_set != INVALID_HANDLE_VALUE && rm_rec != INVALID_HANDLE_VALUE &&
          rm_enl != INVALID_HANDLE_VALUE && rm_not != INVALID_HANDLE_VALUE &&
          rm_reg != INVALID_HANDLE_VALUE && rm_prp != INVALID_HANDLE_VALUE, "Open/Dup RM handles");

    HANDLE iocp_full = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE iocp_ro = dup_rights(iocp_full, IOCP_QUERY_STATE);
    HANDLE iocp_mod = dup_rights(iocp_full, IOCP_MODIFY_STATE);

    BYTE nbuf[64];
    ULONG rlen = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    GUID proto_id = { 0x45450002u, 0x1440, 0x4000, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    BYTE pbuf[4] = { 1, 2, 3, 4 };

    /* Query-only RM denied on all privileged RM ops */
    SetLastError(0); check_denied(fRecoverRM(rm_q), "RecoverRM(query)");
    SetLastError(0); check_denied(fSetRmCp(rm_q, iocp_full, 1), "SetRmCp(query)");
    SetLastError(0); check_denied(fGetNotifRM(rm_q, nbuf, sizeof nbuf, 0, &rlen), "GetNotifRM(query)");
    SetLastError(0); check_denied(fGetNotifRMA(rm_q, nbuf, sizeof nbuf, &rlen, &ov), "GetNotifRMA(query)");
    SetLastError(0); check_denied(fPropComp(rm_q, 1, 0, NULL), "PrivPropComplete(query)");
    SetLastError(0); check_denied(fPropFail(rm_q, 1), "PrivPropFailed(query)");
    SetLastError(0); check_denied(fRegProto(rm_q, &proto_id, sizeof pbuf, pbuf, 0), "PrivRegProto(query)");
    SetLastError(0); check_denied(fCreateEn(NULL, rm_q, tx_enl, 0xF, 0, NULL) != INVALID_HANDLE_VALUE, "CreateEn(rm_query)");

    /* SetRmCp: requires RM_SET_INFO AND IOCP IO_COMPLETION_MODIFY_STATE (0x2) */
    SetLastError(0); check_denied(fSetRmCp(rm_set, iocp_ro, 1), "SetRmCp(iocp_ro -> ACCESS_DENIED)");
    SetLastError(0); check_invalid(fSetRmCp(rm_set, hEv, 1), "SetRmCp(Event -> INVALID_HANDLE)");
    CHECK(fSetRmCp(rm_set, iocp_mod, 0x45u), "SetRmCp(RM_SET_INFO + IOCP_MODIFY_STATE)");
    SetLastError(0); check_denied(fRecoverRM(rm_set), "RecoverRM(rm_set)");

    /* RecoverRM */
    CHECK(fRecoverRM(rm_rec), "RecoverRM(RM_RECOVER)");
    SetLastError(0); check_denied(fGetNotifRM(rm_rec, nbuf, sizeof nbuf, 0, &rlen), "GetNotifRM(rm_rec)");

    /* GetNotificationResourceManager & Async */
    CHECK(fGetNotifRM(rm_not, nbuf, sizeof nbuf, 0, &rlen), "GetNotifRM(RM_GET_NOTIF) END_OF_LOG");
    SetLastError(0);
    BOOL ga = fGetNotifRMA(rm_not, nbuf, sizeof nbuf, &rlen, &ov);
    CHECK(!ga && GetLastError() == ERROR_TIMEOUT, "GetNotifRMA(RM_GET_NOTIF) err=%lu", (unsigned long)GetLastError());
    SetLastError(0); check_denied(fRecoverRM(rm_not), "RecoverRM(rm_not)");

    /* PrivRegisterProtocolAddressInformation */
    CHECK(fRegProto(rm_reg, &proto_id, sizeof pbuf, pbuf, 0), "PrivRegProto(RM_REG_PROTO)");
    SetLastError(0); check_denied(fPropComp(rm_reg, 1, 0, NULL), "PrivPropComp(rm_reg)");

    /* PrivPropagationComplete / Failed */
    CHECK(fPropComp(rm_prp, 1, 0, NULL), "PrivPropComp(RM_COMPLETE_PROP)");
    CHECK(fPropFail(rm_prp, 2), "PrivPropFail(RM_COMPLETE_PROP)");
    SetLastError(0); check_denied(fRegProto(rm_prp, &proto_id, sizeof pbuf, pbuf, 0), "PrivRegProto(rm_prp)");

    /* Wrong-type RM -> ERROR_INVALID_HANDLE */
    SetLastError(0); check_invalid(fRecoverRM(hTx), "RecoverRM(TX handle)");

    /* ==== 4. Enlistment ==== */
    /* Create superior enlistment using exact RM_ENLIST + TX_ENLIST handles */
    HANDLE hEn = fCreateEn(NULL, rm_enl, tx_enl, 0xFF, 1 /* ENLISTMENT_SUPERIOR */, (void *)(ULONG_PTR)0x123u);
    CHECK(hEn != INVALID_HANDLE_VALUE && hEn != NULL, "CreateEnlistment(RM_ENLIST + TX_ENLIST) err=%lu", (unsigned long)GetLastError());
    GUID en_id = {0};
    CHECK(fGetEnId(hEn, &en_id), "GetEnlistmentId(full)");

    /* OpenEnlistment accepts RM handle with zero rights, rejects Event */
    SetLastError(0); check_invalid(fOpenEn(EN_ALL, hEv, &en_id) != INVALID_HANDLE_VALUE, "OpenEn(Event)");
    SetLastError(0); check_denied(fOpenEn(0, rm_zero, &en_id) != INVALID_HANDLE_VALUE, "OpenEn(0, rm_zero)");
    HANDLE en_zero = dup_rights(hEn, 0);
    HANDLE en_q = fOpenEn(EN_QUERY_INFO, rm_zero, &en_id);
    HANDLE en_set = fOpenEn(EN_SET_INFO, hRM, &en_id);
    HANDLE en_rec = fOpenEn(EN_RECOVER, hRM, &en_id);
    HANDLE en_sub = fOpenEn(EN_SUBORDINATE, hRM, &en_id);
    HANDLE en_sup = dup_rights(hEn, EN_SUPERIOR);
    CHECK(en_zero != INVALID_HANDLE_VALUE && en_q != INVALID_HANDLE_VALUE &&
          en_set != INVALID_HANDLE_VALUE && en_rec != INVALID_HANDLE_VALUE &&
          en_sub != INVALID_HANDLE_VALUE && en_sup != INVALID_HANDLE_VALUE, "Open/Dup En handles");

    BYTE rdata[4] = { 0xAA, 0xBB, 0xCC, 0xDD }, rout[8] = {0};
    ULONG rused = 0;

    /* Zero-access En denied everywhere */
    SetLastError(0); check_denied(fGetEnId(en_zero, &tmp_id), "GetEnId(zero)");
    SetLastError(0); check_denied(fGetEnRec(en_zero, sizeof rout, rout, &rused), "GetEnRec(zero)");
    SetLastError(0); check_denied(fSetEnRec(en_zero, sizeof rdata, rdata), "SetEnRec(zero)");
    SetLastError(0); check_denied(fRecoverEn(en_zero, NULL), "RecoverEn(zero)");
    SetLastError(0); check_denied(fPrePrepEn(en_zero, NULL), "PrePrepEn(zero)");
    SetLastError(0); check_denied(fPrepEn(en_zero, NULL), "PrepEn(zero)");
    SetLastError(0); check_denied(fCommitEn(en_zero, NULL), "CommitEn(zero)");
    SetLastError(0); check_denied(fRollbackEn(en_zero, NULL), "RollbackEn(zero)");
    SetLastError(0); check_denied(fReadOnlyEn(en_zero, NULL), "ReadOnlyEn(zero)");
    SetLastError(0); check_denied(fPrePrepCmp(en_zero, NULL), "PrePrepCmp(zero)");
    SetLastError(0); check_denied(fPrepCmp(en_zero, NULL), "PrepCmp(zero)");
    SetLastError(0); check_denied(fCommitCmp(en_zero, NULL), "CommitCmp(zero)");
    SetLastError(0); check_denied(fRollbackCmp(en_zero, NULL), "RollbackCmp(zero)");
    SetLastError(0); check_denied(fSingleRej(en_zero, NULL), "SingleRej(zero)");

    /* Set & Query En */
    SetLastError(0); check_denied(fGetEnId(en_set, &tmp_id), "GetEnId(en_set)");
    CHECK(fSetEnRec(en_set, sizeof rdata, rdata), "SetEnRec(EN_SET_INFO)");
    CHECK(fGetEnId(en_q, &tmp_id) && memcmp(&tmp_id, &en_id, sizeof(GUID)) == 0, "GetEnId(EN_QUERY_INFO)");
    CHECK(fGetEnRec(en_q, sizeof rout, rout, &rused) && rused == 4 && memcmp(rout, rdata, 4) == 0, "GetEnRec(EN_QUERY_INFO)");
    SetLastError(0); check_denied(fSetEnRec(en_q, sizeof rdata, rdata), "SetEnRec(en_q)");
    SetLastError(0); check_denied(fRecoverEn(en_q, NULL), "RecoverEn(en_q)");
    SetLastError(0); check_denied(fRollbackEn(en_q, NULL), "RollbackEn(en_q)");

    /* RecoverEn */
    SetLastError(0); check_denied(fGetEnId(en_rec, &tmp_id), "GetEnId(en_rec)");
    CHECK(fRecoverEn(en_rec, (void *)(ULONG_PTR)0x456u), "RecoverEn(EN_RECOVER)");

    /* Subordinate vs Superior rights */
    SetLastError(0); check_denied(fPrePrepEn(en_sub, NULL), "PrePrepEn(sub -> DENIED)");
    SetLastError(0); check_denied(fPrepEn(en_sub, NULL), "PrepEn(sub -> DENIED)");
    SetLastError(0); check_denied(fCommitEn(en_sub, NULL), "CommitEn(sub -> DENIED)");
    CHECK(fPrePrepCmp(en_sub, NULL), "PrePrepCmp(sub)");
    CHECK(fPrepCmp(en_sub, NULL), "PrepCmp(sub)");
    CHECK(fCommitCmp(en_sub, NULL), "CommitCmp(sub)");
    CHECK(fRollbackCmp(en_sub, NULL), "RollbackCmp(sub)");
    CHECK(fSingleRej(en_sub, NULL), "SingleRej(sub)");
    CHECK(fReadOnlyEn(en_sub, NULL), "ReadOnlyEn(sub)");
    CHECK(fRollbackEn(en_sub, NULL), "RollbackEn(sub)");

    SetLastError(0); check_denied(fPrePrepCmp(en_sup, NULL), "PrePrepCmp(sup -> DENIED)");
    SetLastError(0); check_denied(fPrepCmp(en_sup, NULL), "PrepCmp(sup -> DENIED)");
    SetLastError(0); check_denied(fCommitCmp(en_sup, NULL), "CommitCmp(sup -> DENIED)");
    SetLastError(0); check_denied(fRollbackCmp(en_sup, NULL), "RollbackCmp(sup -> DENIED)");
    SetLastError(0); check_denied(fSingleRej(en_sup, NULL), "SingleRej(sup -> DENIED)");
    SetLastError(0); check_denied(fReadOnlyEn(en_sup, NULL), "ReadOnlyEn(sup -> DENIED)");
    CHECK(fPrePrepEn(en_sup, NULL), "PrePrepEn(sup)");
    CHECK(fPrepEn(en_sup, NULL), "PrepEn(sup)");
    CHECK(fCommitEn(en_sup, NULL), "CommitEn(sup)");
    CHECK(fRollbackEn(en_sup, NULL), "RollbackEn(sup)");

    /* Wrong-type En -> ERROR_INVALID_HANDLE */
    SetLastError(0); check_invalid(fGetEnId(hRM, &tmp_id), "GetEnId(RM handle)");
    SetLastError(0); check_invalid(fRollbackEn(hEv, NULL), "RollbackEn(Event)");

    /* Finish commit & rollback positive checks with exact single rights */
    CHECK(fCommitTx(tx_com), "CommitTx(TX_COMMIT)");
    HANDLE hTxA = fCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    GUID txA_id = {0};
    fGetTxId(hTxA, &txA_id);
    HANDLE txA_com = fOpenTx(TX_COMMIT, &txA_id);
    CHECK(fCommitTxA(txA_com), "CommitTxAsync(TX_COMMIT)");
    CloseHandle(txA_com); CloseHandle(hTxA);

    HANDLE hTxR1 = fCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    GUID txR1_id = {0};
    fGetTxId(hTxR1, &txR1_id);
    HANDLE txR1_rb = fOpenTx(TX_ROLLBACK, &txR1_id);
    CHECK(fRollbackTx(txR1_rb), "RollbackTx(TX_ROLLBACK)");
    CloseHandle(txR1_rb); CloseHandle(hTxR1);

    HANDLE hTxR2 = fCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    GUID txR2_id = {0};
    fGetTxId(hTxR2, &txR2_id);
    HANDLE txR2_rb = fOpenTx(TX_ROLLBACK, &txR2_id);
    CHECK(fRollbackTxA(txR2_rb), "RollbackTxAsync(TX_ROLLBACK)");
    CloseHandle(txR2_rb); CloseHandle(hTxR2);

    CloseHandle(en_sup); CloseHandle(en_sub); CloseHandle(en_rec);
    CloseHandle(en_set); CloseHandle(en_q); CloseHandle(en_zero); CloseHandle(hEn);
    CloseHandle(iocp_mod); CloseHandle(iocp_ro); CloseHandle(iocp_full);
    CloseHandle(rm_prp); CloseHandle(rm_reg); CloseHandle(rm_not); CloseHandle(rm_enl);
    CloseHandle(rm_rec); CloseHandle(rm_set); CloseHandle(rm_q); CloseHandle(rm_zero); CloseHandle(hRM);
    CloseHandle(tx_rb); CloseHandle(tx_com); CloseHandle(tx_enl); CloseHandle(tx_set);
    CloseHandle(tx_q_dup); CloseHandle(tx_q); CloseHandle(tx_zero); CloseHandle(hTx);
    CloseHandle(tm_crm); CloseHandle(tm_rec); CloseHandle(tm_q_dup); CloseHandle(tm_q_name);
    CloseHandle(tm_zero); CloseHandle(hTM);
    CloseHandle(hEv);
}

static void test_ktm_recovery_log_gt_64mb(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    if (!ktm) return;
    pCreateTx_t fCreateTx = (pCreateTx_t)(void *)GetProcAddress(ktm, "CreateTransaction");
    if (!fCreateTx) return;

    char pfx[MAX_PATH] = {0};
    DWORD plen = GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx);
    CHECK(plen > 0 && plen < sizeof pfx, "TITANIA_PREFIX env len=%lu", (unsigned long)plen);
    if (!plen || plen >= sizeof pfx) return;

    /* Convert Unix prefix path (/tmp/pfx...) to Z:\tmp\pfx...\.titania-ktm */
    WCHAR jdir[MAX_PATH * 2];
    size_t pos = 0;
    jdir[pos++] = L'Z';
    jdir[pos++] = L':';
    for (DWORD i = 0; i < plen && pos + 32 < MAX_PATH * 2; i++)
        jdir[pos++] = (pfx[i] == '/') ? L'\\' : (WCHAR)(unsigned char)pfx[i];
    if (pos > 0 && jdir[pos - 1] != L'\\') jdir[pos++] = L'\\';
    const WCHAR *tail = L".titania-ktm";
    for (size_t i = 0; tail[i]; i++) jdir[pos++] = tail[i];
    jdir[pos] = 0;
    CreateDirectoryW(jdir, NULL);

    WCHAR jpath[MAX_PATH * 2];
    swprintf(jpath, MAX_PATH * 2, L"%ls\\h46_uni07_%lu.log", jdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(jpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create >64MiB ktm journal err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    /* Sparse >64 MiB journal file (65 MiB): with the old 64 MiB cap, tx_recover() skipped it (EFBIG)
     * and left the file behind; without the cap, tx_recover() reads it, runs carry_on(), and unlinks it. */
    static const char hdr[] = "1 0 0 0 0 0 0 0\0/nonexistent_h46_uni07\0\0";
    DWORD wr = 0;
    CHECK(WriteFile(hf, hdr, sizeof(hdr), &wr, NULL) && wr == sizeof(hdr), "write journal hdr");
    LARGE_INTEGER sz;
    sz.QuadPart = (LONGLONG)((65u << 20) + 4096u);
    CHECK(SetFilePointerEx(hf, sz, NULL, FILE_BEGIN) && SetEndOfFile(hf), "extend journal to >65MiB");
    CloseHandle(hf);

    CHECK(GetFileAttributesW(jpath) != INVALID_FILE_ATTRIBUTES, "journal exists before tx_recover");

    HANDLE tx = fCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction triggers tx_recover");
    if (tx != INVALID_HANDLE_VALUE && tx != NULL) CloseHandle(tx);

    DWORD attr = GetFileAttributesW(jpath);
    CHECK(attr == INVALID_FILE_ATTRIBUTES, "H46-UNI-07 >64MiB KTM journal recovered & unlinked (attr=0x%lx)",
          (unsigned long)attr);
    if (attr != INVALID_FILE_ATTRIBUTES) DeleteFileW(jpath);
}

int main(void)
{
    test_ktm_access();
    test_ktm_recovery_log_gt_64mb();
    if (g_fails) {
        fprintf(stderr, "TEST_H45_P1_KTM_ACCESS_1440 FAILED: %d/%d\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H45_P1_KTM_ACCESS_1440 OK (%d checks)\n", g_checks);
    return 0;
}
