/*
 * Wave 858 regression test: Pass 26 KTM + NT Deep Win10.0.26100 Oracle Parity.
 *
 * Covers:
 *   1. KTM transaction state machine & exact Win26100 error codes:
 *      - RollbackTransaction succeeds (idempotent on already-aborted tx, GLE unchanged)
 *      - CommitTransaction after RollbackTransaction -> ERROR_TRANSACTION_ALREADY_ABORTED (6704 / 0x1a30)
 *      - CommitTransaction twice -> ERROR_TRANSACTION_ALREADY_COMMITTED (6705 / 0x1a31)
 *      - RollbackTransaction after CommitTransaction -> ERROR_TRANSACTION_ALREADY_COMMITTED (6705 / 0x1a31)
 *      - OpenTransaction unknown GUID -> ERROR_TRANSACTION_NOT_FOUND (6715 / 0x1a3b)
 *   2. Per-transaction file staging (CreateFileTransactedW/A, DeleteFileTransactedW,
 *      GetFileAttributesTransactedW, MoveFileTransactedW):
 *      - File created in tx is invisible to non-transacted GetFileAttributesW/CreateFileW before commit
 *      - File created in tx IS visible & readable inside the same tx
 *      - Rollback discards staged file (gone after rollback)
 *      - Commit atomically publishes staged file (visible & readable after commit)
 *      - Uncommitted tx handle close cleans up staged file without publishing it
 *      - Transacted delete hides file inside tx, keeps it outside until commit, restores on rollback
 *      - Transacted overwrite (copy-on-write) preserves original outside tx until commit / restores on rollback
 *      - Transacted move of staged file publishes at destination on commit and discards on rollback
 *   3. NT Deep Win26100 parity:
 *      - RtlQueryAtomInAtomTable(..., NULL, NULL) returns STATUS_ACCESS_VIOLATION (0xC0000005)
 *        without modifying ref/pin; valid &len query reports ref & pin=1 after RtlPinAtomInAtomTable
 *      - NtSetTimer2 bad Version / Reserved returns STATUS_INVALID_PARAMETER_3 (0xC00000F1)
 *      - NtQueryWnfStateData(NULL state) returns STATUS_ACCESS_VIOLATION (0xC0000005)
 *      - NtQueryWnfStateData(NULL size) returns STATUS_INVALID_PARAMETER (0xC000000D)
 *      - NtQueryWnfStateData(invalid-format state name) returns STATUS_INVALID_PARAMETER (0xC000000D)
 *        without clobbering stamp or size
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef LONG NTSTATUS_;
#define ST_OK                    ((NTSTATUS_)0x00000000)
#define ST_WAS_LOCKED            ((NTSTATUS_)0x40000019)
#define ST_ACCESS_VIOLATION      ((NTSTATUS_)0xC0000005)
#define ST_INVALID_PARAMETER     ((NTSTATUS_)0xC000000D)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS_)0xC0000034)
#define ST_INVALID_PARAMETER_3   ((NTSTATUS_)0xC00000F1)

#define GLE_SENTINEL             0x55AA8580u

typedef struct {
    ULONG Version;
    ULONG Reserved;
    LONGLONG NoWakeTolerance;
} T2_SET_PARAMS_;

typedef struct {
    ULONG Version;
    ULONG Reserved;
} T2_CANCEL_PARAMS_;

static void test_ktm_staging_and_errors(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(ktm != NULL && k32 != NULL, "load ktmw32/kernel32");
    if (!ktm || !k32) return;

    typedef HANDLE (WINAPI *fn_CreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *fn_CommitTx)(HANDLE);
    typedef BOOL   (WINAPI *fn_RollTx)(HANDLE);
    typedef BOOL   (WINAPI *fn_GetTxInfo)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *fn_OpenTx)(DWORD, LPGUID);
    typedef HANDLE (WINAPI *fn_CreateFileTxW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);
    typedef BOOL   (WINAPI *fn_DeleteFileTxW)(LPCWSTR, HANDLE);
    typedef BOOL   (WINAPI *fn_GetAttrsTxW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID, HANDLE);
    typedef BOOL   (WINAPI *fn_MoveFileTxW)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, DWORD, HANDLE);

    fn_CreateTx     pCreateTx   = (fn_CreateTx)GetProcAddress(ktm, "CreateTransaction");
    fn_CommitTx     pCommit     = (fn_CommitTx)GetProcAddress(ktm, "CommitTransaction");
    fn_RollTx       pRoll       = (fn_RollTx)GetProcAddress(ktm, "RollbackTransaction");
    fn_GetTxInfo    pGetInfo    = (fn_GetTxInfo)GetProcAddress(ktm, "GetTransactionInformation");
    fn_OpenTx       pOpenTx     = (fn_OpenTx)GetProcAddress(ktm, "OpenTransaction");
    fn_CreateFileTxW pCreateFTx = (fn_CreateFileTxW)GetProcAddress(k32, "CreateFileTransactedW");
    fn_DeleteFileTxW pDeleteFTx = (fn_DeleteFileTxW)GetProcAddress(k32, "DeleteFileTransactedW");
    fn_GetAttrsTxW  pGetAttrsTx = (fn_GetAttrsTxW)GetProcAddress(k32, "GetFileAttributesTransactedW");
    fn_MoveFileTxW  pMoveFTx    = (fn_MoveFileTxW)GetProcAddress(k32, "MoveFileTransactedW");
    CHECK(pCreateTx && pCommit && pRoll && pGetInfo && pOpenTx && pCreateFTx && pDeleteFTx && pGetAttrsTx && pMoveFTx, "resolve ktm/txf");
    if (!pCreateTx || !pCommit || !pRoll || !pGetInfo || !pOpenTx || !pCreateFTx || !pDeleteFTx || !pGetAttrsTx || !pMoveFTx) return;

    WCHAR tmp[MAX_PATH], p_rb[MAX_PATH], p_cm[MAX_PATH], p_drop[MAX_PATH], p_ow[MAX_PATH], p_mv1[MAX_PATH], p_mv2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(p_rb, MAX_PATH, L"%ls\\w858_rb_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_cm, MAX_PATH, L"%ls\\w858_cm_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_drop, MAX_PATH, L"%ls\\w858_drop_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_ow, MAX_PATH, L"%ls\\w858_ow_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_mv1, MAX_PATH, L"%ls\\w858_mv1_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_mv2, MAX_PATH, L"%ls\\w858_mv2_%lu.tmp", tmp, (unsigned long)pid);
    DeleteFileW(p_rb); DeleteFileW(p_cm); DeleteFileW(p_drop); DeleteFileW(p_ow); DeleteFileW(p_mv1); DeleteFileW(p_mv2);

    /* 1. Rollback flow + visibility isolation + idempotent rollback + commit-after-rollback */
    HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, L"w858_rb");
    CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction rb");
    HANDLE hf = pCreateFTx(p_rb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW rb");
    DWORD nw = 0;
    WriteFile(hf, "txdata", 6, &nw, NULL);
    CloseHandle(hf);
    CHECK(nw == 6, "wrote 6 bytes");

    SetLastError(GLE_SENTINEL);
    CHECK(GetFileAttributesW(p_rb) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
          "staged file hidden before commit gle=%lu", (unsigned long)GetLastError());

    WIN32_FILE_ATTRIBUTE_DATA fad;
    memset(&fad, 0, sizeof(fad));
    CHECK(pGetAttrsTx(p_rb, GetFileExInfoStandard, &fad, tx) && fad.nFileSizeLow == 6,
          "GetFileAttributesTransactedW sees staged file");

    hf = pCreateFTx(p_rb, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen staged file in same tx");
    char rbuf[16] = { 0 };
    DWORD nr = 0;
    ReadFile(hf, rbuf, 6, &nr, NULL);
    CloseHandle(hf);
    CHECK(nr == 6 && memcmp(rbuf, "txdata", 6) == 0, "staged file readable inside tx");

    SetLastError(GLE_SENTINEL);
    CHECK(pRoll(tx) && GetLastError() == GLE_SENTINEL, "RollbackTransaction succeeds gle=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(p_rb) == INVALID_FILE_ATTRIBUTES, "file gone after rollback");
    DWORD outc = 0;
    CHECK(pGetInfo(tx, &outc, NULL, NULL, NULL, 0, NULL) && outc == 3, "outcome=3 after rollback got=%lu", (unsigned long)outc);

    SetLastError(GLE_SENTINEL);
    CHECK(pRoll(tx) && GetLastError() == GLE_SENTINEL, "RollbackTransaction twice idempotent gle=%lu", (unsigned long)GetLastError());

    SetLastError(GLE_SENTINEL);
    CHECK(!pCommit(tx) && GetLastError() == 6704u /* ERROR_TRANSACTION_ALREADY_ABORTED */,
          "CommitTransaction after rollback -> 6704 got=%lu", (unsigned long)GetLastError());
    CloseHandle(tx);

    /* 2. Commit flow + commit_twice + rollback_after_commit */
    HANDLE tx2 = pCreateTx(NULL, NULL, 0, 0, 0, 0, L"w858_cm");
    CHECK(tx2 != INVALID_HANDLE_VALUE && tx2 != NULL, "CreateTransaction cm");
    hf = pCreateFTx(p_cm, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx2, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW cm");
    WriteFile(hf, "commit!", 7, &nw, NULL);
    CloseHandle(hf);
    CHECK(GetFileAttributesW(p_cm) == INVALID_FILE_ATTRIBUTES, "hidden before commit");

    SetLastError(GLE_SENTINEL);
    CHECK(pCommit(tx2) && GetLastError() == GLE_SENTINEL, "CommitTransaction succeeds");
    hf = CreateFileW(p_cm, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "visible after commit");
    memset(rbuf, 0, sizeof(rbuf));
    ReadFile(hf, rbuf, 7, &nr, NULL);
    CloseHandle(hf);
    CHECK(nr == 7 && memcmp(rbuf, "commit!", 7) == 0, "persisted data matches");
    CHECK(pGetInfo(tx2, &outc, NULL, NULL, NULL, 0, NULL) && outc == 2, "outcome=2 after commit");

    SetLastError(GLE_SENTINEL);
    CHECK(!pCommit(tx2) && GetLastError() == 6705u /* ERROR_TRANSACTION_ALREADY_COMMITTED */,
          "CommitTransaction twice -> 6705 got=%lu", (unsigned long)GetLastError());
    SetLastError(GLE_SENTINEL);
    CHECK(!pRoll(tx2) && GetLastError() == 6705u /* ERROR_TRANSACTION_ALREADY_COMMITTED */,
          "RollbackTransaction after commit -> 6705 got=%lu", (unsigned long)GetLastError());
    CloseHandle(tx2);

    /* 3. OpenTransaction invalid GUID -> ERROR_TRANSACTION_NOT_FOUND (6715 / 0x1a3b) */
    GUID bogus = { 0xdead8580u, 0x8580u, 0x4858u, { 0x80, 0x85, 0x80, 0x85, 0x80, 0x85, 0x80, 0x01 } };
    SetLastError(GLE_SENTINEL);
    HANDLE hbad = pOpenTx(0x12003Fu, &bogus);
    CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == 6715u /* ERROR_TRANSACTION_NOT_FOUND */,
          "OpenTransaction invalid GUID -> 6715 got=%lu", (unsigned long)GetLastError());

    /* 4. Uncommitted tx handle close auto-discards staged file */
    HANDLE tx3 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    hf = pCreateFTx(p_drop, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx3, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW drop");
    WriteFile(hf, "drop", 4, &nw, NULL);
    CloseHandle(hf);
    CloseHandle(tx3);
    CHECK(GetFileAttributesW(p_drop) == INVALID_FILE_ATTRIBUTES, "dropped tx does not publish file");

    /* 5. Transacted overwrite & transacted delete with rollback */
    hf = CreateFileW(p_ow, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create base file");
    WriteFile(hf, "orig", 4, &nw, NULL);
    CloseHandle(hf);

    HANDLE tx4 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    hf = pCreateFTx(p_ow, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx4, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "overwrite in tx4");
    WriteFile(hf, "MODIFIED", 8, &nw, NULL);
    CloseHandle(hf);
    /* Outside tx4, still "orig" */
    hf = CreateFileW(p_ow, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    memset(rbuf, 0, sizeof(rbuf));
    ReadFile(hf, rbuf, sizeof(rbuf), &nr, NULL);
    CloseHandle(hf);
    CHECK(nr == 4 && memcmp(rbuf, "orig", 4) == 0, "outside tx4 sees orig");
    /* Rollback restores original untouched */
    CHECK(pRoll(tx4), "rollback tx4");
    CloseHandle(tx4);
    hf = CreateFileW(p_ow, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    memset(rbuf, 0, sizeof(rbuf));
    ReadFile(hf, rbuf, sizeof(rbuf), &nr, NULL);
    CloseHandle(hf);
    CHECK(nr == 4 && memcmp(rbuf, "orig", 4) == 0, "after rollback still orig");

    /* Transacted delete hidden inside tx, stays outside until commit */
    HANDLE tx5 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(pDeleteFTx(p_ow, tx5), "DeleteFileTransactedW");
    CHECK(GetFileAttributesW(p_ow) != INVALID_FILE_ATTRIBUTES, "deleted file still visible outside tx before commit");
    CHECK(!pGetAttrsTx(p_ow, GetFileExInfoStandard, &fad, tx5) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "deleted file invisible inside tx");
    CHECK(pRoll(tx5), "rollback delete tx5");
    CloseHandle(tx5);
    CHECK(GetFileAttributesW(p_ow) != INVALID_FILE_ATTRIBUTES, "file survives rolled-back delete");

    /* Transacted move of staged file + commit */
    HANDLE tx6 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    hf = pCreateFTx(p_mv1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx6, NULL, NULL);
    WriteFile(hf, "moved", 5, &nw, NULL);
    CloseHandle(hf);
    CHECK(pMoveFTx(p_mv1, p_mv2, NULL, NULL, 0, tx6), "MoveFileTransactedW staged");
    CHECK(GetFileAttributesW(p_mv2) == INVALID_FILE_ATTRIBUTES, "moved staged file hidden before commit");
    CHECK(pCommit(tx6), "commit moved staged file");
    CloseHandle(tx6);
    CHECK(GetFileAttributesW(p_mv1) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(p_mv2) != INVALID_FILE_ATTRIBUTES,
          "moved staged file published at dst only");

    /* 6. Invalid disposition (0 / 99) and read-only TRUNCATE_EXISTING -> ERROR_INVALID_PARAMETER */
    HANDLE tx7 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    SetLastError(GLE_SENTINEL);
    CHECK(pCreateFTx(p_ow, GENERIC_WRITE, 0, NULL, 0, FILE_ATTRIBUTE_NORMAL, NULL, tx7, NULL, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "disp=0 -> ERROR_INVALID_PARAMETER got=%lu", (unsigned long)GetLastError());
    SetLastError(GLE_SENTINEL);
    CHECK(pCreateFTx(p_ow, GENERIC_WRITE, 0, NULL, 99, FILE_ATTRIBUTE_NORMAL, NULL, tx7, NULL, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "disp=99 -> ERROR_INVALID_PARAMETER got=%lu", (unsigned long)GetLastError());
    SetLastError(GLE_SENTINEL);
    CHECK(pCreateFTx(p_ow, GENERIC_READ, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL, tx7, NULL, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "RO TRUNCATE_EXISTING -> ERROR_INVALID_PARAMETER got=%lu", (unsigned long)GetLastError());
    CloseHandle(tx7);

    /* 7. MoveFileTransactedW on pre-existing unstaged file: hidden before commit, preserved on rollback, applied on commit */
    WCHAR p_pre_src[MAX_PATH], p_pre_dst[MAX_PATH];
    swprintf(p_pre_src, MAX_PATH, L"%ls\\w858_pre_src_%lu.tmp", tmp, (unsigned long)pid);
    swprintf(p_pre_dst, MAX_PATH, L"%ls\\w858_pre_dst_%lu.tmp", tmp, (unsigned long)pid);
    DeleteFileW(p_pre_src); DeleteFileW(p_pre_dst);
    hf = CreateFileW(p_pre_src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create pre-existing src");
    WriteFile(hf, "preexist", 8, &nw, NULL);
    CloseHandle(hf);

    HANDLE tx8 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(pMoveFTx(p_pre_src, p_pre_dst, NULL, NULL, 0, tx8), "MoveFileTransactedW pre-existing rb");
    CHECK(GetFileAttributesW(p_pre_dst) == INVALID_FILE_ATTRIBUTES, "pre-existing moved dst hidden before commit");
    CHECK(GetFileAttributesW(p_pre_src) != INVALID_FILE_ATTRIBUTES, "pre-existing src still visible outside tx");
    CHECK(pGetAttrsTx(p_pre_dst, GetFileExInfoStandard, &fad, tx8) && fad.nFileSizeLow == 8, "dst visible inside tx");
    CHECK(!pGetAttrsTx(p_pre_src, GetFileExInfoStandard, &fad, tx8) && GetLastError() == ERROR_FILE_NOT_FOUND, "src hidden inside tx");
    CHECK(pRoll(tx8), "rollback pre-existing move");
    CloseHandle(tx8);
    CHECK(GetFileAttributesW(p_pre_dst) == INVALID_FILE_ATTRIBUTES, "pre-existing dst gone after rollback");
    hf = CreateFileW(p_pre_src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "pre-existing src preserved after rollback");
    if (hf != INVALID_HANDLE_VALUE) {
        memset(rbuf, 0, sizeof(rbuf));
        ReadFile(hf, rbuf, sizeof(rbuf), &nr, NULL);
        CloseHandle(hf);
        CHECK(nr == 8 && memcmp(rbuf, "preexist", 8) == 0, "pre-existing src data intact");
    }

    HANDLE tx9 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(pMoveFTx(p_pre_src, p_pre_dst, NULL, NULL, 0, tx9), "MoveFileTransactedW pre-existing commit");
    CHECK(pCommit(tx9), "commit pre-existing move");
    CloseHandle(tx9);
    CHECK(GetFileAttributesW(p_pre_src) == INVALID_FILE_ATTRIBUTES, "pre-existing src removed on commit");
    hf = CreateFileW(p_pre_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "pre-existing dst published on commit");
    if (hf != INVALID_HANDLE_VALUE) {
        memset(rbuf, 0, sizeof(rbuf));
        ReadFile(hf, rbuf, sizeof(rbuf), &nr, NULL);
        CloseHandle(hf);
        CHECK(nr == 8 && memcmp(rbuf, "preexist", 8) == 0, "pre-existing dst data matches");
    }
    DeleteFileW(p_pre_src); DeleteFileW(p_pre_dst);

    /* 8. Relative-path CreateFileTransactedW survives SetCurrentDirectoryW before commit */
    WCHAR orig_cwd[MAX_PATH], dir_a[MAX_PATH], dir_b[MAX_PATH], rel_expect[MAX_PATH], rel_wrong[MAX_PATH], rel_name[64];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    swprintf(dir_a, MAX_PATH, L"%ls\\w858_dir_a_%lu", tmp, (unsigned long)pid);
    swprintf(dir_b, MAX_PATH, L"%ls\\w858_dir_b_%lu", tmp, (unsigned long)pid);
    swprintf(rel_name, 64, L"rel_%lu.tmp", (unsigned long)pid);
    swprintf(rel_expect, MAX_PATH, L"%ls\\%ls", dir_a, rel_name);
    swprintf(rel_wrong, MAX_PATH, L"%ls\\%ls", dir_b, rel_name);
    CreateDirectoryW(dir_a, NULL);
    CreateDirectoryW(dir_b, NULL);
    DeleteFileW(rel_expect); DeleteFileW(rel_wrong);

    CHECK(SetCurrentDirectoryW(dir_a), "chdir dir_a");
    HANDLE tx10 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
    hf = pCreateFTx(rel_name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL, tx10, NULL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW relative path");
    WriteFile(hf, "relok", 5, &nw, NULL);
    CloseHandle(hf);
    CHECK(SetCurrentDirectoryW(dir_b), "chdir dir_b before commit");
    CHECK(GetFileAttributesW(rel_expect) == INVALID_FILE_ATTRIBUTES, "rel file hidden before commit");
    CHECK(pCommit(tx10), "commit after chdir");
    CloseHandle(tx10);
    SetCurrentDirectoryW(orig_cwd);
    CHECK(GetFileAttributesW(rel_wrong) == INVALID_FILE_ATTRIBUTES, "rel file not published in dir_b");
    hf = CreateFileW(rel_expect, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "rel file published in dir_a");
    if (hf != INVALID_HANDLE_VALUE) {
        memset(rbuf, 0, sizeof(rbuf));
        ReadFile(hf, rbuf, sizeof(rbuf), &nr, NULL);
        CloseHandle(hf);
        CHECK(nr == 5 && memcmp(rbuf, "relok", 5) == 0, "rel file content intact");
    }
    DeleteFileW(rel_expect); DeleteFileW(rel_wrong);
    RemoveDirectoryW(dir_a); RemoveDirectoryW(dir_b);

    DeleteFileW(p_rb); DeleteFileW(p_cm); DeleteFileW(p_drop); DeleteFileW(p_ow); DeleteFileW(p_mv1); DeleteFileW(p_mv2);
    FreeLibrary(ktm);
}

static void test_ntdeep_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    if (!nt) return;

    typedef NTSTATUS_ (NTAPI *fn_AtCreate)(ULONG, void **);
    typedef NTSTATUS_ (NTAPI *fn_AtAdd)(void *, const WCHAR *, USHORT *);
    typedef NTSTATUS_ (NTAPI *fn_AtQuery)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
    typedef NTSTATUS_ (NTAPI *fn_AtPin)(void *, USHORT);
    typedef NTSTATUS_ (NTAPI *fn_AtDel)(void *, USHORT);
    typedef NTSTATUS_ (NTAPI *fn_AtDestroy)(void *);

    typedef NTSTATUS_ (NTAPI *fn_CreateTimer2)(HANDLE *, void *, void *, ULONG, ACCESS_MASK);
    typedef NTSTATUS_ (NTAPI *fn_SetTimer2)(HANDLE, const LONGLONG *, const LONGLONG *, const T2_SET_PARAMS_ *);
    typedef NTSTATUS_ (NTAPI *fn_CancelTimer2)(HANDLE, const T2_CANCEL_PARAMS_ *);
    typedef NTSTATUS_ (NTAPI *fn_NtClose)(HANDLE);

    typedef NTSTATUS_ (NTAPI *fn_QueryWnf)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);

    fn_AtCreate  pAtCreate  = (fn_AtCreate)GetProcAddress(nt, "RtlCreateAtomTable");
    fn_AtAdd     pAtAdd     = (fn_AtAdd)GetProcAddress(nt, "RtlAddAtomToAtomTable");
    fn_AtQuery   pAtQuery   = (fn_AtQuery)GetProcAddress(nt, "RtlQueryAtomInAtomTable");
    fn_AtPin     pAtPin     = (fn_AtPin)GetProcAddress(nt, "RtlPinAtomInAtomTable");
    fn_AtDel     pAtDel     = (fn_AtDel)GetProcAddress(nt, "RtlDeleteAtomFromAtomTable");
    fn_AtDestroy pAtDestroy = (fn_AtDestroy)GetProcAddress(nt, "RtlDestroyAtomTable");

    fn_CreateTimer2 pT2Create = (fn_CreateTimer2)GetProcAddress(nt, "NtCreateTimer2");
    fn_SetTimer2    pT2Set    = (fn_SetTimer2)GetProcAddress(nt, "NtSetTimer2");
    fn_CancelTimer2 pT2Cancel = (fn_CancelTimer2)GetProcAddress(nt, "NtCancelTimer2");
    fn_NtClose      pNtClose  = (fn_NtClose)GetProcAddress(nt, "NtClose");

    fn_QueryWnf pWnf = (fn_QueryWnf)GetProcAddress(nt, "NtQueryWnfStateData");

    /* 1. RtlQueryAtomInAtomTable Win26100 NULL NameLength AV without modifying ref/pin */
    void *atbl = NULL;
    USHORT a1 = 0;
    CHECK(pAtCreate(37, &atbl) == ST_OK && atbl != NULL, "RtlCreateAtomTable");
    CHECK(pAtAdd(atbl, L"W858Atom", &a1) == ST_OK && a1 >= 0xC000u, "RtlAddAtomToAtomTable #1");
    CHECK(pAtAdd(atbl, L"w858atom", &a1) == ST_OK, "RtlAddAtomToAtomTable #2");
    CHECK(pAtPin(atbl, a1) == ST_OK, "RtlPinAtomInAtomTable");
    ULONG ref = 0, pin = 0;
    CHECK(pAtQuery(atbl, a1, &ref, &pin, NULL, NULL) == ST_ACCESS_VIOLATION && ref == 0 && pin == 0,
          "RtlQueryAtomInAtomTable(NULL, NULL) -> 0xC0000005, ref=%lu pin=%lu", (unsigned long)ref, (unsigned long)pin);
    WCHAR nbuf[32] = { 0 };
    ULONG nlen = sizeof(nbuf);
    CHECK(pAtQuery(atbl, a1, &ref, &pin, nbuf, &nlen) == ST_OK && ref == 2 && pin == 1 && wcscmp(nbuf, L"W858Atom") == 0,
          "RtlQueryAtomInAtomTable valid len -> ref=%lu pin=%lu", (unsigned long)ref, (unsigned long)pin);
    CHECK(pAtDel(atbl, a1) == ST_WAS_LOCKED, "pinned atom cannot be deleted");
    CHECK(pAtDestroy(atbl) == ST_OK, "RtlDestroyAtomTable");

    /* 2. NtSetTimer2 bad Version / negative NoWakeTolerance != -1 -> STATUS_INVALID_PARAMETER_3 (0xC00000F1);
     * Win11 26100 ignores Reserved padding (#7078) */
    HANDLE ht2 = NULL;
    CHECK(pT2Create(&ht2, NULL, NULL, 0, 0x1F0003u) == ST_OK && ht2 != NULL, "NtCreateTimer2");
    LONGLONG due = -100000000LL;
    T2_SET_PARAMS_ sp_ok = { 0, 0, 0 };
    T2_SET_PARAMS_ sp_ver = { 99, 0, 0 };
    T2_SET_PARAMS_ sp_res = { 0, 1, 0 };
    T2_SET_PARAMS_ sp_nw_bad = { 0, 0, -2 };
    T2_CANCEL_PARAMS_ cp_ok = { 0, 0 };
    CHECK(pT2Set(ht2, &due, NULL, &sp_ok) == ST_OK, "NtSetTimer2 ok");
    CHECK(pT2Set(ht2, &due, NULL, &sp_res) == ST_OK, "NtSetTimer2 non-zero reserved accepted (Win11 26100)");
    CHECK(pT2Cancel(ht2, &cp_ok) == ST_OK, "NtCancelTimer2 ok");
    CHECK(pT2Set(ht2, &due, NULL, &sp_ver) == ST_INVALID_PARAMETER_3, "NtSetTimer2 bad version -> 0xC00000F1");
    CHECK(pT2Set(ht2, &due, NULL, &sp_nw_bad) == ST_INVALID_PARAMETER_3, "NtSetTimer2 bad NoWakeTolerance -> 0xC00000F1");
    pNtClose(ht2);

    /* 3. NtQueryWnfStateData: NULL state -> 0xC0000005; NULL size -> 0xC000000D; bad-format name -> 0xC000000D without clobbering */
    BYTE wbuf[64] = { 0 };
    ULONG stamp = 0xDEADu, sz = 64;
    CHECK(pWnf(NULL, NULL, NULL, &stamp, wbuf, &sz) == ST_ACCESS_VIOLATION, "WNF NULL state -> 0xC0000005");
    ULONGLONG bad_name = 0x41C64E6D12345678ULL;
    CHECK(pWnf(&bad_name, NULL, NULL, &stamp, wbuf, NULL) == ST_INVALID_PARAMETER, "WNF NULL size -> 0xC000000D");
    stamp = 0xDEADu; sz = 64;
    CHECK(pWnf(&bad_name, NULL, NULL, &stamp, wbuf, &sz) == ST_INVALID_PARAMETER && stamp == 0xDEADu && sz == 64,
          "WNF bad-format name -> 0xC000000D stamp=%lu sz=%lu", (unsigned long)stamp, (unsigned long)sz);
    /* Unregistered well-known never-written name returns STATUS_OBJECT_NAME_NOT_FOUND without clobbering (Win26100) */
    ULONGLONG wk_name = 0x0D83063EA3BE0075ULL;
    stamp = 99; sz = 64;
    CHECK(pWnf(&wk_name, NULL, NULL, &stamp, wbuf, &sz) == ST_OBJECT_NAME_NOT_FOUND && stamp == 99 && sz == 64,
          "WNF unregistered well-known name -> 0xC0000034");
    /* Valid temporary nonexistent name -> STATUS_OBJECT_NAME_NOT_FOUND without clobbering */
    ULONGLONG temp_name = (0x31ULL | (0x858ULL << 21)) ^ 0x41C64E6DA3BC0074ULL;
    stamp = 0xBEEFu; sz = 32;
    CHECK(pWnf(&temp_name, NULL, NULL, &stamp, wbuf, &sz) == ST_OBJECT_NAME_NOT_FOUND && stamp == 0xBEEFu && sz == 32,
          "WNF nonexistent temporary name -> 0xC0000034");
}

int main(void)
{
    test_ktm_staging_and_errors();
    test_ntdeep_parity();
    if (fails) {
        printf("WAVE_858 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_858 OK\n");
    return 0;
}
