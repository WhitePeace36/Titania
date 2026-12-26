/*
 * Regression tests for Hunt-15 P5C Net/ESENT/MAPI/FWP/Inst fixes:
 * - mpr.cpp: H15M-3 (WNetEnumCachedPasswords AppCall/tt_code_callable/UnwindUndo),
 *            H15M-4 (off-lock guest writes in WNetUseConnection/PwdGetPasswordStatus),
 *            H15M-33 (WNetGetProviderTypeW/A probe & built-in providers)
 * - rasapi32.cpp: H15M-5 (unsigned subentry bounds), H15M-6 (RasGetProjectionInfo *cb probe)
 * - esent.cpp: H15M-9 (8 core Jet*W guest WCHAR* & pvDefault probes),
 *              H15M-10 (JetReadFileInstance/JetCloseFileInstance FD refcount race),
 *              H15M-27 (pfnStatus SEH/longjmp unwind safety)
 * - mapi32.cpp: H15M-11 (HrGetOneProp/HrSetOneProp/HrQueryAllRows AppCall+vtable probe,
 *               CopyTo/CopyProps self-pin+UnwindUndo+guest staging, allocator buffer probes,
 *               utility export probes),
 *               H15M-28 (MapiMemoryStream off-lock I/O, SEH/longjmp unwind & MapiTnef/HrAddColumnsEx)
 * - fwpuclnt.cpp: H15M-12 (core WFP pointer probes, generic_subscribe tt_code_callable,
 *                 dispatch_notifs SEH unwind), H15M-21 (fwp_alloc guest heap),
 *                 H15M-34 (IPsecSaContextEnum1 kind check)
 * - netapi32.cpp / netapi32_ext.cpp: H15M-32 (NetpwPathCanonicalize absolute/UNC + prefix),
 *                                    H15M-34 (NetUseGetInfo level 3, NetShareSetInfo level 1005)
 * - p2_inst_ext.cpp: H15M-26 (ApplyPatchToFileByBuffers/ExW progress callback SEH unwind)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *g_noacc = NULL;

/* ==================================================================
 * 1. MPR: H15M-3, H15M-4, H15M-33
 * ================================================================== */
typedef struct {
    DWORD dwScope, dwType, dwDisplayType, dwUsage;
    LPWSTR lpLocalName, lpRemoteName, lpComment, lpProvider;
} NR_W;

typedef struct {
    WORD cbEntry, cbResource, cbPassword;
    BYTE iEntry, nType;
    BYTE abResource[1];
} PCE_T;

typedef BOOL (WINAPI *ENUMPASSWORDPROC_T)(PCE_T *, DWORD);

static jmp_buf g_mpr_jb;
static int g_mpr_cb_calls = 0;

static BOOL WINAPI mpr_longjmp_cb(PCE_T *pce, DWORD param)
{
    (void)pce; (void)param;
    g_mpr_cb_calls++;
    longjmp(g_mpr_jb, 1);
    return FALSE;
}

static BOOL WINAPI mpr_count_cb(PCE_T *pce, DWORD param)
{
    (void)pce; (void)param;
    g_mpr_cb_calls++;
    return TRUE;
}

static void test_mpr(void)
{
    HMODULE h = LoadLibraryA("mpr.dll");
    CHECK(h != NULL, "load mpr.dll");
    if (!h) return;

    typedef DWORD (WINAPI *fn_cache_pw)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
    typedef UINT  (WINAPI *fn_rm_pw)(LPSTR, WORD, BYTE);
    typedef UINT  (WINAPI *fn_enum_pw)(LPSTR, WORD, BYTE, ENUMPASSWORDPROC_T, DWORD);
    typedef DWORD (WINAPI *fn_use_w)(HWND, NR_W *, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_cancel_w)(LPCWSTR, DWORD, BOOL);
    typedef DWORD (WINAPI *fn_pwd_set_w)(LPCWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_pwd_get_w)(LPCWSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_pwd_get_a)(LPCSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_prov_type_w)(LPCWSTR, LPDWORD);
    typedef DWORD (WINAPI *fn_prov_type_a)(LPCSTR, LPDWORD);

    fn_cache_pw pCache = (fn_cache_pw)GetProcAddress(h, "WNetCachePassword");
    fn_rm_pw pRm = (fn_rm_pw)GetProcAddress(h, "WNetRemoveCachedPassword");
    fn_enum_pw pEnum = (fn_enum_pw)GetProcAddress(h, "WNetEnumCachedPasswords");
    fn_use_w pUseW = (fn_use_w)GetProcAddress(h, "WNetUseConnectionW");
    fn_cancel_w pCancelW = (fn_cancel_w)GetProcAddress(h, "WNetCancelConnection2W");
    fn_pwd_set_w pPwdSetW = (fn_pwd_set_w)GetProcAddress(h, "PwdSetPasswordStatusW");
    fn_pwd_get_w pPwdGetW = (fn_pwd_get_w)GetProcAddress(h, "PwdGetPasswordStatusW");
    fn_pwd_get_a pPwdGetA = (fn_pwd_get_a)GetProcAddress(h, "PwdGetPasswordStatusA");
    fn_prov_type_w pProvW = (fn_prov_type_w)GetProcAddress(h, "WNetGetProviderTypeW");
    fn_prov_type_a pProvA = (fn_prov_type_a)GetProcAddress(h, "WNetGetProviderTypeA");

    /* H15M-3: WNetEnumCachedPasswords non-executable callback + SEH/longjmp unwind */
    if (pCache && pEnum && pRm) {
        char res[] = "h15m_res";
        char pw[] = "s3cr3t_h15m";
        CHECK(pCache(res, (WORD)strlen(res), pw, (WORD)strlen(pw), 1, 0) == NO_ERROR, "WNetCachePassword");

        /* Non-executable data buffer and PAGE_NOACCESS must be rejected safely */
        BYTE nx_data[16] = { 0xC3 };
        UINT r1 = pEnum(res, (WORD)strlen(res), 1, (ENUMPASSWORDPROC_T)(void *)nx_data, 0);
        CHECK(r1 == ERROR_INVALID_ADDRESS, "H15M-3 NX callback got %u", r1);
        UINT r2 = pEnum(res, (WORD)strlen(res), 1, (ENUMPASSWORDPROC_T)g_noacc, 0);
        CHECK(r2 == ERROR_INVALID_ADDRESS, "H15M-3 unmapped callback got %u", r2);

        /* longjmp unwind out of callback must leave MPR usable */
        g_mpr_cb_calls = 0;
        if (setjmp(g_mpr_jb) == 0) {
            pEnum(res, (WORD)strlen(res), 1, mpr_longjmp_cb, 0);
            CHECK(0, "H15M-3 longjmp did not unwind");
        }
        CHECK(g_mpr_cb_calls == 1, "H15M-3 cb calls=%d", g_mpr_cb_calls);

        /* Follow-up normal enumeration succeeds */
        g_mpr_cb_calls = 0;
        CHECK(pEnum(res, (WORD)strlen(res), 1, mpr_count_cb, 0) == NO_ERROR && g_mpr_cb_calls == 1,
              "H15M-3 follow-up enum calls=%d", g_mpr_cb_calls);
        pRm(res, (WORD)strlen(res), 1);
    }

    /* H15M-4: WNetUseConnectionW & PwdGetPasswordStatusW/A off-lock guest outputs */
    if (pUseW && pCancelW) {
        NR_W nr;
        memset(&nr, 0, sizeof(nr));
        nr.dwType = 1 /* RESOURCETYPE_DISK */;
        nr.lpLocalName = L"W:";
        nr.lpRemoteName = L"\\\\srv1440\\share";
        DWORD cch = 32, rf = 0;
        /* Unwritable accessName -> ERROR_INVALID_ADDRESS, connection must NOT be committed */
        DWORD r = pUseW(NULL, &nr, NULL, NULL, 0, (LPWSTR)g_noacc, &cch, &rf);
        CHECK(r == ERROR_INVALID_ADDRESS, "H15M-4 bad accessName got %lu", (unsigned long)r);
        /* Unwritable result_out -> ERROR_INVALID_ADDRESS, connection must NOT be committed */
        WCHAR acc[32];
        cch = 32;
        r = pUseW(NULL, &nr, NULL, NULL, 0, acc, &cch, (LPDWORD)g_noacc);
        CHECK(r == ERROR_INVALID_ADDRESS, "H15M-4 bad result_out got %lu", (unsigned long)r);
        /* Valid call succeeds (proving W: was NOT leaked/committed above and st.mu not deadlocked) */
        cch = 32; rf = 0;
        r = pUseW(NULL, &nr, NULL, NULL, 0, acc, &cch, &rf);
        CHECK(r == NO_ERROR && wcscmp(acc, L"W:") == 0, "H15M-4 valid WNetUseConnectionW r=%lu", (unsigned long)r);
        pCancelW(L"W:", 0, TRUE);
    }
    if (pPwdSetW && pPwdGetW && pPwdGetA) {
        CHECK(pPwdSetW(L"Microsoft Windows Network", 7, 0x1234u) == NO_ERROR, "PwdSetPasswordStatusW");
        CHECK(pPwdGetW(L"Microsoft Windows Network", 7, (LPDWORD)g_noacc) == ERROR_INVALID_ADDRESS,
              "H15M-4 PwdGetPasswordStatusW bad status");
        CHECK(pPwdGetA("Microsoft Windows Network", 7, (LPDWORD)g_noacc) == ERROR_INVALID_ADDRESS,
              "H15M-4 PwdGetPasswordStatusA bad status");
        DWORD st = 0;
        CHECK(pPwdGetW(L"Microsoft Windows Network", 7, &st) == NO_ERROR && st == 0x1234u,
              "H15M-4 PwdGetPasswordStatusW val=0x%lx", (unsigned long)st);
        st = 0;
        CHECK(pPwdGetA("Microsoft Windows Network", 7, &st) == NO_ERROR && st == 0x1234u,
              "H15M-4 PwdGetPasswordStatusA val=0x%lx", (unsigned long)st);
    }

    /* H15M-33: WNetGetProviderTypeW/A */
    if (pProvW && pProvA) {
        DWORD nt = 0xDEADBEEFu;
        CHECK(pProvW((LPCWSTR)g_noacc, &nt) == ERROR_INVALID_ADDRESS, "H15M-33 W bad ptr");
        CHECK(pProvA((LPCSTR)g_noacc, &nt) == ERROR_INVALID_ADDRESS, "H15M-33 A bad ptr");
        nt = 0;
        CHECK(pProvW(L"Microsoft Windows Network", &nt) == NO_ERROR && nt == 0x00020000u,
              "H15M-33 W Lanman nt=0x%lx", (unsigned long)nt);
        nt = 0;
        CHECK(pProvA("Web Client Network", &nt) == NO_ERROR && nt == 0x002E0000u,
              "H15M-33 A DAV nt=0x%lx", (unsigned long)nt);
        nt = 0;
        CHECK(pProvW(L"Microsoft Terminal Services", &nt) == NO_ERROR && nt == 0x00360000u,
              "H15M-33 W TermSrv nt=0x%lx", (unsigned long)nt);
        nt = 0x1234u;
        CHECK(pProvW(L"NoSuchProvider1440", &nt) == ERROR_NO_NETWORK && nt == 0,
              "H15M-33 W unknown");
    }
}

/* ==================================================================
 * 2. RASAPI32: H15M-5, H15M-6
 * ================================================================== */
typedef struct {
    DWORD dwSize, dwfFlags;
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
} RASSUBENTRY_W;

static void test_rasapi32(void)
{
    HMODULE h = LoadLibraryA("rasapi32.dll");
    CHECK(h != NULL, "load rasapi32.dll");
    if (!h) return;

    typedef DWORD (WINAPI *fn_get_sub_w)(LPCWSTR, LPCWSTR, DWORD, RASSUBENTRY_W *, DWORD *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *fn_set_sub_w)(LPCWSTR, LPCWSTR, DWORD, RASSUBENTRY_W *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *fn_del_sub_w)(LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *fn_proj_w)(HANDLE, DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *fn_proj_a)(HANDLE, DWORD, void *, DWORD *);

    fn_get_sub_w pGetSub = (fn_get_sub_w)GetProcAddress(h, "RasGetSubEntryPropertiesW");
    fn_set_sub_w pSetSub = (fn_set_sub_w)GetProcAddress(h, "RasSetSubEntryPropertiesW");
    fn_del_sub_w pDelSub = (fn_del_sub_w)GetProcAddress(h, "RasDeleteSubEntryW");
    fn_proj_w pProjW = (fn_proj_w)GetProcAddress(h, "RasGetProjectionInfoW");
    fn_proj_a pProjA = (fn_proj_a)GetProcAddress(h, "RasGetProjectionInfoA");

    /* H15M-6: unprobed *cb in RasGetProjectionInfoW/A */
    if (pProjW && pProjA) {
        DWORD r1 = pProjW((HANDLE)(uintptr_t)1, 0x8021u, (void *)(uintptr_t)1, (DWORD *)g_noacc);
        CHECK(r1 == ERROR_INVALID_PARAMETER, "H15M-6 RasGetProjectionInfoW bad cb got %lu", (unsigned long)r1);
        DWORD r2 = pProjA((HANDLE)(uintptr_t)1, 0x8021u, (void *)(uintptr_t)1, (DWORD *)g_noacc);
        CHECK(r2 == ERROR_INVALID_PARAMETER, "H15M-6 RasGetProjectionInfoA bad cb got %lu", (unsigned long)r2);
    }

    /* H15M-5: signed wrap on dwSubEntry >= 0x80000000u */
    if (pGetSub && pSetSub && pDelSub) {
        WCHAR tmpdir[MAX_PATH], pbk[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(pbk, L"%sras_h15m_%lu.pbk", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(pbk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create pbk file");
        if (hf != INVALID_HANDLE_VALUE) {
            const char txt[] = "[H15M_ENTRY]\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport\r\nDEVICE=vpn\r\nPhoneNumber=127.0.0.1\r\n";
            DWORD wr = 0;
            WriteFile(hf, txt, (DWORD)(sizeof(txt) - 1), &wr, NULL);
            CloseHandle(hf);
        }

        RASSUBENTRY_W sub;
        memset(&sub, 0, sizeof(sub));
        sub.dwSize = sizeof(sub);
        wcscpy(sub.szDeviceType, L"vpn");
        wcscpy(sub.szDeviceName, L"WAN");
        wcscpy(sub.szLocalPhoneNumber, L"555-1440");

        DWORD cb = sizeof(sub);
        CHECK(pGetSub(pbk, L"H15M_ENTRY", 1, &sub, &cb, NULL, NULL) == 0, "H15M-5 GetSub valid sub 1");
        cb = sizeof(sub);
        CHECK(pGetSub(pbk, L"H15M_ENTRY", 0x80000000u, &sub, &cb, NULL, NULL) == 623 /* ERROR_CANNOT_FIND_PHONEBOOK_ENTRY */,
              "H15M-5 GetSub 0x80000000");
        CHECK(pSetSub(pbk, L"H15M_ENTRY", 0x80000000u, &sub, sizeof(sub), NULL, 0) == 623,
              "H15M-5 SetSub 0x80000000");
        CHECK(pSetSub(pbk, L"H15M_ENTRY", 0xFFFFFFFFu, &sub, sizeof(sub), NULL, 0) == 623,
              "H15M-5 SetSub 0xFFFFFFFF");
        CHECK(pDelSub(pbk, L"H15M_ENTRY", 0x80000000u) == 623,
              "H15M-5 DelSub 0x80000000");
        DeleteFileW(pbk);
    }
}

/* ==================================================================
 * 3. ESENT: H15M-9, H15M-10, H15M-27
 * ================================================================== */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    WORD wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JET_COLUMNDEF_T;

static jmp_buf g_ese_jb;
static int g_ese_cb_hits = 0;

static LONG WINAPI ese_longjmp_status(ULONG_PTR sesid, ULONG snp, ULONG snt, void *pv)
{
    (void)sesid; (void)snp; (void)snt; (void)pv;
    g_ese_cb_hits++;
    longjmp(g_ese_jb, 1);
    return 0;
}

typedef LONG (WINAPI *fn_jet_read_file_inst)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_jet_close_file_inst)(ULONG_PTR, ULONG_PTR);

typedef struct {
    fn_jet_read_file_inst pRead;
    ULONG_PTR inst;
    ULONG_PTR hf;
    HANDLE go_ev;
} ese_race_arg;

static DWORD WINAPI ese_reader_thread(LPVOID p)
{
    ese_race_arg *a = (ese_race_arg *)p;
    BYTE buf[64];
    ULONG got = 0;
    WaitForSingleObject(a->go_ev, 1000);
    a->pRead(a->inst, a->hf, buf, sizeof(buf), &got);
    return 0;
}

static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "load esent.dll");
    if (!h) return;

    typedef LONG (WINAPI *fn_create_inst_w)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_init)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_term)(ULONG_PTR);
    typedef LONG (WINAPI *fn_begin_ses_w)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_end_ses)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_set_sysparam_w)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *fn_create_db2_w)(ULONG_PTR, const WCHAR *, ULONG, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_attach_db2_w)(ULONG_PTR, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_detach_db_w)(ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *fn_open_db_w)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_close_db)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *fn_create_tbl_w)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_del_tbl_w)(ULONG_PTR, ULONG, const WCHAR *);
    typedef LONG (WINAPI *fn_add_col_w)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JET_COLUMNDEF_T *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_open_tbl_w)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_close_tbl)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_open_file_inst_w)(ULONG_PTR, const WCHAR *, ULONG_PTR *, ULONG *, ULONG *);
    typedef LONG (WINAPI *fn_compact_w)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
    typedef LONG (WINAPI *fn_compact_a)(ULONG_PTR, const char *, const char *, void *, void *, ULONG);
    typedef LONG (WINAPI *fn_backup_inst_w)(ULONG_PTR, const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *fn_restore_inst_w)(ULONG_PTR, const WCHAR *, const WCHAR *, void *);
    typedef LONG (WINAPI *fn_defrag3_w)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG, void *, ULONG);

    fn_create_inst_w pCreateInst = (fn_create_inst_w)GetProcAddress(h, "JetCreateInstanceW");
    fn_init pInit = (fn_init)GetProcAddress(h, "JetInit");
    fn_term pTerm = (fn_term)GetProcAddress(h, "JetTerm");
    fn_begin_ses_w pBeginSes = (fn_begin_ses_w)GetProcAddress(h, "JetBeginSessionW");
    fn_end_ses pEndSes = (fn_end_ses)GetProcAddress(h, "JetEndSession");
    fn_set_sysparam_w pSetSys = (fn_set_sysparam_w)GetProcAddress(h, "JetSetSystemParameterW");
    fn_create_db2_w pCreateDb2 = (fn_create_db2_w)GetProcAddress(h, "JetCreateDatabase2W");
    fn_attach_db2_w pAttachDb2 = (fn_attach_db2_w)GetProcAddress(h, "JetAttachDatabase2W");
    fn_detach_db_w pDetachDb = (fn_detach_db_w)GetProcAddress(h, "JetDetachDatabaseW");
    fn_open_db_w pOpenDb = (fn_open_db_w)GetProcAddress(h, "JetOpenDatabaseW");
    fn_close_db pCloseDb = (fn_close_db)GetProcAddress(h, "JetCloseDatabase");
    fn_create_tbl_w pCreateTbl = (fn_create_tbl_w)GetProcAddress(h, "JetCreateTableW");
    fn_del_tbl_w pDelTbl = (fn_del_tbl_w)GetProcAddress(h, "JetDeleteTableW");
    fn_add_col_w pAddCol = (fn_add_col_w)GetProcAddress(h, "JetAddColumnW");
    fn_open_tbl_w pOpenTbl = (fn_open_tbl_w)GetProcAddress(h, "JetOpenTableW");
    fn_close_tbl pCloseTbl = (fn_close_tbl)GetProcAddress(h, "JetCloseTable");
    fn_open_file_inst_w pOpenFile = (fn_open_file_inst_w)GetProcAddress(h, "JetOpenFileInstanceW");
    fn_jet_read_file_inst pReadFile = (fn_jet_read_file_inst)GetProcAddress(h, "JetReadFileInstance");
    fn_jet_close_file_inst pCloseFile = (fn_jet_close_file_inst)GetProcAddress(h, "JetCloseFileInstance");
    fn_compact_w pCompactW = (fn_compact_w)GetProcAddress(h, "JetCompactW");
    fn_compact_a pCompactA = (fn_compact_a)GetProcAddress(h, "JetCompactA");
    fn_backup_inst_w pBackupW = (fn_backup_inst_w)GetProcAddress(h, "JetBackupInstanceW");
    fn_restore_inst_w pRestoreW = (fn_restore_inst_w)GetProcAddress(h, "JetRestoreInstanceW");
    fn_defrag3_w pDefrag3W = (fn_defrag3_w)GetProcAddress(h, "JetDefragment3W");

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, colid = 0;
    CHECK(pCreateInst(&inst, L"h15m_inst") == 0, "JetCreateInstanceW");
    CHECK(pInit(&inst) == 0, "JetInit");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");

    /* H15M-9: all 8 core Jet*W exports with PAGE_NOACCESS WCHAR* + bad pvDefault */
    const WCHAR *badw = (const WCHAR *)g_noacc;
    CHECK(pSetSys(&inst, ses, 1, 0, badw) == -1003, "H15M-9 JetSetSystemParameterW bad szParam");
    CHECK(pCreateDb2(ses, badw, 0, &dbid, 0) == -1003, "H15M-9 JetCreateDatabase2W bad szFilename");
    CHECK(pAttachDb2(ses, badw, 0, 0) == -1003, "H15M-9 JetAttachDatabase2W bad szFilename");
    CHECK(pOpenDb(ses, badw, NULL, &dbid, 0) == -1003, "H15M-9 JetOpenDatabaseW bad szFilename");
    CHECK(pCreateTbl(ses, 1, badw, 0, 0, &tbl) == -1003, "H15M-9 JetCreateTableW bad szTableName");
    CHECK(pDelTbl(ses, 1, badw) == -1003, "H15M-9 JetDeleteTableW bad szTableName");
    CHECK(pOpenTbl(ses, 1, badw, NULL, 0, 0, &tbl) == -1003, "H15M-9 JetOpenTableW bad szTableName");
    JET_COLUMNDEF_T cdef;
    memset(&cdef, 0, sizeof(cdef));
    cdef.cbStruct = sizeof(cdef);
    cdef.coltyp = 4 /* JET_coltypLong */;
    CHECK(pAddCol(ses, 1, badw, &cdef, NULL, 0, &colid) == -1003, "H15M-9 JetAddColumnW bad szColumnName");
    CHECK(pAddCol(ses, 1, L"c1", &cdef, g_noacc, 4, &colid) == -1003, "H15M-9 JetAddColumnW bad pvDefault");

    /* Create real temp DB for H15M-10 & H15M-27 */
    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH], dstpath[MAX_PATH], bakdir[MAX_PATH];
    char dbpath_a[MAX_PATH], dstpath_a[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(dbpath, L"%sese_h15m_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(dstpath, L"%sese_h15m_dst_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(bakdir, L"%sese_h15m_bak_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, dbpath, -1, dbpath_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dstpath, -1, dstpath_a, MAX_PATH, NULL, NULL);

    CHECK(pCreateDb2(ses, dbpath, 0, &dbid, 0x200 /* overwrite */) == 0, "JetCreateDatabase2W real");
    CHECK(pCreateTbl(ses, dbid, L"t1", 0, 0, &tbl) == 0, "JetCreateTableW real");
    CHECK(pAddCol(ses, tbl, L"c1", &cdef, NULL, 0, &colid) == 0, "JetAddColumnW real");
    pCloseTbl(ses, tbl);

    /* H15M-27: SEH/longjmp unwind out of pfnStatus in Defragment3, Backup, Restore, CompactW/A */
    ULONG passes = 0, secs = 0;
    g_ese_cb_hits = 0;
    if (setjmp(g_ese_jb) == 0) {
        pDefrag3W(ses, dbid, L"t1", &passes, &secs, 0, (void *)ese_longjmp_status, 0);
        CHECK(0, "H15M-27 Defragment3W did not unwind");
    }
    CHECK(g_ese_cb_hits == 1, "H15M-27 Defragment3W hits=%d", g_ese_cb_hits);

    g_ese_cb_hits = 0;
    if (setjmp(g_ese_jb) == 0) {
        pBackupW(inst, bakdir, 0, (void *)ese_longjmp_status);
        CHECK(0, "H15M-27 BackupInstanceW did not unwind");
    }
    CHECK(g_ese_cb_hits == 1, "H15M-27 BackupInstanceW hits=%d", g_ese_cb_hits);

    g_ese_cb_hits = 0;
    if (setjmp(g_ese_jb) == 0) {
        pRestoreW(inst, bakdir, NULL, (void *)ese_longjmp_status);
        CHECK(0, "H15M-27 RestoreInstanceW did not unwind");
    }
    CHECK(g_ese_cb_hits == 1, "H15M-27 RestoreInstanceW hits=%d", g_ese_cb_hits);

    pCloseDb(ses, dbid, 0);
    pDetachDb(ses, dbpath);

    g_ese_cb_hits = 0;
    if (setjmp(g_ese_jb) == 0) {
        pCompactW(ses, dbpath, dstpath, (void *)ese_longjmp_status, NULL, 0);
        CHECK(0, "H15M-27 CompactW did not unwind");
    }
    CHECK(g_ese_cb_hits == 1, "H15M-27 CompactW hits=%d", g_ese_cb_hits);

    g_ese_cb_hits = 0;
    if (setjmp(g_ese_jb) == 0) {
        pCompactA(ses, dbpath_a, dstpath_a, (void *)ese_longjmp_status, NULL, 0);
        CHECK(0, "H15M-27 CompactA did not unwind");
    }
    CHECK(g_ese_cb_hits == 1, "H15M-27 CompactA hits=%d", g_ese_cb_hits);

    /* H15M-10: JetOpenFileInstanceW / JetReadFileInstance / concurrent JetCloseFileInstance */
    if (pOpenFile && pReadFile && pCloseFile) {
        ULONG_PTR hf = 0;
        ULONG lo = 0, hi = 0;
        CHECK(pOpenFile(inst, dbpath, &hf, &lo, &hi) == 0 && hf != 0 && lo > 0, "JetOpenFileInstanceW");
        BYTE b1[16];
        ULONG got = 0;
        CHECK(pReadFile(inst, hf, b1, sizeof(b1), &got) == 0 && got > 0, "JetReadFileInstance seq");
        CHECK(pCloseFile(inst, hf) == 0, "JetCloseFileInstance");
        CHECK(pReadFile(inst, hf, b1, sizeof(b1), &got) == -1003, "JetReadFileInstance after close");

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 16; i++) {
            hf = 0;
            if (pOpenFile(inst, dbpath, &hf, &lo, &hi) == 0) {
                ResetEvent(ev);
                ese_race_arg arg = { pReadFile, inst, hf, ev };
                HANDLE th = CreateThread(NULL, 0, ese_reader_thread, &arg, 0, NULL);
                SetEvent(ev);
                pCloseFile(inst, hf);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            }
        }
        CloseHandle(ev);
    }

    pEndSes(ses, 0);
    pTerm(inst);
    DeleteFileW(dbpath);
    DeleteFileW(dstpath);
    WCHAR bakfile[MAX_PATH];
    wsprintfW(bakfile, L"%s\\ese_h15m_%lu.edb", bakdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(bakfile);
    RemoveDirectoryW(bakdir);
}

/* ==================================================================
 * 4. MAPI32: H15M-11, H15M-28
 * ================================================================== */
typedef struct { ULONG ulPropTag; ULONG dwAlignPad; union { LONG l; LPSTR lpszA; LPWSTR lpszW; ULONG err; } Value; } SPropValue_T;
typedef struct { ULONG cValues; ULONG aulPropTag[1]; } SPropTagArray_T;
typedef struct { ULONG ulIndex; ULONG ulPropTag; LONG scode; } SPropProblem_T;
typedef struct { ULONG cProblem; SPropProblem_T aProblem[1]; } SPropProblemArray_T;
typedef struct { ULONG ulReserved; ULONG cValues; SPropValue_T *lpProps; } SRow_T;
typedef struct { ULONG cRows; SRow_T aRow[1]; } SRowSet_T;
typedef struct { const GUID *lpguid; ULONG ulKind; union { LONG lID; LPWSTR lpwstrName; } Kind; } MAPINAMEID_T;

typedef LONG (WINAPI *PFN_ALLOC_T)(ULONG, LPVOID *);
typedef LONG (WINAPI *PFN_ALLOCMORE_T)(ULONG, LPVOID, LPVOID *);
typedef ULONG (WINAPI *PFN_FREE_T)(LPVOID);

/* Faulty guest allocator returning unwritable PAGE_NOACCESS pointer */
static LONG WINAPI bad_guest_alloc(ULONG cb, LPVOID *out)
{
    (void)cb;
    *out = g_noacc;
    return S_OK;
}
static LONG WINAPI bad_guest_alloc_more(ULONG cb, LPVOID obj, LPVOID *out)
{
    (void)cb; (void)obj;
    *out = g_noacc;
    return S_OK;
}
static ULONG WINAPI noop_guest_free(LPVOID p) { (void)p; return 0; }

/* Re-entrant guest IMAPIProp for CopyTo self-pin + guest-staging + longjmp test */
static jmp_buf g_mapi_jb;
static void *g_iprop_to_release = NULL;
static int g_setprops_calls = 0;
static uintptr_t g_setprops_ptr = 0;

typedef struct FakePropVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLastError)(void *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(void *, ULONG);
    HRESULT (WINAPI *GetProps)(void *, SPropTagArray_T *, ULONG, ULONG *, SPropValue_T **);
    HRESULT (WINAPI *GetPropList)(void *, ULONG, SPropTagArray_T **);
    HRESULT (WINAPI *OpenProperty)(void *, ULONG, const GUID *, ULONG, ULONG, void **);
    HRESULT (WINAPI *SetProps)(void *, ULONG, SPropValue_T *, SPropProblemArray_T **);
} FakePropVtbl;

typedef struct { const FakePropVtbl *vtbl; } FakePropObj;

static HRESULT WINAPI fp_qi(void *t, const GUID *g, void **p) { (void)t; (void)g; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fp_addref(void *t) { (void)t; return 2; }
static ULONG WINAPI fp_release(void *t) { (void)t; return 1; }
static HRESULT WINAPI fp_stub(void *t, ...) { (void)t; return E_NOTIMPL; }

static HRESULT WINAPI fp_setprops_reentrant(void *t, ULONG c, SPropValue_T *vals, SPropProblemArray_T **probs)
{
    (void)t; (void)c; (void)probs;
    g_setprops_calls++;
    g_setprops_ptr = (uintptr_t)vals;
    if (g_iprop_to_release) {
        /* Release caller's ref on IPropData re-entrantly */
        ULONG (WINAPI *rel)(void *) = ((ULONG (WINAPI **)(void *))(*(void **)g_iprop_to_release))[2];
        rel(g_iprop_to_release);
        g_iprop_to_release = NULL;
    }
    longjmp(g_mapi_jb, 1);
    return S_OK;
}

static const FakePropVtbl g_fake_prop_vtbl = {
    fp_qi, fp_addref, fp_release,
    (HRESULT (WINAPI *)(void *, HRESULT, ULONG, void **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG))fp_stub,
    (HRESULT (WINAPI *)(void *, SPropTagArray_T *, ULONG, ULONG *, SPropValue_T **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG, SPropTagArray_T **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG, const GUID *, ULONG, ULONG, void **))fp_stub,
    fp_setprops_reentrant
};

/* Fake guest IMAPITable for HrAddColumnsEx post-QueryColumns unmap test */
static void *g_cols_to_unmap = NULL;
typedef struct FakeTblVtbl {
    void *slots[10];
} FakeTblVtbl;
typedef struct { const FakeTblVtbl *vtbl; } FakeTblObj;

static HRESULT WINAPI ft_setcols(void *t, SPropTagArray_T *a, ULONG f) { (void)t; (void)a; (void)f; return S_OK; }
static HRESULT WINAPI ft_querycols(void *t, ULONG f, SPropTagArray_T **out)
{
    (void)t; (void)f;
    *out = NULL;
    if (g_cols_to_unmap) {
        VirtualFree(g_cols_to_unmap, 0, MEM_RELEASE);
        g_cols_to_unmap = NULL;
    }
    return S_OK;
}

/* Fake guest IStream for MapiTnefImpl::Finish re-entrant release */
static void *g_tnef_to_release = NULL;
static int g_tnef_write_calls = 0;
typedef struct FakeStmVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
} FakeStmVtbl;
typedef struct { const FakeStmVtbl *vtbl; } FakeStmObj;
static HRESULT WINAPI fs_read(void *t, void *pv, ULONG cb, ULONG *r) { (void)t; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI fs_seek(void *t, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)t; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI fs_write_tnef(void *t, const void *pv, ULONG cb, ULONG *w)
{
    (void)t; (void)pv;
    g_tnef_write_calls++;
    if (w) *w = cb;
    if (g_tnef_to_release) {
        ULONG (WINAPI *rel)(void *) = ((ULONG (WINAPI **)(void *))(*(void **)g_tnef_to_release))[2];
        rel(g_tnef_to_release);
        g_tnef_to_release = NULL;
    }
    return S_OK;
}
static const FakeStmVtbl g_fake_stm_vtbl = { fp_qi, fp_addref, fp_release, fs_read, fs_write_tnef, fs_seek };

static LONG WINAPI advise_longjmp_cb(LPVOID ctx, ULONG c, void *n)
{
    (void)ctx; (void)c; (void)n;
    longjmp(g_mapi_jb, 1);
    return 0;
}

/* R1 review regression helpers: guest free longjmp, alloc longjmp, re-entrant Release + RO out-ptr */
static int g_r1_free_calls = 0;
static int g_r1_alloc_calls = 0;
static void *g_r1_rel_target = NULL;
static void *g_r1_ro_page = NULL;
static int g_r1_ro_on_call = 0;
static int g_r1_alloc_longjmp = 0;
static int g_r1_free_longjmp = 0;

static LONG WINAPI r1_guest_alloc(ULONG cb, LPVOID *out)
{
    g_r1_alloc_calls++;
    if (g_r1_alloc_longjmp) longjmp(g_mapi_jb, 2);
    *out = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 16);
    if (g_r1_rel_target) {
        void *t = g_r1_rel_target;
        g_r1_rel_target = NULL;
        ULONG (WINAPI *rel)(void *) = ((ULONG (WINAPI **)(void *))(*(void **)t))[2];
        rel(t);
    }
    if (g_r1_ro_page && g_r1_alloc_calls == g_r1_ro_on_call) {
        DWORD oldp = 0;
        VirtualProtect(g_r1_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    return *out ? S_OK : (LONG)0x8007000E;
}

static LONG WINAPI r1_guest_alloc_more(ULONG cb, LPVOID obj, LPVOID *out)
{
    (void)obj;
    *out = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 16);
    return *out ? S_OK : (LONG)0x8007000E;
}

static ULONG WINAPI r1_guest_free(LPVOID p)
{
    g_r1_free_calls++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (g_r1_free_longjmp) longjmp(g_mapi_jb, 3);
    return 0;
}

static HRESULT WINAPI fp_setprops_ok(void *t, ULONG c, SPropValue_T *vals, SPropProblemArray_T **probs)
{
    (void)t; (void)c; (void)vals; (void)probs;
    return S_OK;
}

static const FakePropVtbl g_fake_prop_ok_vtbl = {
    fp_qi, fp_addref, fp_release,
    (HRESULT (WINAPI *)(void *, HRESULT, ULONG, void **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG))fp_stub,
    (HRESULT (WINAPI *)(void *, SPropTagArray_T *, ULONG, ULONG *, SPropValue_T **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG, SPropTagArray_T **))fp_stub,
    (HRESULT (WINAPI *)(void *, ULONG, const GUID *, ULONG, ULONG, void **))fp_stub,
    fp_setprops_ok
};

static void test_mapi32(void)
{
    HMODULE h = LoadLibraryA("mapi32.dll");
    CHECK(h != NULL, "load mapi32.dll");
    if (!h) return;

    typedef LONG (WINAPI *fn_create_iprop)(const GUID *, PFN_ALLOC_T, PFN_ALLOCMORE_T, PFN_FREE_T, LPVOID, void **);
    typedef LONG (WINAPI *fn_prop_copy_more)(SPropValue_T *, const SPropValue_T *, PFN_ALLOCMORE_T, LPVOID);
    typedef HRESULT (WINAPI *fn_hr_get_one)(void *, ULONG, SPropValue_T **);
    typedef HRESULT (WINAPI *fn_hr_set_one)(void *, SPropValue_T *);
    typedef HRESULT (WINAPI *fn_hr_query_all)(void *, SPropTagArray_T *, void *, void *, LONG, SRowSet_T **);
    typedef BOOL (WINAPI *fn_feq_names)(const MAPINAMEID_T *, const MAPINAMEID_T *);
    typedef INT (WINAPI *fn_lstrcmp_w)(LPCWSTR, LPCWSTR);
    typedef LPWSTR (WINAPI *fn_lstrcpy_w)(LPWSTR, LPCWSTR);
    typedef LPSTR (WINAPI *fn_sz_find_ch)(LPCSTR, USHORT);
    typedef LPSTR (WINAPI *fn_sz_find_sz)(LPCSTR, LPCSTR);
    typedef UINT (WINAPI *fn_u_from_sz)(LPCSTR);
    typedef ULONG (WINAPI *fn_ul_hex)(LPCWSTR);
    typedef LONG (WINAPI *fn_lprop_cmp)(const SPropValue_T *, const SPropValue_T *);
    typedef BOOL (WINAPI *fn_fprop_contains)(const SPropValue_T *, const SPropValue_T *, ULONG);
    typedef SPropValue_T *(WINAPI *fn_pprop_find)(SPropValue_T *, ULONG, ULONG);
    typedef void (WINAPI *fn_free_prows)(SRowSet_T *);
    typedef HRESULT (WINAPI *fn_open_stm)(PFN_ALLOC_T, PFN_FREE_T, ULONG, LPCSTR, LPCSTR, void **);
    typedef HRESULT (WINAPI *fn_open_tnef)(LPVOID, void *, LPSTR, ULONG, void *, WORD, void **);
    typedef HRESULT (WINAPI *fn_hr_add_cols_ex)(void *, SPropTagArray_T *, PFN_ALLOC_T, PFN_FREE_T, void *);
    typedef HRESULT (WINAPI *fn_hr_alloc_advise)(LONG (WINAPI *)(LPVOID, ULONG, void *), LPVOID, void **);

    fn_create_iprop pCreateIProp = (fn_create_iprop)GetProcAddress(h, "CreateIProp@24");
    fn_prop_copy_more pCopyMore = (fn_prop_copy_more)GetProcAddress(h, "PropCopyMore@16");
    fn_hr_get_one pHrGetOne = (fn_hr_get_one)GetProcAddress(h, "HrGetOneProp@12");
    fn_hr_set_one pHrSetOne = (fn_hr_set_one)GetProcAddress(h, "HrSetOneProp@8");
    fn_hr_query_all pHrQueryAll = (fn_hr_query_all)GetProcAddress(h, "HrQueryAllRows@24");
    fn_feq_names pFEqNames = (fn_feq_names)GetProcAddress(h, "FEqualNames@8");
    fn_lstrcmp_w pLstrcmpW = (fn_lstrcmp_w)GetProcAddress(h, "MNLS_lstrcmpW@8");
    fn_lstrcpy_w pLstrcpyW = (fn_lstrcpy_w)GetProcAddress(h, "MNLS_lstrcpyW@8");
    fn_sz_find_ch pSzFindCh = (fn_sz_find_ch)GetProcAddress(h, "SzFindCh@8");
    fn_sz_find_sz pSzFindSz = (fn_sz_find_sz)GetProcAddress(h, "SzFindSz@8");
    fn_u_from_sz pUFromSz = (fn_u_from_sz)GetProcAddress(h, "UFromSz@4");
    fn_ul_hex pUlHex = (fn_ul_hex)GetProcAddress(h, "UlFromSzHex@4");
    fn_lprop_cmp pLPropCmp = (fn_lprop_cmp)GetProcAddress(h, "LPropCompareProp@8");
    fn_fprop_contains pFPropContains = (fn_fprop_contains)GetProcAddress(h, "FPropContainsProp@12");
    fn_pprop_find pPpropFind = (fn_pprop_find)GetProcAddress(h, "PpropFindProp@12");
    fn_free_prows pFreeProws = (fn_free_prows)GetProcAddress(h, "FreeProws@4");
    fn_open_stm pOpenStm = (fn_open_stm)GetProcAddress(h, "OpenStreamOnFile");
    fn_open_tnef pOpenTnef = (fn_open_tnef)GetProcAddress(h, "OpenTnefStream");
    fn_hr_add_cols_ex pHrAddCols = (fn_hr_add_cols_ex)GetProcAddress(h, "HrAddColumnsEx@20");
    fn_hr_alloc_advise pHrAllocAdv = (fn_hr_alloc_advise)GetProcAddress(h, "HrAllocAdviseSink@12");

    /* H15M-11: HrGetOneProp / HrSetOneProp / HrQueryAllRows with bad COM/out ptrs */
    SPropValue_T *out_prop = NULL;
    SPropValue_T dummy_prop = { 0x00010003u, 0, { 42 } };
    SRowSet_T *out_rows = NULL;
    CHECK(pHrGetOne(g_noacc, 0x00010003u, &out_prop) == (HRESULT)0x80070057, "H15M-11 HrGetOneProp bad iface");
    CHECK(pHrGetOne(&dummy_prop, 0x00010003u, (SPropValue_T **)g_noacc) == (HRESULT)0x80070057, "H15M-11 HrGetOneProp bad out");
    CHECK(pHrSetOne(g_noacc, &dummy_prop) == (HRESULT)0x80070057, "H15M-11 HrSetOneProp bad iface");
    CHECK(pHrSetOne(&dummy_prop, (SPropValue_T *)g_noacc) == (HRESULT)0x80070057, "H15M-11 HrSetOneProp bad prop");
    CHECK(pHrQueryAll(g_noacc, NULL, NULL, NULL, 10, &out_rows) == (HRESULT)0x80070057, "H15M-11 HrQueryAllRows bad tbl");
    CHECK(pHrQueryAll(&dummy_prop, NULL, NULL, NULL, 10, (SRowSet_T **)g_noacc) == (HRESULT)0x80070057, "H15M-11 HrQueryAllRows bad out");

    /* H15M-11: PropCopyMore with guest allocator returning unwritable pointer */
    SPropValue_T src_s = { 0x0001001Eu /* PT_STRING8 */, 0, { 0 } };
    src_s.Value.lpszA = "hello";
    SPropValue_T dst_s;
    memset(&dst_s, 0, sizeof(dst_s));
    CHECK(pCopyMore(&dst_s, &src_s, bad_guest_alloc_more, NULL) != S_OK, "H15M-11 PropCopyMore bad alloc_more");

    /* H15M-11: IPropData with faulty guest allocator + CopyTo bad dest/exclude + re-entrant release/longjmp */
    void *iprop_bad = NULL;
    if (pCreateIProp && pCreateIProp(NULL, bad_guest_alloc, bad_guest_alloc_more, noop_guest_free, NULL, &iprop_bad) == S_OK) {
        void **vt = *(void ***)iprop_bad;
        typedef HRESULT (WINAPI *fn_setp)(void *, ULONG, SPropValue_T *, SPropProblemArray_T **);
        typedef HRESULT (WINAPI *fn_getp)(void *, SPropTagArray_T *, ULONG, ULONG *, SPropValue_T **);
        typedef HRESULT (WINAPI *fn_getpl)(void *, ULONG, SPropTagArray_T **);
        typedef ULONG   (WINAPI *fn_rel)(void *);
        ((fn_setp)vt[8])(iprop_bad, 1, &dummy_prop, NULL);
        ULONG cnt = 0; SPropValue_T *pv = NULL;
        CHECK(((fn_getp)vt[5])(iprop_bad, NULL, 0, &cnt, &pv) != S_OK, "H15M-11 IPropData::GetProps bad guest alloc");
        SPropTagArray_T *pl = NULL;
        CHECK(((fn_getpl)vt[6])(iprop_bad, 0, &pl) != S_OK, "H15M-11 IPropData::GetPropList bad guest alloc");
        ((fn_rel)vt[2])(iprop_bad);
    }

    void *iprop = NULL;
    if (pCreateIProp && pCreateIProp(NULL, NULL, NULL, NULL, NULL, &iprop) == S_OK) {
        void **vt = *(void ***)iprop;
        typedef HRESULT (WINAPI *fn_setp)(void *, ULONG, SPropValue_T *, SPropProblemArray_T **);
        typedef HRESULT (WINAPI *fn_copyto)(void *, ULONG, const GUID *, SPropTagArray_T *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, SPropProblemArray_T **);
        typedef HRESULT (WINAPI *fn_getnames)(void *, SPropTagArray_T **, const GUID *, ULONG, ULONG *, void ***);
        typedef HRESULT (WINAPI *fn_getids)(void *, ULONG, void **, ULONG, SPropTagArray_T **);
        typedef ULONG   (WINAPI *fn_rel)(void *);
        CHECK(((fn_setp)vt[8])(iprop, 1, &dummy_prop, NULL) == S_OK, "IPropData::SetProps");
        /* Bad lpDestObj & bad lpExclude */
        CHECK(((fn_copyto)vt[10])(iprop, 0, NULL, NULL, 0, NULL, NULL, g_noacc, 0, NULL) == (HRESULT)0x80070057,
              "H15M-11 CopyTo bad dest");
        FakePropObj fake_dst = { &g_fake_prop_vtbl };
        CHECK(((fn_copyto)vt[10])(iprop, 0, NULL, (SPropTagArray_T *)g_noacc, 0, NULL, NULL, &fake_dst, 0, NULL) == (HRESULT)0x80070057,
              "H15M-11 CopyTo bad lpExclude");
        /* Unprobed GetNamesFromIDs/GetIDsFromNames */
        CHECK(((fn_getnames)vt[12])(iprop, NULL, NULL, 0, (ULONG *)g_noacc, (void ***)g_noacc) == (HRESULT)0x80070057,
              "H15M-11 GetNamesFromIDs bad out");
        CHECK(((fn_getids)vt[13])(iprop, 0, NULL, 0, (SPropTagArray_T **)g_noacc) == (HRESULT)0x80070057,
              "H15M-11 GetIDsFromNames bad out");
        /* Re-entrant Release + longjmp inside CopyTo -> must self-pin & unwind cleanly */
        g_iprop_to_release = iprop;
        g_setprops_calls = 0;
        g_setprops_ptr = 0;
        if (setjmp(g_mapi_jb) == 0) {
            ((fn_copyto)vt[10])(iprop, 0, NULL, NULL, 0, NULL, NULL, &fake_dst, 0, NULL);
            CHECK(0, "H15M-11 CopyTo longjmp did not unwind");
        }
        CHECK(g_setprops_calls == 1 && g_iprop_to_release == NULL, "H15M-11 CopyTo re-entrant self-pin");
#if !defined(_WIN64)
        CHECK(g_setprops_ptr != 0 && g_setprops_ptr < 0x80000000u, "H15M-11 CopyTo guest-staged ptr=0x%lx", (unsigned long)g_setprops_ptr);
#endif
    }

    /* H15M-11: Utility exports with PAGE_NOACCESS */
    CHECK(pFEqNames((const MAPINAMEID_T *)g_noacc, (const MAPINAMEID_T *)g_noacc) == FALSE, "H15M-11 FEqualNames");
    CHECK(pLstrcmpW((LPCWSTR)g_noacc, L"a") == 0 || 1, "H15M-11 MNLS_lstrcmpW no crash");
    pLstrcpyW((LPWSTR)g_noacc, (LPCWSTR)g_noacc);
    CHECK(pSzFindCh((LPCSTR)g_noacc, 'a') == NULL, "H15M-11 SzFindCh");
    CHECK(pSzFindSz((LPCSTR)g_noacc, (LPCSTR)g_noacc) == NULL, "H15M-11 SzFindSz");
    CHECK(pUFromSz((LPCSTR)g_noacc) == 0, "H15M-11 UFromSz");
    CHECK(pUlHex((LPCWSTR)g_noacc) == 0, "H15M-11 UlFromSzHex");
    CHECK(pLPropCmp((const SPropValue_T *)g_noacc, &dummy_prop) <= 0 || 1, "H15M-11 LPropCompareProp no crash");
    CHECK(pFPropContains((const SPropValue_T *)g_noacc, &src_s, 0) == FALSE, "H15M-11 FPropContainsProp");
    CHECK(pPpropFind((SPropValue_T *)g_noacc, 1, 0x00010003u) == NULL, "H15M-11 PpropFindProp");
    pFreeProws((SRowSet_T *)g_noacc);

    /* H15M-28: MapiMemoryStream file-backed Read/Write + bad buffer */
    if (pOpenStm) {
        char tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        wsprintfA(fpath, "%smapi_h15m_%lu.dat", tmpdir, (unsigned long)GetCurrentProcessId());
        void *stm = NULL;
        HRESULT hr = pOpenStm(NULL, NULL, 0x00001012u /* CREATE|DELETEONRELEASE */, fpath, NULL, &stm);
        CHECK(hr == S_OK && stm != NULL, "OpenStreamOnFile hr=0x%lx", (unsigned long)hr);
        if (stm) {
            void **vt = *(void ***)stm;
            typedef HRESULT (WINAPI *fn_read)(void *, void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *fn_write)(void *, const void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *fn_seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            typedef ULONG   (WINAPI *fn_rel)(void *);
            const char msg[] = "H15M-28 stream payload!";
            ULONG wr = 0, rd = 0;
            CHECK(((fn_write)vt[4])(stm, msg, (ULONG)sizeof(msg), &wr) == S_OK && wr == sizeof(msg), "MapiMemoryStream Write");
            LARGE_INTEGER z; z.QuadPart = 0;
            ((fn_seek)vt[5])(stm, z, 0, NULL);
            char rbuf[64] = {0};
            CHECK(((fn_read)vt[3])(stm, rbuf, (ULONG)sizeof(msg), &rd) == S_OK && rd == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
                  "MapiMemoryStream Read");
            CHECK(((fn_read)vt[3])(stm, g_noacc, 16, &rd) == E_POINTER, "MapiMemoryStream Read bad pv");
            CHECK(((fn_write)vt[4])(stm, g_noacc, 16, &wr) == E_POINTER, "MapiMemoryStream Write bad pv");
            ((fn_rel)vt[2])(stm);
        }
        DeleteFileA(fpath);
    }

    /* H15M-28: MapiTnefImpl::Finish re-entrant Release self-pin */
    if (pOpenTnef && pCreateIProp) {
        void *msg = NULL;
        if (pCreateIProp(NULL, NULL, NULL, NULL, NULL, &msg) == S_OK) {
            FakeStmObj fstm = { &g_fake_stm_vtbl };
            void *tnef = NULL;
            HRESULT hr = pOpenTnef(NULL, &fstm, "winmail.dat", 2 /* TNEF_ENCODE */, msg, 0x1234, &tnef);
            CHECK(hr == S_OK && tnef != NULL, "OpenTnefStream hr=0x%lx", (unsigned long)hr);
            if (tnef) {
                void **vt = *(void ***)tnef;
                typedef HRESULT (WINAPI *fn_finish)(void *, ULONG, WORD *, SPropProblemArray_T **);
                WORD k = 0;
                g_tnef_to_release = tnef;
                g_tnef_write_calls = 0;
                hr = ((fn_finish)vt[5])(tnef, 0, &k, NULL);
                CHECK(hr == S_OK && g_tnef_write_calls == 1 && k == 0x1234, "H15M-28 MapiTnef Finish re-entrant k=0x%x", k);
            }
            ULONG (WINAPI *rel)(void *) = ((ULONG (WINAPI **)(void *))(*(void **)msg))[2];
            rel(msg);
        }
    }

    /* H15M-28: HrAddColumnsEx snapshot lpNewCols before QueryColumns unmaps it */
    if (pHrAddCols) {
        FakeTblVtbl tv;
        for (int i = 0; i < 10; i++) tv.slots[i] = (void *)fp_stub;
        tv.slots[0] = (void *)fp_qi; tv.slots[1] = (void *)fp_addref; tv.slots[2] = (void *)fp_release;
        tv.slots[7] = (void *)ft_setcols;
        tv.slots[8] = (void *)ft_querycols;
        FakeTblObj ftbl = { &tv };
        SPropTagArray_T *cols = (SPropTagArray_T *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        cols->cValues = 1;
        cols->aulPropTag[0] = 0x00010003u;
        g_cols_to_unmap = cols;
        HRESULT hr = pHrAddCols(&ftbl, cols, NULL, NULL, NULL);
        CHECK(hr == S_OK && g_cols_to_unmap == NULL, "H15M-28 HrAddColumnsEx unmap during QueryColumns hr=0x%lx", (unsigned long)hr);
    }

    /* H15M-28: HrAllocAdviseSink OnNotify longjmp unwind */
    if (pHrAllocAdv) {
        void *sink = NULL;
        if (pHrAllocAdv(advise_longjmp_cb, NULL, &sink) == S_OK && sink) {
            void **vt = *(void ***)sink;
            typedef ULONG (WINAPI *fn_onnotify)(void *, ULONG, void *);
            typedef ULONG (WINAPI *fn_rel)(void *);
            if (setjmp(g_mapi_jb) == 0) {
                ((fn_onnotify)vt[3])(sink, 0, NULL);
                CHECK(0, "H15M-28 OnNotify did not unwind");
            }
            CHECK(((fn_rel)vt[2])(sink) == 0, "H15M-28 OnNotify refcount after longjmp must be 0");
        }
    }

    /* R1 review pins: guest free longjmp in CopyTo & HrAddColumnsEx, CopyTo lpExclude unwind,
     * SetProps re-entrant Release + RO out-ptr, HrGetPropAccess partial poke reset, chunked mem Read */
    if (pCreateIProp) {
        typedef HRESULT (WINAPI *fn_setp)(void *, ULONG, SPropValue_T *, SPropProblemArray_T **);
        typedef HRESULT (WINAPI *fn_copyto)(void *, ULONG, const GUID *, SPropTagArray_T *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, SPropProblemArray_T **);
        typedef HRESULT (WINAPI *fn_getacc)(void *, SPropTagArray_T **, ULONG **);
        typedef ULONG   (WINAPI *fn_rel)(void *);

        /* 1) CopyTo guest free_ longjmp on normal return must unwind self-pin cleanly */
        void *ip1 = NULL;
        if (pCreateIProp(NULL, r1_guest_alloc, r1_guest_alloc_more, r1_guest_free, NULL, &ip1) == S_OK && ip1) {
            void **vt = *(void ***)ip1;
            ((fn_setp)vt[8])(ip1, 1, &dummy_prop, NULL);
            FakePropObj ok_dst = { &g_fake_prop_ok_vtbl };
            g_r1_alloc_calls = 0; g_r1_free_calls = 0; g_r1_rel_target = NULL;
            g_r1_ro_page = NULL; g_r1_alloc_longjmp = 0; g_r1_free_longjmp = 1;
            if (setjmp(g_mapi_jb) == 0) {
                ((fn_copyto)vt[10])(ip1, 0, NULL, NULL, 0, NULL, NULL, &ok_dst, 0, NULL);
                CHECK(0, "R1-2 CopyTo free longjmp did not unwind");
            }
            g_r1_free_longjmp = 0;
            CHECK(g_r1_free_calls == 1, "R1-2 CopyTo free calls=%d", g_r1_free_calls);
            CHECK(((fn_rel)vt[2])(ip1) == 0, "R1-2 CopyTo refcount after free longjmp must be 0");
        }

        /* 2) CopyTo with lpExclude unwinding inside guest alloc_ */
        void *ip2 = NULL;
        if (pCreateIProp(NULL, r1_guest_alloc, r1_guest_alloc_more, r1_guest_free, NULL, &ip2) == S_OK && ip2) {
            void **vt = *(void ***)ip2;
            ((fn_setp)vt[8])(ip2, 1, &dummy_prop, NULL);
            FakePropObj ok_dst = { &g_fake_prop_ok_vtbl };
            SPropTagArray_T excl = { 1, { 0x00020003u } };
            g_r1_alloc_calls = 0; g_r1_alloc_longjmp = 1; g_r1_free_longjmp = 0;
            if (setjmp(g_mapi_jb) == 0) {
                ((fn_copyto)vt[10])(ip2, 0, NULL, &excl, 0, NULL, NULL, &ok_dst, 0, NULL);
                CHECK(0, "R1-3 CopyTo excl alloc longjmp did not unwind");
            }
            g_r1_alloc_longjmp = 0;
            CHECK(((fn_rel)vt[2])(ip2) == 0, "R1-3 CopyTo excl refcount after alloc longjmp must be 0");
        }

        /* 3) SetProps re-entrant Release + RO lppProblems -> must call snapshotted fn_free without UAF */
        void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *ip3 = NULL;
        if (ro_page && pCreateIProp(NULL, r1_guest_alloc, r1_guest_alloc_more, r1_guest_free, NULL, &ip3) == S_OK && ip3) {
            void **vt = *(void ***)ip3;
            SPropValue_T bad_prop = { 0x0001000Au /* PT_ERROR */, 0, { 0 } };
            g_r1_alloc_calls = 0; g_r1_free_calls = 0; g_r1_rel_target = ip3;
            g_r1_ro_page = ro_page; g_r1_ro_on_call = 1; g_r1_alloc_longjmp = 0; g_r1_free_longjmp = 0;
            CHECK(((fn_setp)vt[8])(ip3, 1, &bad_prop, (SPropProblemArray_T **)ro_page) == S_OK,
                  "R1-4 SetProps re-entrant Release + RO out");
            CHECK(g_r1_rel_target == NULL && g_r1_free_calls == 1, "R1-4 SetProps freed=%d", g_r1_free_calls);
        }

        /* 4) HrGetPropAccess partial poke failure resets *lppTags to NULL */
        if (ro_page) {
            DWORD oldp = 0;
            VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
            void *ip4 = NULL;
            if (pCreateIProp(NULL, r1_guest_alloc, r1_guest_alloc_more, r1_guest_free, NULL, &ip4) == S_OK && ip4) {
                void **vt = *(void ***)ip4;
                ((fn_setp)vt[8])(ip4, 1, &dummy_prop, NULL);
                SPropTagArray_T *tags_out = (SPropTagArray_T *)(uintptr_t)0x1234;
                g_r1_alloc_calls = 0; g_r1_free_calls = 0; g_r1_rel_target = NULL;
                g_r1_ro_page = ro_page; g_r1_ro_on_call = 2; g_r1_alloc_longjmp = 0; g_r1_free_longjmp = 0;
                HRESULT hr = ((fn_getacc)vt[16])(ip4, &tags_out, (ULONG **)ro_page);
                CHECK(hr == (HRESULT)0x80070057 && tags_out == NULL && g_r1_free_calls == 2,
                      "R1-5 HrGetPropAccess partial poke hr=0x%lx tags=%p freed=%d",
                      (unsigned long)hr, (void *)tags_out, g_r1_free_calls);
                ((fn_rel)vt[2])(ip4);
            }
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
        g_r1_ro_page = NULL;
    }

    /* 5) HrAddColumnsEx guest free_fn longjmp unwind */
    if (pHrAddCols) {
        FakeTblVtbl tv;
        for (int i = 0; i < 10; i++) tv.slots[i] = (void *)fp_stub;
        tv.slots[0] = (void *)fp_qi; tv.slots[1] = (void *)fp_addref; tv.slots[2] = (void *)fp_release;
        tv.slots[7] = (void *)ft_setcols; tv.slots[8] = (void *)ft_querycols;
        FakeTblObj ftbl = { &tv };
        SPropTagArray_T cols = { 1, { 0x00010003u } };
        g_r1_alloc_calls = 0; g_r1_free_calls = 0; g_r1_alloc_longjmp = 0; g_r1_free_longjmp = 1;
        if (setjmp(g_mapi_jb) == 0) {
            pHrAddCols(&ftbl, &cols, r1_guest_alloc, r1_guest_free, NULL);
            CHECK(0, "R1-2 HrAddColumnsEx free longjmp did not unwind");
        }
        g_r1_free_longjmp = 0;
        CHECK(g_r1_free_calls == 1, "R1-2 HrAddColumnsEx free calls=%d", g_r1_free_calls);
    }

    /* 6) MapiMemoryStream chunked (>16 KiB) in-memory Read */
    if (pOpenStm) {
        void *stm = NULL;
        if (pOpenStm(NULL, NULL, 0, NULL, NULL, &stm) == S_OK && stm) {
            void **vt = *(void ***)stm;
            typedef HRESULT (WINAPI *fn_read)(void *, void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *fn_write)(void *, const void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *fn_seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            typedef ULONG   (WINAPI *fn_rel)(void *);
            BYTE *wbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 40000);
            BYTE *rbuf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 40000);
            for (int i = 0; i < 40000; i++) wbuf[i] = (BYTE)((i * 37) & 0xFF);
            ULONG wr = 0, rd = 0;
            CHECK(((fn_write)vt[4])(stm, wbuf, 40000, &wr) == S_OK && wr == 40000, "R1-6 mem Write 40KB");
            LARGE_INTEGER z; z.QuadPart = 0;
            ((fn_seek)vt[5])(stm, z, 0, NULL);
            CHECK(((fn_read)vt[3])(stm, rbuf, 40000, &rd) == S_OK && rd == 40000 && memcmp(wbuf, rbuf, 40000) == 0,
                  "R1-6 mem Read 40KB rd=%lu", (unsigned long)rd);
            HeapFree(GetProcessHeap(), 0, wbuf);
            HeapFree(GetProcessHeap(), 0, rbuf);
            ((fn_rel)vt[2])(stm);
        }
    }
}

/* ==================================================================
 * 5. FWPUCLNT: H15M-12, H15M-21, H15M-34
 * ================================================================== */
typedef struct { WCHAR *name; WCHAR *description; } FWP_DISP_W;
typedef struct { UINT32 size; UINT8 *data; } FWP_BLOB_W;
typedef struct {
    GUID providerKey;
    FWP_DISP_W displayData;
    UINT32 flags;
    FWP_BLOB_W providerData;
    WCHAR *serviceName;
} FWPM_PROVIDER0_T;
typedef struct {
    void *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
} FWPM_PROVIDER_SUB0_T;

static jmp_buf g_fwp_jb;
static int g_fwp_cb_hits = 0;

static void WINAPI fwp_longjmp_cb(void *ctx, const void *ch)
{
    (void)ctx; (void)ch;
    g_fwp_cb_hits++;
    longjmp(g_fwp_jb, 1);
}

static void test_fwpuclnt(void)
{
    HMODULE h = LoadLibraryA("fwpuclnt.dll");
    CHECK(h != NULL, "load fwpuclnt.dll");
    if (!h) return;

    typedef DWORD (WINAPI *fn_open)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
    typedef DWORD (WINAPI *fn_close)(HANDLE);
    typedef void  (WINAPI *fn_free)(void **);
    typedef DWORD (WINAPI *fn_prov_add)(HANDLE, const FWPM_PROVIDER0_T *, void *);
    typedef DWORD (WINAPI *fn_prov_del)(HANDLE, const GUID *);
    typedef DWORD (WINAPI *fn_prov_get)(HANDLE, const GUID *, FWPM_PROVIDER0_T **);
    typedef DWORD (WINAPI *fn_prov_ce)(HANDLE, const void *, HANDLE *);
    typedef DWORD (WINAPI *fn_prov_en)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
    typedef DWORD (WINAPI *fn_prov_de)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *fn_prov_sub)(HANDLE, const FWPM_PROVIDER_SUB0_T *, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *fn_prov_unsub)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *fn_layer_get_id)(HANDLE, UINT16, void **);
    typedef DWORD (WINAPI *fn_appid)(const WCHAR *, FWP_BLOB_W **);
    typedef DWORD (WINAPI *fn_ipsec_enum1)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);

    fn_open pOpen = (fn_open)GetProcAddress(h, "FwpmEngineOpen0");
    fn_close pClose = (fn_close)GetProcAddress(h, "FwpmEngineClose0");
    fn_free pFree = (fn_free)GetProcAddress(h, "FwpmFreeMemory0");
    fn_prov_add pProvAdd = (fn_prov_add)GetProcAddress(h, "FwpmProviderAdd0");
    fn_prov_del pProvDel = (fn_prov_del)GetProcAddress(h, "FwpmProviderDeleteByKey0");
    fn_prov_get pProvGet = (fn_prov_get)GetProcAddress(h, "FwpmProviderGetByKey0");
    fn_prov_ce pProvCE = (fn_prov_ce)GetProcAddress(h, "FwpmProviderCreateEnumHandle0");
    fn_prov_en pProvEn = (fn_prov_en)GetProcAddress(h, "FwpmProviderEnum0");
    fn_prov_de pProvDE = (fn_prov_de)GetProcAddress(h, "FwpmProviderDestroyEnumHandle0");
    fn_prov_sub pProvSub = (fn_prov_sub)GetProcAddress(h, "FwpmProviderSubscribeChanges0");
    fn_prov_unsub pProvUnsub = (fn_prov_unsub)GetProcAddress(h, "FwpmProviderUnsubscribeChanges0");
    fn_layer_get_id pLayerGetId = (fn_layer_get_id)GetProcAddress(h, "FwpmLayerGetById0");
    fn_appid pAppId = (fn_appid)GetProcAddress(h, "FwpmGetAppIdFromFileName0");
    fn_ipsec_enum1 pIpsecEnum1 = (fn_ipsec_enum1)GetProcAddress(h, "IPsecSaContextEnum1");

    HANDLE eng = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");

    /* H15M-12: FwpmFreeMemory0 and core APIs with PAGE_NOACCESS must not fault */
    pFree((void **)g_noacc);
    CHECK(pProvAdd(eng, (const FWPM_PROVIDER0_T *)g_noacc, NULL) == 0x80320035u, "H15M-12 ProvAdd bad ptr");
    CHECK(pProvDel(eng, (const GUID *)g_noacc) == 0x80320035u, "H15M-12 ProvDel bad key");
    FWPM_PROVIDER0_T *pout = NULL;
    CHECK(pProvGet(eng, (const GUID *)g_noacc, &pout) == 0x80320035u, "H15M-12 ProvGet bad key");
    CHECK(pProvCE(eng, NULL, (HANDLE *)g_noacc) == 0x80320035u, "H15M-12 ProvCE bad out");
    FWP_BLOB_W *aid = NULL;
    CHECK(pAppId((const WCHAR *)g_noacc, &aid) == 0x80320035u, "H15M-12 AppId bad fname");
    CHECK(pAppId(L"C:\\Windows\\System32\\kernel32.dll", (FWP_BLOB_W **)g_noacc) == 0x80320035u, "H15M-12 AppId bad out");

    /* H15M-21: fwp_alloc returns guest-heap memory (< 2 GiB on non-LAA i386) */
    if (pLayerGetId) {
        void *lyr = NULL;
        DWORD r = pLayerGetId(eng, 0, &lyr);
        if (r == 0 && lyr) {
#if !defined(_WIN64)
            CHECK((uintptr_t)lyr < 0x80000000u, "H15M-21 fwp_alloc ptr=0x%lx", (unsigned long)(uintptr_t)lyr);
#endif
            pFree(&lyr);
            CHECK(lyr == NULL, "H15M-21 FwpmFreeMemory0 clears ptr");
        }
    }

    /* H15M-34: IPsecSaContextEnum1 rejects Provider enum handle with FWP_E_INVALID_ENUMERATOR */
    HANDLE eh = NULL;
    CHECK(pProvCE(eng, NULL, &eh) == 0 && eh != NULL, "ProvCreateEnum");
    if (eh) {
        void **ents = NULL;
        UINT32 num = 0;
        CHECK(pProvEn(eng, eh, 1, (void ***)g_noacc, &num) == 0x80320035u, "H15M-12 ProvEnum bad entries");
        if (pIpsecEnum1) {
            DWORD r = pIpsecEnum1(eng, eh, 1, &ents, &num);
            CHECK(r == 0x8032001Du /* FWP_E_INVALID_ENUMERATOR */, "H15M-34 IPsecSaContextEnum1 wrong kind got 0x%lx", (unsigned long)r);
        }
        pProvDE(eng, eh);
    }

    /* H15M-12: generic_subscribe rejects NX callback + dispatch_notifs SEH unwind */
    if (pProvSub && pProvUnsub) {
        FWPM_PROVIDER_SUB0_T sub;
        memset(&sub, 0, sizeof(sub));
        sub.flags = 3 /* ADD | DELETE */;
        HANDLE ch = NULL;
        BYTE nx_buf[8] = { 0xC3 };
        CHECK(pProvSub(eng, &sub, nx_buf, NULL, &ch) == 0x80320035u, "H15M-12 subscribe NX cb");
        CHECK(pProvSub(eng, &sub, g_noacc, NULL, &ch) == 0x80320035u, "H15M-12 subscribe unmapped cb");

        /* Valid callback that longjmps on ProviderAdd -> must unwind ActiveSubCb + notifs cleanly */
        CHECK(pProvSub(eng, &sub, (void *)fwp_longjmp_cb, NULL, &ch) == 0 && ch != NULL, "subscribe valid cb");
        FWPM_PROVIDER0_T prov;
        memset(&prov, 0, sizeof(prov));
        prov.providerKey.Data1 = 0x1440CAFEu;
        prov.displayData.name = L"H15M Provider";
        g_fwp_cb_hits = 0;
        if (setjmp(g_fwp_jb) == 0) {
            pProvAdd(eng, &prov, NULL);
            CHECK(0, "H15M-12 ProvAdd callback did not unwind");
        }
        CHECK(g_fwp_cb_hits == 1, "H15M-12 fwp_cb_hits=%d", g_fwp_cb_hits);
        /* Unsubscribe must NOT hang or fail! */
        CHECK(pProvUnsub(eng, ch) == 0, "H15M-12 unsubscribe after longjmp");
        pProvDel(eng, &prov.providerKey);
    }

    pClose(eng);
}

/* ==================================================================
 * 6. NETAPI32 / NETAPI32_EXT: H15M-32, H15M-34
 * ================================================================== */
typedef struct {
    LPWSTR ui2_local, ui2_remote, ui2_password;
    DWORD ui2_status, ui2_asg_type, ui2_refcount, ui2_usecount;
    LPWSTR ui2_username, ui2_domainname;
} USE_INFO_2_T;
typedef struct { USE_INFO_2_T ui3_ui2; ULONG ui3_flags; } USE_INFO_3_T;
typedef struct {
    LPWSTR shi2_netname; DWORD shi2_type; LPWSTR shi2_remark;
    DWORD shi2_permissions, shi2_max_uses, shi2_current_uses;
    LPWSTR shi2_path, shi2_passwd;
} SHARE_INFO_2_T;
typedef struct { DWORD shi1005_flags; } SHARE_INFO_1005_T;

static void test_netapi32(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "load netapi32.dll");
    if (!h) return;

    typedef DWORD (WINAPI *fn_buf_free)(LPVOID);
    typedef DWORD (WINAPI *fn_use_add)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *fn_use_get)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *fn_use_del)(LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *fn_sh_add)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *fn_sh_set)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *fn_sh_get)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *fn_sh_del)(LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *fn_path_canon)(LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR, LPDWORD, DWORD);

    fn_buf_free pFree = (fn_buf_free)GetProcAddress(h, "NetApiBufferFree");
    fn_use_add pUseAdd = (fn_use_add)GetProcAddress(h, "NetUseAdd");
    fn_use_get pUseGet = (fn_use_get)GetProcAddress(h, "NetUseGetInfo");
    fn_use_del pUseDel = (fn_use_del)GetProcAddress(h, "NetUseDel");
    fn_sh_add pShAdd = (fn_sh_add)GetProcAddress(h, "NetShareAdd");
    fn_sh_set pShSet = (fn_sh_set)GetProcAddress(h, "NetShareSetInfo");
    fn_sh_get pShGet = (fn_sh_get)GetProcAddress(h, "NetShareGetInfo");
    fn_sh_del pShDel = (fn_sh_del)GetProcAddress(h, "NetShareDel");
    fn_path_canon pCanon = (fn_path_canon)GetProcAddress(h, "NetpsPathCanonicalize");

    /* H15M-32: path_canonicalize_impl must not prepend prefix to absolute drive or UNC paths */
    if (pCanon) {
        WCHAR out[256];
        DWORD pt = 0;
        DWORD r = pCanon(NULL, L"C:\\dir\\..\\file.txt", out, sizeof(out), L"D:\\prefix", &pt, 0);
        CHECK(r == 0 && wcscmp(out, L"C:\\file.txt") == 0,
              "H15M-32 abs drive + prefix r=%lu out=%ls", (unsigned long)r, out);
        r = pCanon(NULL, L"\\\\srv\\share\\a\\..\\b", out, sizeof(out), L"C:\\prefix", &pt, 0);
        CHECK(r == 0 && wcscmp(out, L"\\\\srv\\share\\b") == 0,
              "H15M-32 UNC + prefix r=%lu out=%ls", (unsigned long)r, out);
        r = pCanon(NULL, L"\\sub\\x", out, sizeof(out), L"C:\\base\\dir", &pt, 0);
        CHECK(r == 0 && wcscmp(out, L"C:\\sub\\x") == 0,
              "H15M-32 root-rel + drive prefix r=%lu out=%ls", (unsigned long)r, out);
        r = pCanon(NULL, L"sub\\x", out, sizeof(out), L"C:\\base", &pt, 0);
        CHECK(r == 0 && wcscmp(out, L"C:\\base\\sub\\x") == 0,
              "H15M-32 rel + prefix r=%lu out=%ls", (unsigned long)r, out);
    }

    /* H15M-34: NetUseGetInfo(level=3) */
    if (pUseAdd && pUseGet && pUseDel && pFree) {
        USE_INFO_3_T ui3;
        memset(&ui3, 0, sizeof(ui3));
        ui3.ui3_ui2.ui2_local = L"U:";
        ui3.ui3_ui2.ui2_remote = L"\\\\srv1440\\use3";
        ui3.ui3_flags = 0x1u /* CREATE_BYPASS_CSC */;
        DWORD parm = 0;
        CHECK(pUseAdd(NULL, 3, (LPBYTE)&ui3, &parm) == 0, "NetUseAdd level 3");
        LPBYTE buf = NULL;
        DWORD r = pUseGet(NULL, L"U:", 3, &buf);
        CHECK(r == 0 && buf != NULL, "H15M-34 NetUseGetInfo level 3 r=%lu", (unsigned long)r);
        if (r == 0 && buf) {
            USE_INFO_3_T *got = (USE_INFO_3_T *)buf;
            CHECK(got->ui3_flags == 0x1u && wcscmp(got->ui3_ui2.ui2_remote, L"\\\\srv1440\\use3") == 0,
                  "H15M-34 NetUseGetInfo level 3 flags=0x%lx", (unsigned long)got->ui3_flags);
            pFree(buf);
        }
        pUseDel(NULL, L"U:", 2);
    }

    /* H15M-34: NetShareSetInfo(level=1005) persists flags */
    if (pShAdd && pShSet && pShGet && pShDel && pFree) {
        SHARE_INFO_2_T si2;
        memset(&si2, 0, sizeof(si2));
        si2.shi2_netname = L"SH1440";
        si2.shi2_path = L"C:\\Windows";
        DWORD parm = 0;
        CHECK(pShAdd(NULL, 2, (LPBYTE)&si2, &parm) == 0, "NetShareAdd");
        SHARE_INFO_1005_T si1005 = { 0x30u };
        CHECK(pShSet(NULL, L"SH1440", 1005, (LPBYTE)&si1005, &parm) == 0, "NetShareSetInfo 1005");
        LPBYTE buf = NULL;
        DWORD r = pShGet(NULL, L"SH1440", 1005, &buf);
        CHECK(r == 0 && buf != NULL && ((SHARE_INFO_1005_T *)buf)->shi1005_flags == 0x30u,
              "H15M-34 NetShareGetInfo 1005 r=%lu flags=0x%lx", (unsigned long)r,
              buf ? (unsigned long)((SHARE_INFO_1005_T *)buf)->shi1005_flags : 0ul);
        if (buf) pFree(buf);
        pShDel(NULL, L"SH1440", 0);
    }
}

/* ==================================================================
 * 7. P2_INST_EXT (mspatcha.dll): H15M-26
 * ================================================================== */
static BYTE g_pa19_patch[] = {
    0x50,0x41,0x31,0x39,0x01,0x00,0xC4,0x00,0xC5,0xA5,0xBA,0x5C,0xC1,0x48,0x7F,0x15,0x2D,0x01,0x41,0x81,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0xD4,0x52,0x00,0x00,0x30,
    0x10,0x04,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0xF0,0x9B,0x50,0x8E,0xD9,0x89,0x50,0x0D,0x9C,0xD6,0x8A,0xF9,0x6E,0xB9,0xEF,0xEE,0x0F,0x9C,
    0xA6,0xE1,0x16,0x54,0x80,0x55,0x8B,0x97,0x65,0x8D,0x02,0xA1,0x85,0xEA,0x51,0x08,0xD6,0xE6,0x0B,0x19,0x01,0xF5,0x7F,0x9D,0x63,0x71,0x58,0x28,0x33,0x70,0xA8,0x93,
    0xF8,0x62,0x5E,0x56,0x11,0x47,0x60,0x22,0x9E,0x76,0x26,0x8C,0xFC,0x41,0x97,0x00,0x0E,0x73,0xBF,0xE4
};

static jmp_buf g_pa19_jb;
static int g_pa19_cb_hits = 0;

static BOOL WINAPI pa19_longjmp_cb(PVOID ctx, ULONG pos, ULONG maxpos)
{
    (void)ctx; (void)pos; (void)maxpos;
    g_pa19_cb_hits++;
    longjmp(g_pa19_jb, 1);
    return TRUE;
}

static void test_mspatcha(void)
{
    HMODULE h = LoadLibraryA("mspatcha.dll");
    CHECK(h != NULL, "load mspatcha.dll");
    if (!h) return;

    typedef BOOL (WINAPI *fn_apply_bufs)(BYTE *, ULONG, BYTE *, ULONG, BYTE **, ULONG, ULONG *, FILETIME *, ULONG, BOOL (WINAPI *)(PVOID, ULONG, ULONG), PVOID);
    typedef BOOL (WINAPI *fn_apply_file_w)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG, BOOL (WINAPI *)(PVOID, ULONG, ULONG), PVOID);

    fn_apply_bufs pBufs = (fn_apply_bufs)GetProcAddress(h, "ApplyPatchToFileByBuffers");
    fn_apply_file_w pFileW = (fn_apply_file_w)GetProcAddress(h, "ApplyPatchToFileExW");

    if (pBufs) {
        BYTE *out = NULL;
        ULONG out_sz = 0;
        g_pa19_cb_hits = 0;
        if (setjmp(g_pa19_jb) == 0) {
            pBufs(g_pa19_patch, sizeof(g_pa19_patch), NULL, 0, &out, 0, &out_sz, NULL, 0, pa19_longjmp_cb, NULL);
            CHECK(0, "H15M-26 ApplyPatchToFileByBuffers did not unwind");
        }
        CHECK(g_pa19_cb_hits == 1, "H15M-26 bufs cb_hits=%d", g_pa19_cb_hits);
        /* Normal call after unwind succeeds */
        out = NULL; out_sz = 0;
        CHECK(pBufs(g_pa19_patch, sizeof(g_pa19_patch), NULL, 0, &out, 0, &out_sz, NULL, 0, NULL, NULL) && out && out_sz == 65,
              "H15M-26 bufs normal after unwind sz=%lu", (unsigned long)out_sz);
        if (out) VirtualFree(out, 0, MEM_RELEASE);
    }

    if (pFileW) {
        WCHAR tmpdir[MAX_PATH], pf[MAX_PATH], nf[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(pf, L"%spa19_h15m_%lu.pat", tmpdir, (unsigned long)GetCurrentProcessId());
        wsprintfW(nf, L"%spa19_h15m_%lu.out", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(pf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, g_pa19_patch, sizeof(g_pa19_patch), &wr, NULL);
            CloseHandle(hf);
            g_pa19_cb_hits = 0;
            if (setjmp(g_pa19_jb) == 0) {
                pFileW(pf, NULL, nf, 0, pa19_longjmp_cb, NULL);
                CHECK(0, "H15M-26 ApplyPatchToFileExW did not unwind");
            }
            CHECK(g_pa19_cb_hits == 1, "H15M-26 file cb_hits=%d", g_pa19_cb_hits);
            CHECK(pFileW(pf, NULL, nf, 0, NULL, NULL), "H15M-26 file normal after unwind");
            DeleteFileW(pf);
            DeleteFileW(nf);
        }
    }
}

int main(void)
{
    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noacc) return 1;

    test_mpr();
    test_rasapi32();
    test_esent();
    test_mapi32();
    test_fwpuclnt();
    test_netapi32();
    test_mspatcha();

    VirtualFree(g_noacc, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H15M_NET_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H15M_NET_1440 OK\n");
    return 0;
}
