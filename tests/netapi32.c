/*
 * Comprehensive Win32 tests for netapi32.dll (+ netutils.dll, wkscli.dll) and mpr.dll.
 * Tests both x86_64 and i386 ABI, real Linux-backed values, CRUD state tables,
 * buffer sizing/truncation, and NULL/invalid-parameter handling.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <lm.h>
#include <lmat.h>
#include <dsgetdc.h>
#include <nb30.h>
#include <winnetwk.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct {
    LPWSTR pszUserEmail;
    LPWSTR pszUserKeyId;
    LPWSTR pszUserKeyName;
} TEST_DSREG_USER_INFO;

typedef struct {
    DWORD  joinType;
    void  *pJoinCertificate;
    LPWSTR pszDeviceId;
    LPWSTR pszIdpDomain;
    LPWSTR pszTenantId;
    LPWSTR pszJoinUserEmail;
    LPWSTR pszTenantDisplayName;
    LPWSTR pszMdmEnrollmentUrl;
    LPWSTR pszMdmTermsOfUseUrl;
    LPWSTR pszMdmComplianceUrl;
    LPWSTR pszUserSettingSyncUrl;
    TEST_DSREG_USER_INFO *pUserInfo;
} TEST_DSREG_JOIN_INFO;

static void test_netapi_buffer(void)
{
    LPVOID p = NULL;
    DWORD sz = 0;
    CHECK(NetApiBufferAllocate(64, &p) == NERR_Success && p != NULL);
    if (p) {
        CHECK(NetApiBufferSize(p, &sz) == NERR_Success && sz == 64);
        memset(p, 0xAB, 64);
        LPVOID p2 = NULL;
        CHECK(NetApiBufferReallocate(p, 256, &p2) == NERR_Success && p2 != NULL);
        if (p2) {
            CHECK(((BYTE *)p2)[0] == 0xAB && ((BYTE *)p2)[63] == 0xAB);
            CHECK(NetApiBufferSize(p2, &sz) == NERR_Success && sz == 256);
            /* Reallocate to 0 frees and returns NULL */
            LPVOID p3 = (LPVOID)(uintptr_t)0x1234;
            CHECK(NetApiBufferReallocate(p2, 0, &p3) == NERR_Success && p3 == NULL);
        }
    }
    CHECK(NetApiBufferFree(NULL) == NERR_Success);
    CHECK(NetApiBufferAllocate(16, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(NetApiBufferSize(NULL, &sz) == ERROR_INVALID_PARAMETER);
    /* H4: double-free and foreign (non-heap) pointer rejection */
    {
        LPVOID hb = NULL;
        CHECK(NetApiBufferAllocate(32, &hb) == NERR_Success && hb != NULL);
        CHECK(NetApiBufferFree(hb) == NERR_Success);
        CHECK(NetApiBufferFree(hb) == ERROR_INVALID_PARAMETER);
        DWORD stack_dummy = 0x12345678u;
        CHECK(NetApiBufferFree(&stack_dummy) == ERROR_INVALID_PARAMETER);
        LPVOID outp = NULL;
        CHECK(NetApiBufferReallocate(&stack_dummy, 64, &outp) == ERROR_INVALID_PARAMETER);
    }

    /* netutils.dll NetapipBufferAllocate */
    HMODULE nu = LoadLibraryA("netutils.dll");
    CHECK(nu != NULL);
    if (nu) {
        NET_API_STATUS (WINAPI *pAlloc)(DWORD, LPVOID *) = (void *)GetProcAddress(nu, "NetapipBufferAllocate");
        NET_API_STATUS (WINAPI *pSize)(LPVOID, LPDWORD)  = (void *)GetProcAddress(nu, "NetApiBufferSize");
        NET_API_STATUS (WINAPI *pFree)(LPVOID)           = (void *)GetProcAddress(nu, "NetApiBufferFree");
        CHECK(pAlloc && pSize && pFree);
        if (pAlloc && pSize && pFree) {
            LPVOID b = NULL;
            DWORD bsz = 0;
            CHECK(pAlloc(48, &b) == NERR_Success && b != NULL);
            CHECK(pSize(b, &bsz) == NERR_Success && bsz == 48);
            CHECK(pFree(b) == NERR_Success);
        }
        FreeLibrary(nu);
    }

    /* NetGetAadJoinInformation + real NetFreeAadJoinInformation */
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL);
    if (na) {
        HRESULT (WINAPI *pGetAad)(LPCWSTR, void **) = (void *)GetProcAddress(na, "NetGetAadJoinInformation");
        void (WINAPI *pFreeAad)(void *) = (void *)GetProcAddress(na, "NetFreeAadJoinInformation");
        CHECK(pGetAad && pFreeAad);
        if (pGetAad && pFreeAad) {
            void *info = (void *)(uintptr_t)0xdead;
            CHECK(pGetAad(NULL, &info) == S_OK && info == NULL);
            CHECK(pGetAad(NULL, NULL) == E_INVALIDARG);
            pFreeAad(NULL);

            /* Allocate a populated DSREG_JOIN_INFO from process heap and free it via NetFreeAadJoinInformation */
            TEST_DSREG_JOIN_INFO *ji = (TEST_DSREG_JOIN_INFO *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*ji));
            TEST_DSREG_USER_INFO *ui = (TEST_DSREG_USER_INFO *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*ui));
            ji->pszDeviceId = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32);
            ji->pszTenantId = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32);
            ui->pszUserEmail = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32);
            lstrcpyW(ji->pszDeviceId, L"dev-1");
            lstrcpyW(ji->pszTenantId, L"ten-1");
            lstrcpyW(ui->pszUserEmail, L"u@example.com");
            ji->pUserInfo = ui;
            pFreeAad(ji);
            /* H4: second call on already-freed pointer must be a safe no-op */
            pFreeAad(ji);
        }
        FreeLibrary(na);
    }
}

static void test_wksta_server_tod(void)
{
    WCHAR comp[64] = {0};
    DWORD clen = 64;
    CHECK(GetComputerNameW(comp, &clen));

    /* NetGetJoinInformation */
    LPWSTR jname = NULL;
    NETSETUP_JOIN_STATUS jst = NetSetupUnknownStatus;
    CHECK(NetGetJoinInformation(NULL, &jname, &jst) == NERR_Success);
    CHECK(jname != NULL && lstrcmpiW(jname, L"WORKGROUP") == 0 && jst == NetSetupWorkgroupName);
    NetApiBufferFree(jname);

    /* NetWkstaGetInfo levels 100, 101, 102 */
    LPBYTE buf = NULL;
    CHECK(NetWkstaGetInfo(NULL, 100, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        WKSTA_INFO_100 *w = (WKSTA_INFO_100 *)buf;
        CHECK(w->wki100_platform_id == PLATFORM_ID_NT);
        CHECK(w->wki100_computername && lstrcmpiW(w->wki100_computername, comp) == 0);
        CHECK(w->wki100_langroup && lstrcmpiW(w->wki100_langroup, L"WORKGROUP") == 0);
        CHECK(w->wki100_ver_major >= 10);
        NetApiBufferFree(buf);
    }
    buf = NULL;
    CHECK(NetWkstaGetInfo(NULL, 101, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        WKSTA_INFO_101 *w = (WKSTA_INFO_101 *)buf;
        CHECK(w->wki101_lanroot != NULL);
        NetApiBufferFree(buf);
    }
    buf = NULL;
    CHECK(NetWkstaGetInfo(NULL, 102, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        WKSTA_INFO_102 *w = (WKSTA_INFO_102 *)buf;
        CHECK(w->wki102_logged_on_users >= 1);
        NetApiBufferFree(buf);
    }
    CHECK(NetWkstaGetInfo(NULL, 999, &buf) == ERROR_INVALID_LEVEL);

    /* NetWkstaUserGetInfo & NetWkstaUserEnum */
    WCHAR uname[128] = {0};
    DWORD ulen = 128;
    CHECK(GetUserNameW(uname, &ulen));

    CHECK(NetWkstaUserGetInfo(L"bad", 0, &buf) == ERROR_INVALID_PARAMETER);
    CHECK(NetWkstaUserGetInfo(NULL, 0, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        CHECK(lstrcmpiW(((WKSTA_USER_INFO_0 *)buf)->wkui0_username, uname) == 0);
        NetApiBufferFree(buf);
    }
    CHECK(NetWkstaUserGetInfo(NULL, 1, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        WKSTA_USER_INFO_1 *wu = (WKSTA_USER_INFO_1 *)buf;
        CHECK(lstrcmpiW(wu->wkui1_username, uname) == 0);
        CHECK(wu->wkui1_logon_domain && wu->wkui1_logon_domain[0] != 0);
        NetApiBufferFree(buf);
    }
    CHECK(NetWkstaUserGetInfo(NULL, 1101, &buf) == NERR_Success && buf != NULL);
    if (buf) NetApiBufferFree(buf);

    DWORD er = 0, tot = 0, rh = 0;
    CHECK(NetWkstaUserEnum(NULL, 1, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er == 1 && tot == 1 && buf != NULL);
    if (buf) {
        CHECK(lstrcmpiW(((WKSTA_USER_INFO_1 *)buf)->wkui1_username, uname) == 0);
        NetApiBufferFree(buf);
    }

    /* NetWkstaTransportEnum */
    er = tot = rh = 0;
    buf = NULL;
    CHECK(NetWkstaTransportEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er >= 1 && tot == 0 && buf != NULL);   /* Win7+ (Win11 26100): no total when all fit */
    if (buf) {
        WKSTA_TRANSPORT_INFO_0 *t = (WKSTA_TRANSPORT_INFO_0 *)buf;
        CHECK(t[0].wkti0_transport_name && wcsstr(t[0].wkti0_transport_name, L"NetBT_Tcpip_") != NULL);
        CHECK(t[0].wkti0_transport_address && lstrlenW(t[0].wkti0_transport_address) == 12);
        NetApiBufferFree(buf);
    }

    /* NetServerGetInfo levels 100, 101, 102 */
    CHECK(NetServerGetInfo(NULL, 100, &buf) == NERR_Success && buf != NULL);
    if (buf) { CHECK(lstrcmpiW(((SERVER_INFO_100 *)buf)->sv100_name, comp) == 0); NetApiBufferFree(buf); }
    CHECK(NetServerGetInfo(NULL, 101, &buf) == NERR_Success && buf != NULL);
    if (buf) { CHECK((((SERVER_INFO_101 *)buf)->sv101_type & SV_TYPE_WORKSTATION) != 0); NetApiBufferFree(buf); }
    CHECK(NetServerGetInfo(NULL, 102, &buf) == NERR_Success && buf != NULL);
    if (buf) { CHECK(((SERVER_INFO_102 *)buf)->sv102_userpath != NULL); NetApiBufferFree(buf); }

    /* NetServerDiskEnum: real mounted Windows drives */
    er = tot = rh = 0;
    buf = NULL;
    CHECK(NetServerDiskEnum(NULL, 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er >= 1 && tot == 0 && buf != NULL);   /* Win7+ (Win11 26100): no total when all fit */
    if (buf) {
        BOOL saw_c = FALSE;
        const WCHAR *p = (const WCHAR *)buf;
        for (DWORD i = 0; i < er; i++, p += 3) {
            CHECK(p[1] == L':' && p[2] == 0);
            if (p[0] == L'C' || p[0] == L'c') saw_c = TRUE;
        }
        CHECK(*p == 0);
        CHECK(saw_c);
        NetApiBufferFree(buf);
    }
    /* M1: tiny prefmaxlen returns NERR_BufTooSmall */
    er = tot = rh = 0; buf = NULL;
    CHECK(NetServerDiskEnum(NULL, 0, &buf, 4, &er, &tot, &rh) == NERR_BufTooSmall && er == 0 && tot >= 1 && buf == NULL);

    /* NetServerEnum & NetServerEnumEx */
    er = tot = rh = 0;
    buf = NULL;
    CHECK(NetServerEnum(NULL, 101, &buf, MAX_PREFERRED_LENGTH, &er, &tot, SV_TYPE_ALL, NULL, &rh) == NERR_Success);
    CHECK(er == 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);
    er = tot = 0; buf = NULL;
    CHECK(NetServerEnumEx(NULL, 100, &buf, MAX_PREFERRED_LENGTH, &er, &tot, SV_TYPE_WORKSTATION, L"NO_SUCH_DOM", NULL) == NERR_Success);
    CHECK(er == 0 && buf == NULL);

    /* NetRemoteTOD */
    buf = NULL;
    CHECK(NetRemoteTOD(NULL, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        TIME_OF_DAY_INFO *tod = (TIME_OF_DAY_INFO *)buf;
        SYSTEMTIME st;
        GetSystemTime(&st);
        CHECK(tod->tod_year == st.wYear && tod->tod_month == st.wMonth);
        CHECK(tod->tod_hours < 24 && tod->tod_mins < 60 && tod->tod_secs < 60);
        CHECK(tod->tod_timezone >= -840 && tod->tod_timezone <= 840);
        CHECK(tod->tod_elapsedt > 1700000000u);
        NetApiBufferFree(buf);
    }

    /* NetStatisticsGet */
    buf = NULL;
    CHECK(NetStatisticsGet(NULL, L"LanmanWorkstation", 0, 0, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        STAT_WORKSTATION_0 *sw = (STAT_WORKSTATION_0 *)buf;
        CHECK(sw->StatisticsStartTime.QuadPart > 0);
        NetApiBufferFree(buf);
    }
    buf = NULL;
    CHECK(NetStatisticsGet(NULL, L"LanmanServer", 0, 0, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        STAT_SERVER_0 *ss = (STAT_SERVER_0 *)buf;
        CHECK(ss->sts0_start > 1000000000u);
        NetApiBufferFree(buf);
    }
    CHECK(NetStatisticsGet(NULL, L"NoSuchSvc", 0, 0, &buf) != NERR_Success);
}

static void test_shares_uses_sessions_files(void)
{
    LPBYTE buf = NULL;
    DWORD er = 0, tot = 0, rh = 0, parm = 0;

    /* Default shares include IPC$ and C$ */
    CHECK(NetShareEnum(NULL, 1, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er >= 3 && buf != NULL);
    DWORD total_shares = tot;
    if (buf) NetApiBufferFree(buf);

    /* M1: paginated NetShareEnum (tiny prefmaxlen -> NERR_BufTooSmall; partial -> ERROR_MORE_DATA advancing resume_handle) */
    er = tot = rh = 0; buf = NULL;
    CHECK(NetShareEnum(NULL, 0, &buf, 1, &er, &tot, &rh) == NERR_BufTooSmall && er == 0 && tot == total_shares && buf == NULL);
    {
        DWORD collected = 0, iters = 0;
        rh = 0;
        for (;;) {
            er = tot = 0; buf = NULL;
            DWORD r = NetShareEnum(NULL, 0, &buf, (DWORD)(sizeof(SHARE_INFO_0) + 24), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA);
            CHECK(er >= 1 && buf != NULL);
            if (buf) NetApiBufferFree(buf);
            collected += er;
            if (++iters > total_shares + 2 || r != ERROR_MORE_DATA) break;
        }
        CHECK(collected == total_shares && iters >= 2 && iters <= total_shares);
    }

    /* Add, duplicate, get, del share (H3: password is never echoed back) */
    SHARE_INFO_2 si2;
    memset(&si2, 0, sizeof(si2));
    si2.shi2_netname = L"TestShare417";
    si2.shi2_type = STYPE_DISKTREE;
    si2.shi2_remark = L"Topic 417 share";
    si2.shi2_max_uses = SHI_USES_UNLIMITED;
    si2.shi2_path = L"C:\\Windows\\Temp";
    si2.shi2_passwd = L"sharesecret";
    CHECK(NetShareAdd(NULL, 2, (LPBYTE)&si2, &parm) == NERR_Success);
    CHECK(NetShareAdd(NULL, 2, (LPBYTE)&si2, &parm) == NERR_DuplicateShare);

    buf = NULL;
    CHECK(NetShareGetInfo(NULL, L"testshare417", 2, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        SHARE_INFO_2 *got = (SHARE_INFO_2 *)buf;
        CHECK(lstrcmpiW(got->shi2_netname, L"TestShare417") == 0);
        CHECK(lstrcmpW(got->shi2_remark, L"Topic 417 share") == 0);
        CHECK(lstrcmpW(got->shi2_path, L"C:\\Windows\\Temp") == 0);
        CHECK(got->shi2_passwd == NULL);
        NetApiBufferFree(buf);
    }
    CHECK(NetShareDel(NULL, L"TestShare417", 0) == NERR_Success);
    CHECK(NetShareGetInfo(NULL, L"TestShare417", 0, &buf) == NERR_NetNameNotFound);

    /* NetSessionEnum & NetFileEnum */
    DWORD_PTR f_rh = 0;
    CHECK(NetSessionEnum(NULL, NULL, NULL, 10, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success && er == 0);
    CHECK(NetFileEnum(NULL, NULL, NULL, 3, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &f_rh) == NERR_Success && er == 0);
    CHECK(NetFileEnum(NULL, NULL, NULL, 99, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &f_rh) == ERROR_INVALID_LEVEL);

    /* NetUseAdd / Enum / GetInfo / Del (H3: password is never echoed back) */
    USE_INFO_2 ui2;
    memset(&ui2, 0, sizeof(ui2));
    ui2.ui2_local = L"T:";
    ui2.ui2_remote = L"\\\\filesrv\\public";
    ui2.ui2_password = L"usesecret";
    ui2.ui2_asg_type = USE_DISKDEV;
    CHECK(NetUseAdd(NULL, 2, (LPBYTE)&ui2, &parm) == NERR_Success);
    CHECK(NetUseAdd(NULL, 2, (LPBYTE)&ui2, &parm) == ERROR_ALREADY_ASSIGNED);

    buf = NULL;
    CHECK(NetUseGetInfo(NULL, L"t:", 2, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        USE_INFO_2 *u = (USE_INFO_2 *)buf;
        CHECK(lstrcmpiW(u->ui2_local, L"T:") == 0);
        CHECK(lstrcmpW(u->ui2_remote, L"\\\\filesrv\\public") == 0);
        CHECK(u->ui2_password == NULL);
        NetApiBufferFree(buf);
    }
    er = tot = rh = 0; buf = NULL;
    CHECK(NetUseEnum(NULL, 1, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er == 1 && tot == 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);
    CHECK(NetUseDel(NULL, L"T:", USE_FORCE) == NERR_Success);
    CHECK(NetUseDel(NULL, L"T:", USE_FORCE) == NERR_UseNotFound);
}

static void test_users_groups_localgroups(void)
{
    LPBYTE buf = NULL;
    DWORD er = 0, tot = 0, rh = 0, parm = 0;
    WCHAR uname[128] = {0};
    DWORD ulen = 128;
    CHECK(GetUserNameW(uname, &ulen));

    /* NetUserEnum & NetUserGetInfo */
    CHECK(NetUserEnum(NULL, 0, FILTER_NORMAL_ACCOUNT, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success);
    CHECK(er >= 2 && buf != NULL);
    DWORD total_users = tot;
    if (buf) NetApiBufferFree(buf);

    /* M1: paginated NetUserEnum */
    er = tot = rh = 0; buf = NULL;
    CHECK(NetUserEnum(NULL, 0, FILTER_NORMAL_ACCOUNT, &buf, 1, &er, &tot, &rh) == NERR_BufTooSmall && er == 0 && tot == total_users && buf == NULL);
    {
        DWORD collected = 0, iters = 0;
        rh = 0;
        for (;;) {
            er = tot = 0; buf = NULL;
            DWORD r = NetUserEnum(NULL, 0, FILTER_NORMAL_ACCOUNT, &buf, (DWORD)(sizeof(USER_INFO_0) + 40), &er, &tot, &rh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA);
            CHECK(er >= 1 && buf != NULL);
            if (buf) NetApiBufferFree(buf);
            collected += er;
            if (++iters > total_users + 2 || r != ERROR_MORE_DATA) break;
        }
        CHECK(collected == total_users && iters >= 2 && iters <= total_users);
    }

    /* H1: USER_INFO_4 and USER_INFO_23 SID packing (including odd-length usernames triggering 8-byte alignment padding) */
    CHECK(NetUserGetInfo(NULL, uname, 4, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        USER_INFO_4 *u4 = (USER_INFO_4 *)buf;
        CHECK(lstrcmpiW(u4->usri4_name, uname) == 0);
        CHECK(u4->usri4_user_sid != NULL && IsValidSid(u4->usri4_user_sid));
        NetApiBufferFree(buf);
    }
    buf = NULL;
    CHECK(NetUserGetInfo(NULL, L"Administrator", 23, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        USER_INFO_23 *u23 = (USER_INFO_23 *)buf;
        CHECK(u23->usri23_user_sid != NULL && IsValidSid(u23->usri23_user_sid));
        NetApiBufferFree(buf);
    }
    {
        USER_INFO_1 u7;
        memset(&u7, 0, sizeof(u7));
        u7.usri1_name = L"usr7chr";
        u7.usri1_priv = USER_PRIV_USER;
        u7.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT;
        CHECK(NetUserAdd(NULL, 1, (LPBYTE)&u7, &parm) == NERR_Success);
        buf = NULL;
        CHECK(NetUserGetInfo(NULL, L"usr7chr", 23, &buf) == NERR_Success && buf != NULL);
        if (buf) {
            USER_INFO_23 *u23 = (USER_INFO_23 *)buf;
            CHECK(u23->usri23_user_sid != NULL && IsValidSid(u23->usri23_user_sid));
            NetApiBufferFree(buf);
        }
        buf = NULL;
        CHECK(NetUserGetInfo(NULL, L"usr7chr", 4, &buf) == NERR_Success && buf != NULL);
        if (buf) {
            USER_INFO_4 *u4 = (USER_INFO_4 *)buf;
            CHECK(u4->usri4_user_sid != NULL && IsValidSid(u4->usri4_user_sid));
            NetApiBufferFree(buf);
        }
        CHECK(NetUserDel(NULL, L"usr7chr") == NERR_Success);
    }

    /* NetUserAdd -> NetUserChangePassword -> NetUserGetGroups -> NetUserGetLocalGroups -> NetUserDel */
    USER_INFO_1 newu;
    memset(&newu, 0, sizeof(newu));
    newu.usri1_name = L"testuser417";
    newu.usri1_password = L"oldpass";
    newu.usri1_priv = USER_PRIV_USER;
    newu.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT;
    CHECK(NetUserAdd(NULL, 1, (LPBYTE)&newu, &parm) == NERR_Success);
    CHECK(NetUserAdd(NULL, 1, (LPBYTE)&newu, &parm) == NERR_UserExists);
    CHECK(NetUserChangePassword(NULL, L"testuser417", L"wrong", L"newpass") == ERROR_INVALID_PASSWORD);
    CHECK(NetUserChangePassword(NULL, L"testuser417", L"oldpass", L"newpass") == NERR_Success);

    er = tot = 0; buf = NULL;
    CHECK(NetUserGetGroups(NULL, L"testuser417", 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot) == NERR_Success);
    CHECK(er >= 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);

    er = tot = 0; buf = NULL;
    CHECK(NetUserGetLocalGroups(NULL, L"testuser417", 0, 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot) == NERR_Success);
    CHECK(er >= 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);

    /* NetUserModalsGet (levels 0..3) */
    for (DWORD lv = 0; lv <= 3; lv++) {
        buf = NULL;
        CHECK(NetUserModalsGet(NULL, lv, &buf) == NERR_Success && buf != NULL);
        if (buf) {
            if (lv == 2) {
                USER_MODALS_INFO_2 *m2 = (USER_MODALS_INFO_2 *)buf;
                CHECK(m2->usrmod2_domain_name && m2->usrmod2_domain_id && IsValidSid(m2->usrmod2_domain_id));
            }
            NetApiBufferFree(buf);
        }
    }

    /* NetValidatePasswordPolicy + Free */
    NET_VALIDATE_AUTHENTICATION_INPUT_ARG vin;
    memset(&vin, 0, sizeof(vin));
    vin.PasswordMatched = TRUE;
    LPVOID vout = NULL;
    CHECK(NetValidatePasswordPolicy(NULL, NULL, NetValidateAuthentication, &vin, &vout) == NERR_Success && vout != NULL);
    if (vout) {
        CHECK(((NET_VALIDATE_OUTPUT_ARG *)vout)->ValidationStatus == NERR_Success);
        CHECK(NetValidatePasswordPolicyFree(&vout) == NERR_Success && vout == NULL);
    }

    /* NetQueryDisplayInformation */
    DWORD retcnt = 0;
    PVOID sbuf = NULL;
    DWORD qr = NetQueryDisplayInformation(NULL, 1, 0, 1, MAX_PREFERRED_LENGTH, &retcnt, &sbuf);
    CHECK((qr == NERR_Success || qr == ERROR_MORE_DATA) && retcnt == 1 && sbuf != NULL);
    if (sbuf) NetApiBufferFree(sbuf);

    /* NetGroupEnum / GetInfo / AddUser */
    DWORD_PTR grh = 0;
    buf = NULL;
    CHECK(NetGroupEnum(NULL, 2, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &grh) == NERR_Success && er >= 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);
    buf = NULL;
    CHECK(NetGroupGetInfo(NULL, L"None", 3, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        CHECK(IsValidSid(((GROUP_INFO_3 *)buf)->grpi3_group_sid));
        NetApiBufferFree(buf);
    }

    /* NetLocalGroup CRUD + Members + M1 pagination + L6 builtin protection */
    grh = 0; buf = NULL;
    CHECK(NetLocalGroupEnum(NULL, 1, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &grh) == NERR_Success && er >= 3 && buf != NULL);
    DWORD total_lgs = tot;
    if (buf) NetApiBufferFree(buf);
    grh = 0; er = tot = 0; buf = NULL;
    CHECK(NetLocalGroupEnum(NULL, 0, &buf, 1, &er, &tot, &grh) == NERR_BufTooSmall && er == 0 && tot == total_lgs);
    {
        DWORD collected = 0, iters = 0;
        grh = 0;
        for (;;) {
            er = tot = 0; buf = NULL;
            DWORD r = NetLocalGroupEnum(NULL, 0, &buf, (DWORD)(sizeof(LOCALGROUP_INFO_0) + 40), &er, &tot, &grh);
            CHECK(r == NERR_Success || r == ERROR_MORE_DATA);
            CHECK(er >= 1 && buf != NULL);
            if (buf) NetApiBufferFree(buf);
            collected += er;
            if (++iters > total_lgs + 2 || r != ERROR_MORE_DATA) break;
        }
        CHECK(collected == total_lgs && iters >= 2 && iters <= total_lgs);
    }
    CHECK(NetLocalGroupDel(NULL, L"Administrators") == ERROR_ACCESS_DENIED);

    LOCALGROUP_INFO_1 lgi1 = { L"TestGroup417", L"Initial comment" };
    CHECK(NetLocalGroupAdd(NULL, 1, (LPBYTE)&lgi1, &parm) == NERR_Success);
    CHECK(NetLocalGroupAdd(NULL, 1, (LPBYTE)&lgi1, &parm) == ERROR_ALIAS_EXISTS);

    LOCALGROUP_INFO_1002 lgc = { L"Updated comment" };
    CHECK(NetLocalGroupSetInfo(NULL, L"TestGroup417", 1002, (LPBYTE)&lgc, &parm) == NERR_Success);
    buf = NULL;
    CHECK(NetLocalGroupGetInfo(NULL, L"TestGroup417", 1, &buf) == NERR_Success && buf != NULL);
    if (buf) {
        CHECK(lstrcmpW(((LOCALGROUP_INFO_1 *)buf)->lgrpi1_comment, L"Updated comment") == 0);
        NetApiBufferFree(buf);
    }

    /* Add member by name (level 3) */
    LOCALGROUP_MEMBERS_INFO_3 m3 = { L"testuser417" };
    CHECK(NetLocalGroupAddMembers(NULL, L"TestGroup417", 3, (LPBYTE)&m3, 1) == NERR_Success);
    CHECK(NetLocalGroupAddMembers(NULL, L"TestGroup417", 3, (LPBYTE)&m3, 1) == ERROR_MEMBER_IN_ALIAS);

    grh = 0; buf = NULL; er = tot = 0;
    CHECK(NetLocalGroupGetMembers(NULL, L"TestGroup417", 1, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &grh) == NERR_Success);
    CHECK(er == 1 && tot == 1 && buf != NULL);
    if (buf) {
        LOCALGROUP_MEMBERS_INFO_1 *mi = (LOCALGROUP_MEMBERS_INFO_1 *)buf;
        CHECK(IsValidSid(mi[0].lgrmi1_sid) && lstrcmpiW(mi[0].lgrmi1_name, L"testuser417") == 0);
        NetApiBufferFree(buf);
    }

    CHECK(NetLocalGroupDelMembers(NULL, L"TestGroup417", 3, (LPBYTE)&m3, 1) == NERR_Success);
    grh = 0; buf = NULL; er = tot = 0;
    CHECK(NetLocalGroupGetMembers(NULL, L"TestGroup417", 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &grh) == NERR_Success);
    CHECK(er == 0 && tot == 0);

    /* Duplicate SID within the same AddMembers batch must be rejected atomically */
    LOCALGROUP_MEMBERS_INFO_3 m3dup[2] = { { L"testuser417" }, { L"testuser417" } };
    CHECK(NetLocalGroupAddMembers(NULL, L"TestGroup417", 3, (LPBYTE)m3dup, 2) == ERROR_MEMBER_IN_ALIAS);
    /* SetMembers deduplicates repeated entries */
    CHECK(NetLocalGroupSetMembers(NULL, L"TestGroup417", 3, (LPBYTE)m3dup, 2) == NERR_Success);
    grh = 0; buf = NULL; er = tot = 0;
    CHECK(NetLocalGroupGetMembers(NULL, L"TestGroup417", 0, &buf, MAX_PREFERRED_LENGTH, &er, &tot, &grh) == NERR_Success);
    CHECK(er == 1 && tot == 1 && buf != NULL);
    if (buf) NetApiBufferFree(buf);
    CHECK(NetLocalGroupDel(NULL, L"TestGroup417") == NERR_Success);
    CHECK(NetLocalGroupDel(NULL, L"TestGroup417") == NERR_GroupNotFound);

    CHECK(NetUserDel(NULL, L"testuser417") == NERR_Success);
    CHECK(NetUserDel(NULL, L"testuser417") == NERR_UserNotFound);
}

static void test_dc_dav_sched_netbios_internal(void)
{
    /* Domain / DC APIs on standalone workgroup */
    PDOMAIN_CONTROLLER_INFOA dca = (PDOMAIN_CONTROLLER_INFOA)(uintptr_t)0x1;
    PDOMAIN_CONTROLLER_INFOW dcw = (PDOMAIN_CONTROLLER_INFOW)(uintptr_t)0x1;
    CHECK(DsGetDcNameA(NULL, NULL, NULL, NULL, 0, &dca) == ERROR_NO_SUCH_DOMAIN && dca == NULL);
    CHECK(DsGetDcNameW(NULL, NULL, NULL, NULL, 0, &dcw) == ERROR_NO_SUCH_DOMAIN && dcw == NULL);

    LPSTR sa = (LPSTR)(uintptr_t)0x1;
    LPWSTR sw = (LPWSTR)(uintptr_t)0x1;
    CHECK(DsGetSiteNameA(NULL, &sa) == ERROR_NO_SITENAME && sa == NULL);
    CHECK(DsGetSiteNameW(NULL, &sw) == ERROR_NO_SITENAME && sw == NULL);

    PDS_DOMAIN_TRUSTSA ta = (PDS_DOMAIN_TRUSTSA)(uintptr_t)0x1;
    PDS_DOMAIN_TRUSTSW tw = (PDS_DOMAIN_TRUSTSW)(uintptr_t)0x1;
    ULONG tc = 99;
    CHECK(DsEnumerateDomainTrustsA(NULL, 0, &ta, &tc) == ERROR_NO_LOGON_SERVERS && ta == NULL && tc == 0);
    tc = 99;
    CHECK(DsEnumerateDomainTrustsW(NULL, 0, &tw, &tc) == ERROR_NO_LOGON_SERVERS && tw == NULL && tc == 0);

    LPBYTE dcbuf = (LPBYTE)(uintptr_t)0x1;
    CHECK(NetGetDCName(NULL, NULL, &dcbuf) == NERR_DCNotFound && dcbuf == NULL);
    dcbuf = (LPBYTE)(uintptr_t)0x1;
    CHECK(NetGetAnyDCName(NULL, NULL, &dcbuf) == NERR_DCNotFound && dcbuf == NULL);

    /* WebDAV UNC <-> HTTP conversions */
    HMODULE na = GetModuleHandleA("netapi32.dll");
    CHECK(na != NULL);
    DWORD (WINAPI *pHttpFromUnc)(LPCWSTR, LPWSTR, LPDWORD) = (void *)GetProcAddress(na, "DavGetHTTPFromUNCPath");
    DWORD (WINAPI *pUncFromHttp)(LPCWSTR, LPWSTR, LPDWORD) = (void *)GetProcAddress(na, "DavGetUNCFromHTTPPath");
    CHECK(pHttpFromUnc && pUncFromHttp);
    if (pHttpFromUnc && pUncFromHttp) {
        WCHAR out[256];
        DWORD len = 2;
        CHECK(pHttpFromUnc(L"\\\\example.com@SSL@8443\\dir\\file.txt", out, &len) == ERROR_INSUFFICIENT_BUFFER && len > 2);
        CHECK(pHttpFromUnc(L"\\\\example.com@SSL@8443\\dir\\file.txt", out, &len) == ERROR_SUCCESS);
        CHECK(lstrcmpW(out, L"https://example.com:8443/dir/file.txt") == 0);

        len = 256;
        CHECK(pUncFromHttp(L"https://example.com:8443/dir/file.txt", out, &len) == ERROR_SUCCESS);
        CHECK(lstrcmpW(out, L"\\\\example.com@SSL@8443\\DavWWWRoot\\dir\\file.txt") == 0);

        len = 256;
        CHECK(pUncFromHttp(L"http://example.com:80/a/b/", out, &len) == ERROR_SUCCESS);
        CHECK(lstrcmpW(out, L"\\\\example.com\\DavWWWRoot\\a\\b") == 0);

        /* M3: strict WebDAV port & path validation */
        len = 256;
        CHECK(pUncFromHttp(L"http://example.com:0080/a", out, &len) == ERROR_SUCCESS);
        CHECK(lstrcmpW(out, L"\\\\example.com\\DavWWWRoot\\a") == 0);
        len = 256;
        CHECK(pUncFromHttp(L"http://example.com:/path", out, &len) == ERROR_BAD_NETPATH);
        len = 256;
        CHECK(pUncFromHttp(L"http://example.com:65537/path", out, &len) == ERROR_BAD_NETPATH);
        len = 256;
        CHECK(pUncFromHttp(L"http://example.com:0/path", out, &len) == ERROR_INVALID_PARAMETER);
        len = 256;
        CHECK(pHttpFromUnc(L"\\\\a@80@81\\b", out, &len) == ERROR_INVALID_PARAMETER);
        len = 256;
        CHECK(pHttpFromUnc(L"\\\\a@SSL@80@90\\b", out, &len) == ERROR_INVALID_PARAMETER);
        len = 256;
        CHECK(pHttpFromUnc(L"\\\\a\\b\\\\", out, &len) == ERROR_BAD_NET_NAME);
        len = 256;
        CHECK(pHttpFromUnc(L"\\\\a\\\\b", out, &len) == ERROR_BAD_NET_NAME);
    }

    /* Schedule jobs */
    AT_INFO job;
    memset(&job, 0, sizeof(job));
    job.JobTime = 3600000;
    job.Command = L"cmd.exe /c echo hi";
    DWORD jid = 0;
    CHECK(NetScheduleJobAdd(NULL, (LPBYTE)&job, &jid) == NERR_Success && jid >= 1);
    LPBYTE jbuf = NULL;
    CHECK(NetScheduleJobGetInfo(NULL, jid, &jbuf) == NERR_Success && jbuf != NULL);
    if (jbuf) {
        CHECK(lstrcmpW(((AT_INFO *)jbuf)->Command, L"cmd.exe /c echo hi") == 0);
        NetApiBufferFree(jbuf);
    }
    DWORD er = 0, tot = 0, rh = 0;
    jbuf = NULL;
    CHECK(NetScheduleJobEnum(NULL, &jbuf, MAX_PREFERRED_LENGTH, &er, &tot, &rh) == NERR_Success && er >= 1 && jbuf != NULL);
    if (jbuf) NetApiBufferFree(jbuf);
    CHECK(NetScheduleJobDel(NULL, jid, jid) == NERR_Success);
    CHECK(NetScheduleJobGetInfo(NULL, jid, &jbuf) != NERR_Success);

    /* Netbios: NCBENUM -> NCBRESET -> NCBASTAT */
    NCB ncb;
    LANA_ENUM le;
    memset(&ncb, 0, sizeof(ncb));
    memset(&le, 0, sizeof(le));
    ncb.ncb_command = NCBENUM;
    ncb.ncb_buffer = (PUCHAR)&le;
    ncb.ncb_length = sizeof(le);
    CHECK(Netbios(&ncb) == NRC_GOODRET && ncb.ncb_retcode == NRC_GOODRET && le.length >= 1);

    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBRESET;
    ncb.ncb_lana_num = le.lana[0];
    CHECK(Netbios(&ncb) == NRC_GOODRET);

    struct { ADAPTER_STATUS st; NAME_BUFFER names[8]; } astat;
    memset(&astat, 0, sizeof(astat));
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBASTAT;
    ncb.ncb_lana_num = le.lana[0];
    ncb.ncb_callname[0] = '*';
    ncb.ncb_buffer = (PUCHAR)&astat;
    ncb.ncb_length = sizeof(astat);
    CHECK(Netbios(&ncb) == NRC_GOODRET);
    BOOL nonzero_mac = FALSE;
    for (int i = 0; i < 6; i++) if (astat.st.adapter_address[i]) nonzero_mac = TRUE;
    CHECK(nonzero_mac && astat.st.name_count >= 1);

    /* Too small buffer -> NRC_BUFLEN; bad LANA -> NRC_BRIDGE */
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBASTAT;
    ncb.ncb_lana_num = le.lana[0];
    ncb.ncb_callname[0] = '*';
    ncb.ncb_buffer = (PUCHAR)&astat;
    ncb.ncb_length = 4;
    CHECK(Netbios(&ncb) == NRC_BUFLEN);

    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBRESET;
    ncb.ncb_lana_num = 250;
    CHECK(Netbios(&ncb) == NRC_BRIDGE);

    /* M4: async with both ncb_event & ncb_post -> NRC_ILLCMD without signaling event */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        memset(&ncb, 0, sizeof(ncb));
        ncb.ncb_command = NCBRESET | ASYNCH;
        ncb.ncb_lana_num = le.lana[0];
        ncb.ncb_event = ev;
        ncb.ncb_post = (void (CALLBACK *)(PNCB))(uintptr_t)0x1000;
        CHECK(Netbios(&ncb) == NRC_ILLCMD);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
        CloseHandle(ev);
    }
    /* M4: NCBADDNAME duplicate rejection + distinct name_num allocation across add/del/add */
    {
        NCB na1, na2, na3, nd1;
        memset(&na1, 0, sizeof(na1));
        na1.ncb_command = NCBADDNAME;
        na1.ncb_lana_num = le.lana[0];
        memcpy(na1.ncb_name, "NAME_A          ", 16);
        CHECK(Netbios(&na1) == NRC_GOODRET && na1.ncb_num >= 2);
        /* Duplicate unique name -> NRC_DUPNAME (0x0D) */
        CHECK(Netbios(&na1) == 0x0D);

        memset(&na2, 0, sizeof(na2));
        na2.ncb_command = NCBADDNAME;
        na2.ncb_lana_num = le.lana[0];
        memcpy(na2.ncb_name, "NAME_B          ", 16);
        CHECK(Netbios(&na2) == NRC_GOODRET && na2.ncb_num != na1.ncb_num);

        memset(&nd1, 0, sizeof(nd1));
        nd1.ncb_command = NCBDELNAME;
        nd1.ncb_lana_num = le.lana[0];
        memcpy(nd1.ncb_name, "NAME_A          ", 16);
        CHECK(Netbios(&nd1) == NRC_GOODRET);

        memset(&na3, 0, sizeof(na3));
        na3.ncb_command = NCBADDNAME;
        na3.ncb_lana_num = le.lana[0];
        memcpy(na3.ncb_name, "NAME_C          ", 16);
        CHECK(Netbios(&na3) == NRC_GOODRET && na3.ncb_num != na2.ncb_num);
    }

    /* L4: NetpNetBiosStatusToApiStatus takes full 32-bit DWORD */
    {
        DWORD (WINAPI *pNbMap)(DWORD) = (void *)GetProcAddress(na, "NetpNetBiosStatusToApiStatus");
        CHECK(pNbMap != NULL);
        if (pNbMap) {
            CHECK(pNbMap(0) == NERR_Success);
            CHECK(pNbMap(0x100u) != NERR_Success);
        }
    }

    /* Internal helpers: I_NetNameValidate, I_NetNameCompare, I_Browser* */
    DWORD (WINAPI *pVal)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(na, "I_NetNameValidate");
    LONG  (WINAPI *pCmp)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(na, "I_NetNameCompare");
    DWORD (WINAPI *pQry)(LPCWSTR, PVOID *, LPDWORD) = (void *)GetProcAddress(na, "I_BrowserQueryEmulatedDomains");
    DWORD (WINAPI *pSet)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(na, "I_BrowserSetNetlogonState");
    CHECK(pVal && pCmp && pQry && pSet);
    if (pVal && pCmp && pQry && pSet) {
        CHECK(pVal(NULL, L"ValidUser", 1, 0) == NERR_Success);
        CHECK(pVal(NULL, L"Bad/User", 1, 0) == ERROR_INVALID_NAME);
        CHECK(pVal(NULL, L"TooLongComputerName123", 4, 0) == ERROR_INVALID_NAME);
        CHECK(pCmp(NULL, L"WorkGroup", L"workgroup", 13, 0) == 0);
        CHECK(pCmp(NULL, L"Alpha", L"Beta", 13, 0) < 0);
        PVOID ed = (PVOID)(uintptr_t)0x1;
        DWORD ec = 5;
        CHECK(pQry(NULL, &ed, &ec) == NERR_Success && ed == NULL && ec == 0);
        CHECK(pSet(NULL, L"WORKGROUP", NULL, 0) == NERR_Success);
    }
}

static void test_mpr_wnet(void)
{
    /* Verify mpr.dll is isolated and does not leak kernel32!CreateFileW */
    HMODULE mpr = LoadLibraryA("mpr.dll");
    CHECK(mpr != NULL);
    if (mpr) {
        CHECK(GetProcAddress(mpr, "WNetGetUserW") != NULL);
        CHECK(GetProcAddress(mpr, "CreateFileW") == NULL);
    }

    /* WNetGetUserA / W */
    WCHAR uexp[128] = {0};
    DWORD uexplen = 128;
    CHECK(GetUserNameW(uexp, &uexplen));

    WCHAR ubufw[128] = {0};
    DWORD ulenw = 1;
    CHECK(WNetGetUserW(NULL, ubufw, &ulenw) == ERROR_MORE_DATA && ulenw == uexplen);
    CHECK(WNetGetUserW(NULL, ubufw, &ulenw) == NO_ERROR && lstrcmpiW(ubufw, uexp) == 0);

    char ubufa[128] = {0};
    DWORD ulena = sizeof(ubufa);
    CHECK(WNetGetUserA(NULL, ubufa, &ulena) == NO_ERROR && strlen(ubufa) > 0);

    /* WNetAddConnection2W -> WNetGetConnectionA/W -> WNetGetUniversalNameA/W */
    NETRESOURCEW nr;
    memset(&nr, 0, sizeof(nr));
    nr.dwType = RESOURCETYPE_DISK;
    nr.lpLocalName = L"Q:";
    nr.lpRemoteName = L"\\\\srv417\\share";
    CHECK(WNetAddConnection2W(&nr, NULL, NULL, CONNECT_UPDATE_PROFILE) == NO_ERROR);
    CHECK(WNetAddConnection2W(&nr, NULL, NULL, 0) == ERROR_ALREADY_ASSIGNED);

    WCHAR rbufw[128] = {0};
    DWORD rlenw = 4;
    CHECK(WNetGetConnectionW(L"Q:", rbufw, &rlenw) == ERROR_MORE_DATA && rlenw > 4);
    CHECK(WNetGetConnectionW(L"q:", rbufw, &rlenw) == NO_ERROR && lstrcmpW(rbufw, L"\\\\srv417\\share") == 0);

    char rbufa[128] = {0};
    DWORD rlena = sizeof(rbufa);
    CHECK(WNetGetConnectionA("Q:", rbufa, &rlena) == NO_ERROR && strcmp(rbufa, "\\\\srv417\\share") == 0);
    rlena = sizeof(rbufa);
    CHECK(WNetGetConnectionA("C:", rbufa, &rlena) == ERROR_NOT_CONNECTED);

    /* WNetGetUniversalNameW (level 1 & 2 on mapped drive and UNC path) */
    BYTE uibuf[512];
    DWORD uisz = 4;
    CHECK(WNetGetUniversalNameW(L"Q:\\sub\\doc.txt", UNIVERSAL_NAME_INFO_LEVEL, uibuf, &uisz) == ERROR_MORE_DATA && uisz > 4);
    CHECK(WNetGetUniversalNameW(L"Q:\\sub\\doc.txt", UNIVERSAL_NAME_INFO_LEVEL, uibuf, &uisz) == NO_ERROR);
    CHECK(lstrcmpW(((UNIVERSAL_NAME_INFOW *)uibuf)->lpUniversalName, L"\\\\srv417\\share\\sub\\doc.txt") == 0);

    uisz = sizeof(uibuf);
    CHECK(WNetGetUniversalNameW(L"Q:\\sub\\doc.txt", REMOTE_NAME_INFO_LEVEL, uibuf, &uisz) == NO_ERROR);
    {
        REMOTE_NAME_INFOW *ri = (REMOTE_NAME_INFOW *)uibuf;
        CHECK(lstrcmpW(ri->lpUniversalName,  L"\\\\srv417\\share\\sub\\doc.txt") == 0);
        CHECK(lstrcmpW(ri->lpConnectionName, L"\\\\srv417\\share") == 0);
        CHECK(lstrcmpW(ri->lpRemainingPath,  L"\\sub\\doc.txt") == 0);
    }

    uisz = sizeof(uibuf);
    CHECK(WNetGetUniversalNameA("\\\\srv417\\share\\dir\\a.txt", REMOTE_NAME_INFO_LEVEL, uibuf, &uisz) == NO_ERROR);
    {
        REMOTE_NAME_INFOA *ri = (REMOTE_NAME_INFOA *)uibuf;
        CHECK(strcmp(ri->lpUniversalName,  "\\\\srv417\\share\\dir\\a.txt") == 0);
        CHECK(strcmp(ri->lpConnectionName, "\\\\srv417\\share") == 0);
        CHECK(strcmp(ri->lpRemainingPath,  "\\dir\\a.txt") == 0);
    }
    uisz = sizeof(uibuf);
    CHECK(WNetGetUniversalNameW(L"C:\\Windows", UNIVERSAL_NAME_INFO_LEVEL, uibuf, &uisz) == ERROR_NOT_CONNECTED);

    /* WNetOpenEnumW / WNetEnumResourceW / WNetCloseEnum */
    HANDLE he = NULL;
    CHECK(WNetOpenEnumW(RESOURCE_CONNECTED, RESOURCETYPE_DISK, 0, NULL, &he) == NO_ERROR && he != NULL);
    if (he) {
        BYTE ebuf[1024];
        DWORD cnt = 0xFFFFFFFFu, bsz = 8;
        CHECK(WNetEnumResourceW(he, &cnt, ebuf, &bsz) == ERROR_MORE_DATA && bsz > 8);
        cnt = 0xFFFFFFFFu;
        bsz = sizeof(ebuf);
        CHECK(WNetEnumResourceW(he, &cnt, ebuf, &bsz) == NO_ERROR && cnt == 1);
        NETRESOURCEW *enr = (NETRESOURCEW *)ebuf;
        CHECK(enr[0].lpLocalName && lstrcmpiW(enr[0].lpLocalName, L"Q:") == 0);
        CHECK(enr[0].lpRemoteName && lstrcmpW(enr[0].lpRemoteName, L"\\\\srv417\\share") == 0);

        cnt = 0xFFFFFFFFu; bsz = sizeof(ebuf);
        CHECK(WNetEnumResourceW(he, &cnt, ebuf, &bsz) == ERROR_NO_MORE_ITEMS && cnt == 0);
        CHECK(WNetCloseEnum(he) == NO_ERROR);
        CHECK(WNetCloseEnum(he) == ERROR_INVALID_HANDLE);
    }

    /* MultinetGetConnectionPerformanceW on mapped connection & unmapped drive */
    NETCONNECTINFOSTRUCT nci;
    memset(&nci, 0, sizeof(nci));
    nci.cbStructure = sizeof(nci);
    CHECK(MultinetGetConnectionPerformanceW(&nr, &nci) == NO_ERROR && nci.dwSpeed > 0);
    NETRESOURCEW unmapped;
    memset(&unmapped, 0, sizeof(unmapped));
    unmapped.lpLocalName = L"C:";
    CHECK(MultinetGetConnectionPerformanceW(&unmapped, &nci) == ERROR_NOT_CONNECTED);

    /* Cancel Q: */
    CHECK(WNetCancelConnection2W(L"Q:", 0, TRUE) == NO_ERROR);
    CHECK(WNetCancelConnection2W(L"Q:", 0, TRUE) == ERROR_NOT_CONNECTED);

    /* WNetUseConnectionW with CONNECT_REDIRECT picks a drive */
    NETRESOURCEW nr2;
    memset(&nr2, 0, sizeof(nr2));
    nr2.dwType = RESOURCETYPE_DISK;
    nr2.lpRemoteName = L"\\\\srv417\\auto";
    WCHAR acc[32] = {0};
    DWORD acclen = 32, resflags = 0;
    CHECK(WNetUseConnectionW(NULL, &nr2, NULL, NULL, CONNECT_REDIRECT, acc, &acclen, &resflags) == NO_ERROR);
    CHECK(resflags == CONNECT_LOCALDRIVE && acc[1] == L':' && acc[2] == 0);
    CHECK(WNetCancelConnection2W(acc, 0, TRUE) == NO_ERROR);

    /* WNetGetProviderNameA/W & WNetGetNetworkInformationW */
    WCHAR pbufw[128] = {0};
    DWORD plenw = 128;
    CHECK(WNetGetProviderNameW(WNNC_NET_LANMAN, pbufw, &plenw) == NO_ERROR);
    CHECK(lstrcmpW(pbufw, L"Microsoft Windows Network") == 0);
    char pbufa[128] = {0};
    DWORD plena = 128;
    CHECK(WNetGetProviderNameA(WNNC_NET_DAV, pbufa, &plena) == NO_ERROR);
    CHECK(strcmp(pbufa, "Web Client Network") == 0);
    CHECK(WNetGetProviderNameW(0x7FFF0000u, pbufw, &plenw) == ERROR_NO_NETWORK);

    NETINFOSTRUCT ni;
    memset(&ni, 0, sizeof(ni));
    ni.cbStructure = sizeof(ni);
    CHECK(WNetGetNetworkInformationW(L"Microsoft Windows Network", &ni) == NO_ERROR);
    CHECK(ni.wNetType == (WORD)(WNNC_NET_LANMAN >> 16));

    /* WNetGetResourceInformationW & WNetGetResourceParentW */
    NETRESOURCEW qres;
    memset(&qres, 0, sizeof(qres));
    qres.lpRemoteName = L"\\\\srv417\\share\\folder\\x.bin";
    BYTE rinfo[512];
    DWORD risz = sizeof(rinfo);
    LPWSTR syspart = NULL;
    CHECK(WNetGetResourceInformationW(&qres, rinfo, &risz, &syspart) == NO_ERROR);
    CHECK(lstrcmpW(((NETRESOURCEW *)rinfo)->lpRemoteName, L"\\\\srv417\\share") == 0);
    CHECK(syspart && lstrcmpW(syspart, L"\\folder\\x.bin") == 0);

    BYTE pinfo[512];
    DWORD pisz = sizeof(pinfo);
    CHECK(WNetGetResourceParentW((NETRESOURCEW *)rinfo, pinfo, &pisz) == NO_ERROR);
    CHECK(lstrcmpW(((NETRESOURCEW *)pinfo)->lpRemoteName, L"\\\\srv417") == 0);

    /* WNetUseConnectionW with too-small accessName buffer fails cleanly without leaking or corrupting existing connections (H2) */
    {
        NETRESOURCEW nr_small;
        memset(&nr_small, 0, sizeof(nr_small));
        nr_small.dwType = RESOURCETYPE_DISK;
        nr_small.lpLocalName = L"R:";
        nr_small.lpRemoteName = L"\\\\srv417\\smallbuf";
        WCHAR small_acc[2] = {0};
        DWORD small_len = 1, rf = 0;
        CHECK(WNetUseConnectionW(NULL, &nr_small, NULL, NULL, 0, small_acc, &small_len, &rf) == ERROR_MORE_DATA && small_len == 3);
        DWORD chklen = 128;
        CHECK(WNetGetConnectionW(L"R:", rbufw, &chklen) == ERROR_NOT_CONNECTED);

        /* accessName != NULL && bufSize == NULL must fail cleanly */
        CHECK(WNetUseConnectionW(NULL, &nr_small, NULL, NULL, 0, small_acc, NULL, &rf) == ERROR_INVALID_ADDRESS);
        chklen = 128;
        CHECK(WNetGetConnectionW(L"R:", rbufw, &chklen) == ERROR_NOT_CONNECTED);

        /* Existing drive P: mapped to \\srv417\shared must NOT be deleted when a deviceless WNetUseConnectionW fails on accessName size */
        NETRESOURCEW nr_p;
        memset(&nr_p, 0, sizeof(nr_p));
        nr_p.dwType = RESOURCETYPE_DISK;
        nr_p.lpLocalName = L"P:";
        nr_p.lpRemoteName = L"\\\\srv417\\shared";
        CHECK(WNetAddConnection2W(&nr_p, NULL, NULL, 0) == NO_ERROR);

        NETRESOURCEW nr_dl;
        memset(&nr_dl, 0, sizeof(nr_dl));
        nr_dl.dwType = RESOURCETYPE_DISK;
        nr_dl.lpLocalName = NULL;
        nr_dl.lpRemoteName = L"\\\\srv417\\shared";
        small_len = 1;
        CHECK(WNetUseConnectionW(NULL, &nr_dl, NULL, NULL, 0, small_acc, &small_len, &rf) == ERROR_MORE_DATA);
        chklen = 128;
        CHECK(WNetGetConnectionW(L"P:", rbufw, &chklen) == NO_ERROR && lstrcmpW(rbufw, L"\\\\srv417\\shared") == 0);
        HANDLE he2 = NULL;
        CHECK(WNetOpenEnumW(RESOURCE_CONNECTED, RESOURCETYPE_DISK, 0, NULL, &he2) == NO_ERROR && he2 != NULL);
        if (he2) {
            BYTE ebuf2[1024];
            DWORD cnt2 = 0xFFFFFFFFu, bsz2 = sizeof(ebuf2);
            CHECK(WNetEnumResourceW(he2, &cnt2, ebuf2, &bsz2) == NO_ERROR && cnt2 == 1);
            WNetCloseEnum(he2);
        }
        CHECK(WNetCancelConnection2W(L"P:", 0, TRUE) == NO_ERROR);
    }

    /* L1: WNetGetResourceInformationW rejects malformed UNC paths */
    {
        NETRESOURCEW bad;
        BYTE rb[256];
        DWORD rbsz;
        memset(&bad, 0, sizeof(bad));
        bad.lpRemoteName = L"\\\\\\foo";
        rbsz = sizeof(rb);
        CHECK(WNetGetResourceInformationW(&bad, rb, &rbsz, NULL) == ERROR_BAD_NET_NAME);
        bad.lpRemoteName = L"\\\\srv\\";
        rbsz = sizeof(rb);
        CHECK(WNetGetResourceInformationW(&bad, rb, &rbsz, NULL) == ERROR_BAD_NET_NAME);
        bad.lpRemoteName = L"\\\\srv\\\\foo";
        rbsz = sizeof(rb);
        CHECK(WNetGetResourceInformationW(&bad, rb, &rbsz, NULL) == ERROR_BAD_NET_NAME);
    }

    /* L2: LPT1 (without colon) accepted; LPT1X rejected */
    {
        NETRESOURCEW lpt;
        memset(&lpt, 0, sizeof(lpt));
        lpt.dwType = RESOURCETYPE_PRINT;
        lpt.lpLocalName = L"LPT1";
        lpt.lpRemoteName = L"\\\\srv417\\printer";
        CHECK(WNetAddConnection2W(&lpt, NULL, NULL, 0) == NO_ERROR);
        CHECK(WNetCancelConnection2W(L"LPT1", 0, TRUE) == NO_ERROR);
        lpt.lpLocalName = L"LPT1X";
        CHECK(WNetAddConnection2W(&lpt, NULL, NULL, 0) == ERROR_BAD_DEVICE);
    }

    /* WNetGetLastErrorA/W (including i386 multiplication overflow guard) */
    DWORD lerr = 99;
    WCHAR errw[64] = {0}, namew[64] = {0};
    CHECK(WNetGetLastErrorW(&lerr, errw, 64, namew, 64) == NO_ERROR && lerr == 0);
    CHECK(WNetGetLastErrorW(&lerr, errw, 0x80000001u, namew, 64) == ERROR_INVALID_ADDRESS);
    char erra[64] = {0}, namea[64] = {0};
    CHECK(WNetGetLastErrorA(&lerr, erra, 64, namea, 64) == NO_ERROR && lerr == 0);

    /* L3: Dialogs return (DWORD)-1 on cancel per MSDN */
    CHECK(WNetConnectionDialog(NULL, RESOURCETYPE_DISK) == 0xFFFFFFFFu);
    CHECK(WNetDisconnectDialog(NULL, RESOURCETYPE_DISK) == 0xFFFFFFFFu);
    if (mpr) FreeLibrary(mpr);
}

/* netutils session/security helpers and DsGetDc enumeration contexts (were fixed-result stubs) */
static void test_netp_netbios_access_dcctx(void)
{
    HMODULE na = GetModuleHandleA("netapi32.dll");
    DWORD (WINAPI *pHang)(DWORD, DWORD) = (void *)GetProcAddress(na, "NetpNetBiosHangup");
    DWORD (WINAPI *pSend)(DWORD, DWORD, LPSTR, DWORD) = (void *)GetProcAddress(na, "NetpNetBiosSend");
    DWORD (WINAPI *pRecv)(DWORD, DWORD, LPSTR, DWORD, DWORD, LPDWORD) = (void *)GetProcAddress(na, "NetpNetBiosReceive");
    DWORD (WINAPI *pReset)(DWORD) = (void *)GetProcAddress(na, "NetpNetBiosReset");
    DWORD (WINAPI *pCall)(DWORD, LPSTR, LPSTR, UCHAR *) = (void *)GetProcAddress(na, "NetpNetBiosCall");
    DWORD (WINAPI *pDel)(LPSTR, DWORD) = (void *)GetProcAddress(na, "NetpNetBiosDelName");
    DWORD (WINAPI *pNt2Api)(LONG) = (void *)GetProcAddress(na, "NetpNtStatusToApiStatus");
    DWORD (WINAPI *pAc)(PSECURITY_DESCRIPTOR, DWORD, PGENERIC_MAPPING) = (void *)GetProcAddress(na, "NetpAccessCheck");
    DWORD (WINAPI *pAcAudit)(LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, DWORD, PGENERIC_MAPPING) =
        (void *)GetProcAddress(na, "NetpAccessCheckAndAudit");
    DWORD (WINAPI *pDcOpen)(LPCWSTR, ULONG, LPCWSTR, GUID *, LPCWSTR, ULONG, HANDLE *) = (void *)GetProcAddress(na, "DsGetDcOpenW");
    DWORD (WINAPI *pDcNext)(HANDLE, PULONG, void **, LPWSTR *) = (void *)GetProcAddress(na, "DsGetDcNextW");
    void (WINAPI *pDcClose)(HANDLE) = (void *)GetProcAddress(na, "DsGetDcCloseW");
    DWORD (WINAPI *pDcNextA)(HANDLE, PULONG, void **, LPSTR *) = (void *)GetProcAddress(na, "DsGetDcNextA");
    CHECK(pHang && pSend && pRecv && pReset && pCall && pDel && pNt2Api && pAc && pAcAudit && pDcOpen && pDcNext && pDcClose && pDcNextA);
    if (!(pHang && pSend && pRecv && pReset && pCall && pDel && pNt2Api && pAc && pAcAudit && pDcOpen && pDcNext && pDcClose && pDcNextA)) return;

    /* NetBIOS: no session is ever connected -> NRC_SNUMOUT / NRC_NOCALL, mapped by NetpNetBiosStatusToApiStatus */
    LANA_ENUM le;
    NCB ncb;
    memset(&le, 0, sizeof(le));
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBENUM;
    ncb.ncb_buffer = (PUCHAR)&le;
    ncb.ncb_length = sizeof(le);
    CHECK(Netbios(&ncb) == NRC_GOODRET && le.length >= 1);
    UCHAR lana = le.lana[0];
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBHANGUP;
    ncb.ncb_lana_num = lana;
    ncb.ncb_lsn = 1;
    CHECK(Netbios(&ncb) == NRC_SNUMOUT && ncb.ncb_retcode == NRC_SNUMOUT);
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBCALL;
    ncb.ncb_lana_num = lana;
    memcpy(ncb.ncb_callname, "NO_SUCH_PEER    ", 16);
    memcpy(ncb.ncb_name, "TT_CALLER       ", 16);
    CHECK(Netbios(&ncb) == NRC_NOCALL);
    CHECK(Netbios(NULL) == NRC_BADDR);

    char buf[8] = "abcd";
    DWORD got = 77;
    CHECK(pHang(lana, 1) == ERROR_INVALID_HANDLE);
    CHECK(pHang(250, 1) == ERROR_INVALID_PARAMETER);             /* NRC_BRIDGE */
    CHECK(pSend(lana, 1, buf, 4) == ERROR_INVALID_HANDLE);
    CHECK(pSend(lana, 1, NULL, 4) == ERROR_INVALID_PARAMETER);
    CHECK(pSend(lana, 1, buf, 0x10000) == ERROR_INVALID_PARAMETER);
    CHECK(pRecv(lana, 1, buf, sizeof(buf), 0, &got) == ERROR_INVALID_HANDLE && got == 0);
    CHECK(pReset(250) == ERROR_INVALID_PARAMETER);
    UCHAR lsn = 9;
    CHECK(pCall(lana, "TT_CALLER       ", "NO_SUCH_PEER    ", &lsn) == ERROR_BAD_NETPATH && lsn == 0);   /* NRC_NOCALL */
    CHECK(pCall(250, "TT_CALLER       ", "NO_SUCH_PEER    ", &lsn) == ERROR_INVALID_PARAMETER);
    CHECK(pDel("TT_NOT_ADDED    ", lana) == ERROR_INVALID_NAME);  /* NRC_NAMERR */

    /* NetpNtStatusToApiStatus: unlisted codes map like RtlNtStatusToDosError */
    CHECK(pNt2Api((LONG)0xC000007Cu) == ERROR_NO_TOKEN);
    CHECK(pNt2Api((LONG)0xC0000001u) == ERROR_GEN_FAILURE);
    CHECK(pNt2Api((LONG)0xC0000022u) == ERROR_ACCESS_DENIED);

    /* NetpAccessCheck: the impersonated client's token decides */
    GENERIC_MAPPING map = { 0x1, 0x2, 0x4, 0x7 };
    PSECURITY_DESCRIPTOR sd_read = NULL, sd_null_dacl = NULL, sd_empty = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WDG:WDD:(A;;0x1;;;WD)", SDDL_REVISION_1, &sd_read, NULL));
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WDG:WDD:NO_ACCESS_CONTROL", SDDL_REVISION_1, &sd_null_dacl, NULL));
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WDG:WDD:", SDDL_REVISION_1, &sd_empty, NULL));
    CHECK(pAc(sd_read, 0x1, &map) == ERROR_NO_TOKEN);             /* not impersonating */
    CHECK(ImpersonateSelf(SecurityImpersonation));
    CHECK(pAc(sd_read, 0x1, &map) == NERR_Success);
    CHECK(pAc(sd_read, GENERIC_READ, &map) == ERROR_GENERIC_NOT_MAPPED);   /* NtAccessCheck wants mapped rights */
    CHECK(pAc(sd_read, 0x2, &map) == ERROR_ACCESS_DENIED);
    CHECK(pAc(sd_null_dacl, 0x7, &map) == NERR_Success);
    CHECK(pAc(sd_empty, 0x1, &map) == ERROR_ACCESS_DENIED);
    CHECK(pAc(NULL, 0x1, &map) != NERR_Success);
    CHECK(RevertToSelf());
    /* NetpAccessCheckAndAudit impersonates the RPC client: outside an RPC call it cannot */
    CHECK(pAcAudit(L"Titania", L"Test", sd_read, 0x1, &map) == RPC_S_NO_CALL_ACTIVE);
    CHECK(pAcAudit(NULL, NULL, sd_empty, 0x1, &map) == RPC_S_NO_CALL_ACTIVE);
    LocalFree(sd_read);
    LocalFree(sd_null_dacl);
    LocalFree(sd_empty);

    /* DsGetDcOpen hands out a real context; Next/Close accept only live ones */
    HANDLE ctx = NULL, ctx2 = NULL;
    LPWSTR host = (LPWSTR)1;
    ULONG naddr = 5;
    CHECK(pDcOpen(L"example.invalid", 0, NULL, NULL, NULL, 0, &ctx) == NERR_Success && ctx != NULL);
    CHECK(pDcOpen(L"example.invalid", 0, NULL, NULL, NULL, 0, &ctx2) == NERR_Success && ctx2 != NULL && ctx2 != ctx);
    CHECK(pDcNext(ctx, &naddr, NULL, &host) == ERROR_NO_MORE_ITEMS && naddr == 0 && host == NULL);
    pDcClose(ctx);
    CHECK(pDcNext(ctx2, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);
    CHECK(pDcNext(NULL, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pDcNext((HANDLE)(ULONG_PTR)0xDC01, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pDcNextA(ctx2, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);
    CHECK(pDcNextA(ctx, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);   /* closed: A and W agree */
    CHECK(pDcNextA((HANDLE)(ULONG_PTR)0xDC01, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);
    pDcClose(ctx2);
    CHECK(pDcNext(ctx2, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);
    pDcClose(NULL);
    pDcClose(ctx2);                                                /* double close: ignored */
}

int main(void)
{
    test_netapi_buffer();
    test_wksta_server_tod();
    test_shares_uses_sessions_files();
    test_users_groups_localgroups();
    test_dc_dav_sched_netbios_internal();
    test_netp_netbios_access_dcctx();
    test_mpr_wnet();

    if (fails) {
        printf("NETAPI32 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("NETAPI32 OK\n");
    return 0;
}
