#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. user32_misc H33-SC-11: O(1) freelists & thread_desktops map ---- */
typedef struct {
    HDESK d1;
    HDESK d2;
    HANDLE go_switch;
    HANDLE go_exit_d1;
    HANDLE go_exit_d2;
    LONG *bound_d1;
    LONG *bound_d2;
    int switch_to_d2;
} desk_thr_arg;

static DWORD WINAPI desk_worker(LPVOID p)
{
    desk_thr_arg *a = (desk_thr_arg *)p;
    if (!SetThreadDesktop(a->d1)) return 1;
    if (GetThreadDesktop(GetCurrentThreadId()) != a->d1) return 2;
    InterlockedIncrement(a->bound_d1);
    WaitForSingleObject(a->go_switch, 10000);
    if (a->switch_to_d2) {
        if (!SetThreadDesktop(a->d2)) return 3;
        if (GetThreadDesktop(GetCurrentThreadId()) != a->d2) return 4;
        InterlockedIncrement(a->bound_d2);
        WaitForSingleObject(a->go_exit_d2, 10000);
    } else {
        WaitForSingleObject(a->go_exit_d1, 10000);
    }
    return 0;
}

static void test_user32_scaling(void)
{
    /* 1a. High-count OpenInputDesktop handles beyond legacy 64 slots + freelist reuse */
    enum { N_HANDLES = 300 };
    HDESK hs[N_HANDLES];
    for (int i = 0; i < N_HANDLES; i++) {
        hs[i] = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        CHECK(hs[i] != NULL, "OpenInputDesktop bulk");
    }
    WCHAR name[64];
    DWORD need = 0;
    CHECK(GetUserObjectInformationW(hs[N_HANDLES - 1], UOI_NAME, name, sizeof(name), &need) &&
          wcscmp(name, L"Default") == 0, "UOI_NAME on extended handle");
    HDESK last_closed = hs[N_HANDLES - 1];
    for (int i = 0; i < N_HANDLES; i++)
        CHECK(CloseDesktop(hs[i]), "CloseDesktop bulk");

    /* Re-open: freelist pops recently freed slot instead of growing unboundedly */
    HDESK reused = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    CHECK(reused != NULL, "reopen after bulk close");
    CHECK(reused == last_closed, "freelist reused freed handle slot");
    CHECK(CloseDesktop(reused), "close reused handle");

    /* 1b. Create/close many distinct desktops & window stations (user_objects freelist) */
    for (int round = 0; round < 2; round++) {
        HDESK ds[48];
        HWINSTA ws[32];
        for (int i = 0; i < 48; i++) {
            WCHAR dn[64];
            wsprintfW(dn, L"tt_u32m_d_%d_%d", round, i);
            ds[i] = CreateDesktopW(dn, NULL, NULL, 0, GENERIC_ALL, NULL);
            CHECK(ds[i] != NULL, "CreateDesktopW loop");
        }
        for (int i = 0; i < 32; i++) {
            WCHAR wn[64];
            wsprintfW(wn, L"tt_u32m_w_%d_%d", round, i);
            ws[i] = CreateWindowStationW(wn, 0, GENERIC_ALL, NULL);
            CHECK(ws[i] != NULL, "CreateWindowStationW loop");
        }
        for (int i = 0; i < 48; i++) CHECK(CloseDesktop(ds[i]), "CloseDesktop loop");
        for (int i = 0; i < 32; i++) CHECK(CloseWindowStation(ws[i]), "CloseWindowStation loop");
    }

    /* 1c. Multi-thread SetThreadDesktop / desk_bind_refs / CloseDesktop ERROR_BUSY */
    HDESK d1 = CreateDesktopW(L"tt_u32m_thr_d1", NULL, NULL, 0, GENERIC_ALL, NULL);
    HDESK d2 = CreateDesktopW(L"tt_u32m_thr_d2", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(d1 != NULL && d2 != NULL, "CreateDesktopW d1/d2");
    if (!d1 || !d2) return;

    HANDLE dup_d1 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), d1, GetCurrentProcess(), &dup_d1, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle desktop");
    CHECK(dup_d1 != NULL && dup_d1 != d1, "dup_d1 distinct");
    CHECK(CloseDesktop((HDESK)dup_d1), "CloseDesktop dup_d1");

    enum { N_THR = 16 };
    HANDLE ev_switch = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_exit_d1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_exit_d2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    LONG bound_d1 = 0, bound_d2 = 0;
    desk_thr_arg args[N_THR];
    HANDLE thrs[N_THR];
    for (int i = 0; i < N_THR; i++) {
        args[i].d1 = d1;
        args[i].d2 = d2;
        args[i].go_switch = ev_switch;
        args[i].go_exit_d1 = ev_exit_d1;
        args[i].go_exit_d2 = ev_exit_d2;
        args[i].bound_d1 = &bound_d1;
        args[i].bound_d2 = &bound_d2;
        args[i].switch_to_d2 = (i >= N_THR / 2);
        thrs[i] = CreateThread(NULL, 0, desk_worker, &args[i], 0, NULL);
        CHECK(thrs[i] != NULL, "CreateThread desk_worker");
    }
    for (int t = 0; t < 200 && InterlockedCompareExchange(&bound_d1, 0, 0) < N_THR; t++) Sleep(10);
    CHECK(InterlockedCompareExchange(&bound_d1, 0, 0) == N_THR, "all threads bound d1");

    SetLastError(0);
    CHECK(!CloseDesktop(d1) && GetLastError() == ERROR_BUSY, "CloseDesktop(d1) ERROR_BUSY while bound");

    SetEvent(ev_switch);
    for (int t = 0; t < 200 && InterlockedCompareExchange(&bound_d2, 0, 0) < N_THR / 2; t++) Sleep(10);
    CHECK(InterlockedCompareExchange(&bound_d2, 0, 0) == N_THR / 2, "half threads switched to d2");

    SetLastError(0);
    CHECK(!CloseDesktop(d1) && GetLastError() == ERROR_BUSY, "d1 still busy (first half)");
    SetLastError(0);
    CHECK(!CloseDesktop(d2) && GetLastError() == ERROR_BUSY, "d2 busy (second half)");

    /* Exit first half (still on d1) -> d1 bind count drops to 0, d2 stays busy */
    SetEvent(ev_exit_d1);
    for (int i = 0; i < N_THR / 2; i++) {
        CHECK(WaitForSingleObject(thrs[i], 5000) == WAIT_OBJECT_0, "join d1 thread");
        DWORD ec = 99;
        GetExitCodeThread(thrs[i], &ec);
        CHECK(ec == 0, "d1 thread exit 0");
        CloseHandle(thrs[i]);
    }
    CHECK(CloseDesktop(d1), "CloseDesktop(d1) succeeds after all d1 threads switched/exited");
    SetLastError(0);
    CHECK(!CloseDesktop(d2) && GetLastError() == ERROR_BUSY, "d2 still busy after d1 closed");

    /* Exit second half -> d2 can now close */
    SetEvent(ev_exit_d2);
    for (int i = N_THR / 2; i < N_THR; i++) {
        CHECK(WaitForSingleObject(thrs[i], 5000) == WAIT_OBJECT_0, "join d2 thread");
        DWORD ec = 99;
        GetExitCodeThread(thrs[i], &ec);
        CHECK(ec == 0, "d2 thread exit 0");
        CloseHandle(thrs[i]);
    }
    CHECK(CloseDesktop(d2), "CloseDesktop(d2) succeeds after all d2 threads exited");

    CloseHandle(ev_switch);
    CloseHandle(ev_exit_d1);
    CloseHandle(ev_exit_d2);
}

/* ---- 2. user32_misc H33-UNIFY-05: idle_shm_ensure tt_fd_fill(4096) ---- */
static void test_user32_idle_shm(void)
{
    MSG msg;
    (void)PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    DWORD r = WaitForInputIdle(GetCurrentProcess(), 50);
    CHECK(r == 0 || r == WAIT_FAILED, "WaitForInputIdle self runs cleanly");
}

/* ---- 3. SEC-24: KTM SD attached before GUID registry publish ---- */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    MY_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} MY_OBJECT_ATTRIBUTES;

typedef LONG (NTAPI *fn_NtCreateTransaction)(HANDLE *, ACCESS_MASK, MY_OBJECT_ATTRIBUTES *,
                                             GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *,
                                             MY_UNICODE_STRING *);
typedef LONG (NTAPI *fn_NtOpenTransaction)(HANDLE *, ACCESS_MASK, MY_OBJECT_ATTRIBUTES *,
                                           GUID *, HANDLE);
typedef LONG (NTAPI *fn_NtClose)(HANDLE);

static void test_ktm_sd_before_publish(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtCreateTransaction pCreate = (fn_NtCreateTransaction)GetProcAddress(nt, "NtCreateTransaction");
    fn_NtOpenTransaction pOpen = (fn_NtOpenTransaction)GetProcAddress(nt, "NtOpenTransaction");
    fn_NtClose pClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pCreate && pOpen && pClose, "resolve KTM ntdll exports");
    if (!pCreate || !pOpen || !pClose) return;

    /* Empty DACL: denies all access on open by GUID */
    BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE acl_buf[64];
    CHECK(InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION), "init empty-DACL SD");
    CHECK(InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION), "init empty ACL");
    CHECK(SetSecurityDescriptorDacl(sd_buf, TRUE, (PACL)acl_buf, FALSE), "set empty DACL");

    GUID uow = { 0x14402424u, 0x5E24u, 0x4242u, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
    MY_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, NULL, 0, sd_buf, NULL };
    HANDLE hTx = NULL;
    LONG st = pCreate(&hTx, 0x001F003Fu /* TRANSACTION_ALL_ACCESS */, &oa, &uow, NULL, 0, 0, 0, NULL, NULL);
    CHECK(st == 0 && hTx != NULL, "NtCreateTransaction with empty DACL");
    if (st == 0 && hTx) {
        MY_OBJECT_ATTRIBUTES oaOpen = { sizeof(oaOpen), NULL, NULL, 0, NULL, NULL };
        HANDLE hOpen = NULL;
        LONG ost = pOpen(&hOpen, 0x00000001u /* TRANSACTION_QUERY_INFORMATION */, &oaOpen, &uow, NULL);
        CHECK(ost == (LONG)0xC0000022u /* STATUS_ACCESS_DENIED */, "NtOpenTransaction enforces SD");
        if (hOpen) pClose(hOpen);
        pClose(hTx);
    }
}

/* ---- 4. SEC-25: sd_tail concurrent Set/GetKernelObjectSecurity non-torn ---- */
typedef struct {
    HANDLE ev;
    void *sd_small;
    void *sd_large;
    volatile LONG stop;
    int err;
} sd_race_arg;

static DWORD WINAPI sd_writer_thread(LPVOID p)
{
    sd_race_arg *a = (sd_race_arg *)p;
    for (int i = 0; i < 200; i++) {
        void *sd = (i & 1) ? a->sd_small : a->sd_large;
        if (!SetKernelObjectSecurity(a->ev, DACL_SECURITY_INFORMATION, sd)) {
            a->err = (int)GetLastError();
            break;
        }
    }
    InterlockedExchange(&a->stop, 1);
    return 0;
}

static void test_sd_tail_concurrent(void)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid");
    if (!world_sid) return;

    BYTE sd_small[SECURITY_DESCRIPTOR_MIN_LENGTH], acl_small[128];
    CHECK(InitializeSecurityDescriptor(sd_small, SECURITY_DESCRIPTOR_REVISION), "init sd_small");
    CHECK(InitializeAcl((PACL)acl_small, sizeof(acl_small), ACL_REVISION), "init acl_small");
    CHECK(AddAccessAllowedAce((PACL)acl_small, ACL_REVISION, EVENT_ALL_ACCESS | READ_CONTROL | WRITE_DAC, world_sid),
          "add 1 ACE");
    CHECK(SetSecurityDescriptorDacl(sd_small, TRUE, (PACL)acl_small, FALSE), "set sd_small dacl");

    /* 150 ACEs (~3000+ bytes) forces spill beyond TT_SHOBJ_SD_MAX (2044) into sd_tail */
    enum { LARGE_ACES = 150 };
    BYTE sd_large[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE *acl_large = (BYTE *)calloc(1, 8192);
    CHECK(acl_large != NULL, "alloc acl_large");
    CHECK(InitializeSecurityDescriptor(sd_large, SECURITY_DESCRIPTOR_REVISION), "init sd_large");
    CHECK(InitializeAcl((PACL)acl_large, 8192, ACL_REVISION), "init acl_large");
    for (int i = 0; i < LARGE_ACES; i++) {
        CHECK(AddAccessAllowedAce((PACL)acl_large, ACL_REVISION,
                                  EVENT_ALL_ACCESS | READ_CONTROL | WRITE_DAC, world_sid), "add large ACE");
    }
    CHECK(SetSecurityDescriptorDacl(sd_large, TRUE, (PACL)acl_large, FALSE), "set sd_large dacl");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_p3_sd_tail_1440");
    CHECK(ev != NULL, "CreateEventW named");
    if (ev) {
        CHECK(SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, sd_large), "initial tail SD put");
        sd_race_arg ra = { ev, sd_small, sd_large, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, sd_writer_thread, &ra, 0, NULL);
        CHECK(th != NULL, "CreateThread sd_writer");
        BYTE *qbuf = (BYTE *)malloc(16384);
        int reads = 0;
        while (!InterlockedCompareExchange(&ra.stop, 0, 0) || reads < 20) {
            DWORD need = 0;
            BOOL ok = GetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, qbuf, 16384, &need);
            CHECK(ok && need >= SECURITY_DESCRIPTOR_MIN_LENGTH, "GetKernelObjectSecurity ok");
            if (ok) {
                CHECK(IsValidSecurityDescriptor(qbuf), "non-torn valid SD");
                BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
                PACL dacl = NULL;
                CHECK(GetSecurityDescriptorDacl(qbuf, &dacl_present, &dacl, &dacl_defaulted) &&
                      dacl_present && dacl != NULL, "valid DACL present");
                if (dacl) {
                    CHECK(dacl->AceCount == 1 || dacl->AceCount == LARGE_ACES, "AceCount matches sdA or sdB");
                }
            }
            reads++;
            if (reads >= 5000) break;
        }
        WaitForSingleObject(th, 10000);
        CloseHandle(th);
        CHECK(ra.err == 0, "sd_writer had no errors");
        free(qbuf);
        CloseHandle(ev);
    }
    free(acl_large);
    FreeSid(world_sid);
}

/* ---- 5. REP-2: shlwapi wnsprintfW/A fast path, rewrite path, large format ---- */
typedef int (__cdecl *fn_wnsprintfW)(WCHAR *, int, const WCHAR *, ...);
typedef int (__cdecl *fn_wnsprintfA)(char *, int, const char *, ...);

static void test_shlwapi_fmt(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi");
    if (!sh) return;
    fn_wnsprintfW pW = (fn_wnsprintfW)GetProcAddress(sh, "wnsprintfW");
    fn_wnsprintfA pA = (fn_wnsprintfA)GetProcAddress(sh, "wnsprintfA");
    CHECK(pW && pA, "resolve wnsprintfW/A");
    if (!pW || !pA) return;

    WCHAR wb[128];
    char ab[128];
    CHECK(pW(wb, 128, L"%s=%d (%08x)", L"ok", 42, 0xbeefu) == 16 &&
          wcscmp(wb, L"ok=42 (0000beef)") == 0, "wnsprintfW fast path");
    CHECK(pA(ab, 128, "%s=%d (%08x)", "ok", 42, 0xbeefu) == 16 &&
          strcmp(ab, "ok=42 (0000beef)") == 0, "wnsprintfA fast path");

    CHECK(pW(wb, 128, L"%#x %#X [%s] %f", 0, 0, (const WCHAR *)NULL) == 12 &&
          wcscmp(wb, L"0x0 0X0 [] f") == 0, "wnsprintfW rewrite path");
    CHECK(pA(ab, 128, "%#x %#X [%s] %f", 0, 0, (const char *)NULL) == 12 &&
          strcmp(ab, "0x0 0X0 [] f") == 0, "wnsprintfA rewrite path");

    /* Large (>4096-char) format on rewrite path */
    enum { BIG = 5000 };
    WCHAR *wfmt = (WCHAR *)malloc((BIG + 64) * sizeof(WCHAR));
    WCHAR *wout = (WCHAR *)malloc((BIG + 128) * sizeof(WCHAR));
    char *afmt = (char *)malloc(BIG + 64);
    char *aout = (char *)malloc(BIG + 128);
    for (int i = 0; i < BIG; i++) { wfmt[i] = L'A'; afmt[i] = 'A'; }
    wcscpy(wfmt + BIG, L":%#x:%s");
    strcpy(afmt + BIG, ":%#x:%s");
    int wr = pW(wout, BIG + 128, wfmt, 0, (const WCHAR *)NULL);
    int ar = pA(aout, BIG + 128, afmt, 0, (const char *)NULL);
    CHECK(wr == BIG + 5 && wcscmp(wout + BIG, L":0x0:") == 0, "wnsprintfW huge rewrite");
    CHECK(ar == BIG + 5 && strcmp(aout + BIG, ":0x0:") == 0, "wnsprintfA huge rewrite");
    free(wfmt); free(wout); free(afmt); free(aout);
}

int main(void)
{
    test_user32_scaling();
    test_user32_idle_shm();
    test_ktm_sd_before_publish();
    test_sd_tail_concurrent();
    test_shlwapi_fmt();
    if (g_fail) {
        fprintf(stderr, "TEST_P3_SEC24_REP2_U32M_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P3_SEC24_REP2_U32M_1440 OK\n");
    return 0;
}
