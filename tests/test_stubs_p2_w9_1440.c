/*
 * Regression tests for Final P2 Stubs Wave 9 (#48, #65) + Sweep 145/146 fixes
 * (S145-OPEN-3b, S146-OPEN-3, S146-OPEN-15, S146-OPEN-16, S146-OPEN-17):
 *   1. user32!SoundSentry() -> FALSE + ERROR_NOT_SUPPORTED (50) (Win11 26100 S145-RP-14)
 *   2. Cross-process DuplicateHandle on HDESK / HWINSTA (me->child, child->me,
 *      DUPLICATE_SAME_ACCESS, narrowed rights, DUPLICATE_CLOSE_SOURCE, custom SD,
 *      invalid handle, access denial, dead target process)
 *   3. ole32!IPropertyStorage::SetTimes (simple & non-simple, Stat round-trip,
 *      partial/NULL args, bad pointer E_POINTER, read-only STG_E_ACCESSDENIED,
 *      reverted parent storage STG_E_REVERTED)
 *   4. advapi32!RegCreateKeyExW/A non-zero dwReserved -> ERROR_INVALID_PARAMETER (87)
 *   5. shlwapi!SHCreateStreamOnFileEx Seek(-1) -> 0x80070083 (ERROR_NEGATIVE_SEEK)
 *   6. cabinet!FDIIsCabinet bad seek -> FALSE with ERF & LastError untouched
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef DUPLICATE_SAME_ATTRIBUTES
#define DUPLICATE_SAME_ATTRIBUTES 0x00000004
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. user32!SoundSentry ---- */
static void test_soundsentry(void)
{
    typedef BOOL (WINAPI *fn_ss)(void);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    fn_ss pSS = u ? (fn_ss)(void *)GetProcAddress(u, "SoundSentry") : NULL;
    CHECK(pSS != NULL, "SoundSentry export");
    if (!pSS) return;
    SetLastError(0x12345678u);
    BOOL r = pSS();
    DWORD e = GetLastError();
    CHECK(r == FALSE && e == ERROR_NOT_SUPPORTED, "SoundSentry r=%d gle=%lu", r, (unsigned long)e);
}

/* ---- 2. Cross-process DuplicateHandle on HDESK / HWINSTA ---- */
typedef struct {
    uint64_t h_full;
    uint64_t h_narrow;
    uint64_t h_ws;
    uint64_t h_bigsd;
    uint64_t h_sameattr;
    uint32_t expected_sd_len;
} xproc_msg_to_child;

typedef struct {
    uint64_t h_child_desk;
    uint64_t h_child_prot;
    uint32_t ok_full;
    uint32_t ok_narrow;
    uint32_t ok_ws;
    uint32_t ok_bigsd;
    uint32_t ok_sameattr;
} xproc_msg_from_child;

static BOOL read_exact(HANDLE h, void *buf, DWORD len)
{
    BYTE *p = (BYTE *)buf;
    DWORD done = 0;
    while (done < len) {
        DWORD got = 0;
        if (!ReadFile(h, p + done, len - done, &got, NULL) || got == 0) return FALSE;
        done += got;
    }
    return TRUE;
}

static BOOL write_exact(HANDLE h, const void *buf, DWORD len)
{
    const BYTE *p = (const BYTE *)buf;
    DWORD done = 0;
    while (done < len) {
        DWORD put = 0;
        if (!WriteFile(h, p + done, len - done, &put, NULL) || put == 0) return FALSE;
        done += put;
    }
    return TRUE;
}

static int run_child_nouser32(void)
{
    /* Deliberately never call any user32 API so user_objects_once stays uninitialized while
     * parent exercises HB_CLOSE on a duplicated user object handle in our TEB-less tt-hbroker thread. */
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    BYTE ready = 1, done = 0;
    if (!write_exact(hOut, &ready, 1)) return 2;
    if (!read_exact(hIn, &done, 1)) return 3;
    return 0;
}

static int run_child(void)
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    xproc_msg_to_child in_msg;
    memset(&in_msg, 0, sizeof in_msg);
    if (!read_exact(hIn, &in_msg, sizeof in_msg)) return 2;

    xproc_msg_from_child out_msg;
    memset(&out_msg, 0, sizeof out_msg);

    /* Verify h_full: name=W9DeskA, type=Desktop, SetThreadDesktop works, CloseDesktop works */
    {
        HDESK hd = (HDESK)(uintptr_t)in_msg.h_full;
        WCHAR name[64] = {0}, type[64] = {0};
        DWORD need = 0, fl = 0xDEADBEEFu;
        HDESK orig = GetThreadDesktop(GetCurrentThreadId());
        BOOL ok = TRUE;
        if (!GetUserObjectInformationW(hd, UOI_NAME, name, sizeof name, &need) || wcscmp(name, L"W9DeskA") != 0) ok = FALSE;
        if (!GetUserObjectInformationW(hd, UOI_TYPE, type, sizeof type, &need) || wcscmp(type, L"Desktop") != 0) ok = FALSE;
        if (!GetHandleInformation((HANDLE)hd, &fl) || fl != 0) ok = FALSE;
        if (!SetThreadDesktop(hd)) ok = FALSE;
        if (!SetThreadDesktop(orig)) ok = FALSE;
        if (!CloseDesktop(hd)) ok = FALSE;
        out_msg.ok_full = ok ? 1u : 0u;
    }

    /* Verify h_narrow: READ_CONTROL only, HANDLE_FLAG_INHERIT set, SetThreadDesktop -> ERROR_ACCESS_DENIED */
    {
        HDESK hd = (HDESK)(uintptr_t)in_msg.h_narrow;
        WCHAR name[64] = {0};
        DWORD need = 0, fl = 0;
        BOOL ok = TRUE;
        if (!GetUserObjectInformationW(hd, UOI_NAME, name, sizeof name, &need) || wcscmp(name, L"W9DeskA") != 0) ok = FALSE;
        if (!GetHandleInformation((HANDLE)hd, &fl) || !(fl & HANDLE_FLAG_INHERIT)) ok = FALSE;
        SetLastError(0);
        if (SetThreadDesktop(hd) || GetLastError() != ERROR_ACCESS_DENIED) ok = FALSE;
        if (!CloseDesktop(hd)) ok = FALSE;
        out_msg.ok_narrow = ok ? 1u : 0u;
    }

    /* Verify h_ws: WindowStation W9WS */
    {
        HWINSTA hw = (HWINSTA)(uintptr_t)in_msg.h_ws;
        WCHAR name[64] = {0}, type[64] = {0};
        DWORD need = 0;
        BOOL ok = TRUE;
        if (!GetUserObjectInformationW(hw, UOI_NAME, name, sizeof name, &need) || wcscmp(name, L"W9WS") != 0) ok = FALSE;
        if (!GetUserObjectInformationW(hw, UOI_TYPE, type, sizeof type, &need) || wcscmp(type, L"WindowStation") != 0) ok = FALSE;
        if (!CloseWindowStation(hw)) ok = FALSE;
        out_msg.ok_ws = ok ? 1u : 0u;
    }

    /* Verify h_bigsd: >800 B SD transferred over memfd FD-passing path */
    {
        HDESK hd = (HDESK)(uintptr_t)in_msg.h_bigsd;
        SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
        DWORD need = 0;
        BOOL ok = TRUE;
        GetUserObjectSecurity((HANDLE)hd, &si_dacl, NULL, 0, &need);
        if (need <= 800 || need != in_msg.expected_sd_len) {
            ok = FALSE;
        } else {
            BYTE *buf = (BYTE *)malloc(need);
            if (!buf || !GetUserObjectSecurity((HANDLE)hd, &si_dacl, buf, need, &need)) ok = FALSE;
            free(buf);
        }
        if (!CloseDesktop(hd)) ok = FALSE;
        out_msg.ok_bigsd = ok ? 1u : 0u;
    }

    /* Verify h_sameattr: DUPLICATE_SAME_ATTRIBUTES preserved INHERIT | PROTECT_FROM_CLOSE */
    {
        HDESK hd = (HDESK)(uintptr_t)in_msg.h_sameattr;
        DWORD fl = 0;
        BOOL ok = TRUE;
        if (!GetHandleInformation((HANDLE)hd, &fl) ||
            fl != (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE)) ok = FALSE;
        SetHandleInformation((HANDLE)hd, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        if (!CloseDesktop(hd)) ok = FALSE;
        out_msg.ok_sameattr = ok ? 1u : 0u;
    }

    /* Create a child-owned desktop for parent to pull via DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)
     * plus a protected desktop for parent to test cross-process PROTECT_FROM_CLOSE + DUPLICATE_CLOSE_SOURCE */
    HDESK hcd = CreateDesktopW(L"W9ChildDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    HDESK hcp = CreateDesktopW(L"W9ChildProt", NULL, NULL, 0, GENERIC_ALL, NULL);
    if (hcp) SetHandleInformation((HANDLE)hcp, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    out_msg.h_child_desk = (uint64_t)(uintptr_t)hcd;
    out_msg.h_child_prot = (uint64_t)(uintptr_t)hcp;
    if (!write_exact(hOut, &out_msg, sizeof out_msg)) return 3;

    /* Wait for parent's GO byte, then verify hcd was closed and hcp remained open */
    BYTE go = 0;
    if (!read_exact(hIn, &go, 1)) return 4;
    DWORD fl = 0;
    BYTE status[2];
    status[0] = (hcd && GetHandleInformation((HANDLE)hcd, &fl)) ? 1 : 0;
    status[1] = (hcp && GetHandleInformation((HANDLE)hcp, &fl)) ? 1 : 0;
    if (status[0]) CloseDesktop(hcd);
    if (hcp) {
        SetHandleInformation((HANDLE)hcp, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseDesktop(hcp);
    }
    if (!write_exact(hOut, status, 2)) return 5;
    return 0;
}

static void test_xproc_nouser32_hb_close(const WCHAR *self_exe)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p2c_r = NULL, p2c_w = NULL, c2p_r = NULL, c2p_w = NULL;
    CHECK(CreatePipe(&p2c_r, &p2c_w, &sa, 0) && CreatePipe(&c2p_r, &c2p_w, &sa, 0), "nouser32 CreatePipe");
    if (!p2c_r || !c2p_r) return;
    SetHandleInformation(p2c_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(c2p_r, HANDLE_FLAG_INHERIT, 0);

    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-nouser32", self_exe);
    cmd[MAX_PATH + 31] = 0;
    STARTUPINFOW si; memset(&si, 0, sizeof si);
    si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = p2c_r; si.hStdOutput = c2p_w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    BOOL launched = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(p2c_r); CloseHandle(c2p_w);
    CHECK(launched, "CreateProcessW nouser32 child");
    if (!launched) { CloseHandle(p2c_w); CloseHandle(c2p_r); return; }

    BYTE ready = 0;
    CHECK(read_exact(c2p_r, &ready, 1) && ready == 1, "nouser32 child ready");

    HDESK hd = CreateDesktopW(L"W9NoU32Desk", NULL, NULL, 0, GENERIC_ALL, NULL);
    HANDLE hRemote = NULL;
    CHECK(hd && DuplicateHandle(GetCurrentProcess(), (HANDLE)hd, pi.hProcess, &hRemote, 0, FALSE, DUPLICATE_SAME_ACCESS) && hRemote,
          "push HDESK into nouser32 child");
    if (hRemote) {
        /* Close-only HB_CLOSE on peer whose user_objects_once was never initialized (must not crash TEB-less tt-hbroker) */
        CHECK(DuplicateHandle(pi.hProcess, hRemote, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE),
              "HB_CLOSE user handle on nouser32 child gle=%lu", (unsigned long)GetLastError());
    }
    if (hd) CloseDesktop(hd);

    BYTE done = 1;
    CHECK(write_exact(p2c_w, &done, 1), "signal nouser32 child");
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "nouser32 child alive and exited");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "nouser32 child exit code=%lu", (unsigned long)ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(p2c_w); CloseHandle(c2p_r);
}

static void test_xproc_user_obj_dup(const WCHAR *self_exe)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE p2c_r = NULL, p2c_w = NULL, c2p_r = NULL, c2p_w = NULL;
    CHECK(CreatePipe(&p2c_r, &p2c_w, &sa, 0) && CreatePipe(&c2p_r, &c2p_w, &sa, 0), "CreatePipe");
    if (!p2c_r || !c2p_r) return;
    SetHandleInformation(p2c_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(c2p_r, HANDLE_FLAG_INHERIT, 0);

    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self_exe);
    cmd[MAX_PATH + 31] = 0;

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = p2c_r;
    si.hStdOutput = c2p_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL launched = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(p2c_r);
    CloseHandle(c2p_w);
    CHECK(launched, "CreateProcessW child gle=%lu", (unsigned long)GetLastError());
    if (!launched) { CloseHandle(p2c_w); CloseHandle(c2p_r); return; }

    HDESK hDesk = CreateDesktopW(L"W9DeskA", NULL, NULL, 0, GENERIC_ALL, NULL);
    HWINSTA hWS = CreateWindowStationW(L"W9WS", 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(hDesk != NULL && hWS != NULL, "CreateDesktop/WindowStation");

    HANDLE me = GetCurrentProcess();
    HANDLE hChildFull = NULL, hChildNarrow = NULL, hChildWS = NULL;
    BOOL d1 = hDesk && DuplicateHandle(me, (HANDLE)hDesk, pi.hProcess, &hChildFull, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(d1 && hChildFull != NULL, "xproc dup HDESK full gle=%lu", (unsigned long)GetLastError());

    BOOL d2 = hDesk && DuplicateHandle(me, (HANDLE)hDesk, pi.hProcess, &hChildNarrow, READ_CONTROL, TRUE, 0);
    CHECK(d2 && hChildNarrow != NULL, "xproc dup HDESK narrow gle=%lu", (unsigned long)GetLastError());

    BOOL d3 = hWS && DuplicateHandle(me, (HANDLE)hWS, pi.hProcess, &hChildWS, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    CHECK(d3 && hChildWS != NULL, "xproc dup HWINSTA close_src gle=%lu", (unsigned long)GetLastError());
    DWORD ws_fl = 0;
    CHECK(!GetHandleInformation((HANDLE)hWS, &ws_fl), "xproc DUPLICATE_CLOSE_SOURCE closed hWS");

    /* Access denial test: lock down DACL on a separate desktop, narrow to READ_CONTROL, try xproc upgrade */
    HDESK hDeny = CreateDesktopW(L"W9DenyDesk", NULL, NULL, 0, GENERIC_ALL | WRITE_DAC, NULL);
    if (hDeny) {
        PSECURITY_DESCRIPTOR psd = NULL;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(D;;GA;;;WD)", SDDL_REVISION_1, &psd, NULL) && psd) {
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            CHECK(SetUserObjectSecurity((HANDLE)hDeny, &si_dacl, psd), "SetUserObjectSecurity deny");
            LocalFree(psd);
            HDESK hRc = NULL;
            CHECK(DuplicateHandle(me, (HANDLE)hDeny, me, (HANDLE *)&hRc, READ_CONTROL, FALSE, 0) && hRc, "local narrow");
            if (hRc) {
                HANDLE hBad = (HANDLE)0x1234;
                SetLastError(0);
                BOOL ok_up = DuplicateHandle(me, (HANDLE)hRc, pi.hProcess, &hBad, DESKTOP_SWITCHDESKTOP, FALSE, 0);
                CHECK(!ok_up && GetLastError() == ERROR_ACCESS_DENIED && hBad == NULL,
                      "xproc denied upgrade ok=%d gle=%lu", ok_up, (unsigned long)GetLastError());
                CloseDesktop(hRc);
            }
        }
        CloseDesktop(hDeny);
    }

    /* >800 B custom SD (exercises memfd SCM_RIGHTS path in userobj_pack/userobj_unpack) */
    HDESK hBigSD = CreateDesktopW(L"W9BigSDDesk", NULL, NULL, 0, GENERIC_ALL | WRITE_DAC, NULL);
    HANDLE hChildBigSD = NULL;
    DWORD big_sd_len = 0;
    if (hBigSD) {
        WCHAR sddl[2048];
        size_t pos = (size_t)_snwprintf(sddl, 2048, L"D:");
        for (int i = 0; i < 40 && pos + 40 < 2048; i++)
            pos += (size_t)_snwprintf(sddl + pos, 2048 - pos, L"(A;;GA;;;S-1-5-21-1-2-3-%d)", 1000 + i);
        PSECURITY_DESCRIPTOR psd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &psd, NULL) && psd, "build >800B SDDL");
        if (psd) {
            SECURITY_INFORMATION si_dacl = DACL_SECURITY_INFORMATION;
            CHECK(SetUserObjectSecurity((HANDLE)hBigSD, &si_dacl, psd), "SetUserObjectSecurity >800B");
            LocalFree(psd);
            GetUserObjectSecurity((HANDLE)hBigSD, &si_dacl, NULL, 0, &big_sd_len);
            CHECK(big_sd_len > 800, "big_sd_len=%lu > 800", (unsigned long)big_sd_len);
            CHECK(DuplicateHandle(me, (HANDLE)hBigSD, pi.hProcess, &hChildBigSD, 0, FALSE, DUPLICATE_SAME_ACCESS) && hChildBigSD,
                  "xproc dup >800B SD HDESK gle=%lu", (unsigned long)GetLastError());
        }
        CloseDesktop(hBigSD);
    }

    /* DUPLICATE_SAME_ATTRIBUTES + cross-process HANDLE_FLAG_PROTECT_FROM_CLOSE + DUPLICATE_CLOSE_SOURCE */
    HDESK hProt = CreateDesktopW(L"W9ProtDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    HANDLE hChildSameAttr = NULL;
    if (hProt) {
        CHECK(SetHandleInformation((HANDLE)hProt, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE,
                                   HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE), "set INHERIT|PROTECT");
        CHECK(DuplicateHandle(me, (HANDLE)hProt, pi.hProcess, &hChildSameAttr, 0, FALSE,
                              DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES) && hChildSameAttr,
              "xproc DUPLICATE_SAME_ATTRIBUTES gle=%lu", (unsigned long)GetLastError());
        HANDLE hFailProt = (HANDLE)0x1234;
        SetLastError(0);
        BOOL ok_p = DuplicateHandle(me, (HANDLE)hProt, pi.hProcess, &hFailProt, 0, FALSE,
                                    DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        CHECK(!ok_p && GetLastError() == ERROR_INVALID_HANDLE,
              "xproc me->child PROTECT+CLOSE_SOURCE ok=%d gle=%lu", ok_p, (unsigned long)GetLastError());
        DWORD pfl = 0;
        CHECK(GetHandleInformation((HANDLE)hProt, &pfl) && (pfl & HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "protected hProt stayed open");
        SetHandleInformation((HANDLE)hProt, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseDesktop(hProt);
    }

    xproc_msg_to_child msg;
    msg.h_full = (uint64_t)(uintptr_t)hChildFull;
    msg.h_narrow = (uint64_t)(uintptr_t)hChildNarrow;
    msg.h_ws = (uint64_t)(uintptr_t)hChildWS;
    msg.h_bigsd = (uint64_t)(uintptr_t)hChildBigSD;
    msg.h_sameattr = (uint64_t)(uintptr_t)hChildSameAttr;
    msg.expected_sd_len = big_sd_len;
    CHECK(write_exact(p2c_w, &msg, sizeof msg), "send to child");

    xproc_msg_from_child rep;
    memset(&rep, 0, sizeof rep);
    CHECK(read_exact(c2p_r, &rep, sizeof rep), "recv from child");
    CHECK(rep.ok_full == 1u, "child verified full HDESK");
    CHECK(rep.ok_narrow == 1u, "child verified narrowed HDESK");
    CHECK(rep.ok_ws == 1u, "child verified HWINSTA");
    CHECK(rep.ok_bigsd == 1u, "child verified >800B memfd SD HDESK");
    CHECK(rep.ok_sameattr == 1u, "child verified DUPLICATE_SAME_ATTRIBUTES");
    CHECK(rep.h_child_desk != 0 && rep.h_child_prot != 0, "child created W9ChildDesk & W9ChildProt");

    /* Pull child's desktop handle into parent with DUPLICATE_CLOSE_SOURCE */
    if (rep.h_child_desk) {
        HANDLE hPulled = NULL;
        BOOL dp = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)rep.h_child_desk, me, &hPulled,
                                  DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, FALSE, DUPLICATE_CLOSE_SOURCE);
        CHECK(dp && hPulled != NULL, "xproc pull child HDESK gle=%lu", (unsigned long)GetLastError());
        if (hPulled) {
            WCHAR name[64] = {0}, type[64] = {0};
            DWORD need = 0;
            CHECK(GetUserObjectInformationW(hPulled, UOI_NAME, name, sizeof name, &need) && wcscmp(name, L"W9ChildDesk") == 0,
                  "pulled HDESK name");
            CHECK(GetUserObjectInformationW(hPulled, UOI_TYPE, type, sizeof type, &need) && wcscmp(type, L"Desktop") == 0,
                  "pulled HDESK type");
            CHECK(CloseDesktop((HDESK)hPulled), "CloseDesktop pulled");
        }
    }

    /* Pull child's PROTECTED desktop with DUPLICATE_CLOSE_SOURCE -> must fail ERROR_INVALID_HANDLE & stay open */
    if (rep.h_child_prot) {
        HANDLE hPullProt = NULL;
        SetLastError(0);
        BOOL dp_p = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)rep.h_child_prot, me, &hPullProt,
                                    0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        CHECK(!dp_p && GetLastError() == ERROR_INVALID_HANDLE && hPullProt == NULL,
              "xproc child->me PROTECT+CLOSE_SOURCE ok=%d gle=%lu", dp_p, (unsigned long)GetLastError());
    }

    /* Invalid user-range handle in child must fail ERROR_INVALID_HANDLE */
    {
        HANDLE hBad = NULL;
        SetLastError(0);
        BOOL ok_inv = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)0x4E3E, me, &hBad, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok_inv && GetLastError() == ERROR_INVALID_HANDLE,
              "xproc invalid remote user handle ok=%d gle=%lu", ok_inv, (unsigned long)GetLastError());
    }

    BYTE go = 1, status[2] = { 2, 2 };
    CHECK(write_exact(p2c_w, &go, 1) && read_exact(c2p_r, status, 2), "child close handshake");
    CHECK(status[0] == 0, "child W9ChildDesk closed by parent DUPLICATE_CLOSE_SOURCE");
    CHECK(status[1] == 1, "child W9ChildProt remained open on PROTECT_FROM_CLOSE");

    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child exited cleanly");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child exit code=%lu", (unsigned long)ec);

    /* Dead target process must fail ERROR_ACCESS_DENIED */
    if (hDesk) {
        HANDLE hDead = NULL;
        SetLastError(0);
        BOOL ok_dead = DuplicateHandle(me, (HANDLE)hDesk, pi.hProcess, &hDead, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(!ok_dead && GetLastError() == ERROR_ACCESS_DENIED,
              "xproc dead target ok=%d gle=%lu", ok_dead, (unsigned long)GetLastError());
        CloseDesktop(hDesk);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(p2c_w);
    CloseHandle(c2p_r);
}

/* ---- 3. ole32!IPropertyStorage::SetTimes ---- */
static const GUID W9_FMTID_1 = { 0x61234567, 0x89ab, 0xcdef, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
static const GUID W9_FMTID_2 = { 0x71234567, 0x89ab, 0xcdef, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };

static void test_propset_settimes(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%lsw9_propset_%lu.stg", dir, (unsigned long)GetCurrentProcessId());
    path[MAX_PATH - 1] = 0;
    DeleteFileW(path);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IStorage *stg = NULL;
    hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (!stg) { CoUninitialize(); return; }

    IPropertySetStorage *pss = NULL;
    hr = stg->lpVtbl->QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(hr == S_OK && pss != NULL, "QI IPropertySetStorage hr=0x%08lx", (unsigned long)hr);
    if (pss) {
        FILETIME ct = { 0x11111111u, 0x01D90001u };
        FILETIME at = { 0x22222222u, 0x01D90002u };
        FILETIME mt = { 0x33333333u, 0x01D90003u };
        FILETIME mt2 = { 0x44444444u, 0x01D90004u };

        /* Simple property set */
        IPropertyStorage *ps = NULL;
        hr = pss->lpVtbl->Create(pss, &W9_FMTID_1, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(hr == S_OK && ps != NULL, "Create simple ps hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            /* Win11 26100 (S150-RP-22): simple property set SetTimes returns S_OK as a no-op without mutating Stat */
            CHECK(ps->lpVtbl->SetTimes(ps, &ct, &at, &mt) == S_OK, "SetTimes all");
            STATPROPSETSTG sp;
            memset(&sp, 0, sizeof sp);
            CHECK(ps->lpVtbl->Stat(ps, &sp) == S_OK, "Stat after SetTimes");
            CHECK(sp.ctime.dwLowDateTime == 0 && sp.ctime.dwHighDateTime == 0, "simple Stat ctime unchanged");
            CHECK(sp.atime.dwLowDateTime == 0 && sp.atime.dwHighDateTime == 0, "simple Stat atime unchanged");
            CHECK(sp.mtime.dwLowDateTime == 0 && sp.mtime.dwHighDateTime == 0, "simple Stat mtime unchanged");

            CHECK(ps->lpVtbl->SetTimes(ps, NULL, NULL, NULL) == S_OK, "SetTimes all NULL");
            CHECK(ps->lpVtbl->SetTimes(ps, NULL, NULL, &mt2) == S_OK, "SetTimes partial mt2");
            memset(&sp, 0, sizeof sp);
            CHECK(ps->lpVtbl->Stat(ps, &sp) == S_OK, "Stat after partial SetTimes");
            CHECK(sp.ctime.dwLowDateTime == 0 && sp.mtime.dwLowDateTime == 0, "simple partial Stat unchanged");

            CHECK(ps->lpVtbl->SetTimes(ps, (const FILETIME *)(uintptr_t)0x1, NULL, NULL) == E_POINTER, "SetTimes bad ptr");
            CHECK(ps->lpVtbl->Commit(ps, STGC_DEFAULT) == S_OK, "Commit simple ps");
            ps->lpVtbl->Release(ps);
        }

        /* Non-simple property set: SetTimes persists to backing IStorage */
        IPropertyStorage *ps_ns = NULL;
        hr = pss->lpVtbl->Create(pss, &W9_FMTID_2, NULL, PROPSETFLAG_NONSIMPLE, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_ns);
        CHECK(hr == S_OK && ps_ns != NULL, "Create nonsimple ps hr=0x%08lx", (unsigned long)hr);
        if (ps_ns) {
            CHECK(ps_ns->lpVtbl->SetTimes(ps_ns, &ct, &at, &mt) == S_OK, "nonsimple SetTimes");
            CHECK(ps_ns->lpVtbl->Commit(ps_ns, STGC_DEFAULT) == S_OK, "nonsimple Commit");
            ps_ns->lpVtbl->Release(ps_ns);
        }

        CHECK(stg->lpVtbl->Commit(stg, STGC_DEFAULT) == S_OK, "stg Commit");

        /* Reopen non-simple read-only: persisted ctime/mtime visible & SetTimes fails STG_E_ACCESSDENIED */
        IPropertyStorage *ps_ro = NULL;
        hr = pss->lpVtbl->Open(pss, &W9_FMTID_2, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps_ro);
        CHECK(hr == S_OK && ps_ro != NULL, "Open nonsimple RO hr=0x%08lx", (unsigned long)hr);
        if (ps_ro) {
            STATPROPSETSTG sp;
            memset(&sp, 0, sizeof sp);
            CHECK(ps_ro->lpVtbl->Stat(ps_ro, &sp) == S_OK, "RO Stat");
            CHECK(sp.ctime.dwLowDateTime == ct.dwLowDateTime && sp.ctime.dwHighDateTime == ct.dwHighDateTime, "RO persisted ctime");
            CHECK(sp.mtime.dwLowDateTime != mt.dwLowDateTime || sp.mtime.dwHighDateTime != mt.dwHighDateTime, "RO Commit updated mtime");
            CHECK(ps_ro->lpVtbl->SetTimes(ps_ro, &ct, &at, &mt) == STG_E_ACCESSDENIED, "RO SetTimes non-NULL");
            CHECK(ps_ro->lpVtbl->SetTimes(ps_ro, NULL, NULL, NULL) == STG_E_ACCESSDENIED, "RO SetTimes NULL");
            ps_ro->lpVtbl->Release(ps_ro);
        }

        /* Reverted parent storage -> STG_E_REVERTED */
        IPropertyStorage *ps_rev = NULL;
        hr = pss->lpVtbl->Open(pss, &W9_FMTID_1, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_rev);
        CHECK(hr == S_OK && ps_rev != NULL, "Open simple RW for revert hr=0x%08lx", (unsigned long)hr);
        if (ps_rev) {
            CHECK(stg->lpVtbl->Revert(stg) == S_OK, "parent Revert");
            CHECK(ps_rev->lpVtbl->SetTimes(ps_rev, &ct, &at, &mt) == STG_E_REVERTED, "Reverted SetTimes non-NULL");
            CHECK(ps_rev->lpVtbl->SetTimes(ps_rev, NULL, NULL, NULL) == STG_E_REVERTED, "Reverted SetTimes NULL");
            ps_rev->lpVtbl->Release(ps_rev);
        }
        pss->lpVtbl->Release(pss);
    }
    stg->lpVtbl->Release(stg);
    DeleteFileW(path);
    CoUninitialize();
}

/* ---- 4. advapi32!RegCreateKeyExW/A non-zero dwReserved ---- */
static void test_reg_reserved(void)
{
    WCHAR sub_w[64];
    char sub_a[64];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(sub_w, 64, L"Software\\TitaniaW9RegRes_%lu", (unsigned long)pid);
    snprintf(sub_a, 64, "Software\\TitaniaW9RegRes_%lu", (unsigned long)pid);

    HKEY hk = (HKEY)(uintptr_t)0x1234;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, sub_w, 1, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "RegCreateKeyExW(dwReserved=1) r=%ld", r);

    r = RegCreateKeyExA(HKEY_CURRENT_USER, sub_a, 0xFFFFFFFFu, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_INVALID_PARAMETER, "RegCreateKeyExA(dwReserved!=0) r=%ld", r);

    /* Key must not have been created by the rejected calls */
    HKEY chk = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, sub_w, 0, KEY_READ, &chk) == ERROR_FILE_NOT_FOUND, "rejected RegCreateKeyEx did not create key");
    if (chk) RegCloseKey(chk);

    /* dwReserved == 0 succeeds */
    hk = NULL;
    r = RegCreateKeyExW(HKEY_CURRENT_USER, sub_w, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW(0) r=%ld", r);
    if (hk) RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, sub_w);
}

/* ---- 5. shlwapi!SHCreateStreamOnFileEx Seek(-1) ---- */
static void test_shlwapi_stream_seek(void)
{
    typedef HRESULT (WINAPI *fn_csofe)(LPCWSTR, DWORD, DWORD, BOOL, IStream *, IStream **);
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    fn_csofe pCS = sh ? (fn_csofe)(void *)GetProcAddress(sh, "SHCreateStreamOnFileEx") : NULL;
    CHECK(pCS != NULL, "SHCreateStreamOnFileEx export");
    if (!pCS) return;

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%lsw9_seek_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
    path[MAX_PATH - 1] = 0;
    DeleteFileW(path);

    IStream *stm = NULL;
    HRESULT hr = pCS(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, FALSE, NULL, &stm);
    CHECK(hr == S_OK && stm != NULL, "SHCreateStreamOnFileEx hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        LARGE_INTEGER neg;
        ULARGE_INTEGER pos;
        neg.QuadPart = -1;
        pos.QuadPart = 0xDEADBEEFULL;
        hr = stm->lpVtbl->Seek(stm, neg, STREAM_SEEK_SET, &pos);
        CHECK(hr == (HRESULT)0x80070083u, "Seek(-1, SET) hr=0x%08lx", (unsigned long)hr);

        neg.QuadPart = -5;
        hr = stm->lpVtbl->Seek(stm, neg, STREAM_SEEK_CUR, &pos);
        CHECK(hr == (HRESULT)0x80070083u, "Seek(-5, CUR) hr=0x%08lx", (unsigned long)hr);

        neg.QuadPart = 0;
        hr = stm->lpVtbl->Seek(stm, neg, STREAM_SEEK_SET, &pos);
        CHECK(hr == S_OK && pos.QuadPart == 0, "Seek(0, SET) hr=0x%08lx", (unsigned long)hr);

        hr = stm->lpVtbl->Seek(stm, neg, 99, &pos);
        CHECK(hr == E_INVALIDARG, "Seek(bad origin) hr=0x%08lx", (unsigned long)hr);

        stm->lpVtbl->Release(stm);
    }
    DeleteFileW(path);
    FreeLibrary(sh);
}

/* ---- 6. cabinet!FDIIsCabinet bad seek leaves ERF untouched ---- */
typedef struct { int erfOper, erfType; BOOL fError; } W9_ERF;
typedef struct { LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet; BOOL fReserve, hasprev, hasnext; } W9_FDICI;

static void *__cdecl w9_fdi_alloc(ULONG cb) { return malloc(cb); }
static void  __cdecl w9_fdi_free(void *p) { free(p); }
static INT_PTR __cdecl w9_fdi_open(char *p, int f, int m) { (void)p; (void)f; (void)m; return -1; }
static UINT __cdecl w9_fdi_read(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; (void)cb; return 0; }
static UINT __cdecl w9_fdi_write(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; (void)cb; return 0; }
static int  __cdecl w9_fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl w9_fdi_bad_seek(INT_PTR hf, LONG dist, int whence) { (void)hf; (void)dist; (void)whence; return -1; }

static void test_cabinet_bad_seek(void)
{
    typedef void *(__cdecl *fn_cr)(void *, void *, void *, void *, void *, void *, void *, int, W9_ERF *);
    typedef BOOL  (__cdecl *fn_ic)(void *, INT_PTR, W9_FDICI *);
    typedef BOOL  (__cdecl *fn_ds)(void *);

    HMODULE cab = LoadLibraryW(L"cabinet.dll");
    CHECK(cab != NULL, "LoadLibrary(cabinet.dll)");
    if (!cab) return;
    fn_cr pCr = (fn_cr)(void *)GetProcAddress(cab, "FDICreate");
    fn_ic pIc = (fn_ic)(void *)GetProcAddress(cab, "FDIIsCabinet");
    fn_ds pDs = (fn_ds)(void *)GetProcAddress(cab, "FDIDestroy");
    CHECK(pCr && pIc && pDs, "cabinet FDI exports");
    if (pCr && pIc && pDs) {
        W9_ERF erf;
        memset(&erf, 0, sizeof erf);
        void *hfdi = pCr((void *)w9_fdi_alloc, (void *)w9_fdi_free, (void *)w9_fdi_open,
                         (void *)w9_fdi_read, (void *)w9_fdi_write, (void *)w9_fdi_close,
                         (void *)w9_fdi_bad_seek, 1, &erf);
        CHECK(hfdi != NULL, "FDICreate");
        if (hfdi) {
            W9_FDICI ci;
            memset(&ci, 0, sizeof ci);
            SetLastError(0x13572468u);
            BOOL is = pIc(hfdi, (INT_PTR)1, &ci);
            DWORD gle = GetLastError();
            CHECK(is == FALSE, "FDIIsCabinet bad seek returned FALSE");
            CHECK(erf.erfOper == 0 && erf.erfType == 0 && erf.fError == FALSE,
                  "FDIIsCabinet bad seek left ERF untouched (%d:%d:%d)", erf.erfOper, erf.erfType, erf.fError);
            CHECK(gle == 0x13572468u, "FDIIsCabinet bad seek preserved LastError=0x%lx", (unsigned long)gle);

            /* Pre-populated ERF must also remain untouched */
            erf.erfOper = 7; erf.erfType = 3; erf.fError = TRUE;
            CHECK(pIc(hfdi, (INT_PTR)1, &ci) == FALSE, "FDIIsCabinet bad seek 2");
            CHECK(erf.erfOper == 7 && erf.erfType == 3 && erf.fError == TRUE,
                  "FDIIsCabinet bad seek preserved existing ERF");
            CHECK(pDs(hfdi) == TRUE, "FDIDestroy");
        }
    }
    FreeLibrary(cab);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0) return run_child();
    if (argc >= 2 && strcmp(argv[1], "--child-nouser32") == 0) return run_child_nouser32();

    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    test_soundsentry();
    test_xproc_nouser32_hb_close(self_exe);
    test_xproc_user_obj_dup(self_exe);
    test_propset_settimes();
    test_reg_reserved();
    test_shlwapi_stream_seek();
    test_cabinet_bad_seek();

    if (g_fails) {
        printf("TEST_STUBS_P2_W9_1440: %d failures\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P2_W9_1440 OK\n");
    return 0;
}
