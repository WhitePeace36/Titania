/* Wave BZ 1439 regression test:
 *  1) FOLDERID_Public* SHGetKnownFolderPath + IKnownFolderManager + ProgramData skeleton dirs
 *  2) CreateProcess lpProcessAttributes / lpThreadAttributes SD propagation into child
 *  3) DuplicateHandle Win11 ObDuplicateObject dual-token widening (both directions + DUPLICATE_CLOSE_SOURCE + MAXIMUM_ALLOWED)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *PFN_SHGetKnownFolderPath)(const KNOWNFOLDERID *, DWORD, HANDLE, PWSTR *);

static void test_public_known_folders(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32)");
    PFN_SHGetKnownFolderPath pSHGetKnownFolderPath =
        (PFN_SHGetKnownFolderPath)(void *)GetProcAddress(sh32, "SHGetKnownFolderPath");
    CHECK(pSHGetKnownFolderPath != NULL, "GetProcAddress(SHGetKnownFolderPath)");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IKnownFolderManager *mgr = NULL;
    hr = CoCreateInstance(&CLSID_KnownFolderManager, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IKnownFolderManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(KnownFolderManager) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    struct kf_expect {
        const KNOWNFOLDERID *id;
        int csidl; /* -1 if none */
        const wchar_t *name;
        const KNOWNFOLDERID *parent;
        const wchar_t *rel;
        DWORD attrs;
    };
    const struct kf_expect cases[] = {
        { &FOLDERID_PublicDownloads, -1,   L"CommonDownloads", &FOLDERID_Public,      L"Downloads",                         FILE_ATTRIBUTE_READONLY },
        { &FOLDERID_PublicGameTasks, -1,   L"PublicGameTasks", &FOLDERID_ProgramData, L"Microsoft\\Windows\\GameExplorer",  0 },
        { &FOLDERID_PublicLibraries, -1,   L"PublicLibraries", &FOLDERID_Public,      L"Libraries",                         FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN },
        { &FOLDERID_PublicMusic,     0x35, L"CommonMusic",     &FOLDERID_Public,      L"Music",                             FILE_ATTRIBUTE_READONLY },
        { &FOLDERID_PublicPictures,  0x36, L"CommonPictures",  &FOLDERID_Public,      L"Pictures",                          FILE_ATTRIBUTE_READONLY },
        { &FOLDERID_PublicRingtones, -1,   L"CommonRingtones", &FOLDERID_ProgramData, L"Microsoft\\Windows\\Ringtones",     0 },
        { &FOLDERID_PublicVideos,    0x37, L"CommonVideo",     &FOLDERID_Public,      L"Videos",                            FILE_ATTRIBUTE_READONLY },
    };

    KNOWNFOLDERID *ids = NULL;
    UINT id_count = 0;
    hr = IKnownFolderManager_GetFolderIds(mgr, &ids, &id_count);
    CHECK(hr == S_OK && ids != NULL && id_count >= 7, "GetFolderIds hr=0x%08lx count=%u", (unsigned long)hr, id_count);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const struct kf_expect *c = &cases[i];
        BOOL in_list = FALSE;
        for (UINT j = 0; j < id_count; j++) {
            if (IsEqualGUID(&ids[j], c->id)) { in_list = TRUE; break; }
        }
        CHECK(in_list, "folder %ls missing from GetFolderIds", c->name);

        if (c->csidl >= 0) {
            int got_csidl = -1;
            hr = IKnownFolderManager_FolderIdToCsidl(mgr, c->id, &got_csidl);
            CHECK(hr == S_OK && got_csidl == c->csidl, "FolderIdToCsidl(%ls) hr=0x%08lx got=%d want=%d",
                  c->name, (unsigned long)hr, got_csidl, c->csidl);
        }

        PWSTR p_sh = NULL;
        hr = pSHGetKnownFolderPath(c->id, 0, NULL, &p_sh);
        CHECK(hr == S_OK && p_sh != NULL, "SHGetKnownFolderPath(%ls) hr=0x%08lx", c->name, (unsigned long)hr);

        IKnownFolder *kf = NULL;
        hr = IKnownFolderManager_GetFolder(mgr, c->id, &kf);
        CHECK(hr == S_OK && kf != NULL, "GetFolder(%ls) hr=0x%08lx", c->name, (unsigned long)hr);
        if (kf) {
            KNOWNFOLDER_DEFINITION kfd;
            memset(&kfd, 0, sizeof(kfd));
            hr = IKnownFolder_GetFolderDefinition(kf, &kfd);
            CHECK(hr == S_OK, "GetFolderDefinition(%ls) hr=0x%08lx", c->name, (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                CHECK(kfd.category == KF_CATEGORY_COMMON, "%ls category=%d", c->name, kfd.category);
                CHECK(kfd.pszName && lstrcmpW(kfd.pszName, c->name) == 0, "%ls name=%ls", c->name, kfd.pszName ? kfd.pszName : L"(null)");
                CHECK(IsEqualGUID(&kfd.fidParent, c->parent), "%ls parent mismatch", c->name);
                CHECK(kfd.pszRelativePath && lstrcmpW(kfd.pszRelativePath, c->rel) == 0, "%ls rel=%ls",
                      c->name, kfd.pszRelativePath ? kfd.pszRelativePath : L"(null)");
                CHECK(kfd.dwAttributes == c->attrs, "%ls attrs=0x%lx want=0x%lx", c->name, (unsigned long)kfd.dwAttributes, (unsigned long)c->attrs);

                PWSTR p_kf = NULL, p_par = NULL;
                hr = IKnownFolder_GetPath(kf, 0, &p_kf);
                CHECK(hr == S_OK && p_kf && p_sh && lstrcmpW(p_sh, p_kf) == 0, "%ls GetPath mismatch", c->name);

                IKnownFolder *kf_par = NULL;
                hr = IKnownFolderManager_GetFolder(mgr, &kfd.fidParent, &kf_par);
                CHECK(hr == S_OK && kf_par != NULL, "%ls GetFolder(parent) hr=0x%08lx", c->name, (unsigned long)hr);
                if (kf_par) {
                    hr = IKnownFolder_GetPath(kf_par, 0, &p_par);
                    CHECK(hr == S_OK && p_par != NULL, "%ls GetPath(parent) hr=0x%08lx", c->name, (unsigned long)hr);
                    if (p_par && p_kf) {
                        int plen = lstrlenW(p_par);
                        CHECK(memcmp(p_par, p_kf, (size_t)plen * sizeof(WCHAR)) == 0 && p_kf[plen] == L'\\' &&
                              lstrcmpiW(p_kf + plen + 1, c->rel) == 0,
                              "%ls path %ls != parent %ls \\ %ls", c->name, p_kf, p_par, c->rel);
                    }
                    CoTaskMemFree(p_par);
                    IKnownFolder_Release(kf_par);
                }
                CoTaskMemFree(p_kf);
                FreeKnownFolderDefinitionFields(&kfd);
            }
            IKnownFolder_Release(kf);
        }
        CoTaskMemFree(p_sh);
    }

    CoTaskMemFree(ids);
    IKnownFolderManager_Release(mgr);
    CoUninitialize();

    /* Skeleton directories created by prefix setup */
    DWORD attr1 = GetFileAttributesA("C:\\ProgramData\\Microsoft\\Windows\\GameExplorer");
    DWORD attr2 = GetFileAttributesA("C:\\ProgramData\\Microsoft\\Windows\\Ringtones");
    CHECK(attr1 != INVALID_FILE_ATTRIBUTES && (attr1 & FILE_ATTRIBUTE_DIRECTORY), "GameExplorer skeleton dir missing (attr=0x%lx)", (unsigned long)attr1);
    CHECK(attr2 != INVALID_FILE_ATTRIBUTES && (attr2 & FILE_ATTRIBUTE_DIRECTORY), "Ringtones skeleton dir missing (attr=0x%lx)", (unsigned long)attr2);
}

static int run_child_sd(void)
{
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, GetCurrentProcessId());
    CHECK(h != NULL, "child OpenProcess(PROCESS_TERMINATE) err=%lu", GetLastError());
    if (h) {
        HANDLE hdup = NULL;
        SetLastError(0xdeadbeef);
        BOOL ok = DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &hdup, PROCESS_ALL_ACCESS, FALSE, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "child Dup(PROCESS_TERMINATE -> PROCESS_ALL_ACCESS) ok=%d err=%lu", ok, GetLastError());
        if (hdup) CloseHandle(hdup);
        CloseHandle(h);
    }

    SetLastError(0xdeadbeef);
    HANDLE hvm = OpenProcess(PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    CHECK(!hvm && GetLastError() == ERROR_ACCESS_DENIED, "child OpenProcess(PROCESS_VM_READ) h=%p err=%lu", hvm, GetLastError());
    if (hvm) CloseHandle(hvm);

    SetLastError(0xdeadbeef);
    HANDLE hall = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    CHECK(!hall && GetLastError() == ERROR_ACCESS_DENIED, "child OpenProcess(PROCESS_ALL_ACCESS) h=%p err=%lu", hall, GetLastError());
    if (hall) CloseHandle(hall);

    /* Documented privilege elevation: duplicating GetCurrentProcess() pseudo-handle bypasses process DACL */
    HANDLE hself = NULL, hself2 = NULL, hvm2 = NULL;
    BOOL ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &hself, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(ok && hself != NULL, "child Dup(GetCurrentProcess, SAME_ACCESS) ok=%d err=%lu", ok, GetLastError());
    if (hself) CloseHandle(hself);

    ok = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &hself2, PROCESS_ALL_ACCESS, FALSE, 0);
    CHECK(ok && hself2 != NULL, "child Dup(GetCurrentProcess, PROCESS_ALL_ACCESS) ok=%d err=%lu", ok, GetLastError());
    if (hself2) {
        ok = DuplicateHandle(GetCurrentProcess(), hself2, GetCurrentProcess(), &hvm2, PROCESS_VM_READ, FALSE, 0);
        CHECK(ok && hvm2 != NULL, "child Dup(hself2 -> PROCESS_VM_READ) ok=%d err=%lu", ok, GetLastError());
        if (hvm2) CloseHandle(hvm2);
        CloseHandle(hself2);
    }

    /* Thread SD propagation */
    HANDLE ht = OpenThread(THREAD_TERMINATE, FALSE, GetCurrentThreadId());
    CHECK(ht != NULL, "child OpenThread(THREAD_TERMINATE) err=%lu", GetLastError());
    if (ht) CloseHandle(ht);

    SetLastError(0xdeadbeef);
    HANDLE ht2 = OpenThread(THREAD_SET_THREAD_TOKEN, FALSE, GetCurrentThreadId());
    CHECK(!ht2 && GetLastError() == ERROR_ACCESS_DENIED, "child OpenThread(THREAD_SET_THREAD_TOKEN) h=%p err=%lu", ht2, GetLastError());
    if (ht2) CloseHandle(ht2);

    return g_fail ? 1 : 0;
}

static void test_spawn_sd_propagation(const char *exe)
{
    HANDLE tok = NULL;
    BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    CHECK(ok && tok, "OpenProcessToken err=%lu", GetLastError());
    BYTE tu_buf[256];
    DWORD tu_len = 0;
    ok = GetTokenInformation(tok, TokenUser, tu_buf, sizeof(tu_buf), &tu_len);
    CHECK(ok, "GetTokenInformation(TokenUser) err=%lu", GetLastError());
    PSID user_sid = ((TOKEN_USER *)tu_buf)->User.Sid;
    CloseHandle(tok);

    BYTE pacl_buf[256], tacl_buf[256];
    ACL *pacl = (ACL *)pacl_buf, *tacl = (ACL *)tacl_buf;
    SECURITY_DESCRIPTOR psd, tsd;
    CHECK(InitializeAcl(pacl, sizeof(pacl_buf), ACL_REVISION), "InitAcl proc");
    CHECK(AddAccessDeniedAce(pacl, ACL_REVISION, PROCESS_VM_READ, user_sid), "Deny PROCESS_VM_READ");
    CHECK(AddAccessAllowedAce(pacl, ACL_REVISION, PROCESS_ALL_ACCESS, user_sid), "Allow PROCESS_ALL_ACCESS");
    CHECK(InitializeSecurityDescriptor(&psd, SECURITY_DESCRIPTOR_REVISION), "InitSD proc");
    CHECK(SetSecurityDescriptorDacl(&psd, TRUE, pacl, FALSE), "SetDacl proc");

    CHECK(InitializeAcl(tacl, sizeof(tacl_buf), ACL_REVISION), "InitAcl thr");
    CHECK(AddAccessDeniedAce(tacl, ACL_REVISION, THREAD_SET_THREAD_TOKEN, user_sid), "Deny THREAD_SET_THREAD_TOKEN");
    CHECK(AddAccessAllowedAce(tacl, ACL_REVISION, THREAD_ALL_ACCESS, user_sid), "Allow THREAD_ALL_ACCESS");
    CHECK(InitializeSecurityDescriptor(&tsd, SECURITY_DESCRIPTOR_REVISION), "InitSD thr");
    CHECK(SetSecurityDescriptorDacl(&tsd, TRUE, tacl, FALSE), "SetDacl thr");

    SECURITY_ATTRIBUTES psa = { sizeof(psa), &psd, FALSE };
    SECURITY_ATTRIBUTES tsa = { sizeof(tsa), &tsd, FALSE };
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-sd", exe);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    ok = CreateProcessA(NULL, cmd, &psa, &tsa, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(--child-sd) err=%lu", GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "--child-sd w=%lu exit=%lu", (unsigned long)w, (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static int run_child_dup(int argc, char **argv)
{
    if (argc < 6) return 2;
    HANDLE sync_ev = (HANDLE)(ULONG_PTR)strtoull(argv[2], NULL, 10);
    DWORD ppid = (DWORD)strtoul(argv[3], NULL, 10);
    HANDLE parent_imp = (HANDLE)(ULONG_PTR)strtoull(argv[4], NULL, 10);
    HANDLE max_ev = (HANDLE)(ULONG_PTR)strtoull(argv[5], NULL, 10);

    HANDLE parent = OpenProcess(PROCESS_DUP_HANDLE, FALSE, ppid);
    CHECK(parent != NULL, "child OpenProcess(parent=%lu) err=%lu", (unsigned long)ppid, GetLastError());
    if (!parent) return 1;

    /* Verify parent's MAXIMUM_ALLOWED duplicate into restricted child only got SYNCHRONIZE (not EVENT_MODIFY_STATE). */
    if (max_ev) {
        SetLastError(0xdeadbeef);
        BOOL sok = SetEvent(max_ev);
        CHECK(!sok && GetLastError() == ERROR_ACCESS_DENIED,
              "child SetEvent(max_ev) should fail with ACCESS_DENIED, ok=%d err=%lu", sok, GetLastError());
        DWORD w = WaitForSingleObject(max_ev, 0);
        CHECK(w == WAIT_OBJECT_0, "child Wait(max_ev) expected WAIT_OBJECT_0, got %lu", (unsigned long)w);
        CloseHandle(max_ev);
    }

    /* Restricted child (not impersonating) duplicating parent->parent widening to EVENT_MODIFY_STATE MUST SUCCEED
     * because target process (parent) has a full primary token and calling thread is not impersonating (line 7884). */
    HANDLE ev2 = NULL;
    BOOL ok = DuplicateHandle(parent, sync_ev, parent, &ev2, EVENT_MODIFY_STATE, FALSE, 0);
    CHECK(ok && ev2 != NULL, "child Dup(parent, sync_ev, parent, EVENT_MODIFY_STATE) ok=%d err=%lu", ok, GetLastError());
    if (ok && ev2) {
        /* Close the handle we placed in parent */
        DuplicateHandle(parent, ev2, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
    }

    /* Restricted child duplicating parent->self widening to EVENT_MODIFY_STATE MUST FAIL (target self is restricted). */
    ev2 = NULL;
    SetLastError(0xdeadbeef);
    ok = DuplicateHandle(parent, sync_ev, GetCurrentProcess(), &ev2, EVENT_MODIFY_STATE, FALSE, 0);
    CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
          "child Dup(parent, sync_ev, self, EVENT_MODIFY_STATE) ok=%d err=%lu", ok, GetLastError());

    /* Pull restricted impersonation token from parent and impersonate it */
    HANDLE imp = NULL;
    ok = DuplicateHandle(parent, parent_imp, GetCurrentProcess(), &imp, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(ok && imp != NULL, "child pull imp token ok=%d err=%lu", ok, GetLastError());
    if (ok && imp) {
        ok = SetThreadToken(NULL, imp);
        CHECK(ok, "child SetThreadToken err=%lu", GetLastError());

        /* Now impersonating restricted token: parent->parent widening MUST FAIL! */
        ev2 = NULL;
        SetLastError(0xdeadbeef);
        ok = DuplicateHandle(parent, sync_ev, parent, &ev2, EVENT_MODIFY_STATE, FALSE, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "child(imp) Dup(parent, sync_ev, parent, EVENT_MODIFY_STATE) ok=%d err=%lu", ok, GetLastError());

        /* Also parent->self MUST FAIL! */
        ev2 = NULL;
        SetLastError(0xdeadbeef);
        ok = DuplicateHandle(parent, sync_ev, GetCurrentProcess(), &ev2, EVENT_MODIFY_STATE, FALSE, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "child(imp) Dup(parent, sync_ev, self, EVENT_MODIFY_STATE) ok=%d err=%lu", ok, GetLastError());

        CHECK(RevertToSelf(), "child RevertToSelf err=%lu", GetLastError());
        CloseHandle(imp);
    }

    CloseHandle(parent);
    return g_fail ? 1 : 0;
}

static void test_dual_token_duplicate_handle(const char *exe)
{
    HANDLE tok = NULL, restricted = NULL, imp = NULL;
    BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &tok);
    CHECK(ok && tok, "OpenProcessToken err=%lu", GetLastError());

    BYTE ev_sid_buf[100], loc_sid_buf[100], acl_buf[256];
    DWORD sz = sizeof(ev_sid_buf);
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, (PSID)ev_sid_buf, &sz), "WorldSid");
    sz = sizeof(loc_sid_buf);
    CHECK(CreateWellKnownSid(WinLocalSid, NULL, (PSID)loc_sid_buf, &sz), "LocalSid");

    ACL *acl = (ACL *)acl_buf;
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitAcl");
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, SYNCHRONIZE, (PSID)ev_sid_buf), "Allow SYNC Everyone");
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, EVENT_MODIFY_STATE, (PSID)loc_sid_buf), "Allow MODIFY Local");
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE), "SetDacl");

    SID_AND_ATTRIBUTES sa_dis = { (PSID)loc_sid_buf, 0 };
    ok = CreateRestrictedToken(tok, 0, 1, &sa_dis, 0, NULL, 0, NULL, &restricted);
    CHECK(ok && restricted, "CreateRestrictedToken err=%lu", GetLastError());
    ok = DuplicateTokenEx(restricted, TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &imp);
    CHECK(ok && imp, "DuplicateTokenEx err=%lu", GetLastError());

    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "wave_bz_dup_ev_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
    HANDLE all_ev = CreateEventA(&sa, TRUE, TRUE, ev_name);
    CHECK(all_ev != NULL, "CreateEvent err=%lu", GetLastError());
    HANDLE sync_ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    CHECK(sync_ev != NULL, "OpenEvent(SYNCHRONIZE) err=%lu", GetLastError());
    HANDLE sync_ev_close = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    CHECK(sync_ev_close != NULL, "OpenEvent(SYNCHRONIZE, close) err=%lu", GetLastError());

    /* Start restricted child suspended so we can push a MAXIMUM_ALLOWED handle and test denials before it exits */
    char cmd[MAX_PATH + 128];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    /* First spawn a helper restricted child that stays alive long enough to test parent->child calls,
     * OR create suspended, wait? Note hbroker starts before child waits on ResumeThread! Let's pass a ready
     * event or spawn suspended -> no, CreateProcessAsUserA(..., CREATE_SUSPENDED) runs hbroker before main_wait.
     * Even cleaner: use two phases or pass an event? In Titania, tt_hbroker_start runs BEFORE win_main_thread!
     * Let's spawn normally with a wait-event? No: we pass max_ev on cmdline only if we create it after spawn!
     * Instead, let's spawn a second call or just pass max_ev via environment/event?
     * Even simpler: spawn child with an unnamed/named "go" event so parent runs ALL parent->child checks first,
     * passes max_ev handle value in a shared mapping or via a named event? Wait: why not just run two checks:
     * 1) spawn suspended -> wait? No, we want child to receive max_ev handle value!
     * Pass a named file mapping or just spawn with --child-dup <sync_ev> <ppid> <imp> <go_event_name>,
     * wait for child to finish, and put max_ev in a 4-byte shared mapping! */
    char map_name[64], go_name[64];
    snprintf(map_name, sizeof(map_name), "wave_bz_map_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(go_name, sizeof(go_name), "wave_bz_go_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, map_name);
    CHECK(hmap != NULL, "CreateFileMapping err=%lu", GetLastError());
    ULONG_PTR *shared = (ULONG_PTR *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 64);
    CHECK(shared != NULL, "MapViewOfFile err=%lu", GetLastError());
    if (shared) shared[0] = 0;
    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, go_name);
    CHECK(go_ev != NULL, "CreateEvent(go) err=%lu", GetLastError());

    snprintf(cmd, sizeof(cmd), "\"%s\" --child-dup-sync %llu %lu %llu %s %s",
             exe, (unsigned long long)(ULONG_PTR)sync_ev, (unsigned long)GetCurrentProcessId(),
             (unsigned long long)(ULONG_PTR)imp, go_name, map_name);
    ok = CreateProcessAsUserA(restricted, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessAsUserA err=%lu", GetLastError());
    if (ok) {
        /* 1) Non-widening parent(full)->child(restricted) MUST SUCCEED */
        HANDLE h_ok = NULL;
        BOOL d1 = DuplicateHandle(GetCurrentProcess(), all_ev, pi.hProcess, &h_ok, EVENT_MODIFY_STATE, FALSE, 0);
        CHECK(d1 && h_ok != NULL, "parent Dup(all_ev -> child, EVENT_MODIFY_STATE) ok=%d err=%lu", d1, GetLastError());

        /* 2) Widening parent(full)->child(restricted) MUST FAIL with ERROR_ACCESS_DENIED (lines 7852-7853) */
        HANDLE h_deny = NULL;
        SetLastError(0xdeadbeef);
        BOOL d2 = DuplicateHandle(GetCurrentProcess(), sync_ev, pi.hProcess, &h_deny, EVENT_MODIFY_STATE, FALSE, 0);
        CHECK(!d2 && GetLastError() == ERROR_ACCESS_DENIED,
              "parent Dup(sync_ev -> child, EVENT_MODIFY_STATE) ok=%d err=%lu", d2, GetLastError());

        /* 3) DUPLICATE_CLOSE_SOURCE MUST still close source handle on HB_PUT denial! */
        HANDLE h_deny2 = NULL;
        SetLastError(0xdeadbeef);
        BOOL d3 = DuplicateHandle(GetCurrentProcess(), sync_ev_close, pi.hProcess, &h_deny2,
                                  EVENT_MODIFY_STATE, FALSE, DUPLICATE_CLOSE_SOURCE);
        CHECK(!d3 && GetLastError() == ERROR_ACCESS_DENIED,
              "parent Dup(sync_ev_close -> child, CLOSE_SOURCE) ok=%d err=%lu", d3, GetLastError());
        DWORD hinfo = 0;
        SetLastError(0xdeadbeef);
        BOOL hi_ok = GetHandleInformation(sync_ev_close, &hinfo);
        CHECK(!hi_ok && GetLastError() == ERROR_INVALID_HANDLE,
              "sync_ev_close should be closed after denied DUPLICATE_CLOSE_SOURCE, hi_ok=%d err=%lu", hi_ok, GetLastError());
        if (hi_ok) CloseHandle(sync_ev_close);

        /* 4) MAXIMUM_ALLOWED parent(full)->child(restricted) MUST SUCCEED with restricted child's allowed rights (SYNCHRONIZE only) */
        HANDLE h_max = NULL;
        BOOL d4 = DuplicateHandle(GetCurrentProcess(), sync_ev, pi.hProcess, &h_max, MAXIMUM_ALLOWED, FALSE, 0);
        CHECK(d4 && h_max != NULL, "parent Dup(sync_ev -> child, MAXIMUM_ALLOWED) ok=%d err=%lu", d4, GetLastError());
        if (shared) shared[0] = (ULONG_PTR)h_max;

        /* Release child to verify h_max + run child->parent / child->self / impersonating checks */
        SetEvent(go_ev);
        DWORD w = WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "--child-dup-sync w=%lu exit=%lu", (unsigned long)w, (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (shared) UnmapViewOfFile(shared);
    if (hmap) CloseHandle(hmap);
    if (go_ev) CloseHandle(go_ev);
    CloseHandle(sync_ev);
    CloseHandle(all_ev);
    CloseHandle(imp);
    CloseHandle(restricted);
    CloseHandle(tok);
}

static BOOL enable_sec_priv(HANDLE tok)
{
    LUID luid;
    if (!LookupPrivilegeValueA(NULL, SE_SECURITY_NAME, &luid)) return FALSE;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL)) return FALSE;
    return GetLastError() == ERROR_SUCCESS;
}

static void test_createprocess_bad_sd_probe(const char *exe)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-sd", exe);

    /* 1) Unmapped lpSecurityDescriptor pointer in lpProcessAttributes -> ERROR_NOACCESS, no crash */
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    SECURITY_ATTRIBUTES bad_psa = { sizeof(bad_psa), (void *)(ULONG_PTR)0xdeadbeef, FALSE };
    SetLastError(0xdeadbeef);
    BOOL ok = CreateProcessA(NULL, cmd, &bad_psa, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "CreateProcess(bad psa.sd) ok=%d err=%lu (want ERROR_NOACCESS)", ok, GetLastError());

    /* 2) Valid SECURITY_DESCRIPTOR header with unmapped Dacl pointer in lpThreadAttributes -> ERROR_NOACCESS, no crash */
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    SECURITY_DESCRIPTOR bad_sd;
    CHECK(InitializeSecurityDescriptor(&bad_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD bad_sd");
    bad_sd.Control |= SE_DACL_PRESENT;
    bad_sd.Dacl = (ACL *)(ULONG_PTR)0xdeadbeef;
    SECURITY_ATTRIBUTES bad_tsa = { sizeof(bad_tsa), &bad_sd, FALSE };
    SetLastError(0xdeadbeef);
    ok = CreateProcessA(NULL, cmd, NULL, &bad_tsa, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "CreateProcess(bad tsa.sd.Dacl) ok=%d err=%lu (want ERROR_NOACCESS)", ok, GetLastError());
}

static void test_max_allowed_review_edge_cases(const char *exe)
{
    HANDLE tok = NULL;
    BOOL ok = OpenProcessToken(GetCurrentProcess(),
                               TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
                               &tok);
    CHECK(ok && tok, "OpenProcessToken err=%lu", GetLastError());
    if (!tok) return;

    BYTE loc_sid_buf[100], auth_sid_buf[100];
    DWORD sz = sizeof(loc_sid_buf);
    CHECK(CreateWellKnownSid(WinLocalSid, NULL, (PSID)loc_sid_buf, &sz), "WinLocalSid");
    sz = sizeof(auth_sid_buf);
    CHECK(CreateWellKnownSid(WinAuthenticatedUserSid, NULL, (PSID)auth_sid_buf, &sz), "WinAuthenticatedUserSid");

    /* --- Case A (Finding #1): cross-process MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY with 0-DACL imp token ---
     * Event DACL grants EVENT_ALL_ACCESS only to WinLocalSid.
     * Caller impersonates restricted token (WinLocalSid disabled -> 0 DACL rights, SeSecurityPrivilege enabled).
     * Target child has full primary token (has WinLocalSid + SeSecurityPrivilege enabled).
     * Duplicating sync_h (have=SYNCHRONIZE, no SACL) with MAXIMUM_ALLOWED|ACCESS_SYSTEM_SECURITY must cap DACL
     * rights at 0 | have = SYNCHRONIZE (must NOT escalate to EVENT_ALL_ACCESS!). */
    BOOL have_sec_priv = enable_sec_priv(tok);
    CHECK(have_sec_priv, "enable SeSecurityPrivilege on process token err=%lu", GetLastError());
    if (have_sec_priv) {
        SID_AND_ATTRIBUTES dis_loc = { (PSID)loc_sid_buf, 0 };
        HANDLE rest_sec = NULL, imp_sec = NULL;
        ok = CreateRestrictedToken(tok, 0, 1, &dis_loc, 0, NULL, 0, NULL, &rest_sec);
        CHECK(ok && rest_sec, "CreateRestrictedToken(rest_sec) err=%lu", GetLastError());
        ok = DuplicateTokenEx(rest_sec, TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                              NULL, SecurityImpersonation, TokenImpersonation, &imp_sec);
        CHECK(ok && imp_sec, "DuplicateTokenEx(imp_sec) err=%lu", GetLastError());
        CHECK(enable_sec_priv(imp_sec), "enable SeSecurityPrivilege on imp_sec err=%lu", GetLastError());

        BYTE acl_buf[256];
        ACL *acl = (ACL *)acl_buf;
        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitAcl loc_only");
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, EVENT_ALL_ACCESS, (PSID)loc_sid_buf), "Allow ALL Local");
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD loc_only");
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE), "SetDacl loc_only");

        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
        HANDLE ev_loc = CreateEventA(&sa, TRUE, TRUE, NULL);
        CHECK(ev_loc != NULL, "CreateEvent(ev_loc) err=%lu", GetLastError());
        HANDLE sync_h = NULL;
        ok = DuplicateHandle(GetCurrentProcess(), ev_loc, GetCurrentProcess(), &sync_h, SYNCHRONIZE, FALSE, 0);
        CHECK(ok && sync_h != NULL, "Dup(ev_loc -> sync_h) err=%lu", GetLastError());

        char rdy_name[64], go_name[64], map_name[64];
        snprintf(rdy_name, sizeof(rdy_name), "wave_bz_sacl_rdy_%lu", (unsigned long)GetCurrentProcessId());
        snprintf(go_name, sizeof(go_name), "wave_bz_sacl_go_%lu", (unsigned long)GetCurrentProcessId());
        snprintf(map_name, sizeof(map_name), "wave_bz_sacl_map_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE rdy_ev = CreateEventA(NULL, TRUE, FALSE, rdy_name);
        HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, go_name);
        HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, map_name);
        ULONG_PTR *shared = (ULONG_PTR *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 64);
        if (shared) shared[0] = 0;

        char cmd[MAX_PATH + 128];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-sacl-cap %s %s %s", exe, rdy_name, go_name, map_name);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess(--child-sacl-cap) err=%lu", GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(rdy_ev, 10000) == WAIT_OBJECT_0, "wait rdy_ev");
            CHECK(SetThreadToken(NULL, imp_sec), "SetThreadToken(imp_sec) err=%lu", GetLastError());
            HANDLE h_dup = NULL;
            BOOL dok = DuplicateHandle(GetCurrentProcess(), sync_h, pi.hProcess, &h_dup,
                                       MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY, FALSE, 0);
            CHECK(dok && h_dup != NULL, "Dup(sync_h -> full_child, MAX|SACL) ok=%d err=%lu", dok, GetLastError());
            CHECK(RevertToSelf(), "RevertToSelf(imp_sec)");
            if (shared) shared[0] = (ULONG_PTR)h_dup;
            SetEvent(go_ev);
            DWORD w = WaitForSingleObject(pi.hProcess, 10000);
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(w == WAIT_OBJECT_0 && code == 0, "--child-sacl-cap w=%lu exit=%lu", (unsigned long)w, (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (shared) UnmapViewOfFile(shared);
        if (hmap) CloseHandle(hmap);
        if (go_ev) CloseHandle(go_ev);
        if (rdy_ev) CloseHandle(rdy_ev);
        if (sync_h) CloseHandle(sync_h);
        if (ev_loc) CloseHandle(ev_loc);
        if (imp_sec) CloseHandle(imp_sec);
        if (rest_sec) CloseHandle(rest_sec);
    }

    /* --- Case B (Finding #3): 0-access source handle + MAXIMUM_ALLOWED with disjoint dual-token rights ---
     * Event DACL grants EVENT_MODIFY_STATE to WinLocalSid, SYNCHRONIZE to WinAuthenticatedUserSid.
     * Child primary token disables WinLocalSid (only gets SYNCHRONIZE).
     * Impersonation token disables WinAuthenticatedUserSid (only gets EVENT_MODIFY_STATE).
     * Both same-process (in child) and cross-process (parent impersonating -> child) MAXIMUM_ALLOWED on a
     * 0-rights source handle MUST fail with ERROR_ACCESS_DENIED. */
    {
        SID_AND_ATTRIBUTES dis_loc = { (PSID)loc_sid_buf, 0 };
        SID_AND_ATTRIBUTES dis_auth = { (PSID)auth_sid_buf, 0 };
        HANDLE rest_no_loc = NULL, rest_no_auth = NULL, imp_no_auth = NULL;
        ok = CreateRestrictedToken(tok, 0, 1, &dis_loc, 0, NULL, 0, NULL, &rest_no_loc);
        CHECK(ok && rest_no_loc, "CreateRestrictedToken(no_loc) err=%lu", GetLastError());
        ok = CreateRestrictedToken(tok, 0, 1, &dis_auth, 0, NULL, 0, NULL, &rest_no_auth);
        CHECK(ok && rest_no_auth, "CreateRestrictedToken(no_auth) err=%lu", GetLastError());
        ok = DuplicateTokenEx(rest_no_auth, TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &imp_no_auth);
        CHECK(ok && imp_no_auth, "DuplicateTokenEx(imp_no_auth) err=%lu", GetLastError());

        BYTE acl_buf[256], ownr_sid_buf[100];
        DWORD ownr_sz = sizeof(ownr_sid_buf);
        CHECK(CreateWellKnownSid(WinCreatorOwnerRightsSid, NULL, (PSID)ownr_sid_buf, &ownr_sz), "WinCreatorOwnerRightsSid");
        ACL *acl = (ACL *)acl_buf;
        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitAcl disjoint");
        /* Restrict implicit owner READ_CONTROL|WRITE_DAC to 0 so the two tokens have strictly disjoint rights */
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, 0, (PSID)ownr_sid_buf), "OwnerRights 0");
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, EVENT_MODIFY_STATE, (PSID)loc_sid_buf), "Allow MODIFY Local");
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, SYNCHRONIZE, (PSID)auth_sid_buf), "Allow SYNC AuthUsers");
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD disjoint");
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE), "SetDacl disjoint");

        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
        HANDLE ev_dis = CreateEventA(&sa, TRUE, TRUE, NULL);
        CHECK(ev_dis != NULL, "CreateEvent(ev_dis) err=%lu", GetLastError());
        HANDLE h_zero = NULL;
        ok = DuplicateHandle(GetCurrentProcess(), ev_dis, GetCurrentProcess(), &h_zero, 0, FALSE, 0);
        CHECK(ok && h_zero != NULL, "Dup(ev_dis -> h_zero, 0) err=%lu", GetLastError());

        char go_name[64], map_name[64];
        snprintf(go_name, sizeof(go_name), "wave_bz_dis_go_%lu", (unsigned long)GetCurrentProcessId());
        snprintf(map_name, sizeof(map_name), "wave_bz_dis_map_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, go_name);
        HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, map_name);
        ULONG_PTR *shared = (ULONG_PTR *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 64);
        if (shared) { shared[0] = 0; shared[1] = 0; }

        char cmd[MAX_PATH + 128];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-disjoint %s %s", exe, go_name, map_name);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        ok = CreateProcessAsUserA(rest_no_loc, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessAsUserA(--child-disjoint) err=%lu", GetLastError());
        if (ok) {
            /* Cross-process disjoint MAXIMUM_ALLOWED -> MUST FAIL with ERROR_ACCESS_DENIED */
            CHECK(SetThreadToken(NULL, imp_no_auth), "SetThreadToken(imp_no_auth) err=%lu", GetLastError());
            HANDLE h_out = NULL;
            SetLastError(0xdeadbeef);
            BOOL dok = DuplicateHandle(GetCurrentProcess(), h_zero, pi.hProcess, &h_out, MAXIMUM_ALLOWED, FALSE, 0);
            CHECK(!dok && GetLastError() == ERROR_ACCESS_DENIED,
                  "xproc disjoint 0-have MAXIMUM_ALLOWED ok=%d err=%lu (want ERROR_ACCESS_DENIED)", dok, GetLastError());
            CHECK(RevertToSelf(), "RevertToSelf(imp_no_auth)");

            /* Push h_zero (SAME_ACCESS) and imp_no_auth into child so child tests same-process disjoint MAXIMUM_ALLOWED */
            HANDLE h_zero_child = NULL, h_imp_child = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), h_zero, pi.hProcess, &h_zero_child, 0, FALSE, DUPLICATE_SAME_ACCESS), "push h_zero");
            CHECK(DuplicateHandle(GetCurrentProcess(), imp_no_auth, pi.hProcess, &h_imp_child, 0, FALSE, DUPLICATE_SAME_ACCESS), "push imp_no_auth");
            if (shared) { shared[0] = (ULONG_PTR)h_zero_child; shared[1] = (ULONG_PTR)h_imp_child; }
            SetEvent(go_ev);
            DWORD w = WaitForSingleObject(pi.hProcess, 10000);
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(w == WAIT_OBJECT_0 && code == 0, "--child-disjoint w=%lu exit=%lu", (unsigned long)w, (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (shared) UnmapViewOfFile(shared);
        if (hmap) CloseHandle(hmap);
        if (go_ev) CloseHandle(go_ev);
        if (h_zero) CloseHandle(h_zero);
        if (ev_dis) CloseHandle(ev_dis);
        if (imp_no_auth) CloseHandle(imp_no_auth);
        if (rest_no_auth) CloseHandle(rest_no_auth);
        if (rest_no_loc) CloseHandle(rest_no_loc);
    }

    CloseHandle(tok);
}

static int run_child_sacl_cap(const char *rdy_name, const char *go_name, const char *map_name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 2;
    BOOL priv_ok = enable_sec_priv(tok);
    CloseHandle(tok);
    if (!priv_ok) return 3;

    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, rdy_name);
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, go_name);
    if (!rdy || !go) return 4;
    SetEvent(rdy);
    CloseHandle(rdy);
    if (WaitForSingleObject(go, 10000) != WAIT_OBJECT_0) { CloseHandle(go); return 5; }
    CloseHandle(go);

    HANDLE hm = OpenFileMappingA(FILE_MAP_READ, FALSE, map_name);
    HANDLE h_dup = NULL;
    if (hm) {
        ULONG_PTR *p = (ULONG_PTR *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 64);
        if (p) { h_dup = (HANDLE)p[0]; UnmapViewOfFile(p); }
        CloseHandle(hm);
    }
    CHECK(h_dup != NULL, "child-sacl-cap missing h_dup");
    if (h_dup) {
        /* Must NOT have EVENT_MODIFY_STATE (cap was 0 -> only have=SYNCHRONIZE | ACCESS_SYSTEM_SECURITY) */
        SetLastError(0xdeadbeef);
        BOOL sok = SetEvent(h_dup);
        CHECK(!sok && GetLastError() == ERROR_ACCESS_DENIED,
              "child-sacl-cap SetEvent(h_dup) should fail ACCESS_DENIED, ok=%d err=%lu", sok, GetLastError());
        CHECK(WaitForSingleObject(h_dup, 0) == WAIT_OBJECT_0, "child-sacl-cap Wait(h_dup) should succeed");
        CloseHandle(h_dup);
    }
    return g_fail ? 1 : 0;
}

static int run_child_disjoint(const char *go_name, const char *map_name)
{
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, go_name);
    if (!go || WaitForSingleObject(go, 10000) != WAIT_OBJECT_0) return 2;
    CloseHandle(go);

    HANDLE hm = OpenFileMappingA(FILE_MAP_READ, FALSE, map_name);
    HANDLE h_zero = NULL, h_imp = NULL;
    if (hm) {
        ULONG_PTR *p = (ULONG_PTR *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 64);
        if (p) { h_zero = (HANDLE)p[0]; h_imp = (HANDLE)p[1]; UnmapViewOfFile(p); }
        CloseHandle(hm);
    }
    CHECK(h_zero != NULL && h_imp != NULL, "child-disjoint missing handles");
    if (h_zero && h_imp) {
        CHECK(SetThreadToken(NULL, h_imp), "child-disjoint SetThreadToken err=%lu", GetLastError());
        HANDLE h_out = NULL;
        SetLastError(0xdeadbeef);
        BOOL dok = DuplicateHandle(GetCurrentProcess(), h_zero, GetCurrentProcess(), &h_out, MAXIMUM_ALLOWED, FALSE, 0);
        CHECK(!dok && GetLastError() == ERROR_ACCESS_DENIED,
              "child-disjoint same-proc 0-have MAXIMUM_ALLOWED ok=%d err=%lu (want ERROR_ACCESS_DENIED)", dok, GetLastError());
        CHECK(RevertToSelf(), "child-disjoint RevertToSelf");
        CloseHandle(h_zero);
        CloseHandle(h_imp);
    }
    return g_fail ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-sd") == 0)
        return run_child_sd();
    if (argc >= 5 && strcmp(argv[1], "--child-sacl-cap") == 0)
        return run_child_sacl_cap(argv[2], argv[3], argv[4]);
    if (argc >= 4 && strcmp(argv[1], "--child-disjoint") == 0)
        return run_child_disjoint(argv[2], argv[3]);
    if (argc >= 7 && strcmp(argv[1], "--child-dup-sync") == 0) {
        HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, argv[5]);
        if (!go || WaitForSingleObject(go, 10000) != WAIT_OBJECT_0) return 3;
        CloseHandle(go);
        HANDLE hm = OpenFileMappingA(FILE_MAP_READ, FALSE, argv[6]);
        ULONG_PTR max_ev_val = 0;
        if (hm) {
            ULONG_PTR *p = (ULONG_PTR *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 64);
            if (p) { max_ev_val = p[0]; UnmapViewOfFile(p); }
            CloseHandle(hm);
        }
        char max_buf[32];
        snprintf(max_buf, sizeof(max_buf), "%llu", (unsigned long long)max_ev_val);
        char *sub_argv[6] = { argv[0], argv[1], argv[2], argv[3], argv[4], max_buf };
        return run_child_dup(6, sub_argv);
    }

    test_public_known_folders();
    test_spawn_sd_propagation(argv[0]);
    test_dual_token_duplicate_handle(argv[0]);
    test_createprocess_bad_sd_probe(argv[0]);
    test_max_allowed_review_edge_cases(argv[0]);

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BZ_SEC_DUP_KF_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BZ_SEC_DUP_KF_1439 OK\n");
    return 0;
}
