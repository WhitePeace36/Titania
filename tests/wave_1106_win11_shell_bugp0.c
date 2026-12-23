/* Wave 1106: shell32 / shlwapi / explorerframe against Windows 11 26100 (Wine conformance lines that pass there).
 *  1. shlwapi GetShellSecurityDescriptor (#475): an inheritable entry's second ACE carries the caller's inherit
 *     byte as is (0xBE: flags AddAccess*AceEx refuses) instead of failing (shlwapi ordinal.c:706).
 *  2. SHFileOperation FO_COPY of several sources, one named with MAX_PATH or more characters, into a missing folder:
 *     DE_INVALIDFILES, the folder is made first and stays empty (shell32 shlfileop.c:1275, 1308).
 *  3. The Control Panel is a desktop item: "::{21EC2020-...}" parses to one item and the desktop answers its
 *     attributes (CANLINK | FOLDER | HASSUBFOLDER, masked by the bits asked), not My Computer's (shlfolder.c:1243, 1263).
 *  4. INameSpaceTreeControl::SetItemState(0xffff, NSTCIS_EXPANDED) on a fresh root: the first expansion selects it
 *     (SELECTED | EXPANDED), the same call again deselects it (explorerframe nstc.c:1985). */
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------ 1. GetShellSecurityDescriptor */
typedef struct { SID_IDENTIFIER_AUTHORITY auth; DWORD group, user; } sus_t;
typedef struct { sus_t sid; DWORD type; BOOL inherit; DWORD mask, inherit_mask, inherit_access; } sup_t;

static void test_shell_sd(void)
{
    static const sup_t me = { { {SECURITY_NULL_SID_AUTHORITY}, 0, 0 }, ACCESS_ALLOWED_ACE_TYPE, FALSE, GENERIC_ALL, 0, 0 };
    static const sup_t world = { { {SECURITY_WORLD_SID_AUTHORITY}, SECURITY_WORLD_RID, 0 }, ACCESS_DENIED_ACE_TYPE, TRUE,
                                 GENERIC_WRITE, 0xBE | 0xDEADBA00, GENERIC_READ };
    const sup_t *list[2] = { &me, &world };
    void *(WINAPI *get)(const sup_t *const *, int) =
        (void *(WINAPI *)(const sup_t *const *, int))(void *)GetProcAddress(LoadLibraryA("shlwapi.dll"), (LPCSTR)475);
    CHECK(get != NULL);
    if (!get) return;
    CHECK(get(NULL, 2) == NULL);
    CHECK(get(list, 0) == NULL);
    CHECK(get(list, -1) == NULL);
    SECURITY_DESCRIPTOR *sd = get(list, 2);
    CHECK(sd != NULL);
    if (!sd) return;
    BOOL has = FALSE, def = TRUE;
    ACL *acl = NULL;
    ACL_SIZE_INFORMATION si = {0};
    CHECK(IsValidSecurityDescriptor(sd));
    CHECK(GetSecurityDescriptorDacl(sd, &has, &acl, &def) && has && acl && !def);
    if (acl) {
        CHECK(IsValidAcl(acl));
        CHECK(GetAclInformation(acl, &si, sizeof(si), AclSizeInformation) && si.AceCount == 3);
        ACCESS_ALLOWED_ACE *a = NULL;
        if (si.AceCount == 3) {
            CHECK(GetAce(acl, 0, (void **)&a) && a->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !a->Header.AceFlags && a->Mask == GENERIC_ALL);
            CHECK(GetAce(acl, 1, (void **)&a) && a->Header.AceType == ACCESS_DENIED_ACE_TYPE && !a->Header.AceFlags && a->Mask == GENERIC_WRITE);
            CHECK(GetAce(acl, 2, (void **)&a) && a->Header.AceType == ACCESS_DENIED_ACE_TYPE && a->Header.AceFlags == 0xBE
                  && a->Mask == GENERIC_READ);
        }
    }
    LocalFree(sd);
}

/* ------------------------------------------------------------ 2. SHFileOperation with a too long source */
static int copy_a(const char *from, const char *to)
{
    SHFILEOPSTRUCTA op = {0};
    op.wFunc = FO_COPY; op.fFlags = FOF_NO_UI; op.pFrom = from; op.pTo = to;
    op.fAnyOperationsAborted = 0xdeadbeef;
    int r = SHFileOperationA(&op);
    CHECK(!op.fAnyOperationsAborted);
    return r;
}

static void test_fileop_long_source(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH + 32], old[MAX_PATH], from[MAX_PATH * 2 + 2], to[MAX_PATH * 2 + 2];
    GetCurrentDirectoryA(MAX_PATH, old);
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%swave1106_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    CHECK(SetCurrentDirectoryA(dir));
    HANDLE h = CreateFileA("one.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    /* several sources: the target folder is made, nothing copied into it */
    memset(from, 'a', MAX_PATH * 2); memset(from + MAX_PATH * 2, 0, 2); strcpy(from, "one.txt");
    CHECK(copy_a(from, "two.txt\0") == 0x7C /* DE_INVALIDFILES */);
    CHECK(GetFileAttributesA("two.txt\\one.txt") == INVALID_FILE_ATTRIBUTES);
    CHECK(RemoveDirectoryA("two.txt"));
    /* the same with a too long second target (no FOF_MULTIDESTFILES: only the first is used) */
    memset(to, 'a', MAX_PATH * 2); memset(to + MAX_PATH * 2, 0, 2); strcpy(to, "two.txt");
    CHECK(copy_a(from, to) == 0x7C);
    CHECK(RemoveDirectoryA("two.txt"));
    /* one too long source alone: nothing is made */
    CHECK(copy_a(from + 8, "two.txt\0") == 0x7C);
    CHECK(GetFileAttributesA("two.txt") == INVALID_FILE_ATTRIBUTES);
    /* a missing short source: the folder is made as well (Windows 11, wave_1106:97/98) */
    CHECK(copy_a("one.txt\0nothere.txt\0", "three.txt\0") == ERROR_FILE_NOT_FOUND);
    CHECK(GetFileAttributesA("three.txt") == FILE_ATTRIBUTE_DIRECTORY);
    CHECK(GetFileAttributesA("three.txt\\one.txt") == INVALID_FILE_ATTRIBUTES);
    CHECK(RemoveDirectoryA("three.txt"));
    /* and a good copy of several files still works */
    CHECK(copy_a("one.txt\0", "four\\x.txt\0") == 0);
    CHECK(DeleteFileA("four\\x.txt") && RemoveDirectoryA("four"));

    CHECK(DeleteFileA("one.txt"));
    SetCurrentDirectoryA(old);
    CHECK(RemoveDirectoryA(dir));
}

/* ------------------------------------------------------------ 3. the Control Panel on the desktop */
static void test_control_panel(void)
{
    IShellFolder *desk = NULL;
    LPITEMIDLIST cp = NULL, pr = NULL;
    ULONG f, eaten;
    const DWORD cp_attrs = SFGAO_CANLINK | SFGAO_FOLDER | SFGAO_HASSUBFOLDER;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk);
    if (!desk) return;
    f = ~0u;
    CHECK(IShellFolder_ParseDisplayName(desk, NULL, NULL, (WCHAR *)L"::{21EC2020-3AEA-1069-A2DD-08002B30309D}", &eaten, &cp, &f) == S_OK && cp);
    CHECK(f == cp_attrs);
    if (cp) {
        CHECK(ILGetSize(cp) == cp->mkid.cb + 2u && cp->mkid.abID[0] == 0x1F);
        f = ~0u;
        CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&cp, &f) == S_OK && f == cp_attrs);
        f = 0;
        CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&cp, &f) == S_OK && f == 0);
        for (int i = 0; i < 32; i++) {
            f = 1u << i;
            CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&cp, &f) == S_OK && f == (cp_attrs & (1u << i)));
        }
        ILFree(cp);
    }
    CHECK(SHGetFolderLocation(NULL, CSIDL_CONTROLS, NULL, 0, &cp) == S_OK && cp);
    if (cp) { CHECK(ILGetSize(cp) == cp->mkid.cb + 2u && cp->mkid.abID[0] == 0x1F); ILFree(cp); }
    /* Printers stay a Control Panel item (type 0x71 below it) */
    CHECK(SHGetFolderLocation(NULL, CSIDL_PRINTERS, NULL, 0, &pr) == S_OK && pr);
    if (pr) { CHECK(ILFindLastID(pr) != pr && ILFindLastID(pr)->mkid.abID[0] == 0x71); ILFree(pr); }
    /* bad input */
    CHECK(IShellFolder_GetAttributesOf(desk, 1, (LPCITEMIDLIST *)&cp, NULL) == E_INVALIDARG);
    IShellFolder_Release(desk);
}

/* ------------------------------------------------------------ 4. NSTC first expansion selects the root */
static void pump(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(20);
    }
}

static void test_nstc_expand_selects(void)
{
    INameSpaceTreeControl *t = NULL;
    IShellFolder *sf = NULL;
    IShellItem *desk = NULL;
    LPITEMIDLIST pidl = NULL;
    DWORD st = 0xdeadbeef;
    HWND host = CreateWindowA("static", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(host != NULL);
    HRESULT hr = CoCreateInstance(&CLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl, (void **)&t);
    CHECK(hr == S_OK && t);
    if (!t) { DestroyWindow(host); return; }
    SHGetDesktopFolder(&sf);
    CHECK(sf && SHGetIDListFromObject((IUnknown *)sf, &pidl) == S_OK);
    if (sf) IShellFolder_Release(sf);
    CHECK(pidl && SHCreateShellItem(NULL, NULL, pidl, &desk) == S_OK && desk);
    ILFree(pidl);
    CHECK(INameSpaceTreeControl_Initialize(t, host, NULL, 0) == S_OK);
    if (desk) {
        CHECK(INameSpaceTreeControl_GetItemState(t, desk, 0xffff, &st) == E_INVALIDARG);
        CHECK(INameSpaceTreeControl_AppendRoot(t, desk, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, 0, NULL) == S_OK);
        pump();
        CHECK(INameSpaceTreeControl_GetItemState(t, desk, 0xffff, &st) == S_OK && st == NSTCIS_NONE);
        CHECK(INameSpaceTreeControl_SetItemState(t, desk, 0xffff, NSTCIS_EXPANDED) == S_OK);
        pump();
        st = 0;
        CHECK(INameSpaceTreeControl_GetItemState(t, desk, 0xffff, &st) == S_OK && st == (NSTCIS_SELECTED | NSTCIS_EXPANDED));
        CHECK(INameSpaceTreeControl_SetItemState(t, desk, 0xffff, NSTCIS_EXPANDED) == S_OK);
        pump();
        st = 0;
        CHECK(INameSpaceTreeControl_GetItemState(t, desk, 0xffff, &st) == S_OK && st == NSTCIS_EXPANDED);
        CHECK(INameSpaceTreeControl_RemoveAllRoots(t) == S_OK);
        CHECK(INameSpaceTreeControl_SetItemState(t, desk, 0xffff, 0) == E_INVALIDARG);
        IShellItem_Release(desk);
    }
    INameSpaceTreeControl_Release(t);
    DestroyWindow(host);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_shell_sd();
    test_fileop_long_source();
    test_control_panel();
    test_nstc_expand_selects();
    CoUninitialize();
    if (fails) { printf("WAVE_1106 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1106 OK\n");
    return 0;
}
