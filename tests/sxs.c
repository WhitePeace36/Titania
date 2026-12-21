/* Side-by-side assemblies (src/actctx.cpp, the loader): a program whose manifest names an assembly gets that assembly's
 * DLL from C:\windows\winsxs, at the version the publisher policy redirects to; FindActCtxSectionString answers for it;
 * CreateActCtx/ActivateActCtx bind private assemblies; a DLL's own manifest (resource 2) binds its imports. The
 * fixtures are laid out by tests/sxs.sh: sxs.exe <manifest of a private assembly's user> <path of sxs_mod.dll>.
 * `sxs.exe vc90`: Microsoft's msvcr90.dll, when the prefix has the VC++ 2008 runtime. Prints SXS OK.
 * `sxs.exe comctl <manifest>`: a context of a manifest that asks for Microsoft.Windows.Common-Controls 6.0.0.0, as
 * every themed program's does: the assembly every prefix's WinSxS has (src/actctx.cpp tt_sxs_prefix_init) redirects
 * comctl32.dll, which is the builtin. Prints COMCTL OK. */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

__declspec(dllimport) int sxs_answer(void);

static int module_in(const char *dll, const char *part)
{
    char path[MAX_PATH] = "";
    HMODULE m = GetModuleHandleA(dll);
    if (!m || !GetModuleFileNameA(m, path, MAX_PATH)) return 0;
    CharLowerA(path);
    return strstr(path, part) != NULL;
}
static int loaded_module_in(const char *dll, const char *part)
{
    HMODULE mods[256];
    DWORD need = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need)) return 0;
    DWORD n = need / sizeof(HMODULE);
    if (n > 256) n = 256;
    char want[128];
    snprintf(want, sizeof want, "\\%s", dll);
    CharLowerA(want);
    for (DWORD i = 0; i < n; i++) {
        char path[MAX_PATH] = "";
        if (!GetModuleFileNameA(mods[i], path, MAX_PATH)) continue;
        CharLowerA(path);
        size_t pl = strlen(path), wl = strlen(want);
        if (pl >= wl && !strcmp(path + pl - wl, want) && strstr(path, part)) return 1;
    }
    return 0;
}
static BOOL find(DWORD flags, const GUID *ext, ULONG section, const WCHAR *name, ACTCTX_SECTION_KEYED_DATA *kd)
{
    memset(kd, 0x55, sizeof *kd);
    kd->cbSize = sizeof *kd;
    SetLastError(0xdeadbeef);
    return FindActCtxSectionStringW(flags, ext, section, name, kd);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "vc90")) {
        /* the manifest asks for 9.0.21022.8 (the RTM build): the installed runtime's policy redirects it */
        HMODULE m = LoadLibraryA("msvcr90.dll");
        char path[MAX_PATH] = "";
        if (m) GetModuleFileNameA(m, path, MAX_PATH);
        CharLowerA(path);
        int (*pabs)(int) = m ? (int (*)(int))GetProcAddress(m, "abs") : NULL;
        ACTCTX_SECTION_KEYED_DATA kd = { sizeof kd };
        BOOL redirected = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"msvcr90.dll", &kd);
        printf("VC90 %s abs=%d redirected=%d %s\n", strstr(path, "\\winsxs\\") ? "native" : m ? "builtin" : "missing", pabs ? pabs(-5) : -1, redirected, path);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "comctl")) {
        ACTCTX_SECTION_KEYED_DATA kd;
        ACTCTXA ac = { sizeof ac }; ac.lpSource = argv[2];
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE);
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(h, &cookie));
        /* topic 214b: no prefix had the assembly ("sxs: Microsoft.Windows.Common-Controls 6.0.0.0 (amd64) is not
         * installed"), so comctl32.dll was not redirected: ERROR_SXS_KEY_NOT_FOUND */
        CHECK(find(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"comctl32.dll", &kd) &&
              kd.hActCtx == h && kd.ulAssemblyRosterIndex == 2);
        if (kd.hActCtx == h) ReleaseActCtx(kd.hActCtx);
        CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"comdlg32.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        /* the assembly directory has no comctl32.dll: the builtin loads */
        HMODULE m = LoadLibraryA("comctl32.dll");
        CHECK(m && GetProcAddress(m, "InitCommonControlsEx") && GetProcAddress(m, "TaskDialogIndirect"));
        CHECK(DeactivateActCtx(0, cookie));
        CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"comctl32.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        ReleaseActCtx(h);
        if (!fails) printf("COMCTL OK\n");
        return fails != 0;
    }
    ACTCTX_SECTION_KEYED_DATA kd;
    /* the import was bound to the shared assembly, at the version the policy names (1.0.0.0 -> 1.0.5.0) */
    CHECK(sxs_answer() == 7);
    CHECK(module_in("sxsfix.dll", "\\winsxs\\") && module_in("sxsfix.dll", "_1.0.5.0_"));

    /* FindActCtxSectionStringW: DLL redirection of the program's context */
    CHECK(find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd));
    CHECK(kd.cbSize == sizeof kd && kd.ulDataFormatVersion == 1 && kd.lpData && kd.ulLength == 20 && kd.hActCtx == NULL && kd.ulAssemblyRosterIndex == 2);
    CHECK(find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"SxsFix.DLL", &kd));   /* names compare without case */
    CHECK(find(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd) && kd.hActCtx == NULL);   /* the process default context */
    memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
    CHECK(FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, "sxsfix.dll", &kd) && kd.ulDataFormatVersion == 1);
    /* what no assembly redirects */
    CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"nosuch.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    CHECK(kd.ulDataFormatVersion == 0x55555555);   /* untouched */
    CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"kernel32.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"sxsfix.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    GUID g = { 1, 2, 3, { 4 } };
    CHECK(!find(0, &g, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
    /* misuse */
    CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, NULL, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    memset(&kd, 0, sizeof kd);   /* cbSize 0 */
    SetLastError(0xdeadbeef);
    CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!find(0x80, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd) && GetLastError() == ERROR_INVALID_PARAMETER);   /* an unknown flag */
    SetLastError(0xdeadbeef);
    CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, NULL, &kd) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* Win11 26100 minimum ACTCTX_SECTION_KEYED_DATA stops before ulAssemblyRosterIndex (36B i386 / 64B x64);
     * smaller cbSize fails with ERROR_INVALID_PARAMETER, and ulAssemblyRosterIndex stays untouched at minimum size. */
    {
        struct { ACTCTX_SECTION_KEYED_DATA kd; } x; memset(&x, 0x55, sizeof x);
        x.kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, hActCtx);
        SetLastError(0xdeadbeef);
        CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &x.kd) && GetLastError() == ERROR_INVALID_PARAMETER);
        memset(&x, 0x55, sizeof x);
        x.kd.cbSize = FIELD_OFFSET(ACTCTX_SECTION_KEYED_DATA, ulAssemblyRosterIndex);
        CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &x.kd) && x.kd.ulDataFormatVersion == 1 &&
              x.kd.ulAssemblyRosterIndex == 0x55555555);
    }

    if (argc > 2) {
        /* a private assembly through a context of our own: only while it is active */
        SetLastError(0xdeadbeef);
        CHECK(!LoadLibraryA("sxspriv.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
        CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxspriv.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        ACTCTXA ac = { sizeof ac }; ac.lpSource = argv[1];
        HANDLE h = CreateActCtxA(&ac);
        CHECK(h != INVALID_HANDLE_VALUE);
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(h, &cookie));
        CHECK(find(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxspriv.dll", &kd) && kd.hActCtx == h && kd.ulAssemblyRosterIndex == 2);
        if (kd.hActCtx == h) ReleaseActCtx(kd.hActCtx);
        HMODULE p = LoadLibraryA("sxspriv.dll");
        CHECK(p && module_in("sxspriv.dll", "\\titania.test.private\\"));
        int (*fn)(void) = p ? (int (*)(void))GetProcAddress(p, "sxs_answer") : NULL;
        CHECK(fn && fn() == 7);
        /* the program's own assembly is still found under the active context (the default context comes after it) */
        CHECK(find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsfix.dll", &kd));
        CHECK(DeactivateActCtx(0, cookie));
        CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxspriv.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);
        ReleaseActCtx(h);
        /* Win11 26100: a manifest naming a missing non-optional dependency fails CreateActCtxA with ERROR_SXS_CANT_GEN_ACTCTX */
        char missing[MAX_PATH]; snprintf(missing, sizeof missing, "%s", argv[1]);
        char *dot = strrchr(missing, '.'); if (dot) strcpy(dot, "2.manifest");
        ac.lpSource = missing;
        SetLastError(0xdeadbeef);
        h = CreateActCtxA(&ac);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001);
        SetLastError(0xdeadbeef);
        CHECK(!LoadLibraryA("sxsgone.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
        CHECK(!find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"sxsgone.dll", &kd) && GetLastError() == ERROR_SXS_KEY_NOT_FOUND);

        /* a DLL with a manifest of its own (resource 2): its import comes from the assembly that manifest names,
         * which no context of the program knows */
        SetLastError(0xdeadbeef);
        CHECK(!LoadLibraryA("sxsmod.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
        HMODULE mod = LoadLibraryA(argv[2]);
        CHECK(mod != NULL);
        int (*mfn)(void) = mod ? (int (*)(void))GetProcAddress(mod, "sxs_mod_answer") : NULL;
        CHECK(mfn && mfn() == 8);
        /* sxsmod.dll was loaded via mod's own resource-2 manifest (LDRP_REDIRECTED), so bare-name
         * GetModuleHandle outside that context returns NULL while EnumProcessModules sees its path */
        CHECK(GetModuleHandleA("sxsmod.dll") == NULL);
        CHECK(loaded_module_in("sxsmod.dll", "\\titania.test.module\\"));
    }
    if (!fails) printf("SXS OK\n");
    return fails != 0;
}
