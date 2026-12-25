/* Regression test for Wave AQ (1439):
 *   1. Loading comctl32 v6 BEFORE v5: GetModuleHandleW(system32\comctl32.dll) == NULL until v5 loads,
 *      then == h_v5 (never misrouted to h_v6), and GetModuleHandleW/ExW/LdrGetDllHandle(path_v6) == h_v6.
 *   2. Distinct comctl32 v5 (system32/SysWOW64) vs v6 (WinSxS) builtin HMODULEs, WinSxS FullDllName,
 *      distinct DllGetVersion (5.82 vs 6.10 independent of active ActCtx), exact Win11 v5 vs v6
 *      named/ordinal/PE-EAT export sets, strictly ASCII-sorted AddressOfNames in both EATs,
 *      ordinal #411 preserved in v5, and v5<->v6 ImageList interop.
 *   3. Full unload-to-0 and reload cycles + GetModuleHandle isolation across ActCtx transitions.
 */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <commctrl.h>
#include <shlwapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#ifdef __x86_64__
#define MANIFEST_ARCH "amd64"
#else
#define MANIFEST_ARCH "x86"
#endif

static const char v6_manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "  <assemblyIdentity type=\"win32\" name=\"Titania.WaveAQ.Test\" version=\"1.0.0.0\" processorArchitecture=\"" MANIFEST_ARCH "\"/>\n"
    "  <dependency><dependentAssembly>\n"
    "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
    "processorArchitecture=\"" MANIFEST_ARCH "\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\n"
    "  </dependentAssembly></dependency>\n"
    "</assembly>\n";

static const char *const v6_only_names[] = {
    "DllInstall", "DrawShadowText", "DPA_GetSize", "DSA_Clone", "DSA_GetSize",
    "GetWindowSubclass", "HIMAGELIST_QueryInterface", "ImageList_CoCreateInstance",
    "ImageList_ReadEx", "ImageList_WriteEx", "LoadIconMetric", "LoadIconWithScaleDown",
    "TaskDialog", "TaskDialogIndirect",
};
static const WORD v6_only_ords[] = { 344, 345, 380, 381 };

static int pe_eat_has_name(HMODULE mod, const char *target, const char **dll_name_out)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!rva || !sz) return -1;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    if (dll_name_out) *dll_name_out = (const char *)(base + ed->Name);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (!strcmp((const char *)(base + names[i]), target)) return 1;
    }
    return 0;
}

static int pe_eat_names_strictly_sorted(HMODULE mod)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!rva || !sz) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    if (ed->NumberOfNames < 2) return 0;
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const char *prev = (const char *)(base + names[0]);
    for (DWORD i = 1; i < ed->NumberOfNames; i++) {
        const char *cur = (const char *)(base + names[i]);
        if (strcmp(prev, cur) >= 0) return 0;
        prev = cur;
    }
    return 1;
}

static int in_module(HMODULE mod, const void *p)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD sz = nt->OptionalHeader.SizeOfImage;
    return (const BYTE *)p >= base && (const BYTE *)p < base + sz;
}

static int wcs_contains_ci(const WCHAR *hay, const WCHAR *needle)
{
    size_t nl = wcslen(needle);
    for (const WCHAR *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]) {
            WCHAR a = p[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            i++;
        }
        if (i == nl) return 1;
    }
    return 0;
}

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;

int main(void)
{
    typedef HRESULT (WINAPI *dgv_t)(void *);
    typedef HIMAGELIST (WINAPI *ilc_t)(int, int, UINT, int, int);
    typedef BOOL (WINAPI *ild_t)(HIMAGELIST);
    typedef BOOL (WINAPI *ilg_t)(HIMAGELIST, int *, int *);
    typedef LONG (WINAPI *ldr_gdh_t)(WCHAR *, ULONG *, UNICODE_STRING_ *, HMODULE *);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    ldr_gdh_t pLdrGetDllHandle = ntdll ? (ldr_gdh_t)(void *)GetProcAddress(ntdll, "LdrGetDllHandle") : NULL;
    CHECK(pLdrGetDllHandle != NULL);

    /* Create temp v6 manifest */
    char mpath[MAX_PATH];
    DWORD tlen = GetTempPathA(MAX_PATH, mpath);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40);
    sprintf(mpath + tlen, "wave_aq_cc6_%lu.manifest", (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    DWORD nw = 0;
    CHECK(WriteFile(hf, v6_manifest, (DWORD)(sizeof(v6_manifest) - 1), &nw, NULL) && nw == sizeof(v6_manifest) - 1);
    CloseHandle(hf);

    ACTCTXA act = { sizeof(act) };
    act.lpSource = mpath;
    HANDLE hctx = CreateActCtxA(&act);
    CHECK(hctx != INVALID_HANDLE_VALUE);
    ULONG_PTR cookie = 0;

    /* 1. Load v6 BEFORE v5 so v6 precedes v5 in tt_modules: system32 path must NEVER misroute to v6 */
    CHECK(ActivateActCtx(hctx, &cookie));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);
    CHECK(GetModuleHandleW(L"C:\\windows\\system32\\comctl32.dll") == NULL);

    HMODULE h_v6 = LoadLibraryA("comctl32.dll");
    CHECK(h_v6 != NULL);
    CHECK(GetModuleHandleA("comctl32.dll") == h_v6);
    CHECK(GetModuleHandleW(L"C:\\windows\\system32\\comctl32.dll") == NULL);

    WCHAR path_v6[MAX_PATH] = { 0 };
    CHECK(GetModuleFileNameW(h_v6, path_v6, MAX_PATH) > 0);
    CHECK(wcs_contains_ci(path_v6, L"\\winsxs\\") && wcs_contains_ci(path_v6, L"\\comctl32.dll"));

    /* Round-trip WinSxS path via GetModuleHandleW, GetModuleHandleExW, LdrGetDllHandle, and LoadLibraryW */
    CHECK(GetModuleHandleW(path_v6) == h_v6);
    HMODULE hm_ex = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, path_v6, &hm_ex) && hm_ex == h_v6);
    if (pLdrGetDllHandle) {
        UNICODE_STRING_ us = { (USHORT)(wcslen(path_v6) * sizeof(WCHAR)), (USHORT)((wcslen(path_v6) + 1) * sizeof(WCHAR)), path_v6 };
        HMODULE hm_ldr = NULL;
        CHECK(pLdrGetDllHandle(NULL, NULL, &us, &hm_ldr) == 0 && hm_ldr == h_v6);
    }
    HMODULE h_v6_path = LoadLibraryW(path_v6);
    CHECK(h_v6_path == h_v6);
    CHECK(FreeLibrary(h_v6_path));

    /* 2. Now load v5 by system32 path while v6 ActCtx is active (comctl32:imagelist:2974) */
    HMODULE h_v5 = LoadLibraryW(L"C:\\windows\\system32\\comctl32.dll");
    CHECK(h_v5 != NULL && h_v5 != h_v6);
    CHECK(GetModuleHandleW(L"C:\\windows\\system32\\comctl32.dll") == h_v5);
    CHECK(GetModuleHandleW(path_v6) == h_v6);
    CHECK(GetModuleHandleA("comctl32.dll") == h_v6);

    WCHAR path_v5[MAX_PATH] = { 0 };
    CHECK(GetModuleFileNameW(h_v5, path_v5, MAX_PATH) > 0);
    /* Win11 26100 reports \system32\comctl32.dll on both x64 and WoW64 x86 (run17/p16_sweep209:141-155, table.tsv:180). */
    CHECK(wcs_contains_ci(path_v5, L"\\system32\\comctl32.dll"));

    /* 3. Distinct DllGetVersion (5.82 vs 6.10 independent of active ActCtx) */
    dgv_t dgv_v5 = (dgv_t)GetProcAddress(h_v5, "DllGetVersion");
    dgv_t dgv_v6 = (dgv_t)GetProcAddress(h_v6, "DllGetVersion");
    CHECK(dgv_v5 != NULL && in_module(h_v5, (const void *)dgv_v5));
    CHECK(dgv_v6 != NULL && dgv_v6 != dgv_v5 && in_module(h_v6, (const void *)dgv_v6));

    DLLVERSIONINFO dvi = { sizeof(dvi) };
    CHECK(dgv_v5(&dvi) == S_OK && dvi.dwMajorVersion == 5 && dvi.dwMinorVersion == 82 && dvi.dwBuildNumber == 26100);
    DLLVERSIONINFO2 dvi2;
    memset(&dvi2, 0, sizeof(dvi2));
    dvi2.info1.cbSize = sizeof(dvi2);
    CHECK(dgv_v5(&dvi2) == S_OK && dvi2.info1.dwMajorVersion == 5 && dvi2.info1.dwMinorVersion == 82);
    dvi.cbSize = 4;
    CHECK(dgv_v5(&dvi) == E_INVALIDARG);
    dvi.cbSize = sizeof(dvi);
    CHECK(dgv_v6(&dvi) == S_OK && dvi.dwMajorVersion == 6 && dvi.dwMinorVersion == 10 && dvi.dwBuildNumber == 26100);

    HMODULE hm_from = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCSTR)dgv_v5, &hm_from) && hm_from == h_v5);
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCSTR)dgv_v6, &hm_from) && hm_from == h_v6);

    /* 4. Exact Win11 v5 vs v6 export sets & strictly ASCII-sorted PE EATs (Win11 26100 table.tsv:209,211: "COMCTL32.dll") */
    const char *eat_dll_v5 = NULL, *eat_dll_v6 = NULL;
    CHECK(pe_eat_has_name(h_v5, "DllGetVersion", &eat_dll_v5) == 1);
    CHECK(eat_dll_v5 && !strcmp(eat_dll_v5, "COMCTL32.dll"));
    CHECK(pe_eat_has_name(h_v6, "DllGetVersion", &eat_dll_v6) == 1);
    CHECK(eat_dll_v6 && !strcmp(eat_dll_v6, "COMCTL32.dll"));
    CHECK(pe_eat_names_strictly_sorted(h_v5));
    CHECK(pe_eat_names_strictly_sorted(h_v6));

    for (size_t i = 0; i < sizeof(v6_only_names) / sizeof(v6_only_names[0]); i++) {
        CHECK(GetProcAddress(h_v5, v6_only_names[i]) == NULL);
        CHECK(pe_eat_has_name(h_v5, v6_only_names[i], NULL) == 0);
        FARPROC p = GetProcAddress(h_v6, v6_only_names[i]);
        CHECK(p != NULL && in_module(h_v6, (const void *)p));
        CHECK(pe_eat_has_name(h_v6, v6_only_names[i], NULL) == 1);
    }
    for (size_t i = 0; i < sizeof(v6_only_ords) / sizeof(v6_only_ords[0]); i++) {
        CHECK(GetProcAddress(h_v5, (LPCSTR)(ULONG_PTR)v6_only_ords[i]) == NULL);
        FARPROC p = GetProcAddress(h_v6, (LPCSTR)(ULONG_PTR)v6_only_ords[i]);
        CHECK(p != NULL && in_module(h_v6, (const void *)p));
    }
    /* Ordinal #411 (GetWindowSubclass) stays exported by ordinal in v5 (comctl32:subclass) */
    CHECK(GetProcAddress(h_v5, (LPCSTR)411) != NULL);
    CHECK(GetProcAddress(h_v5, "SetWindowSubclass") != NULL);
    CHECK(GetProcAddress(h_v5, "RemoveWindowSubclass") != NULL);
    CHECK(GetProcAddress(h_v5, "DefSubclassProc") != NULL);

    /* 5. ImageList v5 <-> v6 handle interop */
    ilc_t ilc5 = (ilc_t)GetProcAddress(h_v5, "ImageList_Create");
    ild_t ild5 = (ild_t)GetProcAddress(h_v5, "ImageList_Destroy");
    ilg_t ilg5 = (ilg_t)GetProcAddress(h_v5, "ImageList_GetIconSize");
    ilc_t ilc6 = (ilc_t)GetProcAddress(h_v6, "ImageList_Create");
    ild_t ild6 = (ild_t)GetProcAddress(h_v6, "ImageList_Destroy");
    ilg_t ilg6 = (ilg_t)GetProcAddress(h_v6, "ImageList_GetIconSize");
    CHECK(ilc5 && ild5 && ilg5 && ilc6 && ild6 && ilg6);
    if (ilc5 && ild6 && ilg6) {
        HIMAGELIST himl = ilc5(4, 4, ILC_COLOR, 0, 1);
        int cx = 0, cy = 0;
        CHECK(himl && ilg6(himl, &cx, &cy) && cx == 4 && cy == 4 && ild6(himl));
    }
    if (ilc6 && ild5 && ilg5) {
        HIMAGELIST himl = ilc6(6, 6, ILC_COLOR, 0, 1);
        int cx = 0, cy = 0;
        CHECK(himl && ilg5(himl, &cx, &cy) && cx == 6 && cy == 6 && ild5(himl));
    }

    /* 6. Deactivate v6 ActCtx + unload-to-0 and reload cycles for both v5 and v6 */
    CHECK(DeactivateActCtx(0, cookie));
    CHECK(GetModuleHandleA("comctl32.dll") == h_v5);
    dvi.cbSize = sizeof(dvi);
    CHECK(dgv_v6(&dvi) == S_OK && dvi.dwMajorVersion == 6 && dvi.dwMinorVersion == 10);

    /* Unload v5 to refcount 0 while v6 stays loaded -> both bare and system32 GetModuleHandle must be NULL */
    CHECK(FreeLibrary(h_v5));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);
    CHECK(GetModuleHandleW(L"C:\\windows\\system32\\comctl32.dll") == NULL);
    /* Reload v5 cleanly */
    HMODULE h_v5_re = LoadLibraryA("comctl32.dll");
    CHECK(h_v5_re == h_v5);
    CHECK(GetModuleHandleW(L"C:\\windows\\system32\\comctl32.dll") == h_v5);
    CHECK(GetProcAddress(h_v5_re, "TaskDialogIndirect") == NULL);
    CHECK(FreeLibrary(h_v5_re));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);

    /* Unload v6 to refcount 0 under v6 ActCtx -> bare and WinSxS path GetModuleHandle must be NULL, then reload */
    CHECK(ActivateActCtx(hctx, &cookie));
    CHECK(GetModuleHandleA("comctl32.dll") == h_v6);
    CHECK(FreeLibrary(h_v6));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);
    CHECK(GetModuleHandleW(path_v6) == NULL);
    HMODULE h_v6_re = LoadLibraryA("comctl32.dll");
    CHECK(h_v6_re == h_v6);
    CHECK(GetModuleHandleW(path_v6) == h_v6);
    CHECK(GetProcAddress(h_v6_re, "TaskDialogIndirect") != NULL);
    dvi.cbSize = sizeof(dvi);
    CHECK(dgv_v6(&dvi) == S_OK && dvi.dwMajorVersion == 6 && dvi.dwMinorVersion == 10);
    CHECK(FreeLibrary(h_v6_re));
    CHECK(GetModuleHandleA("comctl32.dll") == NULL);
    CHECK(DeactivateActCtx(0, cookie));

    ReleaseActCtx(hctx);
    DeleteFileA(mpath);

    printf(fails ? "WAVE_AQ_LOADER_TRAY_1439 FAILED (%d)\n" : "WAVE_AQ_LOADER_TRAY_1439 OK\n", fails);
    return fails != 0;
}
