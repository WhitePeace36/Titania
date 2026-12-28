/* A stand-in for Microsoft's redistributable installers in tests/vcredist.sh (no network in unit
 * tests): signed by the test's own root, it leaves in the prefix what the real installer leaves there.
 * Which one it plays comes from its file name, the name src/redist.cpp caches it under:
 *   vc_redist.<arch>.exe  VC++ 2015-2022: the 14.0 Runtimes\<arch> key, msvcp140/vcruntime140 in system32 (x64) or
 *                         SysWOW64 (x86); wants /install /quiet /norestart
 *   vc2012/vc2013.<arch>  the 11.0/12.0 Runtimes\<arch> key, msvcr/msvcp/mfc 110/120; the same switches
 *   vc2010.<arch>         10.0\VC\VCRedist\<arch>, msvcr100/msvcp100/mfc100; wants /q /norestart
 *   vc2005/vc2008.<arch>  the Microsoft.VC80/VC90.CRT and .MFC side-by-side assemblies in C:\windows\winsxs with their
 *                         manifests in winsxs\Manifests; vc2008 wants /q, vc2005 /q:a /c:"msiexec /i vcredist.msi /qn"
 *   msxml4.x86            MSXML 4.0 SP3: the Updates\MSXML4SP3\Q2758694 key, msxml4.dll/msxml4r.dll in SysWOW64, the
 *                         Microsoft.MSXML2 assembly in winsxs and the DOMDocument40 class (InprocServer32
 *                         C:\windows\SysWOW64\msxml4.dll, or MSXML4FAKE_SERVER) with its ProgID; wants /qn /norestart.
 *                         MSXML4FAKE_VIEW32=1 writes the keys where a registry with WOW64 views keeps a 32-bit
 *                         installer's (Software\Wow6432Node, Software\Classes\Wow6432Node); MSXML4FAKE_NOCOM=1 leaves
 *                         the class out; MSXML4FAKE_VIEW64=1 registers it in the 64-bit view too
 *   ndp48.x64.exe         the .NET Framework 4.8 offline installer's unpacking: wants /x:<dir> /q and copies the files of
 *                         the directory VCFAKE_PAYLOAD (a Windows path: the signed package tests/redist_dotnet.sh built)
 *                         into <dir>; logs to C:\ndp48fake.txt
 * The DLLs are copies of VCFAKE_DLL (a Windows path) when that is set, else of this program.
 *   directx_Jun2010_redist.x86.exe  the DirectX June 2010 package (a WEXTRACT archive): wants /Q /T:<dir> /C and puts
 *                         itself into <dir> as DXSETUP.exe; that one wants /silent and puts d3dx9_43, d3dx10_43,
 *                         d3dx11_43, d3dcompiler_43, xaudio2_7 and xactengine3_7 into system32 (redirection off, as
 *                         DXSETUP does from its 32-bit process) and SysWOW64. DXFAKE_NOSETUP=1: unpack nothing.
 *   webview2-standalone.x64.exe  the WebView2 Runtime's standalone installer (EdgeUpdate): wants /silent /install and
 *                         writes EdgeUpdate\Clients\{F3017226-...} (pv 150.0.1234.56) and ClientState\{...} (EBWebView) in the
 *                         32-bit registry view, as the runtime's setup does. WV2FAKE_NOKEYS=1: exit 0 without them.
 * VCFAKE_EXIT=<n>: change nothing and exit with n (logged as Burn does, unless VCFAKE_NOLOG=1). VCFAKE_SLEEP=<ms>: take
 * that long first (WV2FAKE_SLEEP: the WebView2 bootstrapper), or until the file VCFAKE_UNTIL is there (a slow install, tests/detach.sh). Its command line is appended to C:\vcfake_<arch>.txt
 * (C:\<id>fake_<arch>.txt for the others).
 * `vcredist_fake.exe /open URL` instead: ShellExecute(URL) and exit (tests/detach.sh: the desktop handler it starts
 * must not keep the program's pipes). */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* windowsdesktop-runtime-<ver>-win.<arch> / aspnetcore-runtime-<ver>-win.<arch>: the .NET runtimes' Burn bundles; want
 * /install /quiet /norestart and put dotnet.exe and the shared frameworks' directories (each with its <name>.deps.json and
 * one DLL) into C:\Program Files\dotnet (x64) or C:\Program Files (x86)\dotnet (x86). NETFAKE_NOFW=1: dotnet.exe only.
 * The ASP.NET Core Runtime has Microsoft.AspNetCore.App only, no dotnet.exe (as Microsoft's: one package). */
static int netcore(const char *base, const char *arch, int argc, char **argv)
{
    char cl[1024] = "", self[MAX_PATH], ver[32], ev[16], root[MAX_PATH];
    int install = 0, quiet = 0, norestart = 0, desk = base[0] == 'w';
    const char *v = base + (desk ? 23 : 19), *e = strstr(v, "-win");
    if (!e || e - v >= (int)sizeof ver) return 87;
    memcpy(ver, v, (size_t)(e - v)); ver[e - v] = 0;
    for (int i = 1; i < argc; i++) {
        install |= !strcmp(argv[i], "/install"); quiet |= !strcmp(argv[i], "/quiet"); norestart |= !strcmp(argv[i], "/norestart");
        strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " ");
    }
    char logp[64];
    snprintf(logp, sizeof logp, "C:\\netfake_%s.txt", arch);
    FILE *f = fopen(logp, "a");
    if (f) { fprintf(f, "%s: %s\n", base, cl); fclose(f); }
    if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) {   /* Burn's log line with the whole exit code */
        for (int i = 1; i + 1 < argc; i++)
            if (!strcmp(argv[i], "/log") && (f = fopen(argv[i + 1], "a"))) { fprintf(f, "[0001:0002][2026-11-30T12:00:00]i007: Exit code: 0x%x, restarting: No\n", atoi(ev)); fclose(f); }
        return atoi(ev);
    }
    if (!install || !quiet || !norestart) return 87;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(root, sizeof root, "C:\\%s\\dotnet", !strcmp(arch, "x64") ? "Program Files" : "Program Files (x86)");
    char p[MAX_PATH];
    CreateDirectoryA(root, NULL);
    snprintf(p, sizeof p, "%s\\dotnet.exe", root);
    if (desk && !CopyFileA(self, p, FALSE)) return 1603;
    if (GetEnvironmentVariableA("NETFAKE_NOFW", ev, sizeof ev)) return 0;
    static const char *const fws[3][2] = { { "Microsoft.NETCore.App", "coreclr.dll" }, { "Microsoft.WindowsDesktop.App", "PresentationFramework.dll" },
                                           { "Microsoft.AspNetCore.App", "Microsoft.AspNetCore.dll" } };
    snprintf(p, sizeof p, "%s\\shared", root);
    CreateDirectoryA(p, NULL);
    for (int i = desk ? 0 : 2; i < (desk ? 2 : 3); i++) {
        snprintf(p, sizeof p, "%s\\shared\\%s", root, fws[i][0]);
        CreateDirectoryA(p, NULL);
        snprintf(p, sizeof p, "%s\\shared\\%s\\%s", root, fws[i][0], ver);
        CreateDirectoryA(p, NULL);
        snprintf(p, sizeof p, "%s\\shared\\%s\\%s\\%s", root, fws[i][0], ver, fws[i][1]);
        if (!CopyFileA(self, p, FALSE)) return 1603;
        snprintf(p, sizeof p, "%s\\shared\\%s\\%s\\%s.deps.json", root, fws[i][0], ver, fws[i][0]);
        if (!(f = fopen(p, "w"))) return 1603;
        fprintf(f, "{}\n");
        fclose(f);
    }
    return 0;
}

static int msxml4(int argc, char **argv)
{
    char cl[1024] = "", src[MAX_PATH], self[MAX_PATH], ev[16];
    int qn = 0, norestart = 0;
    for (int i = 1; i < argc; i++) {
        qn |= !strcmp(argv[i], "/qn"); norestart |= !strcmp(argv[i], "/norestart");
        strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " ");
    }
    FILE *f = fopen("C:\\msxml4fake_x86.txt", "a");
    if (f) { fprintf(f, "%s\n", cl); fclose(f); }
    if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) return atoi(ev);
    if (!qn || !norestart) return 87;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    if (!GetEnvironmentVariableA("VCFAKE_DLL", src, sizeof src)) strcpy(src, self);
    int v32 = GetEnvironmentVariableA("MSXML4FAKE_VIEW32", ev, sizeof ev) > 0;
    HKEY k;
    DWORD one = 1;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, v32 ? "SOFTWARE\\Wow6432Node\\Microsoft\\Updates\\MSXML4SP3\\Q2758694" : "SOFTWARE\\Microsoft\\Updates\\MSXML4SP3\\Q2758694",
                        0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
    RegSetValueExA(k, "IsInstalled", 0, REG_DWORD, (BYTE *)&one, 4);
    RegCloseKey(k);
    if (!CopyFileA(src, "C:\\windows\\SysWOW64\\msxml4.dll", FALSE) || !CopyFileA(src, "C:\\windows\\SysWOW64\\msxml4r.dll", FALSE)) return 1603;
    if (!GetEnvironmentVariableA("MSXML4FAKE_NOCOM", ev, sizeof ev)) {
        char server[MAX_PATH] = "C:\\windows\\SysWOW64\\msxml4.dll";
        GetEnvironmentVariableA("MSXML4FAKE_SERVER", server, sizeof server);
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, v32 ? "SOFTWARE\\Classes\\Wow6432Node\\CLSID\\{88D969C0-F192-11D4-A65F-0040963251E5}\\InProcServer32"
                                                    : "SOFTWARE\\Classes\\CLSID\\{88D969C0-F192-11D4-A65F-0040963251E5}\\InProcServer32",
                            0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
        RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)server, (DWORD)strlen(server) + 1);
        RegSetValueExA(k, "ThreadingModel", 0, REG_SZ, (BYTE *)"Both", 5);
        RegCloseKey(k);
        /* its ProgID, as the package registers it (Titania has no builtin MSXML 4 ProgIDs) */
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "Msxml2.DOMDocument.4.0\\CLSID", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
        RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)"{88D969C0-F192-11D4-A65F-0040963251E5}", 39);
        RegCloseKey(k);
        /* MSXML4FAKE_VIEW64=1: the class in the 64-bit view as well (a prefix from before the WOW64 views) */
        if (GetEnvironmentVariableA("MSXML4FAKE_VIEW64", ev, sizeof ev)) {
            if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Classes\\CLSID\\{88D969C0-F192-11D4-A65F-0040963251E5}\\InProcServer32", 0, NULL, 0,
                                KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL)) return 1603;
            RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)server, (DWORD)strlen(server) + 1);
            RegCloseKey(k);
        }
    }
    static const char key[] = "x86_microsoft.msxml2_6bd6b9abf345378f_4.30.2117.0_none_398a798074910135";
    char p[MAX_PATH];
    CreateDirectoryA("C:\\windows\\winsxs", NULL); CreateDirectoryA("C:\\windows\\winsxs\\Manifests", NULL);
    snprintf(p, sizeof p, "C:\\windows\\winsxs\\%s", key);
    CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "C:\\windows\\winsxs\\%s\\msxml4.dll", key);
    if (!CopyFileA(src, p, FALSE)) return 1603;
    snprintf(p, sizeof p, "C:\\windows\\winsxs\\Manifests\\%s.manifest", key);
    if (!(f = fopen(p, "w"))) return 1603;
    fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
               "<assemblyIdentity type=\"win32\" name=\"Microsoft.MSXML2\" version=\"4.30.2117.0\" processorArchitecture=\"x86\" publicKeyToken=\"6bd6b9abf345378f\"/>"
               "<file name=\"msxml4.dll\"/></assembly>\n");
    fclose(f);
    return 0;
}

/* the WebView2 Runtime's standalone installer */
static int webview2(const char *base, int argc, char **argv)
{
    char cl[1024] = "", ev[16];
    int wv = 0, sys = 0;
    for (int i = 1; i < argc; i++) {
        strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " ");
        wv |= !strcmp(argv[i], "/silent"); sys |= !strcmp(argv[i], "/install");
    }
    FILE *f = fopen("C:\\webview2fake.txt", "a");
    if (f) { fprintf(f, "%s: %s\n", base, cl); fclose(f); }
    if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) return atoi(ev);
    if (!wv || !sys) return 3;
    if (GetEnvironmentVariableA("WV2FAKE_NOKEYS", ev, sizeof ev)) return 0;
    const char *ver = "150.0.1234.56";
    HKEY k;
    const REGSAM view = KEY_WOW64_32KEY;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", 0, NULL, 0,
                        KEY_WRITE | view, NULL, &k, NULL)) return 4;
    RegSetValueExA(k, "pv", 0, REG_SZ, (const BYTE *)ver, (DWORD)strlen(ver) + 1);
    RegCloseKey(k);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", 0, NULL, 0,
                        KEY_WRITE | view, NULL, &k, NULL)) return 5;
    const char *loc = "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application";
    RegSetValueExA(k, "EBWebView", 0, REG_SZ, (const BYTE *)loc, (DWORD)strlen(loc) + 1);
    RegCloseKey(k);
    /* installed, and still an error (EdgeUpdate's "another install is running" after that one finished it) */
    if (GetEnvironmentVariableA("WV2FAKE_EXIT_AFTER", ev, sizeof ev)) return atoi(ev);
    return 0;
}

static void held(const char *var)   /* VCFAKE_SLEEP, or WV2FAKE_SLEEP */
{
    char ev[16];
    if (GetEnvironmentVariableA(var, ev, sizeof ev)) {
        DWORD ms = (DWORD)atoi(ev), t0 = GetTickCount();
        char until[MAX_PATH] = "";
        if (!GetEnvironmentVariableA("VCFAKE_UNTIL", until, sizeof until)) Sleep(ms);
        else while (GetTickCount() - t0 < ms && GetFileAttributesA(until) == INVALID_FILE_ATTRIBUTES) Sleep(20);
    }
}
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "/open")) {
        INT_PTR r = (INT_PTR)ShellExecuteA(NULL, "open", argv[2], NULL, NULL, SW_SHOWNORMAL);
        printf("ShellExecute %s\n", r > 32 ? "ok" : "failed");
        return r > 32 ? 0 : 1;
    }
    char self[MAX_PATH], src[MAX_PATH], cl[1024] = "";
    GetModuleFileNameA(NULL, self, MAX_PATH);
    const char *base = strrchr(self, '\\') ? strrchr(self, '\\') + 1 : self;
    if (!_strnicmp(base, "webview2-standalone", 19)) return webview2(base, argc, argv);
    if (!_strnicmp(base, "MicrosoftEdgeWebview2Setup", 26)) {   /* a program's own WebView2 bootstrapper: slow (WV2FAKE_SLEEP ms) */
        FILE *f = fopen("C:\\webview2boot.txt", "a");   /* it runs now (tests/redist_webview2.sh waits for this) */
        if (f) fclose(f);
        held("WV2FAKE_SLEEP");
        return webview2(base, argc, argv);
    }
    if (!_strnicmp(base, "directx_Jun2010_redist", 22) || !_stricmp(base, "DXSETUP.exe")) {
        FILE *f;
        char ev[16];
        for (int i = 1; i < argc; i++) { strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " "); }
        if ((f = fopen("C:\\directxfake.txt", "a"))) { fprintf(f, "%s: %s\n", base, cl); fclose(f); }
        held("VCFAKE_SLEEP");
        if (GetEnvironmentVariableA("DXFAKE_LOGS", ev, sizeof ev)) {
            CreateDirectoryA("C:\\windows\\Logs", NULL);
            if ((f = fopen("C:\\windows\\DXError.log", "w"))) { fprintf(f, "DXError simulated\n"); fclose(f); }
            if ((f = fopen("C:\\windows\\Logs\\DirectX.log", "w"))) { fprintf(f, "DirectX log simulated\n"); fclose(f); }
        }
        if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) return atoi(ev);
        if (_stricmp(base, "DXSETUP.exe")) {   /* the archive: /Q /T:<dir> /C */
            const char *dir = NULL;
            int q = 0, c = 0;
            for (int i = 1; i < argc; i++) {
                q |= !strcmp(argv[i], "/Q"); c |= !strcmp(argv[i], "/C");
                if (!strncmp(argv[i], "/T:", 3)) dir = argv[i] + 3;
            }
            if (!q || !c || !dir) return 1;
            if (GetEnvironmentVariableA("DXFAKE_NOSETUP", ev, sizeof ev)) return 0;
            char dst[MAX_PATH];
            CreateDirectoryA(dir, NULL);
            snprintf(dst, sizeof dst, "%s\\DXSETUP.exe", dir);
            return CopyFileA(self, dst, FALSE) ? 0 : 2;
        }
        if (argc != 2 || strcmp(argv[1], "/silent")) return -9 & 255;
        if (!GetEnvironmentVariableA("VCFAKE_DLL", src, sizeof src)) strcpy(src, self);
        static const char *const dlls[] = { "d3dx9_43.dll", "d3dx10_43.dll", "d3dx11_43.dll", "D3DCompiler_43.dll", "XAudio2_7.dll", "xactengine3_7.dll" };
        BOOL (WINAPI *dis)(void **) = (BOOL (WINAPI *)(void **))GetProcAddress(GetModuleHandleA("kernel32"), "Wow64DisableWow64FsRedirection");
        BOOL (WINAPI *rev)(void *) = (BOOL (WINAPI *)(void *))GetProcAddress(GetModuleHandleA("kernel32"), "Wow64RevertWow64FsRedirection");
        for (int d = 0; d < 2; d++)
            for (int i = 0; i < 6; i++) {
                char dst[MAX_PATH];
                void *old = NULL;
                snprintf(dst, sizeof dst, "C:\\windows\\%s\\%s", d ? "SysWOW64" : "system32", dlls[i]);
                if (!d && dis) dis(&old);
                BOOL ok = CopyFileA(src, dst, FALSE);
                if (!d && dis) rev(old);
                if (!ok) return -9 & 255;
            }
        if (GetEnvironmentVariableA("DXFAKE_RESTART", ev, sizeof ev)) return 1;
        return 0;
    }
    const char *arch = strstr(base, "x86") ? "x86" : "x64";
    if (!strncmp(base, "msxml4", 6)) return msxml4(argc, argv);
    if (!strncmp(base, "windowsdesktop-runtime-", 23) || !strncmp(base, "aspnetcore-runtime-", 19)) return netcore(base, arch, argc, argv);
    if (!strncmp(base, "ndp48", 5)) {
        char x[MAX_PATH] = "", pay[MAX_PATH], ev[16];
        int quiet48 = 0;
        FILE *lf = fopen("C:\\ndp48fake.txt", "a");
        for (int i = 1; i < argc; i++) {
            if (!strncmp(argv[i], "/x:", 3)) snprintf(x, sizeof x, "%s", argv[i] + 3);
            quiet48 |= !strcmp(argv[i], "/q");
            if (lf) fprintf(lf, "%s ", argv[i]);
        }
        if (lf) { fprintf(lf, "\n"); fclose(lf); }
        if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) return atoi(ev);
        if (!x[0] || !quiet48 || !GetEnvironmentVariableA("VCFAKE_PAYLOAD", pay, sizeof pay)) return 87;
        CreateDirectoryA(x, NULL);
        char pat[MAX_PATH];
        snprintf(pat, sizeof pat, "%s\\*", pay);
        WIN32_FIND_DATAA fd;
        HANDLE fh = FindFirstFileA(pat, &fd);
        if (fh == INVALID_HANDLE_VALUE) return 2;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            char from[MAX_PATH], to[MAX_PATH];
            snprintf(from, sizeof from, "%s\\%s", pay, fd.cFileName);
            snprintf(to, sizeof to, "%s\\%s", x, fd.cFileName);
            if (!CopyFileA(from, to, FALSE)) { FindClose(fh); return 1603; }
        } while (FindNextFileA(fh, &fd));
        FindClose(fh);
        return 0;
    }
    int year = !strncmp(base, "vc20", 4) ? atoi(base + 2) : 2015;
    int ver = year == 2005 ? 80 : year == 2008 ? 90 : year == 2010 ? 100 : year == 2012 ? 110 : year == 2013 ? 120 : 140;
    int install = 0, quiet = 0, norestart = 0, q = 0, qa = 0, cmsi = 0;
    for (int i = 1; i < argc; i++) {
        install |= !strcmp(argv[i], "/install"); quiet |= !strcmp(argv[i], "/quiet"); norestart |= !strcmp(argv[i], "/norestart");
        q |= !strcmp(argv[i], "/q"); qa |= !strcmp(argv[i], "/q:a"); cmsi |= !strcmp(argv[i], "/c:msiexec /i vcredist.msi /qn");
        strncat(cl, argv[i], sizeof cl - strlen(cl) - 2); strcat(cl, " ");
    }
    char logp[64];
    if (ver == 140) snprintf(logp, sizeof logp, "C:\\vcfake_%s.txt", arch);
    else snprintf(logp, sizeof logp, "C:\\vc%dfake_%s.txt", year, arch);
    FILE *f = fopen(logp, "a");
    if (f) { fprintf(f, "%s\n", cl); fclose(f); }
    char ev[16];
    held("VCFAKE_SLEEP");
    if (GetEnvironmentVariableA("VCFAKE_EXIT", ev, sizeof ev)) {
        /* Burn's log line with the whole exit code (a Linux exit status keeps 8 bits); VCFAKE_NOLOG=1: none, as a
         * Burn that fails before it opens its log */
        char nl[4];
        for (int i = 1; i + 1 < argc && !GetEnvironmentVariableA("VCFAKE_NOLOG", nl, sizeof nl); i++)
            if (!strcmp(argv[i], "/log") && (f = fopen(argv[i + 1], "a"))) { fprintf(f, "[0001:0002][2026-11-30T12:00:00]i007: Exit code: 0x%x, restarting: No\n", atoi(ev)); fclose(f); }
        return atoi(ev);
    }
    if (!GetEnvironmentVariableA("VCFAKE_DLL", src, sizeof src)) strcpy(src, self);
    if (ver <= 90) {   /* side-by-side assemblies, the Vista layout */
        if (ver == 80 ? !(qa && cmsi) : !q) return 87;
        const char *sarch = !strcmp(arch, "x64") ? "amd64" : "x86", *full = ver == 80 ? "8.0.50727.6195" : "9.0.30729.6161";
        static const char *const asms[2] = { "CRT", "MFC" };
        CreateDirectoryA("C:\\windows\\winsxs", NULL); CreateDirectoryA("C:\\windows\\winsxs\\Manifests", NULL);
        for (int a = 0; a < 2; a++) {
            char key[160], p[MAX_PATH];
            snprintf(key, sizeof key, "%s_microsoft.vc%d.%s_1fc8b3b9a1e18e3b_%s_none_0123456789abcdef", sarch, ver, a ? "mfc" : "crt", full);
            snprintf(p, sizeof p, "C:\\windows\\winsxs\\%s", key);
            CreateDirectoryA(p, NULL);
            const char *dlls[2] = { a ? "mfc%d.dll" : "msvcr%d.dll", a ? "mfc%du.dll" : "msvcp%d.dll" };
            char list[256] = "";
            for (int i = 0; i < 2; i++) {
                char n[32], dst[MAX_PATH]; snprintf(n, sizeof n, dlls[i], ver);
                snprintf(dst, sizeof dst, "%s\\%s", p, n);
                if (!CopyFileA(src, dst, FALSE)) return 1603;
                snprintf(list + strlen(list), sizeof list - strlen(list), "<file name=\"%s\"/>", n);
            }
            snprintf(p, sizeof p, "C:\\windows\\winsxs\\Manifests\\%s.manifest", key);
            if (!(f = fopen(p, "w"))) return 1603;
            fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
                       "<assemblyIdentity type=\"win32\" name=\"Microsoft.VC%d.%s\" version=\"%s\" processorArchitecture=\"%s\" publicKeyToken=\"1fc8b3b9a1e18e3b\"/>%s</assembly>\n",
                    ver, asms[a], full, sarch, list);
            fclose(f);
            /* the publisher policy: every earlier 8.0/9.0 build is redirected to this one */
            snprintf(p, sizeof p, "C:\\windows\\winsxs\\Manifests\\%s_policy.%d.0.microsoft.vc%d.%s_1fc8b3b9a1e18e3b_%s_none_0123456789abcdef.manifest", sarch, ver / 10, ver,
                     a ? "mfc" : "crt", full);
            if (!(f = fopen(p, "w"))) return 1603;
            fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
                       "<assemblyIdentity type=\"win32-policy\" name=\"policy.%d.0.Microsoft.VC%d.%s\" version=\"%s\" processorArchitecture=\"%s\" publicKeyToken=\"1fc8b3b9a1e18e3b\"/>"
                       "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.VC%d.%s\" processorArchitecture=\"%s\" publicKeyToken=\"1fc8b3b9a1e18e3b\"/>"
                       "<bindingRedirect oldVersion=\"%d.0.0.0-%s\" newVersion=\"%s\"/></dependentAssembly></dependency></assembly>\n",
                    ver / 10, ver, asms[a], full, sarch, ver, asms[a], sarch, ver / 10, full, full);
            fclose(f);
        }
        return 0;
    }
    if (ver == 100 ? !(q && norestart) : !(install && quiet && norestart)) return 87;
    char key[128];
    if (ver == 100) snprintf(key, sizeof key, "SOFTWARE\\Microsoft\\VisualStudio\\10.0\\VC\\VCRedist\\%s", arch);
    else snprintf(key, sizeof key, "SOFTWARE\\Microsoft\\VisualStudio\\%d.0\\VC\\Runtimes\\%s", ver / 10, arch);
    HKEY k;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1603;
    DWORD one = 1, major = (DWORD)ver / 10, minor = ver == 140 ? 99 : 0, bld = ver == 140 ? 12345 : ver == 100 ? 40219 : ver == 110 ? 61030 : 40664, rbld = 0;
    char vs[32]; snprintf(vs, sizeof vs, ver == 100 ? "v%lu.%lu.%lu.325" : "v%lu.%lu.%lu.00", major, minor, bld);
    RegSetValueExA(k, "Installed", 0, REG_DWORD, (BYTE *)&one, 4);
    RegSetValueExA(k, "Major", 0, REG_DWORD, (BYTE *)&major, 4);
    RegSetValueExA(k, "Minor", 0, REG_DWORD, (BYTE *)&minor, 4);
    RegSetValueExA(k, "Bld", 0, REG_DWORD, (BYTE *)&bld, 4);
    RegSetValueExA(k, "Rbld", 0, REG_DWORD, (BYTE *)&rbld, 4);
    RegSetValueExA(k, "Version", 0, REG_SZ, (BYTE *)vs, (DWORD)strlen(vs) + 1);
    RegCloseKey(k);
    const char *dir = !strcmp(arch, "x64") ? "C:\\windows\\system32" : "C:\\windows\\SysWOW64";
    /* a 32-bit build of this program installing the x64 runtime: Windows Installer writes the real system32 */
    void *wow_old = NULL;
    BOOL (WINAPI *wow_dis)(void **) = (BOOL (WINAPI *)(void **))GetProcAddress(GetModuleHandleA("kernel32"), "Wow64DisableWow64FsRedirection");
    if (!strcmp(arch, "x64") && wow_dis) wow_dis(&wow_old);
    const char *dlls[3] = { ver == 140 ? "msvcp140.dll" : "msvcp%d.dll", ver == 140 ? "vcruntime140.dll" : "msvcr%d.dll", ver == 140 ? NULL : "mfc%d.dll" };
    for (int i = 0; i < 3 && dlls[i]; i++) {
        char n[32], dst[MAX_PATH]; snprintf(n, sizeof n, dlls[i], ver);
        snprintf(dst, sizeof dst, "%s\\%s", dir, n);
        if (!CopyFileA(src, dst, FALSE)) return 1603;
    }
    return 0;
}
