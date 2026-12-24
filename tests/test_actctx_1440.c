/* Activation contexts and manifests (scans/wave4-actctx.md, wave4-broker-start.md). The rows of `make`, `start` and `nested` are what
 * Windows 11 10.0.26100 answered (win-26100-q1440/run27: sweep413 make and start, sweep415 nested), x64 and x86 the same. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static char g_me[MAX_PATH], g_dir[MAX_PATH];   /* this program; a folder of its own beside it */

#define V1 "urn:schemas-microsoft-com:asm.v1"
#define V2 "urn:schemas-microsoft-com:asm.v2"
#define V3 "urn:schemas-microsoft-com:asm.v3"
#define HD "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
#define ID "<assemblyIdentity type=\"win32\" name=\"Test.Q1440\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
#define AS(attrs, body) HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"" attrs ">" ID body "</assembly>"
#define TRUST(level, attr, more) "<trustInfo xmlns=\"" V3 "\"><security><requestedPrivileges><requestedExecutionLevel level=\"" level "\" uiAccess=\"false\"" attr "/></requestedPrivileges>" more "</security></trustInfo>"
#define NONE "<dependentAssembly><assemblyIdentity type=\"win32\" name=\"No.Such.Q1440\" version=\"1.0.0.0\"/></dependentAssembly>"
#define EL(more) "<requestedExecutionLevel " more "/>"
#define TI(ns, levels) "<trustInfo xmlns=\"" ns "\"><security><requestedPrivileges>" levels "</requestedPrivileges></security></trustInfo>"
#define SMI(year) " xmlns=\"http://schemas.microsoft.com/SMI/" year "/WindowsSettings\""
#define SET(settings) "<application xmlns=\"" V3 "\"><windowsSettings>" settings "</windowsSettings></application>"
#define ROOT(identity) HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\">" identity "</assembly>"
#define NEEDS(dep, how, attrs) "<dependency" dep "><dependentAssembly" how "><assemblyIdentity " attrs "/></dependentAssembly></dependency>"
/* err: what CreateActCtx and CreateProcess (with it as <program>.exe.manifest) both say */
enum { BOTH = 0x10000 };   /* as before, ~0u: only at the start */
static const struct { const char *name; DWORD err; const char *xml; } rows[] = {
    { "plain", 0, AS("", "") },
    { "no_identity", 0, HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"></assembly>" },
    { "schemaLocation", 0, AS(" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:schemaLocation=\"" V1 " assembly.adaptive.xsd\"", "") },
    { "copyright_without_namespace", 0, AS(" copyright=\"me\"", "") },
    { "copyright_v1", 0, AS(" xmlns:a=\"" V1 "\" a:copyright=\"me\"", "") },
    { "copyright_v3", 0, AS(" xmlns:a=\"" V3 "\" a:copyright=\"me\"", "") },
    { "copyright_v3.assembly_v3", 0, HD "<assembly xmlns=\"" V3 "\" manifestVersion=\"1.0\" copyright=\"me\">" ID "</assembly>" },
    { "unknown_attribute", 14001, AS(" foo=\"1\"", "") },
    { "unknown_attribute_foreign_namespace", 0, AS(" xmlns:z=\"urn:z\" z:foo=\"1\"", "") },
    { "unknown_attribute_v2", 0, AS(" xmlns:a=\"" V2 "\" a:foo=\"1\"", "") },
    { "unknown_attribute_v3", 0, AS(" xmlns:a=\"" V3 "\" a:foo=\"1\"", "") },
    { "unknown_attribute_v1", 0, AS(" xmlns:a=\"" V1 "\" a:foo=\"1\"", "") },   /* sweep437 unknown_attribute.assembly */
    { "unknown_child_v1", 14001, AS("", "<foo/>") },
    { "unknown_child_v2", 14001, AS("", "<foo xmlns=\"" V2 "\"/>") },
    { "unknown_child_v3", 14001, AS("", "<foo xmlns=\"" V3 "\"/>") },
    { "unknown_child_foreign_namespace", 0, AS("", "<foo xmlns=\"urn:z\"/>") },
    { "unknown_child_no_namespace", 0, AS("", "<foo xmlns=\"\"/>") },
    { "unknown_child_v1_with_children", 14001, AS("", "<foo><bar a=\"1\">text</bar></foo>") },
    { "text_in_assembly", 0, AS("", "text") },
    { "comment", 0, AS("", "<!-- c -->") },
    { "description", 0, AS("", "<description>d</description>") },
    { "description_v2_attributes", 0, AS("", "<description xmlns:a=\"" V2 "\" a:publisher=\"p\">d</description>") },
    { "dependency_optional_yes_missing", 0, AS("", "<dependency optional=\"yes\">" NONE "</dependency>") },
    { "dependency_missing", 14001, AS("", "<dependency>" NONE "</dependency>") },
    { "dependency_empty", 0, AS("", "<dependency/>") },
    { "dependency_common_controls", 0, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency>") },
    { "compatibility_unknown_child", 0, AS("", "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application><foo/></application></compatibility>") },
    { "compatibility_unknown_id", 0, AS("", "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application><supportedOS Id=\"{00000000-0000-0000-0000-000000000001}\"/></application></compatibility>") },
    { "manifestVersion_missing", 14001, HD "<assembly xmlns=\"" V1 "\">" ID "</assembly>" },
    { "manifestVersion_2.0", 14001, HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"2.0\">" ID "</assembly>" },
    { "no_namespace", 14001, HD "<assembly manifestVersion=\"1.0\">" ID "</assembly>" },
    { "not_well_formed", 14001, HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\">" ID },
    { "empty_file", 1006, "" },
    { "after_the_end", 14001, AS("", "") "<foo/>" },
    { "another_version_there", 14001, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Q1440.V\" version=\"1.0.0.0\"/></dependentAssembly></dependency>") },
    /* recorded for a start (sweep422 config): bin is named by <program>.exe.config */
    { "assembly_in_bin", ~0u, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Q1440.W\" version=\"1.0.0.0\"/></dependentAssembly></dependency>") },
    /* clickonce: sweep437 own.clickonce_application. The others are not recorded: these started before and go on starting (ClickOnce puts such a <program>.exe.manifest beside a program; settings
     * and levels that exist). The CreateActCtx part does not look at them: err ~0 */
    { "clickonce", 0, HD "<asmv1:assembly xmlns=\"" V2 "\" xmlns:asmv1=\"" V1 "\" xmlns:asmv2=\"" V2 "\" xmlns:dsig=\"http://www.w3.org/2000/09/xmldsig#\" manifestVersion=\"1.0\">"
      "<asmv1:assemblyIdentity name=\"T.exe\" version=\"1.0.0.0\" publicKeyToken=\"0000000000000000\" language=\"neutral\" processorArchitecture=\"msil\" type=\"win32\"/>"
      "<description asmv2:product=\"T\" xmlns=\"" V1 "\"/><application/><entryPoint><commandLine file=\"T.exe\" parameters=\"\"/></entryPoint>"
      "<trustInfo><security><applicationRequestMinimum/></security></trustInfo><dependency><dependentOS><osVersionInfo/></dependentOS></dependency>"
      "<file name=\"T.dat\" size=\"1\"><hash><dsig:DigestValue>AA==</dsig:DigestValue></hash></file><publisherIdentity name=\"CN=T\"/></asmv1:assembly>" },
    { "settings_and_levels", ~0u, AS("", TRUST("asinvoker", "", "") "<application xmlns=\"" V3 "\"><windowsSettings><dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>"
      "<longPathAware xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</longPathAware></windowsSettings></application>") },
    { "dependency_with_a_token_missing", ~0u, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.GdiPlus\" version=\"1.1.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency>") },
    /* names that exist and dependencies of another kind: sweep437 own, sweep438 list_assembly, list_attribute, dep */
    { "instrumentation", 14001, AS("", "<instrumentation xmlns=\"" V3 "\"/>") },
    /* sweep438 list_assembly, and with content sweep437 own and the manifests of Windows */
    { "registryKeys", 0, AS("", "<registryKeys xmlns=\"" V3 "\"/>") },
    { "memberships", 0, AS("", "<memberships xmlns=\"" V3 "\"/>") },
    { "deployment", 0, AS("", "<deployment/>") },
    { "entryPoint_v2", 0, AS("", "<entryPoint xmlns=\"" V2 "\"/>") },
    { "publisherIdentity", 0, AS("", "<publisherIdentity/>") },
    { "configuration_v3", 0, AS("", "<configuration xmlns=\"" V3 "\"/>") },
    { "migration", 0, AS("", "<migration/>") },
    { "feature", 0, AS("", "<feature/>") },
    { "localization", 0, AS("", "<localization><resources culture=\"en-US\"><stringTable><string id=\"a\" value=\"b\"/></stringTable></resources></localization>") },
    { "registryKeys_filled", 0, AS("", "<registryKeys xmlns=\"" V3 "\"><registryKey keyName=\"HKEY_LOCAL_MACHINE\\SOFTWARE\\Q28\"><registryValue name=\"a\" valueType=\"REG_SZ\" value=\"b\"/></registryKey></registryKeys>") },
    { "assembly_v3_with_attributes", 14001, HD "<assembly xmlns=\"" V3 "\" manifestVersion=\"1.0\" company=\"c\" displayName=\"d\">" ID "</assembly>" },
    { "dependency_missing_version_1.0", 14001, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"No.Such.Q1440\" version=\"1.0\"/></dependentAssembly></dependency>") },
    { "dependency_v2_missing", 14001, AS("", "<dependency xmlns=\"" V2 "\">" NONE "</dependency>") },
    { "file_destinationPath", 14001, AS("", "<file name=\"a.dll\" destinationPath=\"$(runtime.system32)\\\"/>") },
    { "file_sourceName", 14001, AS("", "<file name=\"a.dll\" sourceName=\"b.dll\"/>") },
    { "file_securityDescriptor", 14001, AS("", "<file name=\"a.dll\"><securityDescriptor name=\"s\"/></file>") },
    { "file_comInterfaceExternalProxyStub", BOTH, AS("", "<file name=\"a.dll\"><comInterfaceExternalProxyStub name=\"I\" iid=\"{00000001-1440-1440-1440-000000000000}\"/></file>") },
    { "file_clrSurrogate", BOTH, AS("", "<file name=\"a.dll\"><clrSurrogate clsid=\"{00000002-1440-1440-1440-000000000000}\" name=\"S\"/></file>") },
    { "file_version", BOTH, AS("", "<file name=\"a.dll\" version=\"1.0.0.0\"/>") },
    { "identity_culture", BOTH, HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" culture=\"neutral\"/></assembly>" },
    /* refused, sweep413 (make, start), sweep437 (own, unknown_*), sweep438 (list_*, dep) */
    { "description_unknown_attribute", 14001, AS("", "<description foo=\"1\">d</description>") },
    { "description_unknown_child", 14001, AS("", "<description><foo/></description>") },
    { "identity_unknown_attribute", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" foo=\"1\"/>") },
    { "identity_unknown_attribute_foreign", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" xmlns:z=\"urn:z\" z:foo=\"1\"/>") },
    { "identity_no_name", 14001, ROOT("<assemblyIdentity type=\"win32\" version=\"1.0.0.0\"/>") },
    { "identity_no_version", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\"/>") },
    { "identity_wrong_version", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0\"/>") },
    { "identity_language_star", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" language=\"*\"/>") },
    { "identity_architecture_neutral", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" processorArchitecture=\"neutral\"/>") },
    { "identity_buildType", 14001, ROOT("<assemblyIdentity type=\"win32\" name=\"T\" version=\"1.0.0.0\" buildType=\"release\"/>") },
    { "two_identities", 14001, AS("", ID) },
    { "file_unknown_attribute", 14001, AS("", "<file name=\"a.dll\" foo=\"1\"/>") },
    { "file_unknown_child", 14001, AS("", "<file name=\"a.dll\"><foo/></file>") },
    { "file_unknown_child_v2", 14001, AS("", "<file name=\"a.dll\"><foo xmlns=\"" V2 "\"/></file>") },
    { "file_twice", 14001, AS("", "<file name=\"a.dll\"/><file name=\"a.dll\"/>") },
    { "file_no_name", 14001, AS("", "<file/>") },
    { "dependency_unknown_child", 14001, AS("", "<dependency><foo/></dependency>") },
    { "dependency_unknown_attribute", 14001, AS("", "<dependency foo=\"1\"/>") },
    { "dependency_optional_version_1.0", 14001, AS("", NEEDS(" optional=\"yes\"", "", "type=\"win32\" name=\"No.Such.Q1440\" version=\"1.0\"")) },
    { "trustInfo_unknown_child", 14001, AS("", TRUST("asInvoker", "", "<foo/>")) },
    { "trustInfo_unknown_attribute", 14001, AS("", TRUST("asInvoker", " foo=\"1\"", "")) },
    { "trustInfo_bad_level", 14001, AS("", TRUST("foo", "", "")) },
    { "trustInfo_twice", 14001, AS("", TRUST("asInvoker", "", "") TRUST("asInvoker", "", "")) },
    { "level_twice", 14001, AS("", TI(V3, EL("level=\"asInvoker\"") EL("level=\"asInvoker\""))) },
    { "level_missing", 14001, AS("", TI(V3, EL("uiAccess=\"false\""))) },
    { "uiAccess_other", 14001, AS("", TI(V3, EL("level=\"asInvoker\" uiAccess=\"no\""))) },
    { "settings_unknown_2005", 14001, AS("", SET("<foo" SMI("2005") ">1</foo>")) },
    { "settings_unknown_2016", 14001, AS("", SET("<foo" SMI("2016") ">1</foo>")) },
    { "settings_unknown_v3", 14001, AS("", SET("<foo>1</foo>")) },
    { "settings_unknown_attribute", 14001, AS("", "<application xmlns=\"" V3 "\"><windowsSettings foo=\"1\"/></application>") },
    { "dpiAware_twice", 14001, AS("", SET("<dpiAware" SMI("2005") ">true</dpiAware><dpiAware" SMI("2005") ">true</dpiAware>")) },
    { "unknown_attribute.MANIFEST", 14001, AS(" foo=\"1\"", "") },
    /* taken: what the manifests of installers and games hold (the same sweeps, and the survey of Windows' own manifests in sweep436) */
    { "identity_last", 0, ROOT("<description>d</description>" ID) },
    { "identity_no_type", 0, ROOT("<assemblyIdentity name=\"T\" version=\"1.0.0.0\"/>") },
    { "root_v2", 0, HD "<assembly xmlns=\"" V2 "\" manifestVersion=\"1.0\">" ID "</assembly>" },
    { "asInvoker_v3", 0, AS("", TI(V3, EL("level=\"asInvoker\" uiAccess=\"false\""))) },
    { "asInvoker_v2", 0, AS("", TI(V2, EL("level=\"asInvoker\" uiAccess=\"false\""))) },
    { "trustInfo_v1", 0, AS("", TI(V1, EL("level=\"asInvoker\" uiAccess=\"false\""))) },
    { "highestAvailable", 0, AS("", TI(V3, EL("level=\"highestAvailable\" uiAccess=\"false\""))) },
    { "requireAdministrator", 0, AS("", TI(V3, EL("level=\"requireAdministrator\" uiAccess=\"false\""))) },
    { "uiAccess_missing", 0, AS("", TI(V3, EL("level=\"asInvoker\""))) },
    { "installer", 0, HD "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"X86\" name=\"Setup\" type=\"win32\"/><description>Setup</description>"
      NEEDS("", "", "type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"") TI(V3, EL("level=\"asInvoker\" uiAccess=\"false\""))
      "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application><maxversiontested Id=\"10.0.18362.1\"/><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>"
      "<supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/><supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/></application></compatibility></assembly>" },
    { "game_settings", 0, AS("", SET("<dpiAware" SMI("2005") ">true/pm</dpiAware><dpiAwareness" SMI("2016") ">PerMonitorV2, PerMonitor</dpiAwareness><longPathAware" SMI("2016") ">true</longPathAware>"
      "<disableWindowFiltering" SMI("2011") ">true</disableWindowFiltering><gdiScaling" SMI("2017") ">true</gdiScaling><activeCodePage" SMI("2019") ">UTF-8</activeCodePage><heapType" SMI("2020") ">SegmentHeap</heapType>")) },
    { "dpiAware_attribute", 0, AS("", SET("<dpiAware" SMI("2005") " foo=\"1\">true</dpiAware>")) },
    { "msix", 0, AS("", "<msix xmlns=\"urn:schemas-microsoft-com:msix.v1\" publisher=\"CN=T\" packageName=\"T\" applicationId=\"T\"/>") },
    { "foreign_everywhere", 0, AS("", "<z:a xmlns:z=\"urn:z\" b=\"1\"><z:c/></z:a><file name=\"a.dll\" xmlns:z=\"urn:z\" z:b=\"1\"><z:c/></file><dependency xmlns:z=\"urn:z\" z:b=\"1\"><z:c/></dependency>"
      "<trustInfo xmlns=\"" V3 "\" xmlns:z=\"urn:z\" z:b=\"1\"><z:c/><security><z:c/></security></trustInfo>") },
    { "file_attributes", 0, AS("", "<file name=\"a.dll\" loadFrom=\"a.dll\" size=\"1\" group=\"g\" optional=\"yes\" writeableType=\"x\"/>") },
    { "dependency_delayed_v2", 0, AS("", "<dependency xmlns=\"" V2 "\"><dependentAssembly allowDelayedBinding=\"true\"><assemblyIdentity type=\"win32\" name=\"No.Such.Q1440\" version=\"1.0.0.0\"/></dependentAssembly></dependency>") },
    /* names of files in other letters; bin as above */
    { "empty_file.MANIFEST", 1006, "" },
    { "assembly_in_bin.CONFIG", ~0u, AS("", "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Q1440.W\" version=\"1.0.0.0\"/></dependentAssembly></dependency>") },
};
enum { ROWS = sizeof rows / sizeof *rows };

static void file(const char *path, const char *text)
{
    DWORD w = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &w, NULL), "write %s: %lu", path, GetLastError());
    CloseHandle(h);
}
static const char *in_dir(const char *leaf)   /* the last 8 stay */
{
    static char p[8][MAX_PATH + 80];
    static int i;
    i = (i + 1) % 8;
    snprintf(p[i], sizeof p[i], "%s\\%s", g_dir, leaf);
    return p[i];
}
static HANDLE context(const char *path)
{
    ACTCTXA a = { .cbSize = sizeof a, .lpSource = path };
    SetLastError(0xDEAD);
    return CreateActCtxA(&a);
}
static void version_2(void)   /* for another_version_there */
{
    file(in_dir("Q1440.V.manifest"), "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Q1440.V\" version=\"2.0.0.0\"/></assembly>");
}
static void make_rows(void)
{
    version_2();
    for (int i = 0; i < ROWS; i++) {
        if (rows[i].err == ~0u) continue;
        char leaf[40];
        snprintf(leaf, sizeof leaf, "c%d.manifest", i);
        file(in_dir(leaf), rows[i].xml);
        HANDLE h = context(in_dir(leaf));
        const DWORD err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        const DWORD want = rows[i].err == BOTH ? 0 : rows[i].err;
        CHECK(err == want, "CreateActCtx %s: %lu, %s %lu", rows[i].name, err, rows[i].err == BOTH ? "as before" : "Windows", want);
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
}
/* a program in the current directory that is started by its name alone (bug: CreateProcess ended the calling process) */
static void start_by_name(void)
{
    static const char *const names[] = { "alone.exe", "alone_e.exe" };   /* the second has an empty manifest, the first one that needs Q1440.N beside it */
    char old[MAX_PATH], cmd[60];
    CHECK(GetCurrentDirectoryA(sizeof old, old) && CopyFileA(g_me, in_dir(names[0]), FALSE) && CopyFileA(g_me, in_dir(names[1]), FALSE), "copy: %lu", GetLastError());
    file(in_dir("alone_e.exe.manifest"), "");
    file(in_dir("alone.exe.manifest"), AS("", NEEDS("", "", "type=\"win32\" name=\"Q1440.N\" version=\"1.0.0.0\"")));
    file(in_dir("Q1440.N.manifest"), ROOT("<assemblyIdentity type=\"win32\" name=\"Q1440.N\" version=\"1.0.0.0\"/>"));
    CHECK(SetCurrentDirectoryA(g_dir), "SetCurrentDirectory: %lu", GetLastError());
    for (int i = 0; i < 6; i++) {
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        snprintf(cmd, sizeof cmd, "%s%s hi", i / 2 == 1 ? ".\\" : "", names[i % 2]);
        SetLastError(0xDEAD);
        const BOOL ok = CreateProcessA(i / 2 == 2 ? names[i % 2] : NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        const DWORD err = ok ? 0 : GetLastError();
        CHECK(err == (i % 2 ? 1006 : 0), "CreateProcess %d %s: %lu", i, cmd, err);
        if (!ok) continue;
        CHECK(!WaitForSingleObject(pi.hProcess, 4000) && GetExitCodeProcess(pi.hProcess, &code) && code == 77, "%s: exit code %lu", cmd, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    SetCurrentDirectoryA(old);
}
static void start_rows(int part)
{
    version_2();
    CreateDirectoryA(in_dir("bin"), NULL);
    file(in_dir("bin\\Q1440.W.manifest"), "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Q1440.W\" version=\"1.0.0.0\"/></assembly>");
    for (int i = part; i < ROWS; i += 4) {
        char leaf[40], cmd[MAX_PATH + 100];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        snprintf(leaf, sizeof leaf, "twin%d.exe", i);
        const char *exe = in_dir(leaf);
        CHECK(CopyFileA(g_me, exe, FALSE), "copy: %lu", GetLastError());
        const char *dot = strrchr(rows[i].name, '.');
        snprintf(leaf, sizeof leaf, dot && !strcmp(dot, ".MANIFEST") ? "TWIN%d.EXE.MANIFEST" : "twin%d.exe.manifest", i);
        file(in_dir(leaf), rows[i].xml);
        snprintf(leaf, sizeof leaf, dot && !strcmp(dot, ".CONFIG") ? "TWIN%d.EXE.CONFIG" : "twin%d.exe.config", i);
        if (!strncmp(rows[i].name, "assembly_in_bin", 15))
            file(in_dir(leaf), "<configuration><windows><assemblyBinding xmlns=\"" V1 "\"><probing privatePath=\"bin\"/></assemblyBinding></windows></configuration>");
        snprintf(cmd, sizeof cmd, "\"%s\" hi", exe);
        SetLastError(0xDEAD);
        const BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        const DWORD err = ok ? 0 : GetLastError(), want = rows[i].err >= BOTH ? 0 : rows[i].err;
        CHECK(err == want, "CreateProcess %s: %lu, %s %lu", rows[i].name, err, rows[i].err >= BOTH ? "as before" : "Windows", want);
        if (!ok) continue;
        CHECK(!WaitForSingleObject(pi.hProcess, 4000) && GetExitCodeProcess(pi.hProcess, &code) && code == 77, "%s: exit code %lu", rows[i].name, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

#define TOP(name) "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"" name "\" version=\"1.0.0.0\"/>"
#define DEP(name) "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"" name "\" version=\"1.0.0.0\"/></dependentAssembly></dependency>"
#define END "</assembly>"
static ULONG assemblies(HANDLE h)
{
    static ULONG_PTR buf[2048];
    SIZE_T n = 0;
    CHECK(QueryActCtxW(0, h, NULL, ActivationContextDetailedInformation, buf, sizeof buf, &n), "QueryActCtxW: %lu", GetLastError());
    return ((ACTIVATION_CONTEXT_DETAILED_INFORMATION *)buf)->ulAssemblyCount;
}
static const char *manifest_path(HANDLE h)   /* of the second assembly, below the test's folder */
{
    static char path[2 * MAX_PATH];
    static ULONG_PTR buf[2048];
    ULONG two = 2;
    const ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *d = (void *)buf;
    CHECK(QueryActCtxW(0, h, &two, AssemblyDetailedInformationInActivationContext, buf, sizeof buf, NULL), "QueryActCtxW: %lu", GetLastError());
    WideCharToMultiByte(CP_ACP, 0, d->lpAssemblyManifestPath ? d->lpAssemblyManifestPath : L"", -1, path, sizeof path, NULL, NULL);
    return strlen(path) > strlen(in_dir("")) ? path + strlen(in_dir("")) : path;
}
static ULONG roster(const WCHAR *dll)   /* 0: not found */
{
    ACTCTX_SECTION_KEYED_DATA d = { .cbSize = sizeof d };
    return FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, dll, &d) ? d.ulAssemblyRosterIndex : 0;
}
static void folder_of_case(const char *sub, const char *root, const char *a, const char *b, const char *dll)
{
    char leaf[60], from[MAX_PATH + 30];
    CreateDirectoryA(in_dir(sub), NULL);
    static const char *const names[3] = { "root", "Q1440.A", "Q1440.B" };
    const char *const text[3] = { root, a, b };
    for (int i = 0; i < 3; i++) {
        snprintf(leaf, sizeof leaf, "%s\\%s.manifest", sub, names[i]);
        if (text[i]) file(in_dir(leaf), text[i]);
    }
    if (!dll) return;
    snprintf(from, sizeof from, "%.*stest_loader_2_dep.dll", (int)(strrchr(g_me, '\\') + 1 - g_me), g_me);
    snprintf(leaf, sizeof leaf, "%s\\%s", sub, dll);
    CHECK(CopyFileA(from, in_dir(leaf), FALSE), "copy %s: %lu", from, GetLastError());
}
static void nested(void)
{
#define A_B TOP("Q1440.A") DEP("Q1440.B") "<file name=\"q_a.dll\"/>" END
#define B_ TOP("Q1440.B") "<file name=\"q_b.dll\"/>" END
#define R_A TOP("Q1440.R") DEP("Q1440.A") "<file name=\"q_r.dll\"/>" END
    static const struct { const char *name; DWORD err; const char *root, *a, *b; } c[] = {
        { "all_there", 0, R_A, A_B, B_ },
        { "A_missing", 14001, R_A, NULL, B_ },
        { "A_B_A", 0, R_A, A_B, TOP("Q1440.B") DEP("Q1440.A") "<file name=\"q_b.dll\"/>" END },
        { "root_names_both", 0, TOP("Q1440.R") DEP("Q1440.A") DEP("Q1440.B") "<file name=\"q_r.dll\"/>" END, A_B, B_ },
        /* not recorded: an assembly that names the program's own is as before */
        { "B_names_the_root", 0, R_A, A_B, TOP("Q1440.B") DEP("Q1440.R") "<file name=\"q_b.dll\"/>" END },
        { "B_optional_and_missing", 0, R_A, TOP("Q1440.A") "<dependency optional=\"yes\">" NONE "</dependency>" DEP("Q1440.B") "<file name=\"q_a.dll\"/>" END, B_ },
    };
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char sub[8], leaf[40], got[MAX_PATH] = "";
        ULONG_PTR ck = 0;
        snprintf(sub, sizeof sub, "n%d", i);
        folder_of_case(sub, c[i].root, c[i].a, c[i].b, "q_b.dll");
        snprintf(leaf, sizeof leaf, "%s\\root.manifest", sub);
        HANDLE h = context(in_dir(leaf));
        const DWORD err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        CHECK(err == c[i].err, "%s: CreateActCtx %lu, Windows %lu", c[i].name, err, c[i].err);
        if (err) continue;
        CHECK(assemblies(h) == 3, "%s: %lu assemblies, Windows 3", c[i].name, assemblies(h));
        CHECK(ActivateActCtx(h, &ck), "activate");
        CHECK(roster(L"q_r.dll") == 1 && roster(L"q_a.dll") == 2 && roster(L"q_b.dll") == 3, "%s: q_r.dll %lu, q_a.dll %lu, q_b.dll %lu, Windows 1, 2, 3",
              c[i].name, roster(L"q_r.dll"), roster(L"q_a.dll"), roster(L"q_b.dll"));
        HMODULE m = LoadLibraryA("q_b.dll");
        CHECK(m, "%s: LoadLibrary q_b.dll: %lu", c[i].name, GetLastError());
        if (m) {
            GetModuleFileNameA(m, got, sizeof got);
            snprintf(leaf, sizeof leaf, "%s\\q_b.dll", sub);
            CHECK(!lstrcmpiA(got, in_dir(leaf)), "%s: loaded from %s", c[i].name, got);
            FreeLibrary(m);
        }
        DeactivateActCtx(0, ck);
        ReleaseActCtx(h);
    }
}

/* what an assembly needs is looked for beside the root and nowhere else (raw rows of sweep442 nested, sweep415 nested) */
static void nested_beside(void)
{
    static const struct { const char *leaf, *text; } b[] = {
        { NULL, NULL },   /* B_missing */
        { "v%d\\Q1440.B.manifest", TOP("Q1440.C") END },   /* B_with_another_name_inside */
        { "v%d\\Q1440.A\\Q1440.B.manifest", TOP("Q1440.B") END },
        { "v%d\\Q1440.A\\Q1440.B.manifest", "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Q1440.B\" version=\"2.0.0.0\"/>" END },
        { "v%d\\Q1440.B.manifest", "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Q1440.B\" version=\"2.0.0.0\"/>" END },
    };
    for (int i = 0; i < 5; i++) {
        char leaf[60];
        snprintf(leaf, sizeof leaf, "v%d", i);
        folder_of_case(leaf, TOP("Q1440.R") DEP("Q1440.A") END, NULL, NULL, NULL);
        snprintf(leaf, sizeof leaf, "v%d\\Q1440.A", i);
        CreateDirectoryA(in_dir(leaf), NULL);
        snprintf(leaf, sizeof leaf, "v%d\\Q1440.A\\Q1440.A.manifest", i);
        file(in_dir(leaf), TOP("Q1440.A") DEP("Q1440.B") END);
        if (b[i].leaf) {
            snprintf(leaf, sizeof leaf, b[i].leaf, i);
            file(in_dir(leaf), b[i].text);
        }
        snprintf(leaf, sizeof leaf, "v%d\\root.manifest", i);
        HANDLE h = context(in_dir(leaf));
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == 14001, "%d: CreateActCtx %lu, Windows 14001", i, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
        if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    }
}

/* where a DLL is loaded from: the path below the test's folder, "no" with 126 */
static const char *loaded(const char *dll)
{
    static char got[2 * MAX_PATH];
    HMODULE m = LoadLibraryA(dll);
    if (!m) return GetLastError() == ERROR_MOD_NOT_FOUND ? "no" : "no, but not 126";
    GetModuleFileNameA(m, got, sizeof got);
    FreeLibrary(m);
    const size_t n = strlen(in_dir(""));
    return strlen(got) > n ? got + n : got;
}
static void dll_to(const char *leaf)
{
    char from[MAX_PATH + 30];
    snprintf(from, sizeof from, "%.*stest_loader_2_dep.dll", (int)(strrchr(g_me, '\\') + 1 - g_me), g_me);
    CHECK(CopyFileA(from, in_dir(leaf), FALSE), "copy %s: %lu", leaf, GetLastError());
}
/* a file of the context's own manifest (raw rows of sweep422, `file`): from the manifest's folder and from no other */
static void files(void)
{
    static const char *const dir[] = { "no assembly directory", "the manifest's", "the DLL's", "the manifest's with a backslash" };
    static const char *const place[] = { "beside the manifest", "in another folder", "missing" };
    char leaf[60], dll[20], text[600], want[60], where[MAX_PATH + 40];
    for (int i = 0; i < 12; i++) {
        const int v = i / 3, w = i % 3;
        ULONG_PTR ck = 0;
        snprintf(leaf, sizeof leaf, "m%d", i);
        CreateDirectoryA(in_dir(leaf), NULL);
        leaf[0] = 'o';
        CreateDirectoryA(in_dir(leaf), NULL);
        snprintf(dll, sizeof dll, "q_f%d.dll", i);
        snprintf(leaf, sizeof leaf, "m%d\\root.manifest", i);
        snprintf(text, sizeof text, TOP("Q1440.R") "<file name=\"%s\"/>" END, dll);
        file(in_dir(leaf), text);
        snprintf(leaf, sizeof leaf, "%c%d\\%s", w ? 'o' : 'm', i, dll);
        if (w != 2) dll_to(leaf);
        snprintf(want, sizeof want, "%s", w ? "no" : leaf);
        snprintf(leaf, sizeof leaf, "%c%d%s", v == 2 ? 'o' : 'm', i, v == 3 ? "\\" : "");
        snprintf(where, sizeof where, "%s", in_dir(leaf));
        snprintf(leaf, sizeof leaf, "m%d\\root.manifest", i);
        ACTCTXA a = { .cbSize = sizeof a, .lpSource = in_dir(leaf), .lpAssemblyDirectory = where, .dwFlags = v ? ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID : 0 };
        HANDLE h = CreateActCtxA(&a);
        CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck), "context %d: %lu", i, GetLastError());
        const char *got = loaded(dll);
        CHECK(!lstrcmpiA(got, want), "%s, assembly directory: %s: LoadLibrary %s, Windows %s", place[w], dir[v], got, want);
        HMODULE m = w ? NULL : LoadLibraryA(dll);
        CHECK(GetModuleHandleA(dll) == m, "GetModuleHandle");
        DeactivateActCtx(0, ck);
        CHECK(!GetModuleHandleA(dll) && GetLastError() == ERROR_MOD_NOT_FOUND && !strcmp(loaded(dll), "no"), "%s: not active, Windows 126", place[w]);
        if (m) FreeLibrary(m);
        ReleaseActCtx(h);
    }
}
/* a <file> of a manifest inside a DLL (raw rows of sweep442, `res`): the one beside the DLL, whatever is loaded already */
static void files_of_a_resource(void)
{
    char leaf[40], name[20], beside[40], other[40];
    for (int i = 0; i < 8; i++) {
        const int id = 1 + (i & 1), by_path = i / 2 % 2, that_one = i / 4;   /* 0: another one is loaded (none beside the DLL then: ACB-1) */
        char text[300];
        ULONG_PTR ck = 0;
        snprintf(name, sizeof name, "q_res%d.dll", i);
        snprintf(beside, sizeof beside, "r%d\\%s", i, name);
        snprintf(other, sizeof other, "u%d\\%s", i, name);
        snprintf(leaf, sizeof leaf, "r%d", i);
        CreateDirectoryA(in_dir(leaf), NULL);
        leaf[0] = 'u';
        CreateDirectoryA(in_dir(leaf), NULL);
        snprintf(leaf, sizeof leaf, "r%d\\q_host.dll", i);
        dll_to(leaf);
        dll_to(beside);
        dll_to(other);
        snprintf(text, sizeof text, TOP("Q1440.R") "<file name=\"%s\"/>" END, name);
        HANDLE u = BeginUpdateResourceA(in_dir(leaf), FALSE);
        CHECK(u && UpdateResourceA(u, (char *)24, (char *)(INT_PTR)id, 0x409, text, (DWORD)strlen(text)) && EndUpdateResourceA(u, FALSE), "resource: %lu", GetLastError());
        HMODULE host = LoadLibraryA(in_dir(leaf)), m = LoadLibraryA(in_dir(that_one ? beside : other));
        ACTCTXA a = { .cbSize = sizeof a, .dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID | (by_path ? 0 : ACTCTX_FLAG_HMODULE_VALID), .lpSource = by_path ? in_dir(leaf) : NULL,
                      .hModule = by_path ? NULL : host, .lpResourceName = (char *)(INT_PTR)id };
        HANDLE h = CreateActCtxA(&a);
        CHECK(host && m && h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck), "context of a DLL: %lu", GetLastError());
        SetLastError(0);
        HMODULE got = GetModuleHandleA(name);
        CHECK(that_one ? got == m : !got && GetLastError() == ERROR_MOD_NOT_FOUND, "%d: GetModuleHandle %p %lu", i, (void *)got, GetLastError());
        const char *from = loaded(name);
        CHECK(!lstrcmpiA(from, beside), "%d: LoadLibrary %s, Windows %s", i, from, beside);
        DeactivateActCtx(0, ck);
        CHECK(GetModuleHandleA(name) == m, "%d: not active", i);
        ReleaseActCtx(h);
        FreeLibrary(m);
        FreeLibrary(host);
    }
}
/* where a private assembly is looked for (raw rows of sweep422, `order`) */
static void order(void)
{
    enum { PLAIN = 1, OWN = 2, LANG = 4, LANG_EN = 8, DLL = 16, DLL_WITH = 32, DLL_ID_2 = 64, DLL_OF_ANOTHER_NAME = 128, DLL_EN_US = 256 };
    static const struct { const char *name, *want, *has; int put; const char *from; } c[] = {   /* from: the folder the DLL comes from; NULL: 14001 */
        { "manifest_beside", NULL, NULL, PLAIN, "" },
        { "manifest_in_folder", NULL, NULL, OWN, "Q1440.S%d\\" },
        { "DLL_without_manifest_and_manifest_beside", NULL, NULL, PLAIN | DLL, "" },
        { "DLL_without_manifest_beside_and_manifest_in_folder", NULL, NULL, OWN | DLL, "Q1440.S%d\\" },
        { "DLL_with_manifest_beside_and_manifest_beside", NULL, NULL, PLAIN | DLL_WITH, "dll" },
        { "DLL_with_manifest_beside", NULL, NULL, DLL_WITH, "dll" },
        { "manifest_beside_and_in_folder", NULL, NULL, PLAIN | OWN, "" },
        { "asks_en-us.plain_folder_has_en-us", "en-us", "en-us", PLAIN, NULL },
        { "asks_en-us.own_folder_has_en-us", "en-us", "en-us", OWN, NULL },
        { "asks_en-us.en-us_folder", "en-us", "en-us", LANG, "en-us\\" },
        { "asks_en-us.en-us_folder_and_own_folder", "en-us", "en-us", LANG | OWN, "en-us\\" },
        { "asks_en-us.plain_folder_has_none", "en-us", NULL, PLAIN, NULL },
        { "asks_en-us.en_folder_has_en", "en-us", "en", LANG_EN, NULL },
        { "asks_neutral.plain_has_none", "neutral", NULL, PLAIN, "" },
        { "asks_neutral.plain_has_neutral", "neutral", "neutral", PLAIN, "" },
        { "asks_star.plain_has_none", "*", NULL, PLAIN, "" },
        { "asks_none.plain_has_neutral", NULL, "neutral", PLAIN, "" },
        { "asks_fr-fr.en-us_folder", "fr-fr", "en-us", LANG, NULL },
        { "asks_fr-fr.plain_has_fr-fr", "fr-fr", "fr-fr", PLAIN, NULL },
        /* not recorded: as before, the file */
        { "DLL_with_manifest_2_and_manifest_beside", NULL, NULL, PLAIN | DLL_ID_2, "" },
        { "DLL_with_another_name_and_manifest_beside", NULL, NULL, PLAIN | DLL_OF_ANOTHER_NAME, "" },
        { "asks_none.own_folder_has_en-US", NULL, "en-US", OWN, "Q1440.S%d\\" },
        /* sweep442 lang, sweep422 order: manifest 1 of the DLL decides, and an en-us assembly in the plain folder is for nobody */
        { "DLL_with_manifest_en-us_and_manifest_beside", NULL, NULL, PLAIN | DLL_EN_US, NULL },
        { "DLL_with_manifest_en-us_and_manifest_beside.asked_star", "*", NULL, PLAIN | DLL_EN_US, NULL },
        { "DLL_with_manifest_en-us_and_manifest_beside.asked_neutral", "neutral", NULL, PLAIN | DLL_EN_US, NULL },
        { "asks_none.plain_has_en-us", NULL, "en-us", PLAIN, NULL },
        { "asks_star.plain_has_en-us", "*", "en-us", PLAIN, NULL },
    };
    static const char id[] = "<assemblyIdentity type=\"win32\" name=\"Q1440.S%d\" version=\"1.0.0.0\"%s%s%s/>";
    for (int i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char sub[4][30], leaf[90], me[200], text[700], dll[20], want[90];
        ULONG_PTR ck = 0;
        snprintf(sub[0], sizeof sub[0], "s%d\\", i);
        snprintf(sub[1], sizeof sub[1], "s%d\\Q1440.S%d\\", i, i);
        snprintf(sub[2], sizeof sub[2], "s%d\\en-us\\", i);
        snprintf(sub[3], sizeof sub[3], "s%d\\en\\", i);
        snprintf(dll, sizeof dll, "q_s%d.dll", i);
        snprintf(me, sizeof me, id, i, c[i].has ? " language=\"" : "", c[i].has ? c[i].has : "", c[i].has ? "\"" : "");
        snprintf(text, sizeof text, "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\">%s<file name=\"%s\"/>" END, me, dll);
        for (int k = 0; k < 4; k++) {
            CreateDirectoryA(in_dir(sub[k]), NULL);
            if (!(c[i].put & 1 << k)) continue;
            snprintf(leaf, sizeof leaf, "%sQ1440.S%d.manifest", sub[k], i);
            file(in_dir(leaf), text);
            snprintf(leaf, sizeof leaf, "%s%s", sub[k], dll);
            dll_to(leaf);
        }
        if (c[i].put & (DLL | DLL_WITH | DLL_ID_2 | DLL_OF_ANOTHER_NAME | DLL_EN_US)) {
            snprintf(leaf, sizeof leaf, "%sQ1440.S%d.dll", sub[0], i);
            dll_to(leaf);
        }
        if (c[i].put & (DLL_WITH | DLL_ID_2 | DLL_OF_ANOTHER_NAME | DLL_EN_US)) {
            if (c[i].put & DLL_OF_ANOTHER_NAME) snprintf(me, sizeof me, id, 1000 + i, "", "", "");
            if (c[i].put & DLL_EN_US) snprintf(me, sizeof me, id, i, " language=\"", "en-us", "\"");
            snprintf(text, sizeof text, "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\">%s<file name=\"Q1440.S%d.dll\"/>" END, me, i);
            HANDLE u = BeginUpdateResourceA(in_dir(leaf), FALSE);
            CHECK(u && UpdateResourceA(u, (char *)24, (char *)(INT_PTR)(c[i].put & DLL_ID_2 ? 2 : 1), 0x409, text, (DWORD)strlen(text)) && EndUpdateResourceA(u, FALSE), "resource: %lu", GetLastError());
        }
        snprintf(me, sizeof me, id, i, c[i].want ? " language=\"" : "", c[i].want ? c[i].want : "", c[i].want ? "\"" : "");
        snprintf(text, sizeof text, TOP("Q1440.R") "<dependency><dependentAssembly>%s</dependentAssembly></dependency>" END, me);
        snprintf(leaf, sizeof leaf, "%sroot.manifest", sub[0]);
        file(in_dir(leaf), text);
        HANDLE h = context(in_dir(leaf));
        const DWORD err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        CHECK(err == (c[i].from ? 0 : 14001), "%s: CreateActCtx %lu, Windows %d", c[i].name, err, c[i].from ? 0 : 14001);
        if (err) continue;
        CHECK(ActivateActCtx(h, &ck), "activate");
        if (c[i].from) {
            const int with = !strcmp(c[i].from, "dll");
            char named[30];
            /* (sweep422 order, sweep442 lang: the extension in capitals) */
            snprintf(want, sizeof want, "%s", sub[0]);
            if (!with) snprintf(want + strlen(want), sizeof want - strlen(want), c[i].from, i);
            snprintf(want + strlen(want), sizeof want - strlen(want), "Q1440.S%d.%s", i, with ? "DLL" : "MANIFEST");
            CHECK(!strcmp(manifest_path(h), want), "%s: the assembly's manifest %s, Windows %s", c[i].name, manifest_path(h), want);
            snprintf(want, sizeof want, "%s", sub[0]);
            if (!with) snprintf(want + strlen(want), sizeof want - strlen(want), c[i].from, i);
            snprintf(want + strlen(want), sizeof want - strlen(want), "%s", dll);
            const char *got = loaded(dll);
            CHECK(!lstrcmpiA(got, with ? "no" : want), "%s: LoadLibrary %s, Windows %s", c[i].name, got, with ? "no" : want);
            snprintf(named, sizeof named, "Q1440.S%d.dll", i);
            snprintf(want, sizeof want, "%s%s", sub[0], named);
            got = loaded(named);
            CHECK(!lstrcmpiA(got, with ? want : "no"), "%s: LoadLibrary of the assembly's name: %s, Windows %s", c[i].name, got, with ? want : "no");
        }
        DeactivateActCtx(0, ck);
        ReleaseActCtx(h);
    }
}

/* ---- a DLL's own context: that of its manifest resource 2 (tests/test_actctx_own_dll.c calls own_note) */
static HMODULE copy_of(const char *leaf, int id, const char *text, BOOL load)
{
    char from[MAX_PATH + 30];
    snprintf(from, sizeof from, "%.*stest_actctx_own_dll.dll", (int)(strrchr(g_me, '\\') + 1 - g_me), g_me);
    CHECK(CopyFileA(from, in_dir(leaf), FALSE), "copy %s: %lu", leaf, GetLastError());
    if (id) {
        HANDLE u = BeginUpdateResourceA(in_dir(leaf), FALSE);
        CHECK(u && UpdateResourceA(u, (char *)24, (char *)(INT_PTR)id, 0x409, (void *)text, (DWORD)strlen(text)) && EndUpdateResourceA(u, FALSE), "resource: %lu", GetLastError());
    }
    return load ? LoadLibraryA(in_dir(leaf)) : NULL;
}
static const char *active(void)   /* the name of the root assembly of the context that is active */
{
    static __thread char name[80];
    static __thread ULONG_PTR buf[1024];
    HANDLE h = NULL;
    ULONG one = 1;
    CHECK(GetCurrentActCtx(&h), "GetCurrentActCtx: %lu", GetLastError());
    if (!h) return "none";
    const ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *d = (void *)buf;
    const BOOL ok = QueryActCtxW(0, h, &one, AssemblyDetailedInformationInActivationContext, buf, sizeof buf, NULL);
    ReleaseActCtx(h);
    if (!ok) return "no assembly";
    snprintf(name, sizeof name, "%.*ls", (int)wcscspn(d->lpAssemblyEncodedAssemblyIdentity, L","), d->lpAssemblyEncodedAssemblyIdentity);
    return name;
}
enum { NOTES, RAISES, ENDS_THREAD, LEAVES_ONE_ACTIVE, LOADS_AND_FREES, COMMON_CONTROLS };
static struct {
    int what; DWORD when; BOOL in_tls;   /* what the next call of this kind does */
    const char *who;                     /* only in this DLL */
    const char *private_dll;
    BOOL side_by_side;                   /* no log: the context has the first four letters of the DLL's name */
    HANDLE a;
    char log[2000];
} own;
static const char *const phase_name[] = { "detach", "attach", "thread_attach", "thread_detach", "call" };
static void own_log(const char *fmt, ...)   /* (one thread at a time) */
{
    va_list v;
    const size_t n = strlen(own.log);
    va_start(v, fmt);
    vsnprintf(own.log + n, sizeof own.log - n, fmt, v);
    va_end(v);
}
__declspec(dllexport) BOOL own_note(HINSTANCE dll, BOOL tls, DWORD reason)
{
    char path[MAX_PATH] = "";
    if (dll) GetModuleFileNameA(dll, path, sizeof path);
    const char *leaf = strrchr(path, '\\');
    if (own.side_by_side) {
        if (reason <= DLL_PROCESS_ATTACH) CHECK(leaf && !strncmp(active(), leaf + 1, 4), "%s: %s in %s", phase_name[reason], active(), path);
        return TRUE;
    }
    own_log("%s%s:%s", tls ? "TLS." : "", phase_name[reason], active());
    if (own.private_dll) {
        HMODULE m = LoadLibraryA(own.private_dll);
        own_log(m ? "+" : "-");
        if (m) FreeLibrary(m);
    }
    own_log(" ");
    const int what = own.what;
    if (what == NOTES || own.when != reason || own.in_tls != tls || (own.who && (!leaf || lstrcmpiA(leaf + 1, own.who)))) return TRUE;
    ULONG_PTR ck;
    own.what = NOTES;
    if (what == RAISES) RaiseException(0xE0001440, 0, 0, NULL);
    if (what == ENDS_THREAD) ExitThread(5);
    if (what == LEAVES_ONE_ACTIVE) CHECK(ActivateActCtx(own.a, &ck), "activate: %lu", GetLastError());
    if (what == COMMON_CONTROLS) own_log(GetProcAddress(LoadLibraryA("comctl32.dll"), "TaskDialogIndirect") ? "version_6 " : "version_5 ");
    if (what == LOADS_AND_FREES) {
        HMODULE m = LoadLibraryA(in_dir("own_other.dll")), n = LoadLibraryA(in_dir("own_plain.dll"));
        CHECK(m && n, "LoadLibrary in DllMain: %lu", GetLastError());
        FreeLibrary(n);
        FreeLibrary(m);
        own_log("again:%s ", active());
    }
    return TRUE;
}
static DWORD WINAPI activates(void *a) { ULONG_PTR ck; if (a) ActivateActCtx(a, &ck); return 0; }
static DWORD WINAPI loads(void *leaf) { return LoadLibraryA(in_dir(leaf)) != NULL; }
static void run_thread(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(t && !WaitForSingleObject(t, 4000), "thread");
    CloseHandle(t);
}
static void context_a(void)
{
    file(in_dir("Q1440.A.manifest"), TOP("Q1440.A") END);
    own.a = context(in_dir("Q1440.A.manifest"));
    CHECK(own.a != INVALID_HANDLE_VALUE, "context A: %lu", GetLastError());
}
/* raw rows of sweep422, `inside`: + and -: LoadLibrary of the private DLL of the DLL's manifest */
static void inside(void)
{
    static const char *const kind_name[] = { "resource 2", "resource 1", "resource 3", "no manifest", "a file beside" };
    static const int resource[] = { 2, 1, 3, 0, 0 };
    static const char text[] = TOP("Q1440.Own") DEP("Q1440.P") END;
    context_a();
    file(in_dir("Q1440.P.manifest"), TOP("Q1440.P") "<file name=\"q_p.dll\"/>" END);
    dll_to("q_p.dll");
    own.private_dll = "q_p.dll";
    for (int i = 0; i < 10; i++) {
        const int kind = i / 2, with_a = i & 1;
        const char *caller = with_a ? "Q1440.A-" : "none-", *in = kind ? caller : "Q1440.Own+";
        char leaf[40], want[2000];
        ULONG_PTR ck = 0;
        own.log[0] = 0;
        snprintf(leaf, sizeof leaf, "own%d.dll.manifest", i);
        if (kind == 4) file(in_dir(leaf), text);
        if (with_a) CHECK(ActivateActCtx(own.a, &ck), "activate: %lu", GetLastError());
        snprintf(leaf, sizeof leaf, "own%d.dll", i);
        HMODULE m = copy_of(leaf, resource[kind], text, TRUE);
        CHECK(m, "%s: LoadLibrary %lu", kind_name[kind], GetLastError());
        if (!m) continue;
        ((BOOL (*)(void))(void *)GetProcAddress(m, "own_call"))();
        run_thread(activates, NULL);
        run_thread(activates, own.a);
        FreeLibrary(m);
        snprintf(want, sizeof want, "TLS.attach:%s attach:%s call:%s TLS.thread_attach:%s thread_attach:%s TLS.thread_detach:%s thread_detach:%s "
                 "TLS.thread_attach:%s thread_attach:%s TLS.thread_detach:%s thread_detach:%s TLS.detach:%s detach:%s ", in, in, caller, in, in, in, in, in, in, in, in, in, in);
        CHECK(!strcmp(own.log, want), "%s, %s:\n  %s\nWindows\n  %s", kind_name[kind], with_a ? "A active" : "nothing active", own.log, want);
        CHECK(!strcmp(active(), with_a ? "Q1440.A" : "none"), "%s: afterwards %s", kind_name[kind], active());
        if (with_a) CHECK(DeactivateActCtx(0, ck), "deactivate");
    }
    ReleaseActCtx(own.a);
}
static DWORD WINAPI loads_often(void *path)
{
    for (int i = 0; i < 20; i++) {
        HMODULE m = LoadLibraryA(path);
        CHECK(m && !strcmp(active(), "none"), "%s: %s", (char *)path, active());
        FreeLibrary(m);
    }
    return 0;
}
/* the context goes away again whatever DllMain does */
static void inside_ends(void)
{
#define THREAD_AND_DETACH "TLS.thread_attach:Own thread_attach:Own TLS.thread_detach:Own thread_detach:Own TLS.detach:Own detach:Own "
    static const char v6[] = TOP("Own") "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency>" END;
    static const struct { const char *name; int what; BOOL in_tls; DWORD when; const char *want; } c[] = {
        { "raises in DllMain", RAISES, FALSE, DLL_PROCESS_ATTACH, "TLS.attach:Own attach:Own TLS.detach:Own detach:Own " },
        { "raises in a TLS callback", RAISES, TRUE, DLL_PROCESS_ATTACH, "TLS.attach:Own attach:Own " THREAD_AND_DETACH },
        { "raises for a new thread", RAISES, FALSE, DLL_THREAD_ATTACH, "TLS.attach:Own attach:Own " THREAD_AND_DETACH },
        { "raises when it goes", RAISES, FALSE, DLL_PROCESS_DETACH, "TLS.attach:Own attach:Own " THREAD_AND_DETACH },
        { "leaves a context active", LEAVES_ONE_ACTIVE, FALSE, DLL_PROCESS_ATTACH, "TLS.attach:Own attach:Own " THREAD_AND_DETACH },
        { "common controls", COMMON_CONTROLS, FALSE, DLL_PROCESS_ATTACH, "TLS.attach:Own attach:Own version_6 " THREAD_AND_DETACH },
        { "loads and frees others", LOADS_AND_FREES, FALSE, DLL_PROCESS_ATTACH, "TLS.attach:Own attach:Own TLS.attach:Other attach:Other TLS.attach:Own attach:Own "
          "TLS.detach:Own detach:Own TLS.detach:Other detach:Other again:Own " THREAD_AND_DETACH },
    };
    context_a();
    copy_of("own_other.dll", 2, TOP("Other") END, FALSE);
    copy_of("own_plain.dll", 0, NULL, FALSE);
    for (int i = 0; i < 2 * (int)(sizeof c / sizeof *c); i++) {
        const int k = i / 2, with_a = i & 1;
        const char *caller = with_a ? "Q1440.A" : "none";
        char leaf[20];
        ULONG_PTR ck = 0;
        own.log[0] = 0;
        own.what = c[k].what;
        own.in_tls = c[k].in_tls;
        own.when = c[k].when;
        if (with_a) CHECK(ActivateActCtx(own.a, &ck), "activate: %lu", GetLastError());
        snprintf(leaf, sizeof leaf, "end%d.dll", i);
        HMODULE m = copy_of(leaf, 2, v6, TRUE);
        CHECK(!m == (k == 0), "%s: LoadLibrary %p %lu", c[k].name, (void *)m, GetLastError());
        CHECK(!strcmp(active(), caller), "%s: after LoadLibrary %s", c[k].name, active());
        if (m) run_thread(activates, NULL);
        if (m) FreeLibrary(m);
        CHECK(!strcmp(own.log, c[k].want), "%s, %s:\n  %s\nnot\n  %s", c[k].name, caller, own.log, c[k].want);
        CHECK(!strcmp(active(), caller), "%s: afterwards %s", c[k].name, active());
        if (with_a) CHECK(DeactivateActCtx(0, ck), "deactivate");
    }
    /* a thread that ends in the DLL's DllMain or TLS callback: the DLLs without a manifest see no context at its end */
    HMODULE plain = LoadLibraryA(in_dir("own_plain.dll"));
    for (int k = 0; k < 4; k++) {
        static const char *const want[] = {
            "TLS.thread_attach:none thread_attach:none TLS.attach:Own attach:Own TLS.thread_detach:none thread_detach:none ",
            "TLS.thread_attach:none thread_attach:none TLS.attach:Own TLS.thread_detach:none thread_detach:none ",
            "TLS.thread_attach:none thread_attach:none TLS.thread_attach:Own thread_attach:Own TLS.thread_detach:Own thread_detach:Own TLS.thread_detach:none thread_detach:none ",
            "TLS.thread_attach:none thread_attach:none TLS.thread_attach:Own TLS.thread_detach:Own thread_detach:Own TLS.thread_detach:none thread_detach:none " };
        char leaf[20];
        snprintf(leaf, sizeof leaf, "last%d.dll", k);
        HMODULE m = copy_of(leaf, 2, v6, k >= 2);
        own.log[0] = 0;
        own.what = ENDS_THREAD;
        own.who = leaf;
        own.in_tls = k & 1;
        own.when = k < 2 ? DLL_PROCESS_ATTACH : DLL_THREAD_ATTACH;
        run_thread(k < 2 ? loads : activates, k < 2 ? leaf : NULL);
        CHECK(!strcmp(own.log, want[k]), "a thread ends in %s:\n  %s\nnot\n  %s", k & 1 ? "a TLS callback" : "DllMain", own.log, want[k]);
        if (m) FreeLibrary(m);
    }
    own.what = NOTES;
    FreeLibrary(plain);
    /* two threads load a DLL each */
    own.side_by_side = TRUE;
    copy_of("par0.dll", 2, TOP("par0") END, FALSE);
    copy_of("par1.dll", 2, TOP("par1") END, FALSE);
    char path[2][MAX_PATH + 80];   /* (in_dir is for one thread) */
    HANDLE t[2];
    for (int i = 0; i < 2; i++) strcpy(path[i], in_dir(i ? "par1.dll" : "par0.dll"));
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, loads_often, path[i], 0, NULL);
    CHECK(WaitForMultipleObjects(2, t, TRUE, 4000) == WAIT_OBJECT_0, "two threads");
    ReleaseActCtx(own.a);
}

/* one ReleaseActCtx too many (sweep415 over: both calls come back, the context stays the current one, DeactivateActCtx works) */
static void over(void)
{
    ULONG_PTR ck = 0, ck2 = 0;
    HANDLE cur = NULL;
    char got[MAX_PATH] = "";
    folder_of_case("o", TOP("Q1440.R") DEP("Q1440.A") "<file name=\"q_r.dll\"/>" END, TOP("Q1440.A") "<file name=\"q_o.dll\"/>" END, NULL, "q_o.dll");
    HANDLE h = context(in_dir("o\\root.manifest"));
    CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck), "context: %lu", GetLastError());
    ReleaseActCtx(h);
    ReleaseActCtx(h);
    ReleaseActCtx(h);
    CHECK(roster(L"q_o.dll") == 2, "q_o.dll in the active context: %lu", roster(L"q_o.dll"));
    HMODULE m = LoadLibraryA("q_o.dll");   /* (Windows raises C0000005 here) */
    CHECK(m && GetModuleFileNameA(m, got, sizeof got) && !lstrcmpiA(got, in_dir("o\\q_o.dll")), "LoadLibrary: %p %s", (void *)m, got);
    if (m) FreeLibrary(m);
    CHECK(GetCurrentActCtx(&cur) && cur == h, "GetCurrentActCtx: %p, not %p", cur, h);   /* (a reference) */
    CHECK(ActivateActCtx(cur, &ck2) && DeactivateActCtx(0, ck2), "activate it again: %lu", GetLastError());
    CHECK(DeactivateActCtx(0, ck), "DeactivateActCtx");
    CHECK(roster(L"q_o.dll") == 0, "deactivated");
    CHECK(ActivateActCtx(cur, &ck2) && roster(L"q_o.dll") == 2 && DeactivateActCtx(0, ck2), "the reference of GetCurrentActCtx holds it");
    ReleaseActCtx(cur);
    ck2 = 1;
    CHECK(!ActivateActCtx(h, &ck2) && GetLastError() == ERROR_INVALID_PARAMETER && !ck2, "it has gone: %lu", GetLastError());
    HANDLE again = context(in_dir("o\\root.manifest"));   /* (may have the address of the old one) */
    CHECK(again != INVALID_HANDLE_VALUE && ActivateActCtx(again, &ck) && roster(L"q_o.dll") == 2 && DeactivateActCtx(0, ck), "a new one: %lu", GetLastError());
    ReleaseActCtx(again);
}

/* a manifest on a slow disk (tests/slow_open.c) */
static DWORD WINAPI slow_context(void *out)
{
    *(HANDLE *)out = context(in_dir("s\\root.manifest"));
    return 0;
}
static void lock(void)
{
    HANDLE h = NULL;
    folder_of_case("s", TOP("Q1440.R") DEP("Slow.A") END, NULL, NULL, NULL);
    file(in_dir("s\\Slow.A.manifest"), TOP("Slow.A") "<file name=\"q_a.dll\"/>" END);
    GetModuleHandleA("q1440none.dll");   /* the program's own set is there */
    HANDLE t = CreateThread(NULL, 0, slow_context, &h, 0, NULL);
    for (int i = 0; i < 2500 && GetFileAttributesA(in_dir("s\\Slow.A.manifest.open")) == INVALID_FILE_ATTRIBUTES; i++) Sleep(1);
    CHECK(GetFileAttributesA(in_dir("s\\Slow.A.manifest.open")) != INVALID_FILE_ATTRIBUTES, "nobody reads the manifest");
    CHECK(GetModuleHandleA("kernel32.dll") != NULL, "kernel32");
    HMODULE m = LoadLibraryA("version.dll");
    CHECK(m != NULL && !roster(L"q_a.dll"), "LoadLibrary: %lu", GetLastError());
    CHECK(GetFileAttributesA(in_dir("s\\Slow.A.manifest.late")) == INVALID_FILE_ATTRIBUTES && WaitForSingleObject(t, 0) == WAIT_TIMEOUT,
          "GetModuleHandle, LoadLibrary and FindActCtxSectionString waited for the disk of another thread's CreateActCtx");
    file(in_dir("s\\Slow.A.manifest.go"), "x");
    CHECK(!WaitForSingleObject(t, 4000) && h && h != INVALID_HANDLE_VALUE && assemblies(h) == 2, "the slow context");
    if (h && h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
}

/* the time for a manifest grows with its size, not with the square of it */
static ULONGLONG proxies(int n)
{
    static const char row[] = "<comInterfaceProxyStub name=\"I\" iid=\"{%08X-1440-1440-1440-000000000000}\" numMethods=\"3\"/>";
    char *text = malloc(300 + (size_t)n * 110), *p = text;
    FILETIME c, e, k0, u0, k1, u1;
    p += sprintf(p, "%s", TOP("Q1440.P") "<file name=\"q_p.dll\">");
    for (int i = 0; i < n; i++) p += sprintf(p, row, i + 1);
    strcpy(p, "</file>" END);
    file(in_dir("p.manifest"), text);
    free(text);
    GetThreadTimes(GetCurrentThread(), &c, &e, &k0, &u0);
    HANDLE h = context(in_dir("p.manifest"));
    GetThreadTimes(GetCurrentThread(), &c, &e, &k1, &u1);
    ULONG_PTR ck;
    GUID last = { (DWORD)n, 0x1440, 0x1440, { 0x14, 0x40 } };
    ACTCTX_SECTION_KEYED_DATA d = { .cbSize = sizeof d };
    CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck), "%d interfaces: %lu", n, GetLastError());
    CHECK(FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_INTERFACE_REDIRECTION, &last, &d), "the last interface: %lu", GetLastError());
    CHECK(FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &last, &d), "the class of the last interface: %lu", GetLastError());
    DeactivateActCtx(0, ck);
    ReleaseActCtx(h);
    #define T(f) ((ULONGLONG)(f).dwHighDateTime << 32 | (f).dwLowDateTime)
    return T(k1) - T(k0) + T(u1) - T(u0);
}
static void big(void)
{
    const ULONGLONG few = proxies(4000), many = proxies(40000);
    printf("4000 interfaces %llu us, 40000 %llu us\n", few / 10, many / 10);
    CHECK(many < 16 * few, "ten times the interfaces take %llu times as long", few ? many / few : 0);
}

/* <noInherit/>: new threads do not get the context (documented: Application Manifests) */
static DWORD WINAPI has_context(void *out) { HANDLE h = NULL; GetCurrentActCtx(&h); *(HANDLE *)out = h; if (h) ReleaseActCtx(h); return 0; }
static void no_inherit(void)
{
    static const char *const text[2] = { TOP("Q1440.I") END, "<assembly xmlns=\"" V1 "\" manifestVersion=\"1.0\"><noInherit/><assemblyIdentity type=\"win32\" name=\"Q1440.N\" version=\"1.0.0.0\"/>" END };
    for (int i = 0; i < 2; i++) {
        ULONG_PTR ck;
        HANDLE got = (HANDLE)1;
        file(in_dir(i ? "i1.manifest" : "i0.manifest"), text[i]);
        HANDLE h = context(in_dir(i ? "i1.manifest" : "i0.manifest"));
        CHECK(h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck), "context: %lu", GetLastError());
        HANDLE t = CreateThread(NULL, 0, has_context, &got, 0, NULL);
        WaitForSingleObject(t, 4000);
        CloseHandle(t);
        CHECK(got == (i ? NULL : h), "%s: the new thread has %p", i ? "noInherit" : "inherited", got);
        DeactivateActCtx(0, ck);
        ReleaseActCtx(h);
    }
}

/* a source and an assembly folder with more than 1023 characters: the whole path is kept, also of a relative one */
static void long_paths(void)
{
    static WCHAR dir[2000], rel[2000];
    static ULONG_PTR buf[2048];
    WCHAR base[MAX_PATH], part[202];
    MultiByteToWideChar(CP_ACP, 0, g_dir, -1, base, MAX_PATH);
    wsprintfW(dir, L"\\\\?\\%s", base);
    CHECK(SetCurrentDirectoryW(base), "current directory: %lu", GetLastError());
    for (int i = 0; i < 200; i++) part[i] = L'd';
    part[200] = 0;
    for (int i = 0; i < 6; i++) {
        lstrcatW(lstrcatW(dir, L"\\"), part);
        lstrcatW(lstrcatW(rel, i ? L"\\" : L""), part);
        CHECK(CreateDirectoryW(dir, NULL), "folder %d: %lu", i, GetLastError());
    }
    lstrcatW(dir, L"\\l.manifest");
    lstrcatW(rel, L"\\l.manifest");
    static const char text[] = TOP("Q1440.L") END;
    DWORD w;
    HANDLE f = CreateFileW(dir, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, sizeof text - 1, &w, NULL), "write: %lu", GetLastError());
    CloseHandle(f);
    ACTCTXW a = { .cbSize = sizeof a, .lpSource = rel };
    HANDLE h = CreateActCtxW(&a);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW: %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        const ACTIVATION_CONTEXT_DETAILED_INFORMATION *d = (void *)buf;
        CHECK(QueryActCtxW(0, h, NULL, ActivationContextDetailedInformation, buf, sizeof buf, NULL), "query: %lu", GetLastError());
        CHECK(d->lpRootManifestPath && !lstrcmpiW(d->lpRootManifestPath, dir + 4), "the path of the manifest: %ls", d->lpRootManifestPath);
        ReleaseActCtx(h);
    }
}

/* instructions of the calls programs make all the time (tests/step_count.py) */
#define STEP __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory")
#define DONE(n, locked) __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory")
static void cost(void)
{
    static const struct { const char *name; int at_most[2]; } c[] = {   /* x64, i386 */
        { "ActivateActCtx and DeactivateActCtx", { 340, 340 } }, { "GetModuleHandleA", { 1400, 1500 } }, { "LoadLibraryA and FreeLibrary", { 2800, 3850 } },
        { "GetModuleHandleA with an assembly active", { 1600, 1700 } } };
    file(in_dir("k.manifest"), TOP("Q1440.K") END);
    HANDLE h = context(in_dir("k.manifest"));
    CHECK(h != INVALID_HANDLE_VALUE, "context: %lu", GetLastError());
    folder_of_case("k", TOP("Q1440.R") DEP("Q1440.A") END, TOP("Q1440.A") "<file name=\"q_k.dll\"/>" END, NULL, NULL);
    HANDLE with = context(in_dir("k\\root.manifest"));
    ULONG_PTR outer = 0;
    for (int i = 0; i < 4; i++)
        for (int k = 0; k < 2; k++) {   /* (the first time links the calls) */
            int n, locked;
            ULONG_PTR ck;
            BOOL ok;
            if (i == 0) { STEP; ok = ActivateActCtx(h, &ck) && DeactivateActCtx(0, ck); DONE(n, locked); }
            else if (i & 1) { if (i == 3 && !k) CHECK(ActivateActCtx(with, &outer), "activate"); STEP; ok = GetModuleHandleA("kernel32.dll") != NULL; DONE(n, locked); }
            else { STEP; ok = FreeLibrary(LoadLibraryA("kernel32.dll")); DONE(n, locked); }
            CHECK(ok, "%s", c[i].name);
            if (!k) continue;
            printf("%s: %d instructions, %d with a lock\n", c[i].name, n, locked);
            CHECK(n > 50 && n <= c[i].at_most[sizeof(void *) == 4], "%s: %d instructions", c[i].name, n);
        }
    CHECK(DeactivateActCtx(0, outer), "deactivate");
    ReleaseActCtx(with);
    ReleaseActCtx(h);
}

static void remove_tree(const WCHAR *dir)
{
    static WCHAR p[8][2100];
    static int depth;
    WIN32_FIND_DATAW d;
    WCHAR *q = p[depth++];
    lstrcatW(lstrcpyW(q, dir), L"\\*");
    HANDLE f = FindFirstFileW(q, &d);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!lstrcmpW(d.cFileName, L".") || !lstrcmpW(d.cFileName, L"..")) continue;
            lstrcatW(lstrcatW(lstrcpyW(q, dir), L"\\"), d.cFileName);
            if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree(q); else DeleteFileW(q);
        } while (FindNextFileW(f, &d));
        FindClose(f);
    }
    RemoveDirectoryW(dir);
    depth--;
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "hi")) return 77;
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, g_me, MAX_PATH);
    snprintf(g_dir, sizeof g_dir, "%.*sactctx_1440_%s%lu", (int)(strrchr(g_me, '\\') + 1 - g_me), g_me, part, GetCurrentProcessId());
    CreateDirectoryA(g_dir, NULL);
    if (!strcmp(part, "make")) make_rows();
    else if (!strcmp(part, "start0")) start_by_name(), start_rows(0);
    else if (!strncmp(part, "start", 5)) start_rows(part[5] - '0');
    else if (!strcmp(part, "nested")) { nested(); nested_beside(); }
    else if (!strcmp(part, "files")) { files(); files_of_a_resource(); }
    else if (!strcmp(part, "order")) order();
    else if (!strcmp(part, "over")) over();
    else if (!strcmp(part, "inside")) inside();
    else if (!strcmp(part, "ends")) inside_ends();
    else if (!strcmp(part, "lock")) lock();
    else if (!strcmp(part, "rest")) { no_inherit(); long_paths(); big(); }
    else if (!strcmp(part, "cost")) cost();
    else CHECK(0, "which part?");
    WCHAR dir[MAX_PATH + 4] = L"\\\\?\\";
    SetCurrentDirectoryA("C:\\");
    MultiByteToWideChar(CP_ACP, 0, g_dir, -1, dir + 4, MAX_PATH);
    remove_tree(dir);
    printf(fails ? "ACTCTX %s FAILED\n" : "ACTCTX %s OK\n", part);
    return fails != 0;
}
