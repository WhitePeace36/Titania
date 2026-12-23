/* sweep139_oracle.c - question 104: the exports of kernel.appcore, clipc, firewallapi, ism, dsrole, dxva2, security and icmp
 * (with all the others of q1440_dlls.h in out\\q1440_exports_<arch>.tsv), and GetProcAddress for each of their names through
 * the API sets they host: out\\q1440_apiset_gpa_<arch>.tsv, one line per set and name, and a summary row per set.
 * The sets come from the recorded schema (apisetschema_win26100_2026-12-10.json.gz). */
#define PART_139
#include "sweep111_oracle.c"

static const char *const g_sets[][2] = {
    { "api-ms-win-appmodel-advertisingid-l1-1-0", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-identity-l1-2-0", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-runtime-internal-l1-1-11", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-runtime-l1-1-7", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-state-l1-1-2", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-state-l1-2-0", "kernel.appcore.dll" },
    { "api-ms-win-appmodel-unlock-l1-1-0", "kernel.appcore.dll" },
    { "api-ms-win-core-slapi-l1-1-0", "clipc.dll" },
    { "api-ms-win-net-isolation-l1-1-1", "firewallapi.dll" },
    { "ext-ms-win-appmodel-restrictedappcontainer-internal-l1-1-0", "kernel.appcore.dll" },
    { "ext-ms-win-appmodel-state-ext-l1-2-0", "kernel.appcore.dll" },
    { "ext-ms-win-com-psmregister-l1-1-0", "kernel.appcore.dll" },
    { "ext-ms-win-com-psmregister-l1-2-2", "kernel.appcore.dll" },
    { "ext-ms-win-com-psmregister-l1-3-1", "kernel.appcore.dll" },
    { "ext-ms-win-compositor-hosting-l1-1-1", "ism.dll" },
    { "ext-ms-win-compositor-hosting-l1-2-1", "ism.dll" },
    { "ext-ms-win-compositor-hosting-l1-3-0", "ism.dll" },
    { "ext-ms-win-firewallapi-webproxy-l1-1-1", "firewallapi.dll" },
    { "ext-ms-win-kernel32-package-current-l1-1-0", "kernel.appcore.dll" },
    { "ext-ms-win-kernel32-package-l1-1-2", "kernel.appcore.dll" },
    { "ext-ms-win-mininput-systeminputhost-l1-1-0", "ism.dll" },
    { "ext-ms-win-mininput-systeminputhost-l1-2-0", "ism.dll" },
    { "ext-ms-win-net-isoext-l1-1-0", "firewallapi.dll" },
    { "", "dsrole.dll" }, { "", "dxva2.dll" }, { "", "security.dll" }, { "", "icmp.dll" }, { "", "kernel.appcore.dll" }, { "", "clipc.dll" },
    { "", "firewallapi.dll" }, { "", "ism.dll" } };     /* "": through the DLL's own name */

static void grp_sets(int arg)
{
    FILE *f = fopen(sizeof(void *) == 8 ? "out\\q1440_apiset_gpa_x64.tsv" : "out\\q1440_apiset_gpa_x86.tsv", g_from > 1 ? "ab" : "wb");
    int i;
    (void)arg;
    for (i = 0; i < (int)(sizeof g_sets / sizeof *g_sets); i++) {
        const char *set = g_sets[i][0], *host = g_sets[i][1];
        WCHAR sys[MAX_PATH], path[MAX_PATH + 80];
        char dll[120], full[MAX_PATH] = "none";
        HMODULE m, h;
        Pe p;
        DWORD k, *names, found = 0, differ = 0, other = 0, n = 0;
        if (!CASE("%s.%s", host, *set ? set : "itself")) continue;
        snprintf(dll, sizeof dll, "%s%s", *set ? set : host, *set ? ".dll" : "");
        CALL((m = LoadLibraryExA(dll, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)) != NULL);
        h = LoadLibraryExA(host, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (m) GetModuleFileNameA(m, full, sizeof full);
        _strlwr(full);
        GetSystemDirectoryW(sys, MAX_PATH);
        _snwprintf(path, MAX_PATH + 80, L"%ls\\%hs", sys, host);
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) { ROW("no_host_file loaded=%s", full); continue; }
        if (!pe_open(&p, path)) { ROW("host_without_exports loaded=%s", full); free(p.d); continue; }
        names = rva(&p, p.ed->AddressOfNames);
        n = p.ed->NumberOfNames;
        for (k = 0; names && k < n; k++) {
            const char *nm = rva(&p, names[k]);
            void *a, *b;
            DWORD e;
            SetLastError(0);
            a = m && nm ? GET(m, nm) : NULL;
            e = GetLastError();
            b = h && nm ? GET(h, nm) : NULL;
            found += a != NULL; differ += a != b;
            other += a && lstrcmpiA(owner(a), host) != 0;
            if (f) fprintf(f, "%s\t%s\t%s\t%s\t%lu\t%s\t%s\n", dll, host, nm ? nm : "-", a ? "found" : "missing", a ? 0 : e, a ? owner(a) : "-", a == b ? "same" : "differs");
        }
        ROW("loaded=%s names=%lu found=%lu differ_from_host=%lu outside_host=%lu", full, n, found, differ, other);
        free(p.d);
    }
    if (f) fclose(f);
}
static const Group groups[] = {
    { "export_dump", grp_dump, 0, 0, 30000 },
    { "sets", grp_sets, 0, 0, 30000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440exp"); }
