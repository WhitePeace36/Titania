/* The builtin system32\netsh.exe (src/builtin_programs.cpp), run the way installers run it:
 * CreateProcess with its output on a pipe. Firewall rules land in the registry where Windows keeps
 * them, show/delete/set see what add wrote; Windows' messages and exit codes. The 4Classic Inno Setup
 * installer's commands failed with "CreateProcess failed; code 2" while there was no netsh.exe. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static char out[65536];
/* runs "<exe> <args>", returns the exit code (-1: CreateProcess failed, its error in *err) */
static int run(const char *exe, const char *args, DWORD *err)
{
    char cmd[2048];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    CreatePipe(&rd, &wr, &sa, 0);
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    out[0] = 0;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (err) *err = GetLastError();
        CloseHandle(rd); CloseHandle(wr);
        return -1;
    }
    CloseHandle(wr);
    DWORD n, total = 0;
    while (total < sizeof out - 1 && ReadFile(rd, out + total, sizeof out - 1 - total, &n, NULL) && n) total += n;
    out[total] = 0;
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
static int netsh(const char *args) { return run("C:\\windows\\system32\\netsh.exe", args, NULL); }

/* the stored rules: count those whose rule string contains every given fragment */
static int rules_with(const char *a, const char *b)
{
    HKEY k; int n = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", 0, KEY_READ, &k)) return 0;
    char name[256], data[2048]; DWORD nl, dl, type;
    for (DWORD i = 0; nl = sizeof name, dl = sizeof data, !RegEnumValueA(k, i, name, &nl, NULL, &type, (BYTE *)data, &dl); i++)
        if (type == REG_SZ && strstr(data, a) && (!b || strstr(data, b))) n++;
    RegCloseKey(k);
    return n;
}

int main(void)
{
    /* the file exists in system32 and SysWOW64 (the 32-bit view) and starts the program */
    CHECK(GetFileAttributesA("C:\\windows\\system32\\netsh.exe") != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("C:\\windows\\SysWOW64\\netsh.exe") != INVALID_FILE_ATTRIBUTES);
    netsh("advfirewall reset");
    netsh("http delete urlacl url=http://+:8080/game/");

    /* the 4Classic installer's sequence */
    CHECK(netsh("advfirewall firewall delete rule name=4Classic") == 1 && strstr(out, "No rules match the specified criteria."));
    CHECK(netsh("advfirewall firewall add rule action=allow profile=any protocol=any enable=yes direction=in name=4Classic program=C:\\Games\\4Classic\\TClient.exe") == 0 &&
          !strcmp(out, "Ok.\r\n\r\n"));
    CHECK(netsh("advfirewall firewall add rule action=allow profile=any protocol=any enable=yes direction=out name=4Classic program=C:\\Games\\4Classic\\4Classic.exe") == 0);
    CHECK(rules_with("|Name=4Classic|", NULL) == 2);
    CHECK(rules_with("Action=Allow|Active=TRUE|Dir=In|", "App=C:\\Games\\4Classic\\TClient.exe|") == 1);
    CHECK(rules_with("Dir=Out|", "App=C:\\Games\\4Classic\\4Classic.exe|") == 1);
    /* show: both, then filtered by direction */
    CHECK(netsh("advfirewall firewall show rule name=4Classic") == 0 && strstr(out, "Rule Name:                            4Classic\r\n") &&
          strstr(out, "Direction:                            In\r\n") && strstr(out, "Direction:                            Out\r\n") &&
          strstr(out, "Profiles:                             Domain,Private,Public\r\n") && strstr(out, "\r\nOk.\r\n"));
    CHECK(netsh("advfirewall firewall show rule name=4Classic dir=out verbose") == 0 && !strstr(out, "TClient") && strstr(out, "Program:                              C:\\Games\\4Classic\\4Classic.exe"));
    CHECK(netsh("advfirewall firewall show rule name=Nothing") == 1 && strstr(out, "No rules match the specified criteria."));
    /* set: "new" fields on the matching rules */
    CHECK(netsh("advfirewall firewall set rule name=4Classic dir=in new enable=no protocol=tcp localport=5000") == 0 && strstr(out, "Updated 1 rule(s).\r\nOk."));
    CHECK(rules_with("Active=FALSE|Dir=In|Protocol=6|", "LPort=5000|") == 1);
    CHECK(netsh("advfirewall firewall set rule name=4Classic new localport=1") == 1);   /* ports without TCP/UDP on the Out rule: not valid */
    CHECK(netsh("advfirewall firewall set rule name=Nothing new enable=no") == 1 && strstr(out, "No rules match"));
    /* delete: all rules of that name */
    CHECK(netsh("advfirewall firewall delete rule name=4Classic") == 0 && strstr(out, "Deleted 2 rule(s).\r\nOk."));
    CHECK(rules_with("|Name=4Classic|", NULL) == 0);
    /* add errors */
    CHECK(netsh("advfirewall firewall add rule name=x dir=in") == 1);                       /* no action */
    CHECK(netsh("advfirewall firewall add rule name=x dir=sideways action=allow") == 1);    /* bad value */
    CHECK(netsh("advfirewall firewall add rule name=all dir=in action=allow") == 1);
    CHECK(netsh("advfirewall firewall add rule name=x dir=in action=allow localport=80") == 1);   /* ports need tcp/udp */
    CHECK(rules_with("|Name=x|", NULL) == 0);
    /* ports, profiles, abbreviations */
    CHECK(netsh("adv fire add rule name=\"Game Port\" dir=in action=allow protocol=udp localport=27015 profile=private,public") == 0);
    CHECK(rules_with("Action=Allow|", "Protocol=17|Profile=Private|Profile=Public|LPort=27015|Name=Game Port|") == 1);
    CHECK(netsh("advfirewall firewall show rule name=\"Game Port\"") == 0 && strstr(out, "LocalPort:                            27015") &&
          strstr(out, "Profiles:                             Private,Public"));
    CHECK(netsh("advfirewall firewall delete rule name=all protocol=udp localport=27015") == 0);
    CHECK(netsh("advfirewall firewall delete rule name=all") == 1);   /* name=all needs another filter */

    /* nothing blocks traffic (docs/UNSUPPORTED.md): what would is refused and stored nowhere, also what a batch file already has */
    #define REFUSED(args) CHECK(netsh(args) == 1 && strstr(out, "The request is not supported."))
    REFUSED("advfirewall firewall add rule name=NoNet dir=out action=block program=C:\\Games\\x.exe");
    REFUSED("advfirewall firewall add rule name=NoNet dir=in action=block enable=no");
    CHECK(netsh("advfirewall firewall add rule name=NoNet dir=out action=block localport=80") == 1 && strstr(out, "A specified port value is not valid."));   /* netsh's own checks come first */
    CHECK(rules_with("|Name=NoNet|", NULL) == 0 && rules_with("Action=Block|", NULL) == 0);
    CHECK(netsh("advfirewall firewall add rule name=Two dir=in action=allow") == 0 && netsh("advfirewall firewall add rule name=Two dir=out action=allow enable=no") == 0);
    REFUSED("advfirewall firewall set rule name=Two new action=block");
    CHECK(rules_with("Action=Allow|", "|Name=Two|") == 2);
    REFUSED("advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound");
    REFUSED("advfirewall set publicprofile firewallpolicy blockinboundalways,allowoutbound");
    CHECK(netsh("advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound") == 0);
    REFUSED("firewall set opmode mode=ENABLE exceptions=DISABLE");
    REFUSED("firewall set opmode ENABLE DISABLE");
    CHECK(netsh("firewall set opmode mode=ENABLE exceptions=ENABLE") == 0);
    /* a block rule that an earlier version stored is shown, changed, switched off and deleted, but not switched on */
    HKEY fw;
    static const char old_rule[] = "v2.30|Action=Block|Active=TRUE|Dir=Out|App=C:\\Games\\x.exe|Name=Stored|";
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", 0, KEY_WRITE, &fw) &&
          !RegSetValueExA(fw, "{1440}", 0, REG_SZ, (const BYTE *)old_rule, sizeof old_rule));
    RegCloseKey(fw);
    CHECK(netsh("advfirewall firewall show rule name=Stored") == 0 && strstr(out, "Block"));
    CHECK(netsh("advfirewall firewall set rule name=Stored new description=old enable=no") == 0 && rules_with("Action=Block|Active=FALSE|", "|Desc=old|") == 1);
    REFUSED("advfirewall firewall set rule name=Stored new enable=yes");
    CHECK(rules_with("Action=Block|Active=FALSE|", "|Name=Stored|") == 1);
    CHECK(netsh("advfirewall firewall set rule name=Stored new enable=yes action=allow") == 0 && rules_with("Action=Allow|Active=TRUE|", "|Name=Stored|") == 1);
    CHECK(netsh("advfirewall firewall delete rule name=Stored") == 0 && netsh("advfirewall firewall delete rule name=Two") == 0);

    /* profiles */
    CHECK(netsh("advfirewall set allprofiles state off") == 0 && !strcmp(out, "Ok.\r\n\r\n"));
    CHECK(netsh("advfirewall show publicprofile state") == 0 && strstr(out, "State                                 OFF"));
    CHECK(netsh("advfirewall set publicprofile state on") == 0);
    CHECK(netsh("advfirewall show currentprofile state") == 0 && strstr(out, "State                                 ON"));
    CHECK(netsh("advfirewall set allprofiles state maybe") == 1);

    /* the deprecated firewall context */
    CHECK(netsh("firewall add allowedprogram C:\\Games\\old.exe OldGame ENABLE") == 0 && strstr(out, "\"netsh firewall\" is deprecated") && strstr(out, "Ok."));
    CHECK(rules_with("App=C:\\Games\\old.exe|", "Name=OldGame|") == 1);
    CHECK(netsh("firewall delete allowedprogram program=C:\\Games\\old.exe") == 0 && rules_with("App=C:\\Games\\old.exe|", NULL) == 0);
    CHECK(netsh("firewall add portopening TCP 8080 Web") == 0 && rules_with("Protocol=6|", "LPort=8080|Name=Web|") == 1);
    CHECK(netsh("firewall delete portopening TCP 8080") == 0 && rules_with("LPort=8080|", NULL) == 0);

    /* winsock, http, interface */
    CHECK(netsh("winsock reset") == 0 && strstr(out, "Sucessfully reset the Winsock Catalog."));
    CHECK(netsh("http add urlacl url=http://+:8080/game/ user=Everyone") == 0 && strstr(out, "URL reservation successfully added"));
    CHECK(netsh("http add urlacl url=http://+:8080/game/ user=Everyone") == 1);   /* already there */
    CHECK(netsh("http show urlacl url=http://+:8080/game/") == 0 && strstr(out, "Reserved URL            : http://+:8080/game/") && strstr(out, "User: Everyone"));
    CHECK(netsh("http delete urlacl url=http://+:8080/game/") == 0 && strstr(out, "URL reservation successfully deleted"));
    CHECK(netsh("http delete urlacl url=http://+:8080/game/") == 1);
    CHECK(netsh("interface show interface") == 0 && strstr(out, "Admin State    State          Type             Interface Name"));
    CHECK(netsh("interface ipv4 show addresses") == 0);

    /* unknown commands */
    CHECK(netsh("frobnicate now") == 1 && !strcmp(out, "The following command was not found: frobnicate now.\r\n"));
    CHECK(netsh("advfirewall firewall add") == 1 && strstr(out, "The following command was not found"));

    /* the 32-bit view and the PATH search find the same program */
    CHECK(run("C:\\windows\\SysWOW64\\netsh.exe", "advfirewall show allprofiles state", NULL) == 0 && strstr(out, "Domain Profile Settings"));
    {
        char cmd[] = "netsh winsock reset";
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = si.hStdError = CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok);
        if (ok) { DWORD code = 9; WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CHECK(code == 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CloseHandle(si.hStdOutput);
    }
    DWORD err = 0;
    CHECK(run("C:\\windows\\system32\\nosuchprogram.exe", "", &err) == -1 && err == ERROR_FILE_NOT_FOUND);
    netsh("advfirewall reset");
    netsh("http delete urlacl url=http://+:8080/game/");
    if (!fails) printf("NETSH OK\n");
    return fails;
}
