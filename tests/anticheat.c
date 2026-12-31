/* Anti-cheat runtimes (src/anticheat.cpp), driven by tests/anticheat.sh with stand-ins built from
 * tests/anticheat_dll.c and tests/anticheat_unix.c: no anti-cheat file is involved. The arguments are commands:
 *   load DLL native|bridge|none   LoadLibrary DLL and say which one came: the game's own DLL (CreateGameClient
 *                                 returns 1), the runtime's bridge (2, and its Linux half must reach the game's
 *                                 Linux library), or nothing
 *   launch CMDLINE                CreateProcess, wait; its exit code must be 0
 *   eos-parent EXE DIR|-          set the two variables Wine keeps for the EOS bootstrapper, start EXE in DIR
 *                                 (-: no directory given)
 *   eos-boot 0|1 0|1              (the stand-in bootstrapper) expect the handling off/on and to run in another/its
 *                                 own directory; then start the "game"
 *                                 as the real one does: Linux system calls issued from this Windows program
 *   eos-game 0|1                  (started that way) expect the variables absent/present
 *   parent-listed                 the parent process is in a process snapshot (it runs under another name)
 *   be-game ARG...                (a game behind a BattlEye launcher) say how it was started: by the builtin
 *                                 belauncher ("BE GAME via belauncher": the original launcher's path in
 *                                 PROTON_ORIG_LAUNCHER_NAME, BELauncher.ini's BEArg after the launcher's own
 *                                 arguments) or as the launcher program itself ("BE GAME direct")
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>
#include "linux_id.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- Linux system calls from Windows code */
#ifdef _WIN64
enum { NR_mknod = 133, NR_link = 86, NR_unlink = 87, NR_getpid = 39, NR_fork = 57, NR_execve = 59, NR_wait4 = 61, NR_mmap = 9, NR_exit_group = 231, NR_open = 2, NR_dup2 = 33, NR_fcntl = 72, NR_readlink = 89 };
static intptr_t raw(intptr_t nr, intptr_t a, intptr_t b, intptr_t c, intptr_t d, intptr_t e, intptr_t f)
{
    register intptr_t r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    intptr_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
#else
enum { NR_mknod = 14, NR_link = 9, NR_unlink = 10, NR_getpid = 20, NR_fork = 2, NR_execve = 11, NR_wait4 = 114, NR_exit_group = 252, NR_open = 5, NR_dup2 = 63, NR_fcntl = 55, NR_readlink = 85 };
static intptr_t raw(intptr_t nr, intptr_t a, intptr_t b, intptr_t c, intptr_t d, intptr_t e, intptr_t f)
{
    intptr_t ret; (void)e; (void)f;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a), "c"(b), "d"(c), "S"(d) : "memory");
    return ret;
}
#endif

static char *slurp(const char *path, DWORD *len)   /* a /proc file through Z: */
{
    static char *buf[2];
    static DWORD cap[2];
    static int which;
    int slot = which++ & 1;
    HANDLE f = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    *len = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    if (!buf[slot]) { cap[slot] = 65536; buf[slot] = (char *)malloc(cap[slot]); }
    if (!buf[slot]) { CloseHandle(f); return NULL; }
    DWORD got = 0, n;
    while (ReadFile(f, buf[slot] + got, cap[slot] - 1 - got, &n, NULL) && n) {
        got += n;
        if (got >= cap[slot] - 1) {
            DWORD ncap = cap[slot] <= 0x40000000u ? cap[slot] * 2 : 0;
            char *nb = ncap ? (char *)realloc(buf[slot], ncap) : NULL;
            if (!nb) break;
            buf[slot] = nb; cap[slot] = ncap;
        }
    }
    CloseHandle(f);
    buf[slot][got] = 0;
    *len = got;
    return buf[slot];
}
static const char *linux_env(const char *name)
{
    DWORD len; char *e = slurp("Z:\\proc\\self\\environ", &len);
    size_t l = strlen(name);
    for (char *p = e; p && p < e + len; p += strlen(p) + 1) if (!strncmp(p, name, l) && p[l] == '=') return p + l + 1;
    return NULL;
}

static int cmd_load(const char *dll, const char *expect)
{
    HMODULE h = LoadLibraryA(dll);
    if (!strcmp(expect, "none")) { CHECK(!h && GetLastError() == ERROR_MOD_NOT_FOUND); return 0; }
    CHECK(h != NULL);
    if (!h) return 0;
    int (*create)(void) = (int (*)(void))GetProcAddress(h, "CreateGameClient");
    CHECK(create != NULL);
    int kind = create ? create() : 0;
    if (!strcmp(expect, "native")) CHECK(kind == 1);
    else {
        CHECK(kind == 2);
        /* the bridge is the game's DLL to the program: its path is the one asked for, not the runtime's, and its
         * Linux half found the game's Linux library through that path */
        char path[MAX_PATH], full[MAX_PATH];
        CHECK(GetModuleFileNameA(h, path, MAX_PATH) && GetFullPathNameA(dll, MAX_PATH, full, NULL) && !_stricmp(path, full));
        int (*client)(void) = (int (*)(void))GetProcAddress(h, "bridge_client");
        CHECK(client != NULL);
        int id = client ? client() : 0;
        CHECK(id == 77);
        if (id != 77) printf("  bridge_client() = %d (%#x)\n", id, id);
    }
    const char *base = strrchr(dll, '\\'); base = base ? base + 1 : dll;
    CHECK(GetModuleHandleA(base) == h && LoadLibraryA(dll) == h);   /* one module under the name the game uses */
    FreeLibrary(h);
    FreeLibrary(h);
    return 0;
}
static int run(char *cmdline, const char *dir)
{
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, dir, &si, &pi)) { printf("  CreateProcess(%s): %lu\n", cmdline, GetLastError()); return -1; }
    DWORD code = 99;
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
static void cmd_winever(int on);
static void cmd_eos_boot(int on, int own_dir)
{
    /* ntdll's wine_get_version: in the bootstrapper with Easy Anti-Cheat on, nowhere else (DECISIONS 19, 33) */
    cmd_winever(on);
    char exe[MAX_PATH], cwd[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    *strrchr(exe, '\\') = 0;
    GetCurrentDirectoryA(MAX_PATH, cwd);
    size_t l = strlen(cwd); if (l > 3 && cwd[l - 1] == '\\') cwd[l - 1] = 0;
    /* on: started in its own directory unless the caller named one, the two variables in the Linux environment */
    CHECK(!_stricmp(exe, cwd) == !!own_dir);
    const char *v = linux_env("UPLAY_ARGUMENTS"), *r = linux_env("UPC_GAME_STARTER_RUNNING");
    if (on) CHECK(v && !strcmp(v, "-upc_arg \"x y\"") && r && !strcmp(r, "1"));
    else CHECK(!v && !r);
    /* /proc/self/environ is the environment this process was started with, CreateProcess's own variable included:
     * the game below inherits it, with some other file at that descriptor number */
    CHECK(linux_env("TITANIA_SPAWN_FD") && atoi(linux_env("TITANIA_SPAWN_FD")) == 3);
    /* a Linux system call from this Windows code runs as one (the bootstrapper has no Syscall User Dispatch; an
     * ordinary program runs here with TITANIA_SYSCALL_DISPATCH=0, anticheat.sh: with it, the instruction is a Windows
     * system call, tests/syscall.c) */
    CHECK((DWORD)raw(NR_getpid, 0, 0, 0, 0, 0, 0) == linux_id(GetCurrentProcessId()));
#ifdef _WIN64
    /* ... and from a page the program maps for it high in the address space, as the real bootstrapper does: one
     * page at 0x700100000000 (Wine's sigsys_handler names the address). The runtime keeps the 64-bit address space
     * above 8 TB reserved; it leaves that range free in the bootstrapper, with the switch on, and nowhere else.
     * Bug: the range was reserved there too and the bootstrapper's mmap failed. */
    uint8_t *page = (uint8_t *)raw(NR_mmap, 0x700100000000, 4096, 7 /* RWX */, 0x22 | 0x100000 /* PRIVATE|ANONYMOUS|FIXED_NOREPLACE */, -1, 0);
    if (!on) {   /* an ordinary program, or the switch off: the range is the runtime's reservation (EEXIST), like the rest */
        CHECK((intptr_t)page == -17);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery((void *)0x700100000000, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE);   /* free to Windows code, and VirtualAlloc can have it */
        void *va = VirtualAlloc((void *)0x700100000000, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(va == (void *)0x700100000000);
        if (va) VirtualFree(va, 0, MEM_RELEASE);
    } else {
        /* the range is not the Windows allocator's to hand out in this process */
        SetLastError(0xdeadbeef);
        CHECK(VirtualAlloc((void *)0x700100000000, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);
    }
    if (on) CHECK(page == (uint8_t *)0x700100000000);
    if (on && page == (uint8_t *)0x700100000000) {
        static const uint8_t stub[] = { 0x57, 0x56, 0x48, 0x89, 0xC8, 0x48, 0x89, 0xD7, 0x4C, 0x89, 0xC6, 0x4C, 0x89, 0xCA, 0x0F, 0x05, 0x5E, 0x5F, 0xC3 };
        memcpy(page, stub, sizeof stub);   /* push rdi; push rsi; mov rax,rcx; mov rdi,rdx; mov rsi,r8; mov rdx,r9; syscall; pop rsi; pop rdi; ret */
        intptr_t (*high)(intptr_t, intptr_t, intptr_t, intptr_t) = (void *)page;
        CHECK((DWORD)high(NR_getpid, 0, 0, 0) == linux_id(GetCurrentProcessId()));
        CHECK(high(NR_wait4, -1, 0, 0) == -10);   /* ECHILD: the kernel's own answer */
    }
#endif
    /* the game, started without CreateProcess: fork + execve of this process's Linux program with the Linux
     * environment; argv[1] is this program's Linux path (or cmdline[0] when Titania rewrote argv in place) */
    DWORD clen, elen;
    char *cmdl = slurp("Z:\\proc\\self\\cmdline", &clen), *env = slurp("Z:\\proc\\self\\environ", &elen);
    CHECK(cmdl && env && clen > strlen(cmdl) + 1);
    if (!cmdl || !env) return;
    static char mode[] = "eos-game", flag[2], modpath[MAX_PATH];
    flag[0] = on ? '1' : '0';
    size_t c0len = strlen(cmdl);
    int rewritten = (c0len >= 4 && !memcmp(cmdl + c0len - 4, ".exe", 4));
    if (rewritten) CHECK(GetModuleFileNameA(NULL, modpath, sizeof modpath) > 0);
    char *argv[] = { rewritten ? "/proc/self/exe" : cmdl,
                     rewritten ? modpath : cmdl + c0len + 1,
                     mode, flag, NULL };
    size_t env_n = 0;
    for (char *p = env; p < env + elen; p += strlen(p) + 1) env_n++;
    char **envp = (char **)malloc((env_n + 1) * sizeof *envp);
    CHECK(envp != NULL);
    if (!envp) return;
    size_t n = 0;
    for (char *p = env; p < env + elen && n < env_n; p += strlen(p) + 1) envp[n++] = p;
    envp[n] = NULL;
    fflush(stdout);
    intptr_t pid = raw(NR_fork, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        intptr_t fd = raw(NR_open, (intptr_t)"/proc/self/exe", 0, 0, 0, 0, 0);
        if (fd != 3) raw(NR_dup2, fd, 3, 0, 0, 0, 0);
        raw(NR_execve, (intptr_t)"/proc/self/exe", (intptr_t)argv, (intptr_t)envp, 0, 0, 0);
        raw(NR_exit_group, 127, 0, 0, 0, 0, 0);
    }
    CHECK(pid > 0);
    int status = -1;
    CHECK(raw(NR_wait4, pid, (intptr_t)&status, 0, 0, 0, 0) == pid);
    CHECK((status & 0x7f) == 0 && ((status >> 8) & 0xff) == 42);
    if (status != 42 << 8) printf("  the game process ended with wait status %#x\n", status);
    free(envp);
}

/* Public Wine APIs (wine_get_version, wine_get_build_id, wine_get_host_version) are exposed to all callers
 * and listed in ntdll's export directory; internal __wine_* exports stay gated to EAC/Wine/Proton callers
 * and omitted from export directories. */
static int listed(HMODULE m, const char *name)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!d->VirtualAddress) return -1;
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(b + d->VirtualAddress);
    DWORD *names = (DWORD *)(b + e->AddressOfNames);
    for (DWORD i = 0; i < e->NumberOfNames; i++) if (!strcmp((char *)b + names[i], name)) return 1;
    return 0;
}
static void cmd_winever(int on)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll");
    const char *(__cdecl *f)(void) = (const char *(__cdecl *)(void))GetProcAddress(nt, "wine_get_version");
    CHECK(f && !strcmp(f(), on ? "11.0" : "10.0"));
    const char *(__cdecl *bid)(void) = (const char *(__cdecl *)(void))GetProcAddress(nt, "wine_get_build_id");
    CHECK(bid && !strcmp(bid(), on ? "wine-11.0" : "wine-10.0"));
    void (__cdecl *hv)(const char **, const char **) = (void (__cdecl *)(const char **, const char **))GetProcAddress(nt, "wine_get_host_version");
    const char *sys = NULL, *rel = NULL;
    CHECK(hv != NULL);
    if (hv) { hv(&sys, &rel); CHECK(sys && !strcmp(sys, "Linux") && rel && rel[0]); }
    CHECK(listed(nt, "wine_get_version") == 1 && listed(nt, "wine_get_build_id") == 1 && listed(nt, "wine_get_host_version") == 1 && listed(nt, "NtClose") == 1);
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(nt, "wine_get_nothing") && GetLastError() == ERROR_PROC_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(k32, "wine_get_version") && GetLastError() == ERROR_PROC_NOT_FOUND);   /* ntdll only */
    CHECK(!GetProcAddress(nt, "WINE_GET_VERSION"));                                               /* names are case-sensitive */
    CHECK(listed(k32, "wine_get_version") == 0);
    /* Proton-only opengl32 wglWine* helpers stay gated and never listed in EAT; standard Wine/Proton ntdll exports are listed */
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    SetLastError(0xdeadbeef);
    FARPROC wglw = ogl ? GetProcAddress(ogl, "wglWineExportDmaBufWINE") : NULL;
    if (on) CHECK(wglw != NULL);
    else CHECK(!wglw && GetLastError() == ERROR_PROC_NOT_FOUND);
    CHECK(ogl && listed(ogl, "wglWineExportDmaBufWINE") == 0);
    if (ogl) FreeLibrary(ogl);
    CHECK(listed(nt, "__wine_get_unix_env") == 1 && listed(nt, "__wine_dbg_output") == 1 &&
          listed(nt, "__wine_dbg_write") == 1 && listed(nt, "__wine_unix_call") == 1 &&
          listed(nt, "__wine_unix_call_dispatcher") == 1);
}

/* hooks: the runtime's test hooks (Titania* exports of kernel32, user32, dwmapi, ole32, imm32, dcomp) exist only
 * with TITANIA_TEST_HOOKS=1 (DECISIONS 35: no runtime-specific export an anti-cheat scan finds). Bug: GetProcAddress
 * found them in every run, and kernel32's export directory listed TitaniaRegionTest and TitaniaTestWaitQueued. */
static int titania_listed(HMODULE m)   /* names starting with "Titania" in the module's export directory */
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!d->VirtualAddress) return 0;
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(b + d->VirtualAddress);
    DWORD *names = (DWORD *)(b + e->AddressOfNames);
    int n = 0;
    for (DWORD i = 0; i < e->NumberOfNames; i++) if (!strncmp((char *)b + names[i], "Titania", 7)) n++;
    return n;
}
static void cmd_hooks(int on)
{
    static const struct { const char *dll, *fn; } hooks[] = {
        { "kernel32.dll", "TitaniaRegionTest" }, { "kernel32.dll", "TitaniaTestWaitQueued" }, { "user32.dll", "TitaniaInjectKey" },
        { "user32.dll", "TitaniaWlTestHints" }, { "dwmapi.dll", "TitaniaVblankTest" }, { "ole32.dll", "TitaniaInjectDrag" },
        { "imm32.dll", "TitaniaInjectIme" }, { "dcomp.dll", "TitaniaDcompTest" },
        { "dinput8.dll", "TitaniaDinputTest" }, { "kernel32.dll", "TitaniaTestClockStep" } };
    for (size_t i = 0; i < sizeof hooks / sizeof hooks[0]; i++) {
        HMODULE m = LoadLibraryA(hooks[i].dll);
        CHECK(m != NULL);
        if (!m) continue;
        SetLastError(0xdeadbeef);
        FARPROC f = GetProcAddress(m, hooks[i].fn);
        if (on) { if (!f) printf("FAIL: %s!%s not found with the hooks on\n", hooks[i].dll, hooks[i].fn); CHECK(f != NULL); }
        else { if (f) printf("FAIL: %s!%s found\n", hooks[i].dll, hooks[i].fn); CHECK(!f && GetLastError() == ERROR_PROC_NOT_FOUND); }
    }
    /* the hook names never resolve through another DLL of the group or an ordinary function's DLL */
    if (!on) CHECK(!GetProcAddress(GetModuleHandleA("kernelbase.dll"), "TitaniaRegionTest") && !GetProcAddress(GetModuleHandleA("ntdll.dll"), "TitaniaRegionTest"));
    CHECK(!GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaNoSuchHook"));
    /* every loaded module's export directory (ntdll, kernel32 and kernelbase have one): no Titania name */
    CHECK(LoadLibraryA("kernelbase.dll") != NULL);
    BOOL (WINAPI *enum_mods)(HANDLE, HMODULE *, DWORD, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32EnumProcessModules");
    HMODULE mods[256]; DWORD need = 0;
    CHECK(enum_mods && enum_mods(GetCurrentProcess(), mods, sizeof mods, &need));
    int total = 0, dirs = 0;
    for (DWORD i = 0; enum_mods && i < need / sizeof(HMODULE) && i < 256; i++) {
        BYTE *b = (BYTE *)mods[i];
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress) dirs++;
        int n = titania_listed(mods[i]);
        if (n) { char name[MAX_PATH]; GetModuleFileNameA(mods[i], name, sizeof name); printf("%s lists %d Titania names\n", name, n); }
        total += n;
    }
    CHECK(dirs >= 3);
    /* also with the hooks on: the directories are the system32 files' (src/loader.cpp, tt_builtin_image_file), the same
     * in every process */
    CHECK(total == 0);
}

/* maps: /proc/self/maps names the image file at the program's image base (the header pages come from the file, as
 * under Windows and Wine; EOS Easy Anti-Cheat's Linux module finds the process's executable there). Bug: the
 * pages were anonymous. The content is the laid-out header: the file's first SizeOfHeaders bytes, zeros after. */
static void cmd_maps(int named)
{
    const BYTE *base = (const BYTE *)GetModuleHandleA(NULL);
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    const char *name = strrchr(self, '\\') + 1;
    DWORD len; char *maps = slurp("Z:\\proc\\self\\maps", &len);
    CHECK(maps && len);
    char want[32]; snprintf(want, sizeof want, "%08llx-", (unsigned long long)(uintptr_t)base);   /* at least 8 digits, as the kernel prints */
    const char *line = NULL;
    for (char *l = maps; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) if (!strncmp(l, want, strlen(want))) { line = l; break; }
    CHECK(line != NULL);
    if (line) {
        const char *end = strchr(line, '\n'), *slash = NULL;
        for (const char *c = line; c < end; c++) if (*c == '/') slash = c;
        int ok = slash && (size_t)(end - slash - 1) == strlen(name) && !_strnicmp(slash + 1, name, strlen(name));
        if (!named) ok = !ok;   /* a noexec mount: the laid-out copy, not the file (review 102 F3) */
        if (!ok) printf("FAIL maps: %.*s\n", (int)(end - line), line);
        CHECK(ok);
    }
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    DWORD hs = nt->OptionalHeader.SizeOfHeaders, page = (hs + 0xFFF) & ~0xFFFu;
    HANDLE f = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    static BYTE disk[0x10000]; DWORD got = 0;
    CHECK(f != INVALID_HANDLE_VALUE && hs <= sizeof disk && ReadFile(f, disk, hs, &got, NULL) && got == hs);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    /* the in-memory ImageBase differs from the file's when the image was relocated: compare around it */
    size_t ib = (const BYTE *)&nt->OptionalHeader.ImageBase - base;
    CHECK(!memcmp(base, disk, ib) && !memcmp(base + ib + sizeof nt->OptionalHeader.ImageBase, disk + ib + sizeof nt->OptionalHeader.ImageBase, hs - ib - sizeof nt->OptionalHeader.ImageBase));
    int zero = 1; for (DWORD i = hs; i < page; i++) if (base[i]) zero = 0;
    CHECK(zero);
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)base && mbi.Protect == PAGE_READONLY);
    /* review 102 F3: the whole image can be made executable (packers, hook libraries), also from a noexec mount */
    DWORD old = 0;
    CHECK(VirtualProtect((void *)base, nt->OptionalHeader.SizeOfImage, PAGE_EXECUTE_READWRITE, &old) && old == PAGE_READONLY);
    /* an image page asked for PAGE_EXECUTE_READWRITE reads back PAGE_EXECUTE_WRITECOPY (Wine kernel32 loader.c
       test_VirtualProtect table, 0x40 row) */
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.Protect == PAGE_EXECUTE_WRITECOPY);
}

/* eacpid 0|1: the record of the Windows pid EOS Easy Anti-Cheat's bootstrapper reads for a game it started (Proton:
 * /tmp/eac_wine_pid_<Linux pid %X>, a 4-byte Windows pid); 1 expects it, 0 expects none. Prints the name for the
 * script, which checks that it is gone after the exit. */
static void cmd_eacpid(int want)
{
    char path[64]; snprintf(path, sizeof path, "Z:\\tmp\\eac_wine_pid_%lX", linux_id(GetCurrentProcessId()));
    printf("EACPID /tmp/eac_wine_pid_%lX\n", linux_id(GetCurrentProcessId()));
    HANDLE f = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (!want) { CHECK(f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND); if (f != INVALID_HANDLE_VALUE) CloseHandle(f); return; }
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    BYTE b[16]; DWORD got = 0;
    CHECK(ReadFile(f, b, sizeof b, &got, NULL) && got == 4 && *(DWORD *)b == GetCurrentProcessId());
    CHECK(GetFileSize(f, NULL) == 4);
    CloseHandle(f);
}

/* eacpid-plant fifo|link: something already lies under the name of a game's pid record when it starts (review 102 F4):
 * a FIFO (bug: the open blocked, the game hung at start) or a hard link to another file (bug: that file was
 * truncated and overwritten). The game (started suspended, so the name is known first) must replace it with its own
 * record, run, and leave the other file alone. */
static void cmd_eacpid_plant(const char *what)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32], rec[64], victim[64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" eacpid 1", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { CHECK(!"CreateProcess"); return; }
    snprintf(rec, sizeof rec, "/tmp/eac_wine_pid_%lX", linux_id(pi.dwProcessId));
    snprintf(victim, sizeof victim, "/tmp/eac_victim_%lX", (unsigned long)pi.dwProcessId);
    raw(NR_unlink, (intptr_t)rec, 0, 0, 0, 0, 0);
    if (!strcmp(what, "fifo")) CHECK(raw(NR_mknod, (intptr_t)rec, 010600 /* S_IFIFO | 0600 */, 0, 0, 0, 0) == 0);
    else {
        char wv[64]; snprintf(wv, sizeof wv, "Z:\\tmp\\eac_victim_%lX", (unsigned long)pi.dwProcessId);
        HANDLE f = CreateFileA(wv, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD n;
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "keep me", 7, &n, NULL)); CloseHandle(f);
        CHECK(raw(NR_link, (intptr_t)victim, (intptr_t)rec, 0, 0, 0, 0) == 0);
    }
    ResumeThread(pi.hThread);
    DWORD w = WaitForSingleObject(pi.hProcess, 15000), code = 99;
    if (w != WAIT_OBJECT_0) { printf("FAIL eacpid-plant %s: the game hangs\n", what); fails++; TerminateProcess(pi.hProcess, 9); WaitForSingleObject(pi.hProcess, 5000); }
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(w != WAIT_OBJECT_0 || code == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (strcmp(what, "fifo")) {
        char wv[64], b[16] = ""; DWORD n = 0; snprintf(wv, sizeof wv, "Z:\\tmp\\eac_victim_%lX", (unsigned long)pi.dwProcessId);
        HANDLE f = CreateFileA(wv, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, sizeof b, &n, NULL) && n == 7 && !memcmp(b, "keep me", 7));
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        raw(NR_unlink, (intptr_t)victim, 0, 0, 0, 0, 0);
    }
    raw(NR_unlink, (intptr_t)rec, 0, 0, 0, 0, 0);   /* what a hung game left */
}

/* eos-maps: on x86-64, an EOS game backs ntdll/kernelbase/kernel32's headers, .rdata export directory and .text
 * (including kernel32!GetProcAddress) with their system32 files in /proc/self/maps; other processes stay anonymous.
 * backed 2: all but kernel32 (its file differs from memory). */
static void cmd_eos_maps(int backed)
{
#ifdef _WIN64
    DWORD len; char *maps = slurp("Z:\\proc\\self\\maps", &len);
    CHECK(maps && len);
    const char *dlls[3] = { "ntdll.dll", "kernelbase.dll", "kernel32.dll" };
    for (int d = 0; d < 3; d++) {
        HMODULE m = GetModuleHandleA(dlls[d]);
        CHECK(m != NULL);
        if (!m) continue;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)m;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const BYTE *)m + dos->e_lfanew);
        DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        uintptr_t check[4] = { (uintptr_t)m, (uintptr_t)m + 0x1000, (uintptr_t)m + exp_rva,
                               d == 2 ? (uintptr_t)GetProcAddress(m, "GetProcAddress") : 0 };
        const char *wantp[4] = { "r--", "r-x", "r--", "r-x" };
        size_t slen = strlen(dlls[d]);
        int want = backed == 2 ? d != 2 : backed;
        for (int k = 0; k < (d == 2 ? 4 : 3); k++) {
            int ok = 0;
            for (char *l = maps; l && *l; ) {
                char *nl = strchr(l, '\n');
                size_t ll = nl ? (size_t)(nl - l) : strlen(l);
                unsigned long long lo = 0, hi = 0;
                char perms[8] = "";
                if (sscanf(l, "%llx-%llx %7s", &lo, &hi, perms) == 3 && check[k] >= lo && check[k] < hi) {
                    int name_hit = ll > slen && l[ll - slen - 1] == '/' && !_strnicmp(l + ll - slen, dlls[d], slen);
                    ok = want ? (name_hit && !strncmp(perms, wantp[k], 3)) : !name_hit;
                    if (!ok) printf("FAIL eos-maps %s[%d]: %.*s\n", dlls[d], k, (int)ll, l);
                    break;
                }
                l = nl ? nl + 1 : NULL;
            }
            CHECK(ok);
        }
    }
#else
    (void)backed;
#endif
}

static void cmd_ntdll_so(int want)
{
    DWORD len = 0;
    char *maps = slurp("Z:\\proc\\self\\maps", &len);
    CHECK(maps && len);
#ifdef _WIN64
    const char *unix_path = "/x86_64-unix/ntdll.so";
#else
    const char *unix_path = "/i386-unix/ntdll.so";
#endif
    int has_unix = maps && strstr(maps, unix_path) != NULL;
    int has_any = maps && strstr(maps, "/ntdll.so") != NULL;
    int ok = want == 1 ? has_unix : (want == 2 ? (has_any && !has_unix) : !has_any);
    CHECK(ok);
    if (!ok) printf("FAIL ntdll-so: want=%d has_unix=%d has_any=%d\n", want, has_unix, has_any);
}

#ifdef _WIN64
struct eos_exit_ctx { HANDLE main_h; void *main_teb; };
static DWORD WINAPI eos_exit_probe_worker(void *arg) { (void)arg; return 0; }
static DWORD WINAPI eos_exit_worker(void *arg)
{
    struct eos_exit_ctx *ctx = (struct eos_exit_ctx *)arg;
    if (WaitForSingleObject(ctx->main_h, 5000) != WAIT_OBJECT_0) { printf("FAIL eos-exit-main: wait\n"); fflush(stdout); ExitProcess(1); }
    CloseHandle(ctx->main_h);
    /* Reap + reuse check: spawn a fresh thread, then read TEB+0x340 (must stay mapped RW & 0, not PROT_NONE). */
    HANDLE p = CreateThread(NULL, 0, eos_exit_probe_worker, NULL, 0, NULL);
    if (p) { WaitForSingleObject(p, 5000); CloseHandle(p); }
    volatile unsigned char sel = *((volatile unsigned char *)ctx->main_teb + 0x340);
    if (sel != 0) { printf("FAIL eos-exit-main: sel=%u\n", (unsigned)sel); fflush(stdout); ExitProcess(1); }
    printf("ANTICHEAT OK\n");
    fflush(stdout);
    ExitProcess(0);
}
typedef LONG (WINAPI *rgn_test_fn)(DWORD, DWORD);
struct eos_altstack_ctx { rgn_test_fn fn; HANDLE ready; volatile LONG stop, res; };
static DWORD WINAPI eos_altstack_worker(void *p)
{
    struct eos_altstack_ctx *c = (struct eos_altstack_ctx *)p;
    SetEvent(c->ready);
    c->res = c->fn(13, 250);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) Sleep(1);
    return 0;
}
#endif
int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "load") && i + 2 < argc) { cmd_load(argv[i + 1], argv[i + 2]); i += 2; }
        else if (!strcmp(argv[i], "winever") && i + 1 < argc) { cmd_winever(argv[i + 1][0] == '1'); i++; }
        else if (!strcmp(argv[i], "hooks") && i + 1 < argc) { cmd_hooks(argv[i + 1][0] == '1'); i++; }
        else if (!strcmp(argv[i], "maps") && i + 1 < argc) { cmd_maps(argv[i + 1][0] == '1'); i++; }
        else if (!strcmp(argv[i], "eos-maps") && i + 1 < argc) { cmd_eos_maps(argv[i + 1][0] - '0'); i++; }
        else if (!strcmp(argv[i], "ntdll-so") && i + 1 < argc) { cmd_ntdll_so(argv[i + 1][0] - '0'); i++; }
        else if (!strcmp(argv[i], "eacpid") && i + 1 < argc) { cmd_eacpid(argv[i + 1][0] == '1'); i++; }
        else if (!strcmp(argv[i], "eacpid-plant") && i + 1 < argc) { cmd_eacpid_plant(argv[i + 1]); i++; }
        else if (!strcmp(argv[i], "launch") && i + 1 < argc) { CHECK(run(argv[i + 1], NULL) == 0); i++; }
        else if (!strcmp(argv[i], "launch-rc") && i + 2 < argc) {   /* the launcher ends with the game's exit code (review 88 L6) */
            int rc = run(argv[i + 2], NULL);
            if (rc != atoi(argv[i + 1])) { printf("FAIL launch-rc: %d\n", rc); fails++; }
            i += 2;
        }
        else if (!strcmp(argv[i], "eos-parent") && i + 2 < argc) {
            SetEnvironmentVariableA("UPLAY_ARGUMENTS", "-upc_arg \"x y\"");
            SetEnvironmentVariableA("UPC_GAME_STARTER_RUNNING", "1");
            CHECK(!linux_env("UPLAY_ARGUMENTS"));   /* the Windows environment is not the Linux one */
            CHECK(run(argv[i + 1], strcmp(argv[i + 2], "-") ? argv[i + 2] : NULL) == 0);
            i += 2;
        }
        else if (!strcmp(argv[i], "parent-listed")) {
            HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            PROCESSENTRY32 pe = { sizeof pe };
            DWORD me = GetCurrentProcessId(), parent = 0, found = 0;
            CHECK(s != INVALID_HANDLE_VALUE);
            for (BOOL ok = Process32First(s, &pe); ok; ok = Process32Next(s, &pe)) if (pe.th32ProcessID == me) parent = pe.th32ParentProcessID;
            for (BOOL ok = Process32First(s, &pe); ok; ok = Process32Next(s, &pe)) if (parent && pe.th32ProcessID == parent) found = 1;
            CloseHandle(s);
            if (!found) { printf("FAIL parent-listed: parent %lu is not in the snapshot\n", parent); fails++; }
        }
        else if (!strcmp(argv[i], "lookups") && i + 1 < argc) {   /* names no builtin has: each one a scan of every table */
            HMODULE k = GetModuleHandleA("kernel32.dll");
            for (int n = 0, end = atoi(argv[i + 1]); n < end; n++) {
                char name[48]; sprintf(name, "TitaniaNoSuchExport%d", n);
                CHECK(!GetProcAddress(k, name) && GetLastError() == ERROR_PROC_NOT_FOUND);
            }
            i++;
        }
        else if (!strcmp(argv[i], "comm")) {   /* the process's name (its original thread's), as ps shows it */
            DWORD len; char *c = slurp("Z:\\proc\\self\\comm", &len);
            if (c && len && c[len - 1] == '\n') c[len - 1] = 0;
            printf("COMM %s\n", c ? c : "(unreadable)");
        }
        else if (!strcmp(argv[i], "cmdline")) {   /* the process's own view of how it was started; the rest are its arguments */
            char m[MAX_PATH] = "", self[512] = "";
            CHECK(GetModuleFileNameA(NULL, m, sizeof m) > 0);
            intptr_t n = raw(NR_readlink, (intptr_t)"/proc/self/exe", (intptr_t)self, sizeof self - 1, 0, 0, 0);
            if (n > 0) self[n] = 0;
            printf("MODULE %s\nCMDLINE %s\nARGC %d\nSELF %s\n", m, GetCommandLineA(), argc - i - 1, self);
            break;
        }
        else if (!strcmp(argv[i], "eos-boot") && i + 2 < argc) { cmd_eos_boot(argv[i + 1][0] == '1', argv[i + 2][0] == '1'); i += 2; }
        else if (!strcmp(argv[i], "eos-game") && i + 1 < argc) {
            /* a fresh Titania process: its Windows environment comes from the Linux one */
            char v[64] = "";
            DWORD n = GetEnvironmentVariableA("UPLAY_ARGUMENTS", v, sizeof v);
            int ok = argv[i + 1][0] == '1' ? (n && !strcmp(v, "-upc_arg \"x y\"")) : (!n && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
            if (!ok) printf("FAIL eos-game: UPLAY_ARGUMENTS=%s\n", v);
            /* bug: the inherited TITANIA_SPAWN_FD=3 made this process map and close descriptor 3, a file of the
             * program that started it (F_GETFD: still open). Only 0 or FD_CLOEXEC means open: with Syscall User
             * Dispatch on, "syscall" is a Windows system call and its NTSTATUS must not pass for an open descriptor */
            intptr_t fl = raw(NR_fcntl, 3, 1, 0, 0, 0, 0);
            if (fl != 0 && fl != 1) { printf("FAIL eos-game: descriptor 3 was closed (F_GETFD %ld)\n", (long)fl); ok = 0; }
            return ok ? 42 : 1;
        }
        else if (!strcmp(argv[i], "eos-exit-main")) {
#ifdef _WIN64
            static struct eos_exit_ctx ctx;
            ctx.main_teb = NtCurrentTeb();
            CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &ctx.main_h, SYNCHRONIZE, FALSE, 0));
            HANDLE w = CreateThread(NULL, 0, eos_exit_worker, &ctx, 0, NULL);
            CHECK(w != NULL);
            if (!fails) { CloseHandle(w); ExitThread(0); }
#endif
        }
        else if (!strcmp(argv[i], "eos-altstack-susp")) {
#ifdef _WIN64
            rgn_test_fn p_region = (rgn_test_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
            CHECK(p_region != NULL);
            if (p_region) {
                struct eos_altstack_ctx ax = { p_region, CreateEventA(NULL, TRUE, FALSE, NULL), 0, -1 };
                HANDLE w = CreateThread(NULL, 0, eos_altstack_worker, &ax, 0, NULL);
                CHECK(w != NULL && ax.ready != NULL);
                if (w && ax.ready) {
                    CHECK(WaitForSingleObject(ax.ready, 5000) == WAIT_OBJECT_0);
                    Sleep(30);
                    LONG busy0 = p_region(3, 0), stops0 = p_region(2, 0);
                    DWORD t0 = GetTickCount();
                    DWORD sc = SuspendThread(w);
                    DWORD dt = GetTickCount() - t0;
                    LONG busy1 = p_region(3, 0), stops1 = p_region(2, 0);
                    CHECK(sc == 0);
                    CHECK(ResumeThread(w) == 1);
                    InterlockedExchange(&ax.stop, 1);
                    CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0);
                    CHECK(ax.res == 0);
                    CHECK(busy1 - busy0 > 5 && stops1 == stops0 && dt >= 100);
                    if (busy1 - busy0 <= 5 || stops1 != stops0 || dt < 100)
                        printf("FAIL eos-altstack-susp: busy=%ld stops=%ld dt=%lu res=%ld\n",
                               (long)(busy1 - busy0), (long)(stops1 - stops0), (unsigned long)dt, (long)ax.res);
                }
                if (w) CloseHandle(w);
                if (ax.ready) CloseHandle(ax.ready);
            }
#endif
        }
        else if (!strcmp(argv[i], "nt2unix")) {
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
            typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
            typedef LONG (WINAPI *nt2u_fn)(const OA_ *, char *, ULONG *, UINT);
            nt2u_fn p_nt2u = (nt2u_fn)(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
            CHECK(p_nt2u != NULL);
            if (p_nt2u) {
                static const WCHAR path_w[] = L"\\??\\C:\\Windows";
                US_ us = { (USHORT)(sizeof(path_w) - sizeof(WCHAR)), (USHORT)sizeof(path_w), (WCHAR *)path_w };
                OA_ oa = { (ULONG)sizeof(OA_), NULL, &us, 0x40, NULL, NULL };
                char buf[512] = "";
                ULONG sz = sizeof buf;
                LONG st = p_nt2u(&oa, buf, &sz, 1 /* FILE_OPEN */);
                CHECK(st == 0 && sz == strlen(buf) + 1 && buf[0] == '/');
#ifdef _WIN64
                typedef LONG (WINAPI *ucall_fn)(UINT64, unsigned, void *);
                ucall_fn p_uc = (ucall_fn)(void *)GetProcAddress(nt, "__wine_unix_call");
                UINT64 *p_uh = (UINT64 *)(void *)GetProcAddress(nt, "__wine_unixlib_handle");
                CHECK(p_uc != NULL && p_uh != NULL && *p_uh != 0);
                if (p_uc && p_uh && *p_uh) {
                    struct { const OA_ *attr; char *name; ULONG *size; UINT disposition; } args = { &oa, buf, &sz, 1 };
                    char buf2[512] = "";
                    ULONG sz2 = sizeof buf2;
                    args.name = buf2;
                    args.size = &sz2;
                    LONG st2 = p_uc(*p_uh, 0xd, &args);
                    CHECK(st2 == 0 && sz2 == sz && !strcmp(buf2, buf));
                }
                DWORD64 ib = 0;
                CHECK(RtlLookupFunctionEntry((DWORD64)(uintptr_t)p_nt2u, &ib, NULL) != NULL);
#endif
            }
        }
        else if (!strcmp(argv[i], "be-game")) {
            char orig[MAX_PATH] = "", self[MAX_PATH];
            GetModuleFileNameA(NULL, self, MAX_PATH);
            if (!GetEnvironmentVariableA("PROTON_ORIG_LAUNCHER_NAME", orig, MAX_PATH)) printf("BE GAME direct %s\n", strrchr(self, '\\') + 1);
            else {
                const char *base = strrchr(orig, '\\');
                CHECK(base && !_stricmp(base + 1, "be_launcher.exe") && GetFileAttributesA(orig) != INVALID_FILE_ATTRIBUTES);
                CHECK(!_stricmp(strrchr(self, '\\') + 1, "be_game.exe"));
                /* the launcher's arguments, then BEArg */
                CHECK(argc == i + 5 && !strcmp(argv[i + 1], "one") && !strcmp(argv[i + 2], "two words") && !strcmp(argv[i + 3], "-be") && !strcmp(argv[i + 4], "7"));
                if (!fails) printf("BE GAME via belauncher\n");
                /* review 88 L6: the game restarts through its launcher (the variable inherited): belauncher again */
                char rl[8];
                if (!fails && GetEnvironmentVariableA("TT_BE_RELAUNCH", rl, sizeof rl)) {
                    SetEnvironmentVariableA("TT_BE_RELAUNCH", NULL);
                    char cmd[MAX_PATH + 64];
                    snprintf(cmd, sizeof cmd, "\"%s\" be-game one \"two words\"", orig);
                    fflush(stdout);
                    int rc = run(cmd, NULL);
                    if (rc != 33) { printf("FAIL relaunch: %d\n", rc); fails++; }
                }
            }
            fflush(stdout);
            return fails ? fails : orig[0] ? 33 : 0;   /* via belauncher a code of its own: the launcher must end with it */
        }
        else { printf("FAIL: bad command %s\n", argv[i]); fails++; }
    }
    if (!fails) printf("ANTICHEAT OK\n");
    fflush(stdout);
    return fails;
}
