/* LoadLibrary and the loader lock (LONG-9, PRACE-1), and what stays of a DLL (W17-15, LSR-1, LSR-2, W11-2, LDR3-4). What is expected of
 * Windows is recorded on Windows 11 26100 (run 1: q1440.unload.*, run 17: q1440.load.inside.*, run 26: q1440.dtlc.frees_itself_*). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static char here[MAX_PATH], tmp[MAX_PATH];
static LONG attaches, detaches;
static int free_self, answer = TRUE;
static BOOL freed[2];
__declspec(dllexport) BOOL llk_note(HMODULE h, DWORD reason)   /* the DllMain of test_loader_lock_dll.dll */
{
    if (reason == DLL_PROCESS_DETACH) InterlockedIncrement(&detaches);
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    InterlockedIncrement(&attaches);
    for (int i = 0; i < free_self; i++) freed[i] = FreeLibrary(h);
    return answer;
}
static char *at(char (*p)[2 * MAX_PATH], const char *name) { snprintf(*p, sizeof *p, "%s\\%s", tmp, name); return *p; }
static void copy(const char *from, const char *to)
{
    char src[2 * MAX_PATH], dst[2 * MAX_PATH];
    snprintf(src, sizeof src, "%s\\%s", here, from);
    if (!CopyFileA(src, at(&dst, to), FALSE)) { printf("FAIL: copy %s: %lu\n", dst, GetLastError()); exit(1); }
}
static int is_there(const char *name) { char p[2 * MAX_PATH]; return GetFileAttributesA(at(&p, name)) != INVALID_FILE_ATTRIBUTES; }
static void make(const char *name)
{
    char p[2 * MAX_PATH];
    HANDLE f = CreateFileA(at(&p, name), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", p, GetLastError());
    CloseHandle(f);
}
static int images(void)   /* how many images there are, in a list or not */
{
    MEMORY_BASIC_INFORMATION b;
    int n = 0;
    for (BYTE *a = NULL; VirtualQuery(a, &b, sizeof b); a = (BYTE *)b.BaseAddress + b.RegionSize) n += b.State == MEM_COMMIT && b.AllocationBase == b.BaseAddress && b.AllocationProtect && b.Type != MEM_PRIVATE;
    return n;
}

/* ---- load: load_pause.so stops the load of a file with "llk_slow" in its name where the loader maps it ---- */
typedef struct { const char *name; HMODULE m; DWORD error; HANDLE thread; } load_job;
static DWORD WINAPI load_it(void *p)
{
    load_job *j = p;
    char path[2 * MAX_PATH];
    j->m = LoadLibraryA(at(&path, j->name));
    j->error = GetLastError();
    return 0;
}
static DWORD WINAPI nothing(void *p) { return p != NULL; }
static void start(load_job *j, const char *name)   /* until the loader maps the file */
{
    char p[2 * MAX_PATH];
    *j = (load_job){ .name = name };
    DeleteFileA(at(&p, "go")); DeleteFileA(at(&p, "reached"));
    make("arm");
    j->thread = CreateThread(NULL, 0, load_it, j, 0, NULL);
    for (int i = 0; i < 5000 && !is_there("reached"); i++) Sleep(1);
    CHECK(is_there("reached"), "%s was not mapped", name);
}
static void end(load_job *j) { CHECK(WaitForSingleObject(j->thread, 5000) == WAIT_OBJECT_0, "%s: the load does not end", j->name); CloseHandle(j->thread); }
static void gone(const char *name, int images_before)
{
    char p[2 * MAX_PATH];
    CHECK(!GetModuleHandleA(name), "%s is still loaded", name);
    CHECK(DeleteFileA(at(&p, name)), "%s is still in use: %lu", name, GetLastError());
    CHECK(images() == images_before, "%s: %d images, %d before", name, images(), images_before);
}
static void load(void)
{
    LONG (WINAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    LONG (WINAPI *unlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG_PTR cookie = 0;
    load_job a, b = { .name = "llk_slow2.dll" };
    copy("test_loader_lock_dll.dll", "llk_slow1.dll"); copy("test_loader_lock_dll.dll", "llk_slow2.dll"); copy("test_loader_lock_dll.dll", "llk_slow3.dll");
    LoadLibraryA("version.dll");
    int n = images();

    start(&a, "llk_slow1.dll");
    HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "a thread cannot start and end while another one loads a DLL");
    CloseHandle(t);
    CHECK(!GetModuleHandleA("llk_slow1.dll") && !attaches, "the DLL is there before it is mapped");
    make("go"); end(&a);
    CHECK(a.m && a.m == GetModuleHandleA("llk_slow1.dll") && attaches == 1, "loaded: %p, error %lu, %ld attaches", (void *)a.m, a.error, attaches);
    CHECK(FreeLibrary(a.m) && detaches == 1, "%ld detaches", detaches);
    gone("llk_slow1.dll", n);
    if (fails) return;   /* (without the repair the rest stands still) */

    /* two threads load one file */
    attaches = detaches = 0;
    start(&a, "llk_slow2.dll");
    b.thread = CreateThread(NULL, 0, load_it, &b, 0, NULL);
    CHECK(WaitForSingleObject(b.thread, 30) == WAIT_TIMEOUT, "the second load was not in time for this test");
    make("go"); end(&a); end(&b);
    CHECK(a.m && a.m == b.m && attaches == 1, "one file twice at once: %p and %p, errors %lu and %lu, %ld attaches", (void *)a.m, (void *)b.m, a.error, b.error, attaches);
    CHECK(FreeLibrary(a.m) && GetModuleHandleA("llk_slow2.dll") == a.m && !detaches && FreeLibrary(a.m) && detaches == 1, "two references, %ld detaches", detaches);
    gone("llk_slow2.dll", n);

    /* the second one overtakes: it has the lock and maps the file itself */
    char p[2 * MAX_PATH];
    attaches = detaches = 0;
    start(&a, "llk_slow3.dll");
    CHECK(!lock(0, NULL, &cookie), "LdrLockLoaderLock");
    HMODULE m = LoadLibraryA(at(&p, "llk_slow3.dll"));
    CHECK(m && attaches == 1, "overtaken: %p, error %lu, %ld attaches", (void *)m, GetLastError(), attaches);
    make("go");
    CHECK(WaitForSingleObject(a.thread, 30) == WAIT_TIMEOUT, "the load does not wait for the loader lock");
    unlock(0, cookie); end(&a);
    CHECK(a.m == m && attaches == 1, "overtaken: %p and %p, error %lu, %ld attaches", (void *)a.m, (void *)m, a.error, attaches);
    CHECK(FreeLibrary(m) && GetModuleHandleA("llk_slow3.dll") == m && FreeLibrary(m) && detaches == 1, "overtaken: two references, %ld detaches", detaches);
    gone("llk_slow3.dll", n);

    /* a DLL that needs one that is not there leaves nothing */
    static char data[4 << 20];
    DWORD got = 0;
    snprintf(p, sizeof p, "%s\\test_loader_lock_dll.dll", here);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, data, sizeof data, &got, NULL); CloseHandle(f);
    int changed = 0;
    for (DWORD i = 0; i + 12 < got; i++) if (!_strnicmp(data + i, "version.dll", 12)) { memcpy(data + i, "llkmiss.dll", 11); changed++; }
    CHECK(changed && got < sizeof data, "the import's name");
    f = CreateFileA(at(&p, "llk_slow4.dll"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, data, got, &got, NULL); CloseHandle(f);
    attaches = detaches = 0;
    start(&a, "llk_slow4.dll");
    make("go"); end(&a);
    CHECK(!a.m && a.error == ERROR_MOD_NOT_FOUND && !attaches && !detaches, "a DLL is missing: %p, error %lu", (void *)a.m, a.error);
    gone("llk_slow4.dll", n);
}

/* ---- scan: another architecture's file beside the program, named as a system DLL (LSR-1), and a 32-bit .NET file (LSR-2) ---- */
static void other(const char *to, int net)
{
    static BYTE data[4 << 20];
    char p[2 * MAX_PATH];
    DWORD n = 0;
    snprintf(p, sizeof p, "%s\\test_loader_lock_dll.dll", here);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, data, sizeof data, &n, NULL); CloseHandle(f);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(data + ((IMAGE_DOS_HEADER *)data)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    IMAGE_DATA_DIRECTORY dirs[16];
    memcpy(dirs, nt->OptionalHeader.DataDirectory, sizeof dirs);
    dirs[14] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
    if (net) {   /* IL only */
        dirs[1] = dirs[14];
        dirs[14] = (IMAGE_DATA_DIRECTORY){ s->VirtualAddress, 72 };
        memset(data + s->PointerToRawData, 0, 72);
        data[s->PointerToRawData] = 72; data[s->PointerToRawData + 16] = 1;
    }
    data[0x3A] = 'n';
#ifdef _WIN64
    IMAGE_NT_HEADERS32 *o = (IMAGE_NT_HEADERS32 *)nt;
    o->FileHeader.Machine = IMAGE_FILE_MACHINE_I386; o->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    o->OptionalHeader.NumberOfRvaAndSizes = 16;
    memcpy(o->OptionalHeader.DataDirectory, dirs, sizeof dirs);
#else
    IMAGE_NT_HEADERS64 *o = (IMAGE_NT_HEADERS64 *)nt;
    o->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64; o->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    memmove((BYTE *)s + 16, s, nt->FileHeader.NumberOfSections * sizeof *s);
    o->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    o->OptionalHeader.NumberOfRvaAndSizes = 16;
    memcpy(o->OptionalHeader.DataDirectory, dirs, sizeof dirs);
#endif
    f = CreateFileA(at(&p, to), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(n && n < sizeof data && WriteFile(f, data, n, &n, NULL), "%s: %lu", p, GetLastError());
    CloseHandle(f);
}
static void scan(void)
{
    char p[2 * MAX_PATH];
    CreateDirectoryA(at(&p, "llk_scan"), NULL);
    CreateDirectoryA(at(&p, "cur"), NULL);
    other("llk_scan\\version.dll", 0);
    copy("test_loader_lock_dll.dll", "llk_importer.dll");
    SetDllDirectoryA(at(&p, "llk_scan"));
    HMODULE m = LoadLibraryA(at(&p, "llk_importer.dll"));
    CHECK(m && GetProcAddress(GetModuleHandleA("version.dll"), "VerQueryValueA"), "the importer: %p, error %lu", (void *)m, GetLastError());
    CHECK(!is_there("imports_read"), "the imports of a file that is not loaded were read");
    /* a program that finds a file of the other architecture first goes on, a 64-bit one takes a 32-bit .NET file */
    other("llk_scan\\llk_net.dll", 1); copy("test_loader_2_dep.dll", "cur\\llk_net.dll");
    char path[4 * MAX_PATH];
    snprintf(path, sizeof path, "%s;C:\\windows\\system32", at(&p, "cur"));
    SetEnvironmentVariableA("PATH", path);
    m = LoadLibraryA("llk_net.dll");
    CHECK(m && (((const char *)m)[0x3A] == 'n') == (sizeof(void *) == 8), "the .NET file: %p, error %lu", (void *)m, GetLastError());
}

/* ---- stay ---- */
typedef struct { void *base; SIZE_T size; ULONG seq, stamp, sum; WCHAR name[32]; ULONG version[2]; } unload_event;
static int in_ring(const WCHAR *name)
{
    unload_event *(WINAPI *get)(void) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetUnloadEventTrace");
    for (int i = 0; i < 64; i++) if (!lstrcmpiW(get()[i].name, name)) return 1;
    return 0;
}
static void stay(void)
{
    char p[2 * MAX_PATH], dir[MAX_PATH], wow[MAX_PATH + 40];
    /* user32, gdi32 and win32u are never unloaded */
    CHECK(!GetModuleHandleA("user32.dll") && !GetModuleHandleA("gdi32.dll"), "the test itself needs user32 or gdi32");
    static const struct { const char *name; const WCHAR *wide; } kept[] = { { "win32u.dll", L"win32u.dll" }, { "gdi32.dll", L"gdi32.dll" }, { "user32.dll", L"user32.dll" } };
    for (int i = 0; i < 3; i++) for (int again = 0; again < 2; again++) {
        HMODULE m = LoadLibraryA(kept[i].name);
        CHECK(m && FreeLibrary(m) && GetModuleHandleA(kept[i].name) == m, "%s went with FreeLibrary", kept[i].name);
        CHECK(!in_ring(kept[i].wide), "%s is among the unloaded DLLs", kept[i].name);
    }
    HMODULE v = LoadLibraryA("version.dll");
    CHECK(v && FreeLibrary(v) && !GetModuleHandleA("version.dll") && in_ring(L"version.dll"), "version.dll stays");

    /* a DLL that frees itself in DLL_PROCESS_ATTACH gets no DLL_PROCESS_DETACH */
    copy("test_loader_lock_dll.dll", "llk_self.dll");
    for (int how = 0; how < 3; how++) {
        attaches = detaches = 0; freed[0] = freed[1] = 7;
        free_self = how == 1 ? 2 : 1; answer = how != 2;
        SetLastError(77);
        HMODULE m = LoadLibraryA(at(&p, "llk_self.dll"));
        const DWORD e = GetLastError();
        CHECK(how == 2 ? !m && e == ERROR_DLL_INIT_FAILED : m != NULL, "%d: LoadLibrary %p, error %lu", how, (void *)m, e);
        CHECK(freed[0] == TRUE && freed[1] == (how == 1 ? FALSE : 7), "%d: FreeLibrary in ATTACH: %d, %d", how, freed[0], freed[1]);
        CHECK(attaches == 1 && !detaches, "%d: %ld attaches, %ld detaches", how, attaches, detaches);
        CHECK(!GetModuleHandleA("llk_self.dll") && GetLastError() == ERROR_MOD_NOT_FOUND, "%d: it is still there", how);
    }
    free_self = 0; answer = FALSE; attaches = detaches = 0;   /* one that only refuses gets it, as before */
    CHECK(!LoadLibraryA(at(&p, "llk_self.dll")) && GetLastError() == ERROR_DLL_INIT_FAILED && attaches == 1 && detaches == 1, "refused: %ld attaches, %ld detaches", attaches, detaches);
    answer = TRUE; attaches = detaches = 0;
    HMODULE m = LoadLibraryA(at(&p, "llk_self.dll"));
    CHECK(m && FreeLibrary(m) && attaches == 1 && detaches == 1, "loaded once more: %ld attaches, %ld detaches", attaches, detaches);

    /* the 32-bit DLLs of Windows by their path */
    static const char *const names[] = { "ddraw.dll", "wbem\\wbemprox.dll", "user32.dll" };
    GetWindowsDirectoryA(dir, sizeof dir);
    for (int i = 0; i < 3; i++) {
        snprintf(wow, sizeof wow, "%s\\SysWOW64\\%s", dir, names[i]);
        SetLastError(77);
        m = LoadLibraryA(wow);
        const DWORD e = GetLastError();
        if (sizeof(void *) == 8) CHECK(!m && e == ERROR_BAD_EXE_FORMAT && !GetModuleHandleA(wow), "%s: %p, error %lu, GetModuleHandle %p", wow, (void *)m, e, (void *)GetModuleHandleA(wow));
        else CHECK(m && GetModuleHandleA(wow) == m, "%s: %p, error %lu", wow, (void *)m, e);
        snprintf(p, sizeof p, "%s\\System32\\%s", dir, names[i]);
        HMODULE s = LoadLibraryA(p);
        CHECK(s && GetModuleHandleA(p) == s && (sizeof(void *) == 8 || s == m), "%s: %p, error %lu", p, (void *)s, GetLastError());
    }
}

/* ---- first: the first reads of the export directory of a system DLL by several threads at once: no exception ---- */
static LONG faults, at_gate, round_no;
static BYTE *volatile export_page, *volatile data_page;
static volatile BYTE sink;
static LONG CALLBACK count_faults(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&faults);
    Sleep(1);
    return EXCEPTION_CONTINUE_EXECUTION;
}
enum { READERS = 4 };
static DWORD WINAPI reader(void *p)
{
    for (LONG r = 1; ; r++) {
        InterlockedIncrement(&at_gate);
        LONG now;
        while ((now = InterlockedCompareExchange(&round_no, 0, 0)) >= 0 && now < r) YieldProcessor();
        if (now < 0) return 0;
        sink = *((ULONG_PTR)p & 1 ? data_page : export_page);
    }
}
static void first(void)
{
    static const char *const dlls[] = { "version", "winmm", "ws2_32", "advapi32", "shlwapi", "crypt32", "wintrust", "winhttp", "wininet", "iphlpapi", "dnsapi", "setupapi", "cfgmgr32",
        "psapi", "dbghelp", "imagehlp", "userenv", "netapi32", "secur32", "bcrypt", "ncrypt", "rpcrt4", "ole32", "oleaut32", "combase", "propsys", "shell32", "comdlg32", "comctl32",
        "uxtheme", "dwmapi", "imm32", "msimg32", "usp10", "gdiplus", "dsound", "dinput", "dinput8", "xinput1_4", "xinput1_3", "xinput9_1_0", "ddraw", "d2d1", "dwrite", "wtsapi32", "powrprof",
        "hid", "mpr", "msacm32", "avrt", "ksuser", "mfplat", "mfreadwrite", "mf", "quartz", "wldap32", "msi", "cabinet", "normaliz", "winspool.drv" };
    HANDLE t[READERS];
    void *v = AddVectoredExceptionHandler(1, count_faults);
    for (int i = 0; i < READERS; i++) t[i] = CreateThread(NULL, 0, reader, (void *)(ULONG_PTR)i, 0, NULL);
    int n = 0;
    for (size_t i = 0; i < sizeof dlls / sizeof *dlls; i++) {
        BYTE *m = (BYTE *)LoadLibraryA(dlls[i]);
        if (!m) continue;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
        IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
        export_page = data_page = m + nt->OptionalHeader.DataDirectory[0].VirtualAddress;
        for (int k = 0; k < nt->FileHeader.NumberOfSections; k++) if (!memcmp(s[k].Name, ".data", 6)) data_page = m + s[k].VirtualAddress + s[k].Misc.VirtualSize - 8;
        while (InterlockedCompareExchange(&at_gate, 0, READERS) != READERS) SwitchToThread();
        InterlockedIncrement(&round_no);
        n++;
    }
    while (InterlockedCompareExchange(&at_gate, 0, READERS) != READERS) SwitchToThread();
    InterlockedExchange(&round_no, -1);
    WaitForMultipleObjects(READERS, t, TRUE, 5000);
    RemoveVectoredExceptionHandler(v);
    CHECK(n > 40 && !faults, "%d DLLs, %ld access violations", n, faults);
}

/* ---- speed: for the measurements ---- */
static LONG longest, stop_starts;
static DWORD WINAPI starts(void *p)
{
    LARGE_INTEGER a, b, f;
    QueryPerformanceFrequency(&f);
    while (!stop_starts) {
        QueryPerformanceCounter(&a);
        HANDLE t = CreateThread(NULL, 0, nothing, p, 0, NULL);
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
        QueryPerformanceCounter(&b);
        LONG us = (LONG)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart);
        if (us > longest) longest = us;
    }
    return 0;
}
static void speed(const char *dll, int n, int threads)   /* a path, or the name of a file of the tests */
{
    char p[2 * MAX_PATH];
    HANDLE t = NULL;
    if (strchr(dll, '\\')) snprintf(p, sizeof p, "%s", dll); else { copy(dll, "llk_speed.dll"); at(&p, "llk_speed.dll"); }
    if (threads) { t = CreateThread(NULL, 0, starts, NULL, 0, NULL); Sleep(20); longest = 0; }
    LARGE_INTEGER a, b, f;
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    for (int i = 0; i < n; i++) {
        HMODULE m = LoadLibraryA(p);
        if (!i) { QueryPerformanceCounter(&b); printf("the first load: %ld us\n", (long)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart)); }
        CHECK(m, "error %lu", GetLastError()); FreeLibrary(m);
    }
    if (t) {   /* (a start that still waits counts too) */
        stop_starts = 1;
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the thread does not end"); CloseHandle(t);
        printf("longest start and end of a thread: %ld us\n", longest);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    char base[MAX_PATH];
    GetModuleFileNameA(NULL, here, sizeof here);
    *strrchr(here, '\\') = 0;
    if (argc > 2 && strcmp(what, "speed")) snprintf(tmp, sizeof tmp, "Z:%s", argv[2]);   /* $LLK_DIR */
    else {
        GetTempPathA(sizeof base, base);
        snprintf(tmp, sizeof tmp, "%sllk_%lu", base, GetCurrentProcessId());
        CreateDirectoryA(tmp, NULL);
    }
    for (char *c = tmp; *c; c++) if (*c == '/') *c = '\\';
    if (!strcmp(what, "load") && argc > 2) load();
    else if (!strcmp(what, "scan") && argc > 2) scan();
    else if (!strcmp(what, "stay")) stay();
    else if (!strcmp(what, "first")) first();
    else if (!strcmp(what, "speed") && argc > 4) speed(argv[2], atoi(argv[3]), atoi(argv[4]));
    else { printf("load DIR, scan DIR, stay, first or speed DLL ROUNDS THREADS\n"); return 2; }
    printf("LOADER LOCK %s %s\n", what, fails ? "FAILED" : "OK");
    return fails != 0;
}
