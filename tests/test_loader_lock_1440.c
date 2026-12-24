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
static const char *load_inside;   /* DLL_PROCESS_ATTACH of llk_outer.dll loads this one */
static HMODULE inside;
__declspec(dllexport) BOOL llk_note(HMODULE h, DWORD reason)   /* the DllMain of test_loader_lock_dll.dll */
{
    if (reason == DLL_PROCESS_DETACH) InterlockedIncrement(&detaches);
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    InterlockedIncrement(&attaches);
    for (int i = 0; i < free_self; i++) freed[i] = FreeLibrary(h);
    if (load_inside && h == GetModuleHandleA("llk_outer.dll")) inside = LoadLibraryA(load_inside);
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

/* ---- fixed: a DLL without relocations has one place: no load may find it taken by another load of the same file (LLR-1) ---- */
static void change(const char *from, const char *to, int stripped, const char *dll, const char *function)   /* a copy that imports `function` of `dll` */
{
    static char data[1 << 20];
    char p[2 * MAX_PATH];
    DWORD n = 0;
    snprintf(p, sizeof p, "%s\\%s", here, from);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, data, sizeof data, &n, NULL); CloseHandle(f);
    CHECK(n && n < sizeof data, "%s: %lu", p, GetLastError());
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(data + ((IMAGE_DOS_HEADER *)data)->e_lfanew);
    if (stripped) nt->FileHeader.Characteristics |= IMAGE_FILE_RELOCS_STRIPPED;
    int changed = 0;
    for (DWORD i = 0; dll && i + 24 < n; i++) {
        if (!_strnicmp(data + i, "version.dll", 12)) { strcpy(data + i, dll); changed |= 1; }
        if (!strcmp(data + i, "GetFileVersionInfoSizeA")) { strcpy(data + i, function); changed |= 2; }
    }
    CHECK(!dll || changed == 3, "the import: %d", changed);
    f = CreateFileA(at(&p, to), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(f, data, n, &n, NULL), "%s: %lu", p, GetLastError()); CloseHandle(f);
}
static LONG (WINAPI *ldr_lock)(ULONG, ULONG *, ULONG_PTR *);
static LONG (WINAPI *ldr_unlock)(ULONG, ULONG_PTR);
static ULONG_PTR lock_now(int *was_free)   /* the loader lock at once if the load that stands does not hold it; else that load goes on first */
{
    ULONG_PTR cookie = 0;
    ULONG got = 0;
    LONG s = ldr_lock(2 /* only try */, &got, &cookie);
    *was_free = !s && got == 1;
    if (!*was_free) { make("go"); s = ldr_lock(0, NULL, &cookie); }
    CHECK(!s, "LdrLockLoaderLock: %lx", s);
    return cookie;
}
static void fixed(void)
{
    char p[2 * MAX_PATH], outer[2 * MAX_PATH];
    LoadLibraryA("version.dll");
    SetDllDirectoryA(tmp);
    change("test_loader_lock_fix.dll", "llk_slow.fx", 1, NULL, NULL);
    for (int how = 0; how < 3; how++) {   /* the second load: LoadLibrary, an import, LoadLibrary in a DllMain */
        load_job a;
        int was_free;
        attaches = detaches = 0; inside = NULL;
        if (how == 1) change("test_loader_lock_dll.dll", "llk_outer.dll", 0, "llk_slow.fx", "llk_version");
        if (how == 2) copy("test_loader_lock_dll.dll", "llk_outer.dll");
        start(&a, "llk_slow.fx");
        ULONG_PTR cookie = lock_now(&was_free);
        load_inside = how == 2 ? at(&p, "llk_slow.fx") : NULL;
        HMODULE m = LoadLibraryA(at(&outer, how ? "llk_outer.dll" : "llk_slow.fx"));
        const DWORD e = GetLastError();
        load_inside = NULL;
        if (was_free) make("go");
        ldr_unlock(0, cookie); end(&a);
        HMODULE f = GetModuleHandleA("llk_slow.fx");
        CHECK(m && f && a.m == f && (how != 0 || m == f) && (how != 2 || inside == f) && (ULONG_PTR)f == 0x6a000000,
              "without relocations, %d: %p, error %lu; %p, error %lu; %p; %p", how, (void *)m, e, (void *)a.m, a.error, (void *)inside, (void *)f);
        CHECK(attaches == 1 + (how > 0), "without relocations, %d: %ld attaches", how, attaches);
        if (m) FreeLibrary(m);
        if (inside) FreeLibrary(inside);
        if (a.m) FreeLibrary(a.m);
        CHECK(!GetModuleHandleA("llk_slow.fx") && detaches == attaches, "without relocations, %d: it stays, %ld detaches", how, detaches);
    }
}

/* ---- links: one file with several names is one module, whatever name each load gives (LLR-2) ---- */
enum { LOADERS = 6 };
static HANDLE go_on[LOADERS], loaded;
static HMODULE got_module[LOADERS];
static LONG busy, over;
static DWORD WINAPI link_loader(void *n)
{
    const ULONG_PTR k = (ULONG_PTR)n;
    char p[2 * MAX_PATH];
    at(&p, k & 1 ? "llk_two.dll" : "llk_one.dll");
    while (!WaitForSingleObject(go_on[k], 5000) && !over) {
        got_module[k] = LoadLibraryA(p);
        if (!InterlockedDecrement(&busy)) SetEvent(loaded);
    }
    return 0;
}
static void links(void)
{
    char p[2 * MAX_PATH], q[2 * MAX_PATH];
    static const char *const names[] = { "llk_slow1.dll", "llk_two.dll", "llk_three.dll" };
    LoadLibraryA("version.dll");
    copy("test_loader_lock_dll.dll", names[0]);
    for (int i = 1; i < 3; i++) CHECK(CreateHardLinkA(at(&p, names[i]), at(&q, names[0]), NULL), "CreateHardLink: %lu", GetLastError());

    /* the first load has mapped the file (nobody may write to it any more) and waits for the loader lock; two others come under the lock */
    load_job a;
    int was_free;
    start(&a, names[0]);
    ULONG_PTR cookie = lock_now(&was_free);
    if (was_free) make("go");
    DWORD e = 0;
    for (int i = 0; i < 4000; i++) {
        HANDLE f = CreateFileA(at(&p, names[1]), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) { e = GetLastError(); break; }
        CloseHandle(f); Sleep(1);
    }
    CHECK(e == ERROR_SHARING_VIOLATION, "the file of a mapped image can be written: %lu", e);
    HMODULE b = LoadLibraryA(at(&p, names[1])), c = LoadLibraryA(at(&p, names[2])), h = GetModuleHandleA(at(&p, names[2]));
    ldr_unlock(0, cookie); end(&a);
    CHECK(a.m && a.m == b && b == c && c == h && attaches == 1, "one file, three names: %p, %p, %p, GetModuleHandle %p, %ld attaches", (void *)a.m, (void *)b, (void *)c, (void *)h, attaches);
    FreeLibrary(a.m); FreeLibrary(b);
    CHECK(!detaches && FreeLibrary(c) && detaches == 1 && !GetModuleHandleA(at(&p, names[0])) && !GetModuleHandleA(at(&p, names[1])), "%ld detaches", detaches);
    for (int i = 0; i < 3; i++) CHECK(DeleteFileA(at(&p, names[i])), "%s is still in use: %lu", names[i], GetLastError());

    /* six threads, two names, for a second */
    copy("test_loader_lock_dll.dll", "llk_one.dll");
    CHECK(CreateHardLinkA(at(&p, "llk_two.dll"), at(&q, "llk_one.dll"), NULL), "CreateHardLink: %lu", GetLastError());
    HANDLE t[LOADERS];
    loaded = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (ULONG_PTR i = 0; i < LOADERS; i++) { go_on[i] = CreateEventA(NULL, FALSE, FALSE, NULL); t[i] = CreateThread(NULL, 0, link_loader, (void *)i, 0, NULL); }
    int rounds = 0, wrong = 0;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 1000; rounds++) {
        attaches = detaches = 0; busy = LOADERS;
        for (int i = 0; i < LOADERS; i++) SetEvent(go_on[i]);
        if (WaitForSingleObject(loaded, 5000)) { CHECK(0, "the loads do not end"); return; }
        int same = attaches == 1;
        for (int i = 0; i < LOADERS; i++) same &= got_module[i] && got_module[i] == got_module[0];
        for (int i = 0; i < LOADERS; i++) if (got_module[i]) FreeLibrary(got_module[i]);
        wrong += !same || detaches != 1;
    }
    over = 1;
    for (int i = 0; i < LOADERS; i++) SetEvent(go_on[i]);
    WaitForMultipleObjects(LOADERS, t, TRUE, 5000);
    CHECK(rounds > 20 && !wrong, "one file, two names, six threads: %d of %d rounds with more than one module", wrong, rounds);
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
    if (sizeof(void *) == 8) other("llk_wow.dll", 0);   /* (a new prefix has them only once a 32-bit program has run) */
    for (int i = 0; i < 3 && sizeof(void *) == 8; i++) {
        snprintf(wow, sizeof wow, "%s\\SysWOW64\\%s", dir, names[i]);
        CHECK(CopyFileA(at(&p, "llk_wow.dll"), wow, TRUE) || GetLastError() == ERROR_FILE_EXISTS, "%s: %lu", wow, GetLastError());
    }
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

/* ---- tools: regsvr32 and rundll32 of both architectures with a DLL of each: the 64-bit one leaves a 32-bit DLL to that of SysWOW64 (LLR-3) ---- */
static DWORD run(const char *line)
{
    char l[4 * MAX_PATH];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 12345;
    snprintf(l, sizeof l, "%s", line);
    if (!CreateProcessA(NULL, l, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "%s: %lu", line, GetLastError()); return code; }
    CHECK(!WaitForSingleObject(pi.hProcess, 10000), "%s does not end", line);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static void tools(const char *other_dll)
{
    char win[MAX_PATH], dll[2][MAX_PATH + 40], l[4 * MAX_PATH];   /* [0]: 32 bits, [1]: 64 bits */
    const int own = sizeof(void *) == 8;
    const char *const sys[2] = { "SysWOW64", own ? "System32" : "Sysnative" };
    GetWindowsDirectoryA(win, sizeof win);
    snprintf(dll[own], sizeof dll[own], "%s\\test_loader_lock_dll.dll", here);
    snprintf(dll[!own], sizeof dll[!own], "%s", other_dll);
    for (int i = 0; i < 2; i++) {   /* the second time after the 32-bit program has run */
        snprintf(l, sizeof l, "%s\\%s\\regsvr32.exe /s %s\\SysWOW64\\quartz.dll", win, sys[1], win);
        DWORD c = run(l);
        CHECK(c == 0, "%s: %lu", l, c);
        for (int prog = 0; prog < 2 && !i; prog++) for (int d = 0; d < 2; d++) {
            const int loads = d <= prog;   /* a 32-bit program has nobody for a 64-bit DLL */
            snprintf(l, sizeof l, "%s\\%s\\regsvr32.exe /s /i:\"bits \\\"%d\\\" \" \"%s\"", win, sys[prog], d ? 8 : 4, dll[d]);
            c = run(l);
            CHECK(c == (loads ? 0u : 3u), "%s: %lu", l, c);
            snprintf(l, sizeof l, "%s\\%s\\regsvr32.exe /s /i:none \"%s\"", win, sys[prog], dll[d]);
            c = run(l);
            CHECK(c == (loads ? 5u : 3u), "%s: %lu", l, c);
            snprintf(l, sizeof l, "%s\\%s\\rundll32.exe \"%s\",llk_run one  \"two 2\" 3", win, sys[prog], dll[d]);
            c = run(l);
            CHECK(c == (loads ? d ? 48u : 44u : 1u), "%s: %lu", l, c);
        }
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
    if (argc > 2 && strcmp(what, "speed") && strcmp(what, "tools")) snprintf(tmp, sizeof tmp, "Z:%s", argv[2]);   /* $LLK_DIR */
    else {
        GetTempPathA(sizeof base, base);
        snprintf(tmp, sizeof tmp, "%sllk_%lu", base, GetCurrentProcessId());
        CreateDirectoryA(tmp, NULL);
    }
    for (char *c = tmp; *c; c++) if (*c == '/') *c = '\\';
    ldr_lock = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    ldr_unlock = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    if (!strcmp(what, "load") && argc > 2) load();
    else if (!strcmp(what, "fixed") && argc > 2) fixed();
    else if (!strcmp(what, "links") && argc > 2) links();
    else if (!strcmp(what, "tools") && argc > 2) tools(argv[2]);
    else if (!strcmp(what, "scan") && argc > 2) scan();
    else if (!strcmp(what, "stay")) stay();
    else if (!strcmp(what, "first")) first();
    else if (!strcmp(what, "speed") && argc > 4) speed(argv[2], atoi(argv[3]), atoi(argv[4]));
    else { printf("load DIR, fixed DIR, links DIR, scan DIR, tools DLL, stay, first or speed DLL ROUNDS THREADS\n"); return 2; }
    printf("LOADER LOCK %s %s\n", what, fails ? "FAILED" : "OK");
    return fails != 0;
}
