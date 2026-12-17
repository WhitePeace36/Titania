/* DLL unloading (src/loader.cpp): FreeLibrary drops references; the last one runs DLL_PROCESS_DETACH
 * (DllMain, TLS callbacks, the DLL's atexit handlers), releases the DLLs it imports and unmaps the
 * image; GetModuleHandleEx takes a reference unless asked not to, PIN keeps a module; LdrUnloadDll.
 * At least one successful and one failing case per function. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int env_is(const char *name, const char *want)
{
    char v[64] = "";
    GetEnvironmentVariableA(name, v, sizeof v);
    return !strcmp(v, want);
}
static void reset_env(void)
{
    const char *names[] = { "TT_UNLOAD_MAIN", "TT_UNLOAD_DEP", "TT_UNLOAD_ATEXIT", "TT_UNLOAD_TLS" };
    for (int i = 0; i < 4; i++) SetEnvironmentVariableA(names[i], NULL);
}

/* bug: the module list was walked without a lock (GetModuleHandle, GetModuleFileName, GetModuleHandleEx
 * FROM_ADDRESS, DisableThreadLibraryCalls, ...) while FreeLibrary unlinked and freed module structs on
 * another thread: lookups read freed memory and could follow a stale next pointer. With
 * TITANIA_LOADER_POISON=1 the loader overwrites freed module structs with a poison pattern, so a
 * reader that touches one crashes instead of reading what malloc left there. */
static volatile LONG race_stop;
static char race_path[MAX_PATH];
static DWORD WINAPI race_loader(void *arg)
{
    (void)arg;
    while (!race_stop) {
        HMODULE h = LoadLibraryA(race_path);
        if (!h) { InterlockedExchange(&race_stop, 2); break; }
        FreeLibrary(h);
    }
    return 0;
}
static DWORD WINAPI race_reader(void *arg)
{
    HMODULE self = (HMODULE)arg, out;
    char buf[MAX_PATH];
    while (!race_stop) {
        /* full walks of the list: names and address ranges of every module, the racing one included */
        if (GetModuleHandleA("no_such_module.dll")) return 1;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)(ULONG_PTR)0x10, &out)) return 1;
        HMODULE r = GetModuleHandleA("unload_race.dll");   /* found or not, never garbage */
        if (r) { GetModuleFileNameA(r, buf, sizeof buf); DisableThreadLibraryCalls(r); }
        if (GetModuleFileNameA(self, buf, sizeof buf) == 0) return 1;
    }
    return 0;
}
static void module_list_race(void)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    strcpy(strrchr(exe, '\\') + 1, "unload_dep.dll");
    strcpy(race_path, exe); strcpy(strrchr(race_path, '\\') + 1, "unload_race.dll");
    CHECK(CopyFileA(exe, race_path, FALSE));
    HANDLE th[8];
    race_stop = 0;
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, i < 3 ? race_loader : race_reader, GetModuleHandleA(NULL), 0, NULL);
    Sleep(1500);
    InterlockedCompareExchange(&race_stop, 1, 0);
    for (int i = 0; i < 8; i++) {
        DWORD code = 99;
        CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th[i], &code) && code == 0);
        CloseHandle(th[i]);
    }
    CHECK(race_stop == 1);   /* every LoadLibrary succeeded */
    CHECK(GetModuleHandleA("unload_race.dll") == NULL);
    DeleteFileA(race_path);
}

/* RtlGetUnloadEventTrace(Ex): the ring of the last 64 unloaded modules (Windows' RTL_UNLOAD_EVENT_TRACE) */
typedef struct { void *BaseAddress; SIZE_T SizeOfImage; ULONG Sequence, TimeDateStamp, CheckSum; WCHAR ImageName[32]; ULONG Version[2]; } unload_event;
static const unload_event *find_unload(const WCHAR *name, void *base)
{
    typedef unload_event *(WINAPI *get_t)(void);
    typedef void (WINAPI *get_ex_t)(ULONG **, ULONG **, void **);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    get_t get = (get_t)(void *)GetProcAddress(nt, "RtlGetUnloadEventTrace");
    get_ex_t get_ex = (get_ex_t)(void *)GetProcAddress(nt, "RtlGetUnloadEventTraceEx");
    CHECK(get && get_ex && !GetProcAddress(GetModuleHandleA("kernel32.dll"), "RtlGetUnloadEventTrace"));
    if (!get || !get_ex) return NULL;
    ULONG *size = NULL, *count = NULL; unload_event **ring = NULL;
    get_ex(&size, &count, (void **)&ring);
    CHECK(size && *size == sizeof(unload_event) && count && *count == 64 && ring && *ring == get());
    const unload_event *hit = NULL;
    for (ULONG i = 0; i < 64; i++) {
        const unload_event *e = get() + i;
        if (e->BaseAddress == base && !lstrcmpiW(e->ImageName, name) && (!hit || e->Sequence > hit->Sequence)) hit = e;
    }
    return hit;
}

/* PEB->Ldr: is h on the load (0), memory (1) or initialization (2) order list? Each entry starts with the three
 * link pairs, then DllBase. */
static int on_ldr_list(HMODULE h, int which)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
    BYTE *peb = *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
    LIST_ENTRY *head = (LIST_ENTRY *)(*(BYTE **)(peb + (sizeof(void *) == 8 ? 0x18 : 0x0C)) + (sizeof(void *) == 8 ? 0x10 : 0x0C)) + which;
    int n = 0;
    for (LIST_ENTRY *e = head->Flink; e != head && n < 4096; e = e->Flink, n++)
        if (*(void **)(e - which + 3) == (void *)h) return 1;
    return 0;
}
static void cyc_log(const char *ev)
{
    char v[512] = "";
    DWORD n = GetEnvironmentVariableA("TT_CYC_LOG", v, sizeof v);
    if (n >= sizeof v - 32) return;
    strcat(v, ev);
    SetEnvironmentVariableA("TT_CYC_LOG", v);
}
static const char *cyc_get(void)
{
    static char v[512];
    v[0] = 0;
    GetEnvironmentVariableA("TT_CYC_LOG", v, sizeof v);
    return v;
}
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } ustr_;
typedef struct { ULONG Flags; const ustr_ *FullDllName, *BaseDllName; void *DllBase; ULONG SizeOfImage; } ldr_notif_;
static void CALLBACK cyc_notify(ULONG reason, const void *data, void *ctx)
{
    const ldr_notif_ *d = (const ldr_notif_ *)data;
    (void)ctx;
    if (reason != 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */ || !d->BaseDllName || d->BaseDllName->Length < 12 * 2 ||
        _wcsnicmp(d->BaseDllName->Buffer, L"unload_cyc_", 11))
        return;
    char ev[32];
    sprintf(ev, "%c.ntf%s ", (char)d->BaseDllName->Buffer[11], *(WORD *)d->DllBase == 0x5A4D ? "" : "-unmapped");
    cyc_log(ev);
}
static void WINAPI free_in_enum(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry;
    FreeLibrary((HMODULE)ctx);
    *stop = TRUE;
}
/* both DETACHes before either UNLOADED notification (Windows unloads a cycle as one DDAG node), the image still mapped;
 * a's before b's: reverse initialisation order (Win11 26100 oracle ldr.cycle.free: cyc_a.dm0 cyc_b.dm0) */
static int cyc_unloaded_as_unit(const char *log)
{
    const char *da = strstr(log, "a.dm0 "), *db = strstr(log, "b.dm0 "), *na = strstr(log, "a.ntf "), *nb = strstr(log, "b.ntf ");
    return da && db && na && nb && da < db && db < na && db < nb && strlen(log) == 24;
}
/* bug: a.dll and b.dll importing each other each held the other loaded, so FreeLibrary leaked both;
 * bug: a DONT_RESOLVE_DLL_REFERENCES module was put on the initialization order list without a DllMain run */
static void cycle_tests(void)
{
    typedef LONG (WINAPI *reg_t)(ULONG, void (CALLBACK *)(ULONG, const void *, void *), void *, void **);
    typedef LONG (WINAPI *unreg_t)(void *);
    typedef int (*fn_t)(void);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    reg_t reg = (reg_t)GetProcAddress(nt, "LdrRegisterDllNotification");
    unreg_t unreg = (unreg_t)GetProcAddress(nt, "LdrUnregisterDllNotification");
    SetEnvironmentVariableA("TT_CYC_LOG", NULL);
    HMODULE a = LoadLibraryExA("unload_cyc_a.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(a && !GetModuleHandleA("unload_cyc_b.dll") && !*cyc_get());
    CHECK(on_ldr_list(a, 0) && on_ldr_list(a, 1) && !on_ldr_list(a, 2));
    /* loaded normally afterwards: the same module, still not initialised (Win11 26100 oracle ldr.loadex.after_dont_resolve) */
    HMODULE a2 = LoadLibraryA("unload_cyc_a.dll");
    CHECK(a2 == a && !on_ldr_list(a, 2) && !GetModuleHandleA("unload_cyc_b.dll") && !*cyc_get());
    CHECK(FreeLibrary(a2) && GetModuleHandleA("unload_cyc_a.dll") == a);
    CHECK(FreeLibrary(a) && !GetModuleHandleA("unload_cyc_a.dll") && !*cyc_get());

    void *cookie = NULL;
    CHECK(reg && unreg && reg(0, cyc_notify, NULL, &cookie) == 0);
    a = LoadLibraryA("unload_cyc_a.dll");
    HMODULE b = GetModuleHandleA("unload_cyc_b.dll");
    CHECK(a && b && on_ldr_list(a, 2) && on_ldr_list(b, 2) && !strcmp(cyc_get(), "b.dm1 a.dm1 "));
    fn_t call = a ? (fn_t)GetProcAddress(a, "cyc_call") : NULL;
    CHECK(call && call() == 11);
    SetEnvironmentVariableA("TT_CYC_LOG", NULL);
    CHECK(FreeLibrary(a) && !GetModuleHandleA("unload_cyc_a.dll") && !GetModuleHandleA("unload_cyc_b.dll"));
    CHECK(cyc_unloaded_as_unit(cyc_get()));
    if (!cyc_unloaded_as_unit(cyc_get())) printf("cycle unload: %s\n", cyc_get());

    /* a reference from outside on b keeps both; its release frees the cycle */
    a = LoadLibraryA("unload_cyc_a.dll");
    b = LoadLibraryA("unload_cyc_b.dll");
    SetEnvironmentVariableA("TT_CYC_LOG", NULL);
    call = a ? (fn_t)GetProcAddress(a, "cyc_call") : NULL;   /* the image may be mapped elsewhere now */
    CHECK(a && b && FreeLibrary(a) && GetModuleHandleA("unload_cyc_a.dll") == a && GetModuleHandleA("unload_cyc_b.dll") == b && !*cyc_get());
    CHECK(call && call() == 11);
    CHECK(FreeLibrary(b) && !GetModuleHandleA("unload_cyc_a.dll") && !GetModuleHandleA("unload_cyc_b.dll"));
    CHECK(cyc_unloaded_as_unit(cyc_get()));
    if (!cyc_unloaded_as_unit(cyc_get())) printf("cycle unload via b: %s\n", cyc_get());
    SetLastError(0);
    CHECK(!FreeLibrary(b) && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(unreg && unreg(cookie) == 0);

    /* the last outside reference given back inside a LdrEnumerateLoadedModules callback: the enumeration's own
     * references must not keep the cycle loaded once it returns (bug: they did, for good) */
    typedef LONG (WINAPI *enum_t)(ULONG, void (WINAPI *)(void *, void *, BOOLEAN *), void *);
    enum_t ldr_enum = (enum_t)GetProcAddress(nt, "LdrEnumerateLoadedModules");
    a = LoadLibraryA("unload_cyc_a.dll");
    CHECK(a && ldr_enum && ldr_enum(0, free_in_enum, a) == 0);
    CHECK(!GetModuleHandleA("unload_cyc_a.dll") && !GetModuleHandleA("unload_cyc_b.dll"));

    /* a pinned member keeps the whole cycle (last: it never unloads) */
    a = LoadLibraryA("unload_cyc_a.dll");
    HMODULE pinned = NULL;
    CHECK(a && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "unload_cyc_b.dll", &pinned) && pinned);
    SetEnvironmentVariableA("TT_CYC_LOG", NULL);
    CHECK(FreeLibrary(a) && GetModuleHandleA("unload_cyc_a.dll") == a && GetModuleHandleA("unload_cyc_b.dll") == pinned && !*cyc_get());
    call = a ? (fn_t)GetProcAddress(a, "cyc_call") : NULL;
    CHECK(call && call() == 11);
}
/* a -> b, x (missing); b -> a, c; c -> b. bug: a failed load freed a while b, loaded on the way, still listed it as an
 * import, so initialising or unloading b used the freed module (with TITANIA_LOADER_POISON: b's load failed) */
static void failed_cycle_test(void)
{
    SetLastError(0);
    CHECK(!LoadLibraryA("unload_fc_a.dll") && GetLastError() == ERROR_MOD_NOT_FOUND && !GetModuleHandleA("unload_fc_a.dll"));
    SetLastError(0);
    HMODULE b = LoadLibraryA("unload_fc_b.dll");
    /* Windows rolls b and c back with a, so b's load fails on x again; Titania keeps them, then b must load cleanly */
    if (b) CHECK(FreeLibrary(b) && !GetModuleHandleA("unload_fc_b.dll") && !GetModuleHandleA("unload_fc_c.dll"));
    else CHECK(GetLastError() == ERROR_MOD_NOT_FOUND);
}

int main(void)
{
    typedef int (*fn_t)(void);
    module_list_race();
    reset_env();
    /* LoadLibrary attaches the DLL and its dependency */
    HMODULE h = LoadLibraryA("unload_dll.dll");
    CHECK(h != NULL && env_is("TT_UNLOAD_MAIN", "attached") && env_is("TT_UNLOAD_DEP", "attached"));
    fn_t f = (fn_t)GetProcAddress(h, "main_value");
    CHECK(f && f() == 42 && f() == 43);
    CHECK(GetModuleHandleA("unload_dep.dll") != NULL);

    /* references: a second LoadLibrary and GetModuleHandleEx keep it loaded */
    CHECK(LoadLibraryA("unload_dll.dll") == h);
    CHECK(FreeLibrary(h) && GetModuleHandleA("unload_dll.dll") == h && env_is("TT_UNLOAD_MAIN", "attached"));
    HMODULE h2 = NULL;
    CHECK(GetModuleHandleExA(0, "unload_dll.dll", &h2) && h2 == h);
    CHECK(FreeLibrary(h2) && GetModuleHandleA("unload_dll.dll") == h);
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)f, &h2) && h2 == h);

    /* the last reference: detach, the dependency goes too, the image is unmapped */
    HMODULE depb = GetModuleHandleA("unload_dep.dll");
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
    SIZE_T img_size = nth->OptionalHeader.SizeOfImage; DWORD img_stamp = nth->FileHeader.TimeDateStamp, img_sum = nth->OptionalHeader.CheckSum;
    CHECK(FreeLibrary(h));
    CHECK(env_is("TT_UNLOAD_MAIN", "detached") && env_is("TT_UNLOAD_ATEXIT", "ran") && env_is("TT_UNLOAD_TLS", "detached") && env_is("TT_UNLOAD_DEP", "detached"));
    SetLastError(0);
    CHECK(GetModuleHandleA("unload_dll.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(h, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    SetLastError(0);
    CHECK(!FreeLibrary(h) && GetLastError() == ERROR_MOD_NOT_FOUND);   /* no longer a module */
    {   /* both are in the unload ring, the DLL first, with what its headers said */
        const unload_event *e = find_unload(L"unload_dll.dll", h), *d = find_unload(L"unload_dep.dll", depb);
        CHECK(e && d && d->Sequence == e->Sequence + 1);
        CHECK(e && e->SizeOfImage == img_size && e->TimeDateStamp == img_stamp && e->CheckSum == img_sum);
        CHECK(!find_unload(L"unload_dll.dll", NULL));
    }

    /* it loads again, fresh */
    reset_env();
    h = LoadLibraryA("unload_dll.dll");
    f = (fn_t)GetProcAddress(h, "main_value");
    CHECK(h && f && f() == 42 && env_is("TT_UNLOAD_MAIN", "attached") && env_is("TT_UNLOAD_DEP", "attached"));

    /* LdrUnloadDll is the same */
    typedef LONG (WINAPI *unload_t)(HMODULE);
    unload_t ldr_unload = (unload_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnloadDll");
    CHECK(ldr_unload && ldr_unload(h) == 0 && env_is("TT_UNLOAD_MAIN", "detached"));
    CHECK(ldr_unload((HMODULE)(ULONG_PTR)0x12340000) == (LONG)0xC0000135);   /* STATUS_DLL_NOT_FOUND */

    /* forwarded exports: the target DLL is loaded once, as a dependency of the forwarding DLL, and
     * initialised; it goes when the forwarding DLL goes.
     * bug: every lookup of a forwarded export took a new reference on the target that was never
     * released, so the target could never unload (and its DllMain never ran) */
    {
        CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
        reset_env();
        HMODULE hf = LoadLibraryA("unload_fwd.dll");
        CHECK(hf != NULL && GetModuleHandleA("unload_dep.dll") == NULL);   /* forwarders resolve lazily */
        fn_t own = (fn_t)GetProcAddress(hf, "fwd_own");
        CHECK(own && own() == 5);
        fn_t fv = NULL;
        for (int i = 0; i < 3; i++) fv = (fn_t)GetProcAddress(hf, "fwd_value");
        HMODULE dep = GetModuleHandleA("unload_dep.dll");
        CHECK(fv && dep && fv == (fn_t)GetProcAddress(dep, "dep_value") && fv() == 7);
        CHECK(env_is("TT_UNLOAD_DEP", "attached"));
        SetLastError(0xdeadbeef);
        CHECK(GetProcAddress(hf, "no_such_export") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
        CHECK(FreeLibrary(hf));
        CHECK(GetModuleHandleA("unload_fwd.dll") == NULL);
        CHECK(GetModuleHandleA("unload_dep.dll") == NULL && env_is("TT_UNLOAD_DEP", "detached"));
        /* a reference of the program's own on the target outlives the forwarding DLL */
        hf = LoadLibraryA("unload_fwd.dll");
        dep = LoadLibraryA("unload_dep.dll");
        CHECK(hf && dep && GetProcAddress(hf, "fwd_value") == GetProcAddress(dep, "dep_value"));
        CHECK(FreeLibrary(hf) && GetModuleHandleA("unload_dep.dll") == dep);
        CHECK(FreeLibrary(dep) && GetModuleHandleA("unload_dep.dll") == NULL);
    }

    /* PIN: FreeLibrary no longer unloads */
    reset_env();
    h = LoadLibraryA("unload_dll.dll");
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "unload_dll.dll", &h2) && h2 == h);
    CHECK(FreeLibrary(h) && FreeLibrary(h) && GetModuleHandleA("unload_dll.dll") == h && env_is("TT_UNLOAD_MAIN", "attached"));

    /* bug: a DllMain returning FALSE from DLL_PROCESS_ATTACH was only logged; LoadLibrary returned the
     * module. Windows calls DLL_PROCESS_DETACH, unloads it (and its dependency) and fails with
     * ERROR_DLL_INIT_FAILED. (unload_dll.dll is pinned above: test with a second copy.) */
    {
        char exe[MAX_PATH], copy[MAX_PATH];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        strcpy(strrchr(exe, '\\') + 1, "unload_dll.dll");
        strcpy(copy, exe); strcpy(strrchr(copy, '\\') + 1, "unload_fail.dll");
        CHECK(CopyFileA(exe, copy, FALSE));
        reset_env();
        SetEnvironmentVariableA("TT_UNLOAD_FAIL", "1");
        SetLastError(0xdeadbeef);
        HMODULE hf = LoadLibraryA("unload_fail.dll");
        CHECK(hf == NULL && GetLastError() == ERROR_DLL_INIT_FAILED);
        CHECK(env_is("TT_UNLOAD_MAIN", "detached") && env_is("TT_UNLOAD_TLS", "detached"));
        CHECK(GetModuleHandleA("unload_fail.dll") == NULL);
        SetEnvironmentVariableA("TT_UNLOAD_FAIL", NULL);
        reset_env();
        hf = LoadLibraryA("unload_fail.dll");   /* loads fresh and attaches once DllMain succeeds */
        CHECK(hf != NULL && env_is("TT_UNLOAD_MAIN", "attached"));
        CHECK(FreeLibrary(hf) && env_is("TT_UNLOAD_MAIN", "detached"));
        DeleteFileA(copy);
    }

    /* bug: section and header bounds were not checked, so a section placed beyond SizeOfImage was
     * copied past the end of the mapping (a crash, or other memory overwritten) instead of
     * failing with ERROR_BAD_EXE_FORMAT */
    {
        char exe[MAX_PATH], bad[MAX_PATH];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        strcpy(strrchr(exe, '\\') + 1, "unload_dep.dll");
        strcpy(bad, exe); strcpy(strrchr(bad, '\\') + 1, "unload_badsec.dll");
        CHECK(CopyFileA(exe, bad, FALSE));
        HANDLE f = CreateFileA(bad, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        BYTE hdr[4096]; DWORD n = 0;
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, hdr, sizeof hdr, &n, NULL) && n == sizeof hdr);
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(hdr + ((IMAGE_DOS_HEADER *)hdr)->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        sec[0].VirtualAddress = 0x40000000;   /* far beyond SizeOfImage */
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        CHECK(WriteFile(f, hdr, sizeof hdr, &n, NULL) && n == sizeof hdr);
        CloseHandle(f);
        SetLastError(0xdeadbeef);
        CHECK(LoadLibraryA("unload_badsec.dll") == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
        DeleteFileA(bad);
    }

#ifdef _WIN64
    /* an IL-only (AnyCPU .NET) PE32 DLL loads into a 64-bit process with PE32+ headers in memory.
     * bug: its headers were not validated as other images' are: a section table past the end of the
     * file, SizeOfImage 0, headers larger than the image or a section outside it crashed the loader
     * (reads past the file mapping, copies past the image) instead of failing with ERROR_BAD_EXE_FORMAT */
    {
        static const struct { const char *name; WORD nsec; DWORD size_image, size_headers, sec_va; BOOL ok; } il[] = {
            { "il_good.dll", 1, 0x2000, 0x200, 0x1000, TRUE },
            { "il_bad_sections.dll", 0xFFFF, 0x400000, 0x300000, 0x1000, FALSE },
            { "il_bad_noimage.dll", 1, 0, 0x200, 0x1000, FALSE },
            { "il_bad_headers.dll", 1, 0x2000, 0x3000, 0x1000, FALSE },
            { "il_bad_secva.dll", 2, 0x2000, 0x200, 0x40000000, FALSE },
        };
        for (int t = 0; t < (int)(sizeof il / sizeof il[0]); t++) {
            BYTE img[0x400] = { 0 };
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
            dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
            memcpy(img + 0x80, "PE\0\0", 4);
            IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(img + 0x84);
            fh->Machine = IMAGE_FILE_MACHINE_I386; fh->NumberOfSections = il[t].nsec;
            fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32); fh->Characteristics = 0x2102;   /* DLL, 32BIT_MACHINE, EXECUTABLE */
            IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(fh + 1);
            oh->Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC; oh->ImageBase = 0x10000000; oh->SectionAlignment = 0x1000; oh->FileAlignment = 0x200;
            oh->MajorSubsystemVersion = 4; oh->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
            oh->SizeOfImage = il[t].size_image; oh->SizeOfHeaders = il[t].size_headers; oh->NumberOfRvaAndSizes = 16;
            oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress = 0x1000;
            oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size = 72;
            IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER *)(oh + 1);
            for (int i = 0; i < (il[t].nsec < 2 ? il[t].nsec : 2); i++) {
                memcpy(s[i].Name, i ? ".rsrc" : ".text", 5);
                s[i].Misc.VirtualSize = 0x100; s[i].VirtualAddress = i ? il[t].sec_va : 0x1000;
                s[i].SizeOfRawData = 0x200; s[i].PointerToRawData = 0x200; s[i].Characteristics = 0x60000020;
            }
            *(DWORD *)(img + 0x200) = 72; *(WORD *)(img + 0x204) = 2; *(WORD *)(img + 0x206) = 5;
            *(DWORD *)(img + 0x210) = 1;   /* COMIMAGE_FLAGS_ILONLY */
            char exe[MAX_PATH];
            GetModuleFileNameA(NULL, exe, sizeof exe);
            strcpy(strrchr(exe, '\\') + 1, il[t].name);
            HANDLE f = CreateFileA(exe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            DWORD n = 0;
            CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, img, sizeof img, &n, NULL) && n == sizeof img);
            CloseHandle(f);
            SetLastError(0xdeadbeef);
            HMODULE hm = LoadLibraryA(il[t].name);
            if (il[t].ok) {
                IMAGE_NT_HEADERS64 *nt = hm ? (IMAGE_NT_HEADERS64 *)((BYTE *)hm + ((IMAGE_DOS_HEADER *)hm)->e_lfanew) : NULL;
                CHECK(nt && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 && nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
                CHECK(hm && FreeLibrary(hm));
            } else {
                if (hm || GetLastError() != ERROR_BAD_EXE_FORMAT) printf("%s: %p %lu\n", il[t].name, (void *)hm, GetLastError());
                CHECK(hm == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
            }
            DeleteFileA(exe);
        }
    }
#endif

    cycle_tests();
    failed_cycle_test();

    /* failures */
    SetLastError(0);
    CHECK(!FreeLibrary((HMODULE)(ULONG_PTR)0x12340000) && GetLastError() == ERROR_MOD_NOT_FOUND);
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "unload_dll.dll", &h2) && GetLastError() == ERROR_INVALID_PARAMETER && !h2);
    SetLastError(0);
    CHECK(!GetModuleHandleExA(0, "unload_dll.dll", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetModuleHandleExW(0, L"no_such_module.dll", &h2) && GetLastError() == ERROR_MOD_NOT_FOUND && !h2);
    /* the executable and builtin DLLs stay */
    CHECK(FreeLibrary(GetModuleHandleA(NULL)) && GetModuleHandleA(NULL) != NULL);
    HMODULE k = LoadLibraryA("kernel32.dll");
    CHECK(FreeLibrary(k) && FreeLibrary(k) && GetModuleHandleA("kernel32.dll") == k);

    if (!fails) printf("UNLOAD OK\n");
    return fails;
}
