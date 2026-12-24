/* A program or DLL in memory against its file, as recorded on Windows 11 26100 (scan wave4-images.md; rows of
 * probe_images, push 36: win26100_x64.txt and win26100_x86.txt, named at the checks). The DLLs are written here.
 *   bytes  what the file has between VirtualSize and SizeOfRawData is in memory up to the end of the page: LoadLibrary, SEC_IMAGE
 *          views, LOAD_LIBRARY_AS_IMAGE_RESOURCE. "again": the same files once more (the image cache of the run before)
 *   moved  an image view of the program or of its own relocated DLL has the module's address in the header and the code,
 *          NtQuerySection, class 37 and the loader's entry agree; the bound import table is the process's own page */
#define _WIN32_WINNT 0x0A00
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
typedef unsigned char u8;
#define NT(b) ((IMAGE_NT_HEADERS *)((u8 *)(b) + ((IMAGE_DOS_HEADER *)(b))->e_lfanew))
#define X64 (sizeof(void *) == 8)
enum { R = 0x40000000, RX = 0x60000020, RW = (int)0xC0000040 };

static LONG (WINAPI *create)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
static LONG (WINAPI *map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
static LONG (WINAPI *unmap)(HANDLE, void *);
static LONG (WINAPI *qsec)(HANDLE, int, void *, SIZE_T, SIZE_T *);
static LONG (WINAPI *qproc)(HANDLE, int, void *, ULONG, ULONG *);

typedef struct { const char *name; DWORD va, vs, raw, ptr, ch; } SEC;
static u8 file[0x10000];
static ULONG_PTR put(u8 *at, ULONG_PTR v) { memcpy(at, &v, sizeof v); return v; }
/* the headers of a DLL; every byte of the sections' data in the file is one that is not 0 and tells its place */
static IMAGE_NT_HEADERS *begin(ULONG_PTR base, DWORD align, DWORD headers, DWORD image, int chars, const SEC *s, int n)
{
    memset(file, 0, sizeof file);
    ((IMAGE_DOS_HEADER *)file)->e_magic = IMAGE_DOS_SIGNATURE;
    ((IMAGE_DOS_HEADER *)file)->e_lfanew = 0x40;
    IMAGE_NT_HEADERS *h = NT(file);
    h->Signature = IMAGE_NT_SIGNATURE;
    h->FileHeader.Machine = X64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    h->FileHeader.NumberOfSections = (WORD)n;
    h->FileHeader.SizeOfOptionalHeader = sizeof h->OptionalHeader;
    h->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE | (X64 ? IMAGE_FILE_LARGE_ADDRESS_AWARE : IMAGE_FILE_32BIT_MACHINE);
    IMAGE_OPTIONAL_HEADER *o = &h->OptionalHeader;
    o->Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC; o->ImageBase = base; o->SectionAlignment = align; o->FileAlignment = 0x200;
    o->MajorOperatingSystemVersion = o->MajorSubsystemVersion = 6; o->SizeOfImage = image; o->SizeOfHeaders = headers;
    o->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI; o->DllCharacteristics = (WORD)chars; o->NumberOfRvaAndSizes = 16;
    for (int i = 0; i < n; i++) {
        IMAGE_SECTION_HEADER *t = IMAGE_FIRST_SECTION(h) + i;
        memcpy(t->Name, s[i].name, strlen(s[i].name));
        t->Misc.VirtualSize = s[i].vs; t->VirtualAddress = s[i].va; t->SizeOfRawData = s[i].raw; t->PointerToRawData = s[i].ptr; t->Characteristics = s[i].ch;
        for (DWORD k = 0; k < s[i].raw; k++) file[s[i].ptr + k] = (u8)(1 + (s[i].ptr + k) % 251);
    }
    return h;
}
static void save(const char *name, DWORD n)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD g = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, file, n, &g, NULL) && g == n, "%s: not written, %lu", name, GetLastError());
    CloseHandle(h);
}
static HANDLE section(const char *name, ULONG kind)
{
    HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL), s = NULL;
    LONG st = create(&s, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, kind, f);
    CHECK(f != INVALID_HANDLE_VALUE && !st, "%s: no section, %08lX", name, st);
    CloseHandle(f);
    return s;
}
/* the memory of the sections: the file's bytes up to the end of the last page VirtualSize reaches, zeros behind them */
static void compare(const char *what, const char *way, const u8 *m, const SEC *s, int n, SIZE_T seen)
{
    for (int i = 0; i < n; i++) {
        DWORD room = ((s[i].vs ? s[i].vs : s[i].raw) + 0xFFF) & ~0xFFFu, have = min(s[i].raw, room), k = 0;
        if (s[i].va + room > seen) continue;
        while (k < room && m[s[i].va + k] == (k < have ? file[s[i].ptr + k] : 0)) k++;
        CHECK(k == room, "%s, %s, %s: byte %lX is %02X, not %02X (VirtualSize %lX, in the file %lX)", what, way, s[i].name, k, m[s[i].va + k],
              k < have ? file[s[i].ptr + k] : 0, s[i].vs, s[i].raw);
    }
}
static void ways(const char *name, const SEC *s, int n)
{
    HMODULE m = LoadLibraryA(name);
    CHECK(m != NULL, "%s: %lu", name, GetLastError());
    if (m) compare(name, "LoadLibrary", (u8 *)m, s, n, ~(SIZE_T)0);
    static const struct { const char *way; ULONG kind; SIZE_T size; } V[] = {
        { "view", SEC_IMAGE, 0 }, { "view without execute", SEC_IMAGE_NO_EXECUTE, 0 }, { "view of three pages", SEC_IMAGE, 0x3000 } };
    for (int i = 0; i < 3; i++) {
        HANDLE h = section(name, V[i].kind); void *v = NULL; SIZE_T z = V[i].size;
        LONG st = map(h, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY);
        CHECK(st >= 0, "%s, %s: %08lX", name, V[i].way, st);
        if (st >= 0) { compare(name, V[i].way, v, s, n, z); unmap(GetCurrentProcess(), v); }
        CloseHandle(h);
    }
    if (m) FreeLibrary(m);
    HMODULE d = LoadLibraryExA(name, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(d != NULL, "%s as an image resource: %lu", name, GetLastError());
    if (d) { compare(name, "image resource", (u8 *)((ULONG_PTR)d & ~(ULONG_PTR)3), s, n, ~(SIZE_T)0); FreeLibrary(d); }
}

static void test_bytes(int again)
{
    /* rows pi_slack.dll.bytes0 to bytes11: "the file's non-zero bytes" > 0, "cleared 0", "other 0" in every section */
    static const SEC slack[] = {
        { ".text",  0x1000, 0x20,   0x600,  0x400,  RX },   /* a function lies in the room */
        { ".data",  0x2000, 0x1010, 0x2400, 0xA00,  RW },   /* more in the file than its pages hold: not into .bss */
        { ".bss",   0x4000, 0x100,  0,      0,      RW },
        { ".zero",  0x5000, 0,      0x200,  0x2E00, R },    /* VirtualSize 0: SizeOfRawData counts */
        { ".rdata", 0x6000, 0x10,   0x1200, 0x3000, R } };  /* the last page of the image */
    begin(0x10000000, 0x1000, 0x400, 0x7000, 0x140, slack, 5);
    memcpy(file + 0x500, "\xB8\x78\x56\x34\x12\xC3", 6);
    if (!again) save("ib_slack.dll", 0x4200);
    ways("ib_slack.dll", slack, 5);
    HMODULE m = LoadLibraryA("ib_slack.dll");
    if (m && ((u8 *)m)[0x1100] == 0xB8) CHECK(((int (*)(void))((u8 *)m + 0x1100))() == 0x12345678, "the function behind VirtualSize");
    if (m) FreeLibrary(m);

    /* PointerToRawData off a sector: read from the sector's start (recorded: kernel32:loader); a view is no other than the module */
    static const SEC odd[] = { { ".text", 0x1000, 0x20, 0x200, 0x410, RX }, { ".data", 0x2000, 0x10, 0x200, 0x800, RW } };
    begin(0x10000000, 0x1000, 0x400, 0x3000, 0x140, odd, 2);
    if (!again) save("ib_odd.dll", 0xA00);
    m = LoadLibraryA("ib_odd.dll");
    CHECK(m != NULL, "ib_odd.dll: %lu", GetLastError());
    if (m) {
        HANDLE h = section("ib_odd.dll", SEC_IMAGE); void *v = NULL; SIZE_T z = 0;
        CHECK(!memcmp((u8 *)m + 0x1010, file + 0x410, 0x200), "ib_odd.dll: the module does not start at the sector");
        CHECK(map(h, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY) >= 0 && !memcmp((u8 *)v + 0x1000, (u8 *)m + 0x1000, 0x2000), "ib_odd.dll: the view is not the module");
        if (v) unmap(GetCurrentProcess(), v);
        CloseHandle(h); FreeLibrary(m);
    }

    /* SectionAlignment below a page: the file as it is (the sections share pages, addresses are places in the file) */
    static const SEC low[] = { { ".text", 0x200, 0x20, 0x200, 0x200, RX }, { ".data", 0x400, 0x10, 0x400, 0x400, RW }, { ".last", 0x800, 0x300, 0x200, 0x800, R } };
    begin(0x10000000, 0x200, 0x200, 0xC00, 0x140, low, 3);
    if (!again) save("ib_low.dll", 0xA00);
    m = LoadLibraryA("ib_low.dll");
    CHECK(m && !memcmp((u8 *)m + 0x200, file + 0x200, 0xE00), "ib_low.dll: not the file's bytes, %lu", GetLastError());
    {
        HANDLE h = section("ib_low.dll", SEC_IMAGE); void *v = NULL; SIZE_T z = 0;
        CHECK(map(h, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY) >= 0 && !memcmp((u8 *)v + 0x200, file + 0x200, 0xE00), "ib_low.dll: the view is not the file's bytes");
        if (v) unmap(GetCurrentProcess(), v);
        CloseHandle(h);
    }
    if (m) FreeLibrary(m);

    /* a section that reaches past the end of the file: no program image (ERROR_BAD_EXE_FORMAT, as before) */
    begin(0x10000000, 0x1000, 0x400, 0x7000, 0x140, slack, 5);
    if (!again) save("ib_cut.dll", 0x3000);
    SetLastError(0);
    m = LoadLibraryA("ib_cut.dll");
    CHECK(!m && GetLastError() == ERROR_BAD_EXE_FORMAT, "ib_cut.dll: %p, %lu", (void *)m, GetLastError());

#ifdef _WIN64
    /* a 32-bit .NET library without native code in a 64-bit process */
    static const SEC il[] = { { ".text", 0x2000, 0x60, 0x400, 0x400, RX }, { ".rsrc", 0x4000, 0x10, 0x200, 0x800, R } };
    begin(0, 0x2000, 0x400, 0x6000, 0, il, 2);
    IMAGE_NT_HEADERS32 *h32 = (IMAGE_NT_HEADERS32 *)NT(file);
    memset(&h32->OptionalHeader, 0, 0x400 - 0x58);
    h32->FileHeader.Machine = IMAGE_FILE_MACHINE_I386; h32->FileHeader.SizeOfOptionalHeader = sizeof h32->OptionalHeader;
    h32->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;
    IMAGE_OPTIONAL_HEADER32 *o = &h32->OptionalHeader;
    o->Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC; o->ImageBase = 0x10000000; o->SectionAlignment = 0x2000; o->FileAlignment = 0x200;
    o->MajorOperatingSystemVersion = o->MajorSubsystemVersion = 4; o->SizeOfImage = 0x6000; o->SizeOfHeaders = 0x400;
    o->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI; o->DllCharacteristics = 0x8540; o->NumberOfRvaAndSizes = 16;
    o->DataDirectory[14].VirtualAddress = 0x2000; o->DataDirectory[14].Size = 72;
    for (int i = 0; i < 2; i++) {
        IMAGE_SECTION_HEADER *t = IMAGE_FIRST_SECTION(h32) + i;
        memcpy(t->Name, il[i].name, 5);
        t->Misc.VirtualSize = il[i].vs; t->VirtualAddress = il[i].va; t->SizeOfRawData = il[i].raw; t->PointerToRawData = il[i].ptr; t->Characteristics = il[i].ch;
    }
    memset(file + 0x400, 0, 72);
    file[0x400] = 72; file[0x404] = 2; file[0x406] = 5; file[0x410] = 1;   /* COMIMAGE_FLAGS_ILONLY */
    if (!again) save("ib_il.dll", 0xA00);
    m = LoadLibraryA("ib_il.dll");
    CHECK(m != NULL, "ib_il.dll: %lu", GetLastError());
    if (m) { compare("ib_il.dll", "LoadLibrary", (u8 *)m, il, 2, ~(SIZE_T)0); FreeLibrary(m); }
#endif
}

/* ---- moved ---- */
#ifdef _WIN64
enum { L_BASE = 0x30, L_ORIG = 0xF8, I_FLAGS = 0x33 };
#else
enum { L_BASE = 0x18, L_ORIG = 0x80, I_FLAGS = 0x23 };
#endif
static void *original_base(HMODULE m)
{
#ifdef _WIN64
    LIST_ENTRY *h = (LIST_ENTRY *)(*(u8 **)(*(u8 **)((u8 *)NtCurrentTeb() + 0x60) + 0x18) + 0x10);
#else
    LIST_ENTRY *h = (LIST_ENTRY *)(*(u8 **)(*(u8 **)((u8 *)NtCurrentTeb() + 0x30) + 0x0C) + 0x0C);
#endif
    for (LIST_ENTRY *e = h->Flink; e != h; e = e->Flink) if (*(HMODULE *)((u8 *)e + L_BASE) == m) return *(void **)((u8 *)e + L_ORIG);
    return NULL;
}
/* rows X.section.image, X.section.image.information, X.section.no_execute, X.ldr.flags ("original base") */
static void views(const char *name, HMODULE m, int moves)
{
    CHECK(original_base(m) == (void *)m, "%s: OriginalBase %p, the module is at %p", name, original_base(m), (void *)m);
    for (int k = 0; k < 2; k++) {
        HANDLE s = section(name, k ? SEC_IMAGE_NO_EXECUTE : SEC_IMAGE);
        u8 info[X64 ? 64 : 48] = { 0 }; void *v = NULL; SIZE_T z = 0;
        LONG st = qsec(s, 1, info, sizeof info, NULL);
        CHECK(!st && *(void **)info == (void *)((u8 *)m + NT(m)->OptionalHeader.AddressOfEntryPoint), "%s: NtQuerySection %08lX, entry point %p, the module is at %p", name, st, *(void **)info, (void *)m);
        CHECK(info[I_FLAGS] == (moves ? 4 : 0), "%s: NtQuerySection ImageFlags %02X", name, info[I_FLAGS]);
        st = map(s, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY);
        CHECK(st == 0x40000003 && v != (void *)m, "%s: view %d %08lX", name, k, st);
        if (st < 0) { CloseHandle(s); continue; }
        CHECK(NT(v)->OptionalHeader.ImageBase == (ULONG_PTR)m, "%s: view %d has the base %llX in its header, the module is at %p", name, k, (unsigned long long)NT(v)->OptionalHeader.ImageBase, (void *)m);
        IMAGE_SECTION_HEADER *t = IMAGE_FIRST_SECTION(NT(m));
        for (int i = 0; i < NT(m)->FileHeader.NumberOfSections; i++)
            if (!memcmp(t[i].Name, ".text", 6) || !memcmp(t[i].Name, ".rdata", 7) || !memcmp(t[i].Name, ".reloc", 7))
                CHECK(!memcmp((u8 *)v + t[i].VirtualAddress, (u8 *)m + t[i].VirtualAddress, t[i].Misc.VirtualSize), "%s: view %d, %.8s is not the module's", name, k, t[i].Name);
        MEMORY_BASIC_INFORMATION mi = { 0 };
        VirtualQuery(v, &mi, sizeof mi);
        CHECK(mi.AllocationProtect == (k ? PAGE_READONLY : PAGE_EXECUTE_WRITECOPY), "%s: view %d, AllocationProtect %lX", name, k, mi.AllocationProtect);
        unmap(GetCurrentProcess(), v); CloseHandle(s);
    }
}
/* a DLL with addresses in .text and .rdata and one imported function */
static DWORD moving(ULONG_PTR base, int chars, u8 mark)
{
    static const SEC s[] = {
        { ".text",  0x1000, 0x40,   0x200, 0x400, RX }, { ".rdata", 0x2000, 0x40,   0x200, 0x600, R },
        { ".idata", 0x3000, 0x1800, 0x200, 0x800, R },  { ".reloc", 0x5000, 0x18,   0x200, 0xA00, R } };
    IMAGE_NT_HEADERS *h = begin(base, 0x1000, 0x400, 0x6000, chars, s, 4);
    IMAGE_DATA_DIRECTORY *d = h->OptionalHeader.DataDirectory;
    memcpy(file + 0x400, X64 ? "\xB8\1\0\0\0\xC3\x90\x90" : "\xB8\1\0\0\0\xC2\x0C\x00", 8);   /* DllMain */
    file[0x430] = mark;
    h->OptionalHeader.AddressOfEntryPoint = 0x1000;
    put(file + 0x410, base + 0x2000); put(file + 0x600, base + 0x1000);
    memset(file + 0x800, 0, 0x100);
    IMAGE_IMPORT_DESCRIPTOR *im = (IMAGE_IMPORT_DESCRIPTOR *)(file + 0x800);
    im->OriginalFirstThunk = 0x3040; im->FirstThunk = 0x3050; im->Name = 0x3060;
    put(file + 0x840, 0x3070); put(file + 0x850, 0x3070);
    strcpy((char *)file + 0x860, "KERNEL32.dll"); strcpy((char *)file + 0x872, "GetTickCount");
    d[1].VirtualAddress = 0x3000; d[1].Size = 40; d[12].VirtualAddress = 0x3050; d[12].Size = 2 * sizeof(void *);
    WORD t = X64 ? IMAGE_REL_BASED_DIR64 << 12 : IMAGE_REL_BASED_HIGHLOW << 12, a[2] = { t | 0x10, 0 }, b[2] = { t, 0 };
    DWORD p[2] = { 0x1000, 12 };
    memcpy(file + 0xA00, p, 8); memcpy(file + 0xA08, a, 4); p[0] = 0x2000; memcpy(file + 0xA0C, p, 8); memcpy(file + 0xA14, b, 4);
    d[5].VirtualAddress = 0x5000; d[5].Size = 0x18;
    return 0xC00;
}
static void test_moved(void)
{
    const ULONG_PTR at = X64 ? (ULONG_PTR)0x155000000ull : 0x55000000, at2 = at + 0x1000000;
    void *taken = VirtualAlloc((void *)at, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(taken == (void *)at, "%p is not free", (void *)at);
    save("ib_moved.dll", moving(at, 0x140, 1));
    HMODULE m = LoadLibraryA("ib_moved.dll");
    CHECK(m && m != (HMODULE)at, "ib_moved.dll: %p, %lu", (void *)m, GetLastError());
    if (m) {
        CHECK(*(ULONG_PTR *)((u8 *)m + 0x1010) == (ULONG_PTR)m + 0x2000 && *(ULONG_PTR *)((u8 *)m + 0x2000) == (ULONG_PTR)m + 0x1000, "ib_moved.dll is not relocated");
        views("ib_moved.dll", m, 1);
        /* rows *.iat.ws: valid1 count0 prot2 shared0. The read-only pages stay one piece (rows *.region) */
        PSAPI_WORKING_SET_EX_INFORMATION w = { .VirtualAddress = (u8 *)m + 0x3000 };
        volatile u8 c = ((volatile u8 *)m)[0x3000]; (void)c;
        CHECK(*(void **)((u8 *)m + 0x3050) == (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount"), "the import is not bound");
        CHECK(QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) && w.VirtualAttributes.Valid && !w.VirtualAttributes.Shared && !w.VirtualAttributes.ShareCount &&
              w.VirtualAttributes.Win32Protection == PAGE_READONLY, "the import table's page: attributes %llX", (unsigned long long)w.VirtualAttributes.Flags);
        MEMORY_BASIC_INFORMATION mi = { 0 };
        VirtualQuery((u8 *)m + 0x2000, &mi, sizeof mi);
        CHECK(mi.Protect == PAGE_READONLY && mi.RegionSize == 0x4000, ".rdata to .reloc: protection %lX, size %lX", mi.Protect, (ULONG)mi.RegionSize);

        /* another file under the name of the loaded one is another image, the renamed one is still the module's */
        CHECK(MoveFileA("ib_moved.dll", "ib_moved_old.dll"), "rename: %lu", GetLastError());
        save("ib_moved.dll", moving(at, 0x140, 2));
        HANDLE s = section("ib_moved.dll", SEC_IMAGE); void *v = NULL; SIZE_T z = 0;
        CHECK(map(s, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY) >= 0 && ((u8 *)v)[0x1030] == 2 && NT(v)->OptionalHeader.ImageBase != (ULONG_PTR)m,
              "the new ib_moved.dll is taken for the loaded one");
        if (v) unmap(GetCurrentProcess(), v);
        CloseHandle(s);
        views("ib_moved_old.dll", m, 1);
        FreeLibrary(m);
    }
    /* rows pi_fixed.dll.*: not DYNAMIC_BASE, at its own base */
    save("ib_fixed.dll", moving(at2, 0x100, 3));
    m = LoadLibraryA("ib_fixed.dll");
    CHECK(m == (HMODULE)at2, "ib_fixed.dll: %p, %lu", (void *)m, GetLastError());
    if (m) { views("ib_fixed.dll", m, 0); FreeLibrary(m); }
    /* rows exe.*; class 37 and NtQuerySection say the same (exe.process.class37: ImageFlags 4 for DYNAMIC_BASE, never 10h) */
    char self[MAX_PATH]; u8 a[X64 ? 64 : 48] = { 0 }, b[X64 ? 64 : 48] = { 0 };
    HMODULE me = GetModuleHandleA(NULL);
    const int moves = (NT(me)->OptionalHeader.DllCharacteristics & 0x40) != 0;
    GetModuleFileNameA(NULL, self, sizeof self);
    views(self, me, moves);
    HANDLE s = section(self, SEC_IMAGE);
    CHECK(!qsec(s, 1, a, sizeof a, NULL) && !qproc(GetCurrentProcess(), 37, b, sizeof b, NULL), "no image information");
    CHECK(b[I_FLAGS] == (moves ? 4 : 0) && !memcmp(a, b, sizeof a), "class 37 and NtQuerySection differ: ImageFlags %02X and %02X, entry %p and %p", b[I_FLAGS], a[I_FLAGS], *(void **)b, *(void **)a);
    CloseHandle(s);
    VirtualFree(taken, 0, MEM_RELEASE);
    DeleteFileA("ib_moved.dll"); DeleteFileA("ib_moved_old.dll"); DeleteFileA("ib_fixed.dll");
}

int main(int argc, char **argv)
{
    HMODULE n = GetModuleHandleA("ntdll.dll");
    create = (void *)GetProcAddress(n, "NtCreateSection"); map = (void *)GetProcAddress(n, "NtMapViewOfSection"); unmap = (void *)GetProcAddress(n, "NtUnmapViewOfSection");
    qsec = (void *)GetProcAddress(n, "NtQuerySection"); qproc = (void *)GetProcAddress(n, "NtQueryInformationProcess");
    const char *t = argc > 1 ? argv[1] : "";
    if (!strcmp(t, "bytes")) {
        test_bytes(0); test_bytes(1);
        Sleep(150);   /* the image cache takes no file that changed less than 100 ms ago: laid out now, then found again */
        test_bytes(1); test_bytes(1);
        static const char *const f[] = { "ib_slack.dll", "ib_odd.dll", "ib_low.dll", "ib_cut.dll", "ib_il.dll" };
        for (int i = 0; i < 5; i++) DeleteFileA(f[i]);
    } else if (!strcmp(t, "moved")) test_moved();
    else fails++;
    printf("%s\n", fails ? "IMAGE BYTES 1440 FAIL" : "IMAGE BYTES 1440 OK");
    return fails != 0;
}
