/* What a program sees of the system DLLs' module entries, image views and headers, as recorded on Windows 11 26100
 * (win-26100-q1440, push 26, sweep274: rows q1440.names.loader_entry, .views, .disk and .memory; x64 and x86).
 *   ldr      the loader's entry: OriginalBase, LoadCount, LoadReason
 *   views    a SEC_IMAGE view of a loaded system DLL's file, of its \KnownDlls section, and a SEC_IMAGE_NO_EXECUTE view
 *   headers  the headers in memory and on disk: a valid relocation directory, stack and heap sizes, the checksum */
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE Root; USTR *Name; ULONG Attributes; void *Sd, *Qos; } OA;
static IMAGE_NT_HEADERS *nt_of(const void *b) { return (IMAGE_NT_HEADERS *)((BYTE *)b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew); }

/* ---- ldr ---- */
#ifdef _WIN64
enum { L_BASE = 0x30, L_COUNT = 0x6C, L_ORIG = 0xF8, L_WHY = 0x10C };
#else
enum { L_BASE = 0x18, L_COUNT = 0x38, L_ORIG = 0x80, L_WHY = 0x94 };
#endif
static BYTE *entry_of(HMODULE m)
{
#ifdef _WIN64
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x60) + 0x18);
    LIST_ENTRY *h = (LIST_ENTRY *)(ldr + 0x10);
#else
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x30) + 0x0C);
    LIST_ENTRY *h = (LIST_ENTRY *)(ldr + 0x0C);
#endif
    for (LIST_ENTRY *e = h->Flink; e != h; e = e->Flink) if (*(HMODULE *)((BYTE *)e + L_BASE) == m) return (BYTE *)e;
    return NULL;
}
static void ldr_row(const char *name, int count, int why)
{
    HMODULE m = GetModuleHandleA(name);
    BYTE *e = m ? entry_of(m) : NULL;
    CHECK(e != NULL, "%s is on no loader list", name);
    if (!e) return;
    CHECK(*(HMODULE *)(e + L_ORIG) == m, "%s: OriginalBase %p, the module is at %p", name, *(void **)(e + L_ORIG), (void *)m);
    if (count) CHECK(*(SHORT *)(e + L_COUNT) == count, "%s: LoadCount %d want %d", name, *(SHORT *)(e + L_COUNT), count);
    CHECK(*(int *)(e + L_WHY) == why, "%s: LoadReason %d want %d", name, *(int *)(e + L_WHY), why);
}
static void test_ldr(void)
{
    DWORD z;
    GetFileVersionInfoSizeA("no such file", &z);   /* version.dll: an import of this program */
    ldr_row("ntdll.dll", -1, 0);
    ldr_row("kernel32.dll", -1, 4);
    ldr_row("kernelbase.dll", -1, 0);
    ldr_row("version.dll", 6, 0);
    CHECK(!GetModuleHandleA("user32.dll") && !GetModuleHandleA("ws2_32.dll"), "user32 or ws2_32 is loaded at the start");
    HMODULE u = LoadLibraryA("user32.dll"), w = LoadLibraryA("ws2_32.dll");
    CHECK(u && w, "LoadLibrary: %lu", GetLastError());
    ldr_row("user32.dll", 6, 4);
    ldr_row("win32u.dll", 6, 0);   /* user32 brought it */
    ldr_row("ws2_32.dll", 6, 4);
    /* the number says nothing about the references: they count as ever */
    CHECK(LoadLibraryA("ws2_32.dll") == w, "ws2_32 again");
    ldr_row("ws2_32.dll", 6, 4);
    CHECK(FreeLibrary(w) && GetModuleHandleA("ws2_32.dll") == w, "one of two references released");
    ldr_row("ws2_32.dll", 6, 4);
    CHECK(FreeLibrary(w) && !GetModuleHandleA("ws2_32.dll"), "both references released, ws2_32 is still loaded");
    /* the same rule for the program's own DLLs: unload_dll.dll imports unload_dep.dll */
    HMODULE d = LoadLibraryA("unload_dll.dll");
    CHECK(d != NULL, "unload_dll.dll: %lu", GetLastError());
    BYTE *e = d ? entry_of(d) : NULL, *f = d ? entry_of(GetModuleHandleA("unload_dep.dll")) : NULL;
    CHECK(e && *(int *)(e + L_WHY) == 4, "unload_dll: LoadReason %d want 4", e ? *(int *)(e + L_WHY) : -9);
    CHECK(f && *(int *)(f + L_WHY) == 0, "unload_dep: LoadReason %d want 0", f ? *(int *)(f + L_WHY) : -9);
    if (d) FreeLibrary(d);
    /* released by its last user and loaded again, a system DLL has the reason of the new load: msi_ca imports both */
    const char *ca = sizeof(void *) == 8 ? "msi_ca64.dll" : "msi_ca32.dll";
    static const char *const both[] = { "ole32.dll", "msi.dll" };
    for (int k = 0; k < 2; k++) for (int i = !k; i < !k + 3; i++) {   /* ole32: LoadLibrary, import, LoadLibrary; msi: the reverse */
        CHECK(!GetModuleHandleA(both[k]), "%s is still loaded, load %d", both[k], i);
        HMODULE by = LoadLibraryA(i & 1 ? both[k] : ca);
        CHECK(by != NULL, "%s, load %d: %lu", both[k], i, GetLastError());
        ldr_row(both[k], 6, i & 1 ? 4 : 0);
        CHECK(FreeLibrary(by), "%s, load %d: FreeLibrary", both[k], i);
    }
}

/* ---- views ---- */
static void test_views(void)
{
    HMODULE n = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG) = (void *)GetProcAddress(n, "NtMapViewOfSection");
    LONG (WINAPI *unmap)(HANDLE, void *) = (void *)GetProcAddress(n, "NtUnmapViewOfSection");
    LONG (WINAPI *opens)(HANDLE *, DWORD, OA *) = (void *)GetProcAddress(n, "NtOpenSection");
    static const char *const kinds[] = { "SEC_IMAGE", "KnownDlls", "SEC_IMAGE_NO_EXECUTE" };
    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "advapi32.dll" };
    for (int i = 0; i < 5; i++) for (int k = 0; k < 3; k++) {
        const char *d = dlls[i], *kind = kinds[k];
        HMODULE m = LoadLibraryA(d);
        HANDLE s = NULL;
        if (k == 1) {
            WCHAR w[64];
            _snwprintf(w, 64, sizeof(void *) == 8 ? L"\\KnownDlls\\%hs" : L"\\KnownDlls32\\%hs", d);
            USTR u = { (USHORT)(lstrlenW(w) * 2), (USHORT)(lstrlenW(w) * 2), w };
            OA oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
            opens(&s, SECTION_MAP_READ | SECTION_QUERY, &oa);
        } else {
            char p[MAX_PATH + 32];
            UINT l = GetSystemDirectoryA(p, MAX_PATH);
            snprintf(p + l, sizeof p - l, "\\%s", d);
            HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            s = CreateFileMappingA(f, NULL, PAGE_READONLY | (k ? 0x11000000 /* SEC_IMAGE_NO_EXECUTE */ : SEC_IMAGE), 0, 0, NULL);
            CloseHandle(f);
        }
        CHECK(m && s, "%s %s: no section, %lu", d, kind, GetLastError());
        if (!m || !s) continue;
        for (int at = 0; at < 2; at++) {   /* where the system puts it, then at an address the program names */
            void *v = at ? VirtualAlloc(NULL, nt_of(m)->OptionalHeader.SizeOfImage, MEM_RESERVE, PAGE_NOACCESS) : NULL, *want = v;
            SIZE_T z = 0;
            if (v) VirtualFree(v, 0, MEM_RELEASE);
            LONG st = map(s, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY);
            CHECK(st == 0x40000003 && v && v != (void *)m && (!at || v == want), "%s %s: NtMapViewOfSection %08lX at %p (module %p, asked for %p)", d, kind, st, v, (void *)m, want);
            if (st < 0) continue;
            IMAGE_NT_HEADERS *h = nt_of(v);
            CHECK(h->OptionalHeader.ImageBase == (ULONG_PTR)m, "%s %s: ImageBase %llX in the view's header, the module is at %p", d, kind,
                  (unsigned long long)h->OptionalHeader.ImageBase, (void *)m);
            CHECK(!memcmp(v, m, 0x400), "%s %s: the view's header is not the module's", d, kind);
            IMAGE_SECTION_HEADER *t = IMAGE_FIRST_SECTION(h);
            CHECK(!memcmp(t->Name, ".text", 6) && !memcmp((BYTE *)v + t->VirtualAddress, (BYTE *)m + t->VirtualAddress, t->Misc.VirtualSize),
                  "%s %s: the view's .text is not the module's", d, kind);
            for (int pg = 0; pg < 2; pg++) {
                MEMORY_BASIC_INFORMATION mi = { 0 };
                VirtualQuery((BYTE *)v + (pg ? t->VirtualAddress : 0), &mi, sizeof mi);
                CHECK(mi.AllocationProtect == (k == 2 ? PAGE_READONLY : PAGE_EXECUTE_WRITECOPY) && mi.Type == MEM_IMAGE && mi.AllocationBase == v,
                      "%s %s: AllocationProtect %lX Type %lX", d, kind, mi.AllocationProtect, mi.Type);
            }
            CHECK(!unmap(GetCurrentProcess(), v), "%s %s: unmap", d, kind);
        }
        CloseHandle(s);
    }
}

/* ---- headers ---- */
/* What a loader of the program's own does with the relocation directory: walks every block, applies the entries to img
 * (the image laid out at its addresses) for a move by delta. The number of blocks, 0: not valid. */
static int relocate(BYTE *img, DWORD size, DWORD rva, DWORD len, ULONG_PTR delta)
{
    int blocks = 0;
    if (!rva || (rva & 3) || len < 8 || rva > size || len > size - rva) return 0;
    for (DWORD at = 0; at < len; blocks++) {
        DWORD page, n;
        if (len - at < 8) return 0;
        memcpy(&page, img + rva + at, 4);
        memcpy(&n, img + rva + at + 4, 4);
        if (!page || (page & 0xFFF) || page >= size || n < 8 || (n & 3) || n > len - at) return 0;
        for (DWORD i = 8; i < n; i += 2) {
            WORD e;
            memcpy(&e, img + rva + at + i, 2);
            if (!(e >> 12)) continue;
            if (e >> 12 != (sizeof(void *) == 8 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW)) return 0;
            ULONG_PTR v;
            memcpy(&v, img + page + (e & 0xFFF), sizeof v);
            v += delta;
            memcpy(img + page + (e & 0xFFF), &v, sizeof v);
        }
        at += n;
    }
    return blocks;
}
static BYTE *read_file(const char *path, DWORD *n)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    BYTE *b = NULL;
    *n = f == INVALID_HANDLE_VALUE ? 0 : GetFileSize(f, NULL);
    if (*n >= 0x1000 && (b = malloc(*n)) && (!ReadFile(f, b, *n, &got, NULL) || got != *n)) { free(b); b = NULL; }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return b;
}
/* the image as the program's own loader maps it, not relocated */
static BYTE *lay_out(const BYTE *f)
{
    IMAGE_NT_HEADERS *g = nt_of(f);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(g);
    BYTE *img = calloc(1, g->OptionalHeader.SizeOfImage);
    memcpy(img, f, g->OptionalHeader.SizeOfHeaders);
    for (int k = 0; k < g->FileHeader.NumberOfSections; k++) if (s[k].PointerToRawData)
        memcpy(img + s[k].VirtualAddress, f + s[k].PointerToRawData, min(s[k].SizeOfRawData, s[k].Misc.VirtualSize));
    return img;
}
static void test_headers(void)
{
    char dir[MAX_PATH], p[MAX_PATH * 2];
    GetSystemDirectoryA(dir, MAX_PATH);
    DWORD (WINAPI *sum)(const char *, DWORD *, DWORD *) = (void *)GetProcAddress(LoadLibraryA("imagehlp.dll"), "MapFileAndCheckSumA");
    void *(WINAPI *dirdata)(void *, BOOLEAN, USHORT, ULONG *) = (void *)GetProcAddress(LoadLibraryA("dbghelp.dll"), "ImageDirectoryEntryToData");
    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "win32u.dll", "gdi32.dll", "advapi32.dll", "combase.dll",
                                        "ws2_32.dll", "shlwapi.dll", "shell32.dll", "ucrtbase.dll", "msvcrt.dll", "wintrust.dll", "crypt32.dll", "winmm.dll" };
    for (size_t i = 0; i < sizeof dlls / sizeof *dlls; i++) {
        const char *d = dlls[i];
        HMODULE m = LoadLibraryA(d);
        DWORD n, was = 0, is = 1;
        snprintf(p, sizeof p, "%s\\%s", dir, d);
        BYTE *f = read_file(p, &n);
        CHECK(m && f, "%s: not loaded or no file", d);
        if (!m || !f) continue;
        IMAGE_NT_HEADERS *h = nt_of(m), *g = nt_of(f);
        IMAGE_DATA_DIRECTORY r = h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        CHECK(h->OptionalHeader.SizeOfStackReserve == 0x40000 && h->OptionalHeader.SizeOfStackCommit == 0x1000 &&
              h->OptionalHeader.SizeOfHeapReserve == 0x100000 && h->OptionalHeader.SizeOfHeapCommit == 0x1000, "%s: stack %llX/%llX heap %llX/%llX", d,
              (ULONGLONG)h->OptionalHeader.SizeOfStackReserve, (ULONGLONG)h->OptionalHeader.SizeOfStackCommit,
              (ULONGLONG)h->OptionalHeader.SizeOfHeapReserve, (ULONGLONG)h->OptionalHeader.SizeOfHeapCommit);
        /* memory and file: the header but for ImageBase, the relocations */
        IMAGE_NT_HEADERS c = *g;
        c.OptionalHeader.ImageBase = (ULONG_PTR)m;
        CHECK(!memcmp(&c, h, sizeof c) && !memcmp(f, m, (BYTE *)g - f), "%s: the header in memory is not the file's", d);
        CHECK(!sum(p, &was, &is) && was == is && was == h->OptionalHeader.CheckSum, "%s: CheckSum %lX, the file's is %lX", d, was, is);
        ULONG len = 0;
        CHECK(dirdata(m, TRUE, IMAGE_DIRECTORY_ENTRY_BASERELOC, &len) == (BYTE *)m + r.VirtualAddress && len == r.Size &&
              dirdata(f, FALSE, IMAGE_DIRECTORY_ENTRY_BASERELOC, &len) == f + r.VirtualAddress, "%s: ImageDirectoryEntryToData", d);
        /* mapped by hand to where the module is, it has the module's code */
        DWORD size = g->OptionalHeader.SizeOfImage;
        BYTE *img = lay_out(f);
        IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(g);
        CHECK(relocate(img, size, r.VirtualAddress, r.Size, (ULONG_PTR)m - g->OptionalHeader.ImageBase), "%s: relocation directory %lX/%lX is not valid", d, r.VirtualAddress, r.Size);
        CHECK(!memcmp(img + r.VirtualAddress, (BYTE *)m + r.VirtualAddress, r.Size), "%s: the relocations in memory are not the file's", d);
        CHECK(!memcmp(img + s->VirtualAddress, (BYTE *)m + s->VirtualAddress, s->Misc.VirtualSize), "%s: relocated by hand .text is not the module's", d);
        free(img);
        free(f);
    }
    /* every DLL file with SizeOfHeaders 1000h: the built-in ones, not the small stubs */
    WIN32_FIND_DATAA fd;
    int files = 0;
    snprintf(p, sizeof p, "%s\\*.dll", dir);
    HANDLE ff = FindFirstFileA(p, &fd);
    if (ff != INVALID_HANDLE_VALUE) do {
        DWORD n;
        snprintf(p, sizeof p, "%s\\%s", dir, fd.cFileName);
        BYTE *f = read_file(p, &n);
        if (!f) continue;
        IMAGE_OPTIONAL_HEADER *o = &nt_of(f)->OptionalHeader;
        if (o->SizeOfHeaders == 0x1000 && (o->DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)) {
            IMAGE_DATA_DIRECTORY r = o->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            BYTE *img = lay_out(f);
            files++;
            CHECK(relocate(img, o->SizeOfImage, r.VirtualAddress, r.Size, 0), "%s: DYNAMIC_BASE, relocation directory %lX/%lX is not valid", fd.cFileName, r.VirtualAddress, r.Size);
            free(img);
        }
        free(f);
    } while (FindNextFileA(ff, &fd));
    CHECK(files > 200, "only %d image files", files);
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    if (!strcmp(g, "ldr")) test_ldr();
    else if (!strcmp(g, "views")) test_views();
    else if (!strcmp(g, "headers")) test_headers();
    else CHECK(0, "which group?");
    if (!fails) printf("DLL HEADERS 1440 OK\n");
    return fails != 0;
}
