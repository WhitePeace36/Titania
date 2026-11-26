/*
 * PE32+ loader: maps x86-64 PE images in-process, applies relocations, resolves imports
 * against native PE DLLs or Halcyon builtins, handles static TLS, exports, forwarders,
 * and maintains PEB->Ldr lists for code that walks them.
 */
#include "hc.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <strings.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <wctype.h>

#pragma pack(push, 1)
typedef struct { WORD e_magic; WORD pad[29]; LONG e_lfanew; } IMAGE_DOS_HEADER;
typedef struct { WORD Machine, NumberOfSections; DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols; WORD SizeOfOptionalHeader, Characteristics; } IMAGE_FILE_HEADER;
typedef struct { DWORD VirtualAddress, Size; } IMAGE_DATA_DIRECTORY;
typedef struct {
    WORD Magic; BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode;
    ULONGLONG ImageBase; DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;
typedef struct { DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER64 OptionalHeader; } IMAGE_NT_HEADERS64;
typedef struct { BYTE Name[8]; DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers; WORD NumberOfRelocations, NumberOfLinenumbers; DWORD Characteristics; } IMAGE_SECTION_HEADER;
typedef struct { DWORD OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk; } IMAGE_IMPORT_DESCRIPTOR;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion; DWORD Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals; } IMAGE_EXPORT_DIRECTORY;
typedef struct { ULONGLONG StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks; DWORD SizeOfZeroFill, Characteristics; } IMAGE_TLS_DIRECTORY64;
#pragma pack(pop)

#define DIR_EXPORT 0
#define DIR_IMPORT 1
#define DIR_EXCEPTION 3
#define DIR_BASERELOC 5
#define DIR_TLS 9
#define SCN_MEM_EXECUTE 0x20000000
#define SCN_MEM_READ    0x40000000
#define SCN_MEM_WRITE   0x80000000
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define DLL_THREAD_ATTACH  2
#define DLL_THREAD_DETACH  3

typedef BOOL (WINAPI *dllmain_t)(HINSTANCE, DWORD, LPVOID);
typedef void (WINAPI *tls_cb_t)(PVOID, DWORD, PVOID);

hc_module *hc_modules, *hc_main_module;
pthread_mutex_t hc_loader_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static hc_export_table *export_tables;
static hc_module *tls_modules[64];
static int tls_module_count;
static PEB_LDR_DATA *ldr_data;
char *hc_dll_path;   /* HALCYON_DLL_PATH */

/* ------------------------------------------------------------------ builtin registry */

void hc_register_exports(hc_export_table *t) { t->next = export_tables; export_tables = t; }

/* Builtin DLLs that are always provided by Halcyon (never loaded from disk). Others (d3d11,
 * dxgi, d3d12, msvcp140, ...) prefer a native PE file when one is found. */
static const char *const builtin_only[] = {
    "kernel32", "kernelbase", "ntdll", "msvcrt", "user32", "gdi32", "advapi32", "vulkan-1",
    "winevulkan", "shell32", "ole32", "imm32", "dwmapi", "uxtheme", "version", "winmm",
    "shcore", "setupapi", "ws2_32", "bcrypt", "synchronization", "powrprof",
    "xinput1_1", "xinput1_2", "xinput1_3", "xinput1_4", "xinput9_1_0", "hid", "dbghelp", NULL };

/* Map a DLL name to the builtin "group" it is served from. API sets resolve to their host. */
static const char *builtin_group(const char *lname /* lowercase, no .dll */)
{
    if (!strncmp(lname, "api-ms-win-crt-", 15) || !strcmp(lname, "ucrtbase") || !strcmp(lname, "msvcrt") ||
        !strncmp(lname, "msvcr", 5))
        return "msvcrt";
    if (!strncmp(lname, "api-ms-win-core-", 16) || !strncmp(lname, "ext-ms-win-", 11) ||
        !strncmp(lname, "api-ms-win-", 11) || !strcmp(lname, "kernel32") || !strcmp(lname, "kernelbase") ||
        !strcmp(lname, "ntdll") || !strcmp(lname, "synchronization") || !strcmp(lname, "advapi32") ||
        !strcmp(lname, "bcrypt") || !strcmp(lname, "powrprof") || !strcmp(lname, "version"))
        return "kernel32";
    if (!strcmp(lname, "user32") || !strcmp(lname, "gdi32") || !strcmp(lname, "imm32") || !strcmp(lname, "dwmapi") ||
        !strcmp(lname, "uxtheme") || !strcmp(lname, "shcore") || !strcmp(lname, "shell32") || !strcmp(lname, "ole32") ||
        !strcmp(lname, "winmm") || !strcmp(lname, "setupapi") || !strcmp(lname, "ws2_32") ||
        !strncmp(lname, "xinput", 6) || !strcmp(lname, "hid") || !strcmp(lname, "dbghelp"))
        return "user32";
    if (!strcmp(lname, "vulkan-1") || !strcmp(lname, "winevulkan")) return "vulkan-1";
    return NULL;
}

static void base_name_lower(const char *in, char *out, size_t outsz, bool strip_ext)
{
    const char *p = in, *s;
    for (s = in; *s; s++) if (*s == '\\' || *s == '/') p = s + 1;
    size_t i = 0;
    for (; *p && i + 1 < outsz; p++) out[i++] = (char)tolower((unsigned char)*p);
    out[i] = 0;
    if (strip_ext && i > 4 && !strcmp(out + i - 4, ".dll")) out[i - 4] = 0;
}

void *hc_builtin_lookup(const char *dll, const char *func)
{
    char lname[64];
    base_name_lower(dll, lname, sizeof lname, true);
    const char *group = builtin_group(lname);
    for (hc_export_table *t = export_tables; t; t = t->next) {
        if (strcmp(t->dll, lname) && !(group && !strcmp(t->dll, group))) continue;
        for (size_t i = 0; i < t->count; i++)
            if (!strcmp(t->exports[i].name, func)) return t->exports[i].fn;
    }
    /* group fallback: search every table of the group (kernel32 functions living in ntdll etc.) */
    if (group)
        for (hc_export_table *t = export_tables; t; t = t->next) {
            const char *tg = builtin_group(t->dll);
            if (!tg || strcmp(tg, group)) continue;
            for (size_t i = 0; i < t->count; i++)
                if (!strcmp(t->exports[i].name, func)) return t->exports[i].fn;
        }
    return NULL;
}

/* ------------------------------------------------------------------ unimplemented-import stubs */

typedef struct { char dll[48]; char func[80]; int calls; } stub_info;

static WINAPI uint64_t hc_unimplemented(stub_info *si)
{
    if (si->calls++ < 3) hc_log("unimplemented: %s!%s called\n", si->dll, si->func);
    if (getenv("HALCYON_STRICT")) { hc_log("HALCYON_STRICT set, aborting\n"); abort(); }
    hc_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}

static void *make_stub(const char *dll, const char *func)
{
    static uint8_t *pool; static size_t used, cap;
    pthread_mutex_lock(&hc_loader_lock);
    if (!pool || used + 32 > cap) {
        cap = 1 << 16; used = 0;
        pool = mmap(NULL, cap, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    stub_info *si = calloc(1, sizeof *si);
    snprintf(si->dll, sizeof si->dll, "%s", dll);
    snprintf(si->func, sizeof si->func, "%s", func);
    uint8_t *p = pool + used; used += 32;
    /* movabs rcx, si ; movabs rax, hc_unimplemented ; jmp rax */
    p[0] = 0x48; p[1] = 0xB9; memcpy(p + 2, &si, 8);
    void *target = (void *)hc_unimplemented;
    p[10] = 0x48; p[11] = 0xB8; memcpy(p + 12, &target, 8);
    p[20] = 0xFF; p[21] = 0xE0;
    pthread_mutex_unlock(&hc_loader_lock);
    return p;
}

/* ------------------------------------------------------------------ module list / PEB ldr */

static void list_append(LIST_ENTRY *head, LIST_ENTRY *e)
{
    e->Flink = head; e->Blink = head->Blink; head->Blink->Flink = e; head->Blink = e;
}

static void ldr_init(void)
{
    if (ldr_data) return;
    ldr_data = calloc(1, sizeof *ldr_data);
    ldr_data->Length = sizeof *ldr_data; ldr_data->Initialized = 1;
    LIST_ENTRY *l[3] = { &ldr_data->InLoadOrderModuleList, &ldr_data->InMemoryOrderModuleList, &ldr_data->InInitializationOrderModuleList };
    for (int i = 0; i < 3; i++) l[i]->Flink = l[i]->Blink = l[i];
    *(PEB_LDR_DATA **)(hc_peb + PEB_Ldr) = ldr_data;
}

static void make_ustr(UNICODE_STRING *u, const WCHAR *w)
{
    size_t n = hc_wcslen(w);
    u->Buffer = (WCHAR *)w; u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)(n * 2 + 2);
}

static void module_link(hc_module *m)
{
    m->next = NULL;
    hc_module **pp = &hc_modules;
    while (*pp) pp = &(*pp)->next;
    *pp = m;
    ldr_init();
    LDR_DATA_TABLE_ENTRY *e = calloc(1, sizeof *e);
    e->DllBase = m->base; e->EntryPoint = m->entry; e->SizeOfImage = (ULONG)m->size;
    make_ustr(&e->FullDllName, m->win_path);
    const WCHAR *bn = m->win_path;
    for (const WCHAR *p = m->win_path; *p; p++) if (*p == '\\') bn = p + 1;
    make_ustr(&e->BaseDllName, bn);
    e->LoadCount = 1;
    list_append(&ldr_data->InLoadOrderModuleList, &e->InLoadOrderLinks);
    list_append(&ldr_data->InMemoryOrderModuleList, &e->InMemoryOrderLinks);
    m->ldr = e;
}

hc_module *hc_find_module_by_name(const char *name)
{
    char want[64], have[64];
    base_name_lower(name, want, sizeof want, true);
    for (hc_module *m = hc_modules; m; m = m->next) {
        base_name_lower(m->name, have, sizeof have, true);
        if (!strcmp(want, have)) return m;
    }
    return NULL;
}

hc_module *hc_find_module_by_addr(const void *addr)
{
    const uint8_t *a = addr;
    for (hc_module *m = hc_modules; m; m = m->next)
        if (a >= m->base && a < m->base + m->size) return m;
    return NULL;
}

/* A builtin module gets a tiny fake image (valid MZ/PE headers) so that HMODULE-based APIs and
 * code that peeks at headers behave. Exports are served from the registry. */
static hc_module *builtin_module(const char *lname_noext)
{
    hc_module *m = calloc(1, sizeof *m);
    snprintf(m->name, sizeof m->name, "%s.dll", lname_noext);
    m->builtin = true;
    m->builtin_group = builtin_group(lname_noext);
    m->size = 0x1000;
    m->base = mmap(NULL, m->size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    IMAGE_DOS_HEADER *dos = (void *)m->base;
    dos->e_magic = 0x5A4D; dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS64 *nt = (void *)(m->base + 0x40);
    nt->Signature = 0x4550; nt->FileHeader.Machine = 0x8664; nt->FileHeader.Characteristics = 0x2022;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B; nt->OptionalHeader.ImageBase = (ULONGLONG)m->base;
    nt->OptionalHeader.SizeOfImage = 0x1000; nt->OptionalHeader.MajorOperatingSystemVersion = 10;
    mprotect(m->base, m->size, PROT_READ);
    char wp[MAX_PATH];
    snprintf(wp, sizeof wp, "C:\\windows\\system32\\%s", m->name);
    m->win_path = hc_u2w(wp, -1);
    m->tls_index = -1;
    m->refcount = 1;
    m->initialized = true;
    module_link(m);
    return m;
}

/* ------------------------------------------------------------------ file search */

static bool file_exists_ci(const char *dir, const char *name, char *out, size_t outsz)
{
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de; bool found = false;
    while ((de = readdir(d)))
        if (!strcasecmp(de->d_name, name)) { snprintf(out, outsz, "%s/%s", dir, de->d_name); found = true; break; }
    closedir(d);
    return found;
}

static bool search_dll(const char *name, char *out, size_t outsz)
{
    char fname[128];
    snprintf(fname, sizeof fname, "%s", name);
    if (!strchr(fname, '.')) strncat(fname, ".dll", sizeof fname - strlen(fname) - 1);
    if (hc_main_module && hc_main_module->unix_path) {
        char dir[4096]; snprintf(dir, sizeof dir, "%s", hc_main_module->unix_path);
        char *sl = strrchr(dir, '/'); if (sl) *sl = 0;
        if (file_exists_ci(dir, fname, out, outsz)) return true;
    }
    if (hc_dll_path) {
        char *copy = strdup(hc_dll_path), *save = NULL;
        for (char *d = strtok_r(copy, ":", &save); d; d = strtok_r(NULL, ":", &save))
            if (file_exists_ci(d, fname, out, outsz)) { free(copy); return true; }
        free(copy);
    }
    char sys[4096]; snprintf(sys, sizeof sys, "%s/drive_c/windows/system32", hc_prefix);
    if (file_exists_ci(sys, fname, out, outsz)) return true;
    return file_exists_ci(".", fname, out, outsz);
}

/* ------------------------------------------------------------------ PE mapping */

static int section_prot(DWORD ch)
{
    int p = 0;
    if (ch & SCN_MEM_READ) p |= PROT_READ;
    if (ch & SCN_MEM_WRITE) p |= PROT_READ | PROT_WRITE;
    if (ch & SCN_MEM_EXECUTE) p |= PROT_READ | PROT_EXEC;
    return p ? p : PROT_READ;
}

static DWORD prot_to_win(int p)
{
    if (p & PROT_EXEC) return (p & PROT_WRITE) ? 0x40 : 0x20;
    if (p & PROT_WRITE) return 0x04;
    return p ? 0x02 : 0x01;
}

static IMAGE_NT_HEADERS64 *nt_headers(uint8_t *base) { return (void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew); }
static void *rva(hc_module *m, DWORD r) { return m->base + r; }

static bool resolve_imports(hc_module *m);
static void tls_register(hc_module *m);

static hc_module *map_pe(const char *path, DWORD *err)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { *err = ERROR_MOD_NOT_FOUND; return NULL; }
    struct stat st; fstat(fd, &st);
    uint8_t *file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file == MAP_FAILED) { *err = ERROR_MOD_NOT_FOUND; return NULL; }
    IMAGE_DOS_HEADER *dos = (void *)file;
    if (st.st_size < 0x200 || dos->e_magic != 0x5A4D) goto bad;
    IMAGE_NT_HEADERS64 *nt = (void *)(file + dos->e_lfanew);
    if (nt->Signature != 0x4550) goto bad;
    if (nt->FileHeader.Machine != 0x8664 || nt->OptionalHeader.Magic != 0x20B) {
        hc_log("%s: not an x86-64 PE image (machine %#x). 32-bit support is on the roadmap (docs/ARCHITECTURE.md).\n",
               path, nt->FileHeader.Machine);
        goto bad;
    }
    IMAGE_OPTIONAL_HEADER64 *oh = &nt->OptionalHeader;
    size_t size = (oh->SizeOfImage + 0xFFF) & ~0xFFFul;
    uint8_t *base = mmap((void *)oh->ImageBase, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (base == MAP_FAILED || base != (void *)oh->ImageBase) {
        if (base != MAP_FAILED) munmap(base, size);
        if (!oh->DataDirectory[DIR_BASERELOC].Size || (nt->FileHeader.Characteristics & 1 /* RELOCS_STRIPPED */)) {
            hc_log("%s: preferred base %#llx unavailable and image has no relocations\n", path, (unsigned long long)oh->ImageBase);
            goto bad;
        }
        /* 64 KiB alignment like Windows allocation granularity */
        uint8_t *raw = mmap(NULL, size + 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw == MAP_FAILED) goto bad;
        base = (uint8_t *)(((uintptr_t)raw + 0xFFFF) & ~0xFFFFul);
        if (base > raw) munmap(raw, base - raw);
        munmap(base + size, (raw + size + 0x10000) - (base + size));
    }
    memcpy(base, file, oh->SizeOfHeaders);
    IMAGE_SECTION_HEADER *sec = (void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t raw_sz = sec[i].SizeOfRawData;
        if (sec[i].VirtualSize && raw_sz > sec[i].VirtualSize) raw_sz = sec[i].VirtualSize;
        if (raw_sz && sec[i].PointerToRawData + raw_sz <= (size_t)st.st_size)
            memcpy(base + sec[i].VirtualAddress, file + sec[i].PointerToRawData, raw_sz);
    }
    /* relocations */
    int64_t delta = (int64_t)(uintptr_t)base - (int64_t)oh->ImageBase;
    if (delta) {
        IMAGE_DATA_DIRECTORY *rd = &oh->DataDirectory[DIR_BASERELOC];
        uint8_t *p = base + rd->VirtualAddress, *end = p + rd->Size;
        while (p + 8 <= end) {
            DWORD page = *(DWORD *)p, blk = *(DWORD *)(p + 4);
            if (blk < 8) break;
            WORD *e = (WORD *)(p + 8);
            for (DWORD k = 0; k < (blk - 8) / 2; k++) {
                int type = e[k] >> 12, off = e[k] & 0xFFF;
                uint8_t *at = base + page + off;
                if (type == 10) *(uint64_t *)at += delta;           /* DIR64 */
                else if (type == 3) *(uint32_t *)at += (uint32_t)delta; /* HIGHLOW */
            }
            p += blk;
        }
        ((IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew))->OptionalHeader.ImageBase = (ULONGLONG)(uintptr_t)base;
    }
    hc_module *m = calloc(1, sizeof *m);
    m->base = base; m->size = size;
    m->unix_path = realpath(path, NULL);
    char *wp = hc_unix_to_win(m->unix_path ? m->unix_path : path);
    m->win_path = hc_u2w(wp, -1); free(wp);
    base_name_lower(path, m->name, sizeof m->name, false);
    m->entry = oh->AddressOfEntryPoint ? base + oh->AddressOfEntryPoint : NULL;
    m->tls_index = -1;
    m->refcount = 1;
    IMAGE_DATA_DIRECTORY *ed = &nt_headers(base)->OptionalHeader.DataDirectory[DIR_EXCEPTION];
    if (ed->Size) { m->pdata = (RUNTIME_FUNCTION *)(base + ed->VirtualAddress); m->npdata = ed->Size / sizeof(RUNTIME_FUNCTION); }
    munmap(file, st.st_size);
    return m;
bad:
    munmap(file, st.st_size);
    *err = 193; /* ERROR_BAD_EXE_FORMAT */
    return NULL;
}

static void protect_sections(hc_module *m)
{
    IMAGE_NT_HEADERS64 *nt = nt_headers(m->base);
    IMAGE_SECTION_HEADER *sec = (void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    mprotect(m->base, (nt->OptionalHeader.SizeOfHeaders + 0xFFF) & ~0xFFFul, PROT_READ);
    hc_memory_register(m->base, m->size, 0x02, 0x1000000 /* MEM_IMAGE */, m->base);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t vs = sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData;
        uint8_t *start = m->base + sec[i].VirtualAddress;
        size_t len = (vs + 0xFFF) & ~0xFFFul;
        int prot = section_prot(sec[i].Characteristics);
        mprotect(start, len, prot);
        hc_memory_register(start, len, prot_to_win(prot), 0x1000000, m->base);
    }
}

hc_module *hc_load_library(const char *name, DWORD *err)
{
    DWORD dummy; if (!err) err = &dummy;
    pthread_mutex_lock(&hc_loader_lock);
    hc_module *m = hc_find_module_by_name(name);
    if (m) { m->refcount++; pthread_mutex_unlock(&hc_loader_lock); return m; }

    char lname[64]; base_name_lower(name, lname, sizeof lname, true);
    bool only_builtin = false;
    for (int i = 0; builtin_only[i]; i++) if (!strcmp(lname, builtin_only[i])) only_builtin = true;
    if (!strncmp(lname, "api-ms-", 7) || !strncmp(lname, "ext-ms-", 7)) only_builtin = true;

    char path[4096] = "";
    bool have_file = false;
    if (!only_builtin) {
        if (strchr(name, '\\') || strchr(name, '/')) {
            char *up = (name[0] == '/') ? strdup(name) : hc_win_to_unix(name);
            if (up && access(up, R_OK) == 0) { snprintf(path, sizeof path, "%s", up); have_file = true; }
            free(up);
        }
        if (!have_file) have_file = search_dll(name, path, sizeof path);
    }
    if (have_file) {
        HC_TRACE("loading native %s from %s\n", name, path);
        m = map_pe(path, err);
        if (m) {
            module_link(m);
            if (!resolve_imports(m)) { pthread_mutex_unlock(&hc_loader_lock); *err = ERROR_MOD_NOT_FOUND; return NULL; }
            protect_sections(m);
            tls_register(m);
        }
    } else if (builtin_group(lname) || only_builtin) {
        m = builtin_module(lname);
    } else {
        *err = ERROR_MOD_NOT_FOUND;
        HC_TRACE("module %s not found\n", name);
    }
    pthread_mutex_unlock(&hc_loader_lock);
    return m;
}

/* ------------------------------------------------------------------ exports */

static void *find_export(hc_module *m, const char *name, WORD ordinal, int depth);

static void *resolve_forwarder(const char *fwd, int depth)
{
    char dll[128]; const char *dot = strrchr(fwd, '.');
    if (!dot || depth > 8) return NULL;
    snprintf(dll, sizeof dll, "%.*s", (int)(dot - fwd), fwd);
    hc_module *t = hc_load_library(dll, NULL);
    if (!t) return NULL;
    if (dot[1] == '#') return find_export(t, NULL, (WORD)atoi(dot + 2), depth + 1);
    return find_export(t, dot + 1, 0, depth + 1);
}

static void *find_export(hc_module *m, const char *name, WORD ordinal, int depth)
{
    if (m->builtin) return name ? hc_builtin_lookup(m->name, name) : NULL;
    IMAGE_DATA_DIRECTORY *dd = &nt_headers(m->base)->OptionalHeader.DataDirectory[DIR_EXPORT];
    if (!dd->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = rva(m, dd->VirtualAddress);
    DWORD *funcs = rva(m, ed->AddressOfFunctions), *names = rva(m, ed->AddressOfNames);
    WORD *ords = rva(m, ed->AddressOfNameOrdinals);
    DWORD idx = (DWORD)-1;
    if (name) {
        int lo = 0, hi = (int)ed->NumberOfNames - 1;
        while (lo <= hi) {   /* export names are sorted */
            int mid = (lo + hi) / 2, c = strcmp(name, (char *)rva(m, names[mid]));
            if (!c) { idx = ords[mid]; break; }
            if (c < 0) hi = mid - 1; else lo = mid + 1;
        }
    } else if (ordinal >= ed->Base && ordinal - ed->Base < ed->NumberOfFunctions) idx = ordinal - ed->Base;
    if (idx == (DWORD)-1 || idx >= ed->NumberOfFunctions || !funcs[idx]) return NULL;
    DWORD f = funcs[idx];
    if (f >= dd->VirtualAddress && f < dd->VirtualAddress + dd->Size) return resolve_forwarder(rva(m, f), depth);
    return rva(m, f);
}

void *hc_get_proc_address(hc_module *m, const char *name, WORD ordinal) { return find_export(m, name, ordinal, 0); }

/* ------------------------------------------------------------------ imports */

static bool resolve_imports(hc_module *m)
{
    IMAGE_DATA_DIRECTORY *id = &nt_headers(m->base)->OptionalHeader.DataDirectory[DIR_IMPORT];
    if (!id->Size) return true;
    for (IMAGE_IMPORT_DESCRIPTOR *d = rva(m, id->VirtualAddress); d->Name; d++) {
        const char *dll = rva(m, d->Name);
        DWORD err = 0;
        hc_module *dep = hc_load_library(dll, &err);
        if (!dep) { hc_log("%s: cannot load dependency %s (error %u)\n", m->name, dll, err); return false; }
        uint64_t *iat = rva(m, d->FirstThunk);
        uint64_t *ilt = d->OriginalFirstThunk ? rva(m, d->OriginalFirstThunk) : iat;
        for (; *ilt; ilt++, iat++) {
            void *fn; char fname[96];
            if (*ilt >> 63) {
                WORD ord = (WORD)(*ilt & 0xFFFF);
                snprintf(fname, sizeof fname, "#%u", ord);
                fn = find_export(dep, NULL, ord, 0);
            } else {
                const char *n = (const char *)rva(m, (DWORD)*ilt) + 2;
                snprintf(fname, sizeof fname, "%s", n);
                fn = find_export(dep, n, 0, 0);
            }
            if (!fn) {
                HC_TRACE("%s: import %s!%s unresolved, stubbing\n", m->name, dll, fname);
                fn = make_stub(dll, fname);
            }
            *iat = (uint64_t)fn;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ static TLS */

static void tls_register(hc_module *m)
{
    IMAGE_DATA_DIRECTORY *td = &nt_headers(m->base)->OptionalHeader.DataDirectory[DIR_TLS];
    if (!td->Size) return;
    IMAGE_TLS_DIRECTORY64 *tls = rva(m, td->VirtualAddress);
    m->tls_dir = tls;
    if (tls_module_count >= 64) { hc_log("too many TLS modules\n"); return; }
    m->tls_index = tls_module_count;
    tls_modules[tls_module_count++] = m;
    if (tls->AddressOfIndex) *(DWORD *)(uintptr_t)tls->AddressOfIndex = (DWORD)m->tls_index;
    /* existing threads need a block for this module too */
    pthread_mutex_lock(&hc_threads_lock);
    for (hc_thread *t = hc_threads; t; t = t->next) hc_tls_alloc_for_thread(t);
    pthread_mutex_unlock(&hc_threads_lock);
}

void hc_tls_alloc_for_thread(hc_thread *t)
{
    if (t->tls_count >= tls_module_count && t->tls_blocks) return;
    void **blocks = calloc(64, sizeof(void *));
    if (t->tls_blocks) memcpy(blocks, t->tls_blocks, sizeof(void *) * t->tls_count);
    for (int i = t->tls_count; i < tls_module_count; i++) {
        IMAGE_TLS_DIRECTORY64 *tls = tls_modules[i]->tls_dir;
        size_t data = tls->EndAddressOfRawData - tls->StartAddressOfRawData;
        uint8_t *b = calloc(1, data + tls->SizeOfZeroFill + 16);
        memcpy(b, (void *)(uintptr_t)tls->StartAddressOfRawData, data);
        blocks[i] = b;
    }
    t->tls_blocks = blocks;
    t->tls_count = tls_module_count;
    *(void ***)(t->teb + TEB_ThreadLocalStoragePointer) = blocks;
}

static void call_tls_callbacks(hc_module *m, DWORD reason)
{
    IMAGE_TLS_DIRECTORY64 *tls = m->tls_dir;
    if (!tls || !tls->AddressOfCallBacks) return;
    for (tls_cb_t *cb = (tls_cb_t *)(uintptr_t)tls->AddressOfCallBacks; *cb; cb++) (*cb)(m->base, reason, NULL);
}

/* ------------------------------------------------------------------ init order */

static void init_module(hc_module *m)
{
    if (m->initialized || m->builtin) return;
    m->initialized = true;
    /* dependencies first */
    IMAGE_DATA_DIRECTORY *id = &nt_headers(m->base)->OptionalHeader.DataDirectory[DIR_IMPORT];
    if (id->Size)
        for (IMAGE_IMPORT_DESCRIPTOR *d = rva(m, id->VirtualAddress); d->Name; d++) {
            hc_module *dep = hc_find_module_by_name(rva(m, d->Name));
            if (dep) init_module(dep);
        }
    list_append(&ldr_data->InInitializationOrderModuleList, &m->ldr->InInitializationOrderLinks);
    call_tls_callbacks(m, DLL_PROCESS_ATTACH);
    if (m != hc_main_module && m->entry) {
        HC_TRACE("DllMain(%s, PROCESS_ATTACH)\n", m->name);
        if (!((dllmain_t)m->entry)(m->base, DLL_PROCESS_ATTACH, NULL))
            hc_log("DllMain of %s returned FALSE\n", m->name);
    }
}

void hc_process_attach_all(void)
{
    pthread_mutex_lock(&hc_loader_lock);
    for (hc_module *m = hc_modules; m; m = m->next) init_module(m);
    pthread_mutex_unlock(&hc_loader_lock);
}

void hc_thread_attach_all(hc_thread *t, DWORD reason)
{
    (void)t;
    pthread_mutex_lock(&hc_loader_lock);
    for (hc_module *m = hc_modules; m; m = m->next) {
        if (m->builtin || !m->initialized) continue;
        call_tls_callbacks(m, reason);
        if (m != hc_main_module && m->entry && !m->no_thread_calls) ((dllmain_t)m->entry)(m->base, reason, NULL);
    }
    pthread_mutex_unlock(&hc_loader_lock);
}

hc_module *hc_load_exe(const char *unix_path)
{
    DWORD err = 0;
    pthread_mutex_lock(&hc_loader_lock);
    hc_module *m = map_pe(unix_path, &err);
    if (!m) { pthread_mutex_unlock(&hc_loader_lock); return NULL; }
    hc_main_module = m;
    *(void **)(hc_peb + PEB_ImageBaseAddress) = m->base;
    module_link(m);
    /* kernel32 & ntdll are always "loaded", as on Windows */
    hc_load_library("ntdll.dll", NULL);
    hc_load_library("kernel32.dll", NULL);
    if (!resolve_imports(m)) { pthread_mutex_unlock(&hc_loader_lock); return NULL; }
    protect_sections(m);
    tls_register(m);
    pthread_mutex_unlock(&hc_loader_lock);
    return m;
}

/* ------------------------------------------------------------------ kernel32 module exports */

static WINAPI HMODULE hc_LoadLibraryA(LPCSTR name)
{
    DWORD err = 0;
    hc_module *m = hc_load_library(name, &err);
    if (!m) { hc_set_last_error(err); return NULL; }
    hc_process_attach_all();
    return m->base;
}
static WINAPI HMODULE hc_LoadLibraryW(LPCWSTR name) { char *s = hc_w2u(name, -1); HMODULE h = hc_LoadLibraryA(s); free(s); return h; }
static WINAPI HMODULE hc_LoadLibraryExA(LPCSTR name, HANDLE f, DWORD flags) { (void)f;
    if (flags & 0x22 /* LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE) */) HC_FIXME("LoadLibraryEx datafile flags treated as normal load\n");
    return hc_LoadLibraryA(name); }
static WINAPI HMODULE hc_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD flags) { char *s = hc_w2u(name, -1); HMODULE h = hc_LoadLibraryExA(s, f, flags); free(s); return h; }
static WINAPI BOOL hc_FreeLibrary(HMODULE h) { hc_module *m = hc_find_module_by_addr(h); if (m && m->refcount > 1) m->refcount--; return TRUE; }

static WINAPI HMODULE hc_GetModuleHandleA(LPCSTR name)
{
    if (!name) return hc_main_module->base;
    hc_module *m = hc_find_module_by_name(name);
    if (!m) {
        /* builtin DLLs count as always present (like Windows' known DLLs) */
        char lname[64]; base_name_lower(name, lname, sizeof lname, true);
        const char *g = builtin_group(lname);
        if (g && (!strcmp(g, "kernel32") || !strcmp(g, "msvcrt"))) m = hc_load_library(name, NULL);
    }
    if (!m) { hc_set_last_error(ERROR_MOD_NOT_FOUND); return NULL; }
    return m->base;
}
static WINAPI HMODULE hc_GetModuleHandleW(LPCWSTR name) { if (!name) return hc_main_module->base; char *s = hc_w2u(name, -1); HMODULE h = hc_GetModuleHandleA(s); free(s); return h; }
static WINAPI BOOL hc_GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *out)
{
    if (flags & 4 /* FROM_ADDRESS */) { hc_module *m = hc_find_module_by_addr(name); *out = m ? m->base : NULL; return m != NULL; }
    *out = hc_GetModuleHandleW(name); return *out != NULL;
}
static WINAPI BOOL hc_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out)
{
    if (flags & 4) { hc_module *m = hc_find_module_by_addr(name); *out = m ? m->base : NULL; return m != NULL; }
    *out = hc_GetModuleHandleA(name); return *out != NULL;
}

static WINAPI FARPROC hc_GetProcAddress(HMODULE h, LPCSTR name)
{
    hc_module *m = h ? hc_find_module_by_addr(h) : hc_main_module;
    if (!m) { hc_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    void *p = ((uintptr_t)name >> 16) ? find_export(m, name, 0, 0) : find_export(m, NULL, (WORD)(uintptr_t)name, 0);
    if (!p) {
        HC_TRACE("GetProcAddress(%s, %s) -> NULL\n", m->name, ((uintptr_t)name >> 16) ? name : "#ord");
        hc_set_last_error(ERROR_PROC_NOT_FOUND);
    }
    return p;
}

static WINAPI DWORD hc_GetModuleFileNameW(HMODULE h, LPWSTR buf, DWORD size)
{
    hc_module *m = h ? hc_find_module_by_addr(h) : hc_main_module;
    if (!m) { hc_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    size_t n = hc_wcslen(m->win_path);
    if (!size) return 0;
    if (n >= size) { memcpy(buf, m->win_path, (size - 1) * 2); buf[size - 1] = 0; hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return size; }
    memcpy(buf, m->win_path, (n + 1) * 2);
    return (DWORD)n;
}
static WINAPI DWORD hc_GetModuleFileNameA(HMODULE h, LPSTR buf, DWORD size)
{
    WCHAR w[MAX_PATH * 4];
    DWORD n = hc_GetModuleFileNameW(h, w, MAX_PATH * 4);
    if (!n) return 0;
    char *s = hc_w2u(w, -1);
    size_t l = strlen(s);
    if (!size) { free(s); return 0; }
    if (l >= size) { memcpy(buf, s, size - 1); buf[size - 1] = 0; free(s); hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return size; }
    memcpy(buf, s, l + 1); free(s);
    return (DWORD)l;
}
static WINAPI BOOL hc_DisableThreadLibraryCalls(HMODULE h) { hc_module *m = hc_find_module_by_addr(h); if (m) m->no_thread_calls = true; return TRUE; }

/* RtlPcToFileHeader / RtlImageNtHeader */
static WINAPI PVOID hc_RtlPcToFileHeader(PVOID pc, PVOID *base) { hc_module *m = hc_find_module_by_addr(pc); *base = m ? m->base : NULL; return *base; }
static WINAPI PVOID hc_RtlImageNtHeader(HMODULE h) { return h ? nt_headers(h) : NULL; }

/* Resource APIs: PE resources are parsed directly from the image. */
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries; } RES_DIR;
typedef struct { DWORD Name, OffsetToData; } RES_ENTRY;
typedef struct { DWORD OffsetToData, Size, CodePage, Reserved; } RES_DATA;

static RES_ENTRY *res_find(uint8_t *root, RES_DIR *dir, LPCWSTR id)
{
    RES_ENTRY *e = (RES_ENTRY *)(dir + 1);
    int n = dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
    for (int i = 0; i < n; i++) {
        if ((uintptr_t)id >> 16) {
            if (!(e[i].Name & 0x80000000)) continue;
            WORD *s = (WORD *)(root + (e[i].Name & 0x7FFFFFFF));
            size_t len = hc_wcslen(id);
            if (s[0] != len) continue;
            bool eq = true;
            for (size_t k = 0; k < len; k++) if (towupper(s[1 + k]) != towupper(id[k])) { eq = false; break; }
            if (eq) return &e[i];
        } else if (!(e[i].Name & 0x80000000) && (e[i].Name & 0xFFFF) == (uintptr_t)id) return &e[i];
    }
    return NULL;
}
static WINAPI HANDLE hc_FindResourceExW(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang)
{
    (void)lang;
    hc_module *m = h ? hc_find_module_by_addr(h) : hc_main_module;
    if (!m || m->builtin) return NULL;
    IMAGE_DATA_DIRECTORY *rd = &nt_headers(m->base)->OptionalHeader.DataDirectory[2];
    if (!rd->Size) return NULL;
    uint8_t *root = m->base + rd->VirtualAddress;
    RES_ENTRY *e = res_find(root, (RES_DIR *)root, type);
    if (!e || !(e->OffsetToData & 0x80000000)) return NULL;
    e = res_find(root, (RES_DIR *)(root + (e->OffsetToData & 0x7FFFFFFF)), name);
    if (!e || !(e->OffsetToData & 0x80000000)) return NULL;
    RES_DIR *ld = (RES_DIR *)(root + (e->OffsetToData & 0x7FFFFFFF));
    if (ld->NumberOfNamedEntries + ld->NumberOfIdEntries == 0) return NULL;
    RES_ENTRY *le = (RES_ENTRY *)(ld + 1);   /* first language */
    return root + le->OffsetToData;
}
static WINAPI HANDLE hc_FindResourceW(HMODULE h, LPCWSTR name, LPCWSTR type) { return hc_FindResourceExW(h, type, name, 0); }
static WINAPI HANDLE hc_FindResourceA(HMODULE h, LPCSTR name, LPCSTR type)
{
    WCHAR *wn = ((uintptr_t)name >> 16) ? hc_u2w(name, -1) : (WCHAR *)name, *wt = ((uintptr_t)type >> 16) ? hc_u2w(type, -1) : (WCHAR *)type;
    HANDLE r = hc_FindResourceExW(h, wt, wn, 0);
    if ((uintptr_t)name >> 16) free(wn);
    if ((uintptr_t)type >> 16) free(wt);
    return r;
}
static WINAPI HANDLE hc_LoadResource(HMODULE h, HANDLE res) { hc_module *m = h ? hc_find_module_by_addr(h) : hc_main_module; return res && m ? m->base + ((RES_DATA *)res)->OffsetToData : NULL; }
static WINAPI PVOID hc_LockResource(HANDLE h) { return h; }
static WINAPI DWORD hc_SizeofResource(HMODULE h, HANDLE res) { (void)h; return res ? ((RES_DATA *)res)->Size : 0; }
static WINAPI BOOL hc_FreeResource(HANDLE h) { (void)h; return FALSE; }

HC_EXPORTS("kernel32", loader,
    HC_X(LoadLibraryA), HC_X(LoadLibraryW), HC_X(LoadLibraryExA), HC_X(LoadLibraryExW), HC_X(FreeLibrary),
    HC_X(GetModuleHandleA), HC_X(GetModuleHandleW), HC_X(GetModuleHandleExA), HC_X(GetModuleHandleExW),
    HC_X(GetProcAddress), HC_X(GetModuleFileNameA), HC_X(GetModuleFileNameW), HC_X(DisableThreadLibraryCalls),
    HC_X(RtlPcToFileHeader), HC_X(RtlImageNtHeader),
    HC_X(FindResourceA), HC_X(FindResourceW), HC_X(FindResourceExW), HC_X(LoadResource), HC_X(LockResource),
    HC_X(SizeofResource), HC_X(FreeResource))
