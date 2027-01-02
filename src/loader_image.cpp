/* loader_image.cpp: PE headers, mapping images, the image cache, relocations, section protections (split from loader.cpp) */
#include "loader_internal.h"
#include "util/boot_id.h"
#include "util/ctime_proof.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/fnv1a.h"
#include "util/pe_view.h"
#include "util/pe_image.h"
#include "util/eos_mprotect.h"
#include "util/try_alloc.h"
#include "util/keep_errno.h"
#include <memory>
#include <new>

extern WCHAR *tt_ldr_dup_win_path(const char *utf8);
bool tt_loader_lock_held(void);   /* loader.cpp */
extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp */
extern "C" volatile int tt_process_exiting;      /* process_thread.cpp */
#ifdef __x86_64__
extern bool tt_anticheat_eos_game(void);     /* anticheat.cpp */
extern bool tt_anticheat_game_named(void);   /* anticheat.cpp */
static void *raw_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
#endif

/* ------------------------------------------------------------------ PE mapping */
/* why a file is no module. The program itself: always. A DLL: with TITANIA_DEBUG, as its caller gets the error code and may try the
 * same file again and again */
#define IMAGE_LOG(...) do { if (__builtin_expect(tt_debug || !tt_main_module, 0)) tt_log(__VA_ARGS__); } while (0)

bool tt_loader::export_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *dd)
{
    if (!rva_in(size, dd->VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY))) return false;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    return (!ed->NumberOfFunctions || rva_in(size, ed->AddressOfFunctions, (uint64_t)ed->NumberOfFunctions * 4)) &&
           (!ed->NumberOfNames || (rva_in(size, ed->AddressOfNames, (uint64_t)ed->NumberOfNames * 4) &&
                                   rva_in(size, ed->AddressOfNameOrdinals, (uint64_t)ed->NumberOfNames * 2)));
}

/* A protection may have closed the pages of its DLL's header or export tables, or written over them, and the loader reads them
 * with its lock held: nothing here may fault. */
extern __thread uintptr_t tt_peek_fault_addr;   /* kernel32_heap.cpp */
__thread tt_loader::export_fault_t tt_loader::export_fault;
__attribute__((noinline, cold)) int tt_loader::export_unreadable(bool header)
{
    export_fault = { tt_peek_fault_addr, tt_peek_fault_vm, header };
    return -1;
}
static inline __attribute__((always_inline)) bool read_export_dir(const tt_module *m, export_dir *d, bool names)
{
    const uint8_t *const base = m->base;
    const size_t size = m->size;
    uint32_t pe, n;
    *d = {};
    if (!tt_peek_u32(base + offsetof(IMAGE_DOS_HEADER, e_lfanew), &pe)) return export_unreadable(true), false;
    if (pe + (uint64_t)sizeof(IMAGE_NT_HEADERS_N) > size) return true;
    const IMAGE_OPTIONAL_HEADER_N *oh = &((const IMAGE_NT_HEADERS_N *)(const void *)(base + pe))->OptionalHeader;
    if (!tt_peek_u32(&oh->NumberOfRvaAndSizes, &n) || !tt_peek_u32(&oh->DataDirectory[DIR_EXPORT].VirtualAddress, &d->at) ||
        !tt_peek_u32(&oh->DataDirectory[DIR_EXPORT].Size, &d->size)) return export_unreadable(true), false;
    if (!n || !d->size) d->at = 0;
    if (!d->at || d->at + (uint64_t)sizeof(IMAGE_EXPORT_DIRECTORY) > size) return true;
    if ((uint64_t)d->size > size - d->at) d->size = (uint32_t)(size - d->at);
    const IMAGE_EXPORT_DIRECTORY *p = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(base + d->at);
    /* one table after the other: few values at a time, this is on the way of every GetProcAddress */
    auto inside = [size](uint32_t at, uint64_t len) { return at + len <= size; };   /* (a sum of 32 and 34 bits) */
    if (!tt_peek_u32(&p->NumberOfNames, &n) || (n && !tt_peek_u32(&p->AddressOfNames, &d->names)) ||
        (names && n && !tt_peek_u32(&p->AddressOfNameOrdinals, &d->ords)))
        return export_unreadable(false), false;
    if (n && (!inside(d->names, (uint64_t)n * 4) || (names && !inside(d->ords, (uint64_t)n * 2)))) return true;
    uint32_t nf;
    if (!tt_peek_u32(&p->NumberOfFunctions, &nf) || !tt_peek_u32(&p->AddressOfFunctions, &d->funcs)) return export_unreadable(false), false;
    if (nf && !inside(d->funcs, (uint64_t)nf * 4)) return true;
    if (!tt_peek_u32(&p->Base, &d->base)) return export_unreadable(false), false;
    d->nnames = n;
    d->nfuncs = nf;
    return true;
}
bool tt_loader::native_export_dir(const tt_module *m, export_dir *d) { return read_export_dir(m, d, true); }
static inline __attribute__((always_inline)) int export_cmp(const char *name, const char *p, const char *end)
{
    /* a word at a time, where neither can lead into the next page */
    constexpr uintptr_t ones = ~(uintptr_t)0 / 255;
    while ((size_t)(end - p) >= sizeof(uintptr_t) && ((uintptr_t)p & 4095) <= 4096 - sizeof(uintptr_t) && ((uintptr_t)name & 4095) <= 4096 - sizeof(uintptr_t)) {
        void *n, *w;
        if (!tt_peek_ptr(name, &n) || !tt_peek_ptr(p, &w)) return EXPORT_UNREADABLE;
        const uintptr_t a = (uintptr_t)n, diff = a ^ (uintptr_t)w, zero = (a - ones) & ~a & (ones << 7);   /* zero: right up to the first 0 */
        if (diff | zero) {
            const int at = __builtin_ctzll(diff | zero) & ~7;
            if (!(uint8_t)(diff >> at)) return 0;   /* the first of the two is the end of both */
            return (uint8_t)(a >> at) < (uint8_t)((uintptr_t)w >> at) ? -1 : 1;
        }
        name += sizeof(uintptr_t); p += sizeof(uintptr_t);
    }
    for (; p < end; name++, p++) {
        uint8_t a, b;
        if (!tt_peek_u8(name, &a) || !tt_peek_u8(p, &b)) return EXPORT_UNREADABLE;
        if (a != b) return a < b ? -1 : 1;
        if (!a) return 0;
    }
    return 1;   /* the image ends inside that name */
}
int tt_loader::native_export_cmp(const tt_module *m, const char *name, uint32_t r)
{
    return r < m->size ? export_cmp(name, (const char *)m->base + r, (const char *)m->base + m->size) : 1;
}
static inline __attribute__((always_inline)) int export_at(const tt_module *m, const export_dir &d, uint32_t idx, uint32_t *f, bool *forwarder)
{
    uint32_t v;
    if (idx >= d.nfuncs) return 0;
    if (!tt_peek_u32(m->base + d.funcs + (size_t)idx * 4, &v)) return export_unreadable(false);
    *f = v;
    *forwarder = v >= d.at && v - d.at < d.size;
    return v != 0;
}
int tt_loader::native_export_ord(const tt_module *m, WORD ordinal, uint32_t *f, bool *forwarder)
{
    export_dir d;
    if (!read_export_dir(m, &d, false)) return -1;
    if ((uint32_t)ordinal < d.base) return 0;
    return export_at(m, d, (uint32_t)ordinal - d.base, f, forwarder);
}
int tt_loader::native_export(const tt_module *m, const char *name, int hint, uint32_t *f, bool *forwarder)
{
    export_dir d;
    if (!read_export_dir(m, &d, true)) return -1;
    const uint8_t *const base = m->base;
    const size_t size = m->size;
    const uint32_t *names = (const uint32_t *)(const void *)(base + d.names);
    const char *const end = (const char *)base + size;
    auto at = [&](int i, uint16_t *o) __attribute__((always_inline)) {   /* name against the i-th; *o: its index when it is that */
        uint32_t r;
        if (!tt_peek_u32(names + i, &r)) return EXPORT_UNREADABLE;
        if (r >= size) return EXPORT_OUTSIDE;
        int c = export_cmp(name, (const char *)base + r, end);
        return c || tt_peek_u16(base + d.ords + (size_t)i * 2, o) ? c : EXPORT_UNREADABLE;
    };
    uint16_t o = 0;
    int c = hint >= 0 && (uint32_t)hint < d.nnames ? at(hint, &o) : 1;
    for (int lo = 0, hi = (int)d.nnames - 1; c && c != EXPORT_UNREADABLE; ) {   /* export names are sorted */
        if (lo > hi) return 0;
        int mid = (lo + hi) / 2;
        c = at(mid, &o);
        if (c == EXPORT_OUTSIDE) return 0;
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return c ? export_unreadable(false) : export_at(m, d, o, f, forwarder);
}

bool tt_loader::lsteamclient_enabled(void)
{
    static const bool enabled = [] {
        const char *v = getenv("PROTON_DISABLE_LSTEAMCLIENT");
        return !v || !*v || !strcmp(v, "0");
    }();
    return enabled;
}

/* An IL-only PE32 image (AnyCPU .NET assembly) in a 64-bit process: like the Windows loader, map
 * its sections and rewrite the headers in memory as PE32+ (machine AMD64), without imports
 * (mscoree!_CorDllMain), TLS, relocations or entry point: the runtime only reads it. Images that
 * require 32 bits (COMIMAGE_FLAGS_32BITREQUIRED) or contain native code are refused; a PE32 image
 * without code (no SizeOfCode, entry point or executable section) maps the same way (Windows 26100:
 * kernel32:loader 1437-1462). */
#pragma pack(push, 1)
struct OPT32 {
    WORD Magic; BYTE MajorLinker, MinorLinker; DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode, BaseOfData;
    DWORD ImageBase, SectionAlignment, FileAlignment; WORD MajorOs, MinorOs, MajorImage, MinorImage, MajorSub, MinorSub;
    DWORD Win32Version, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    DWORD StackReserve, StackCommit, HeapReserve, HeapCommit, LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
};
#pragma pack(pop)
static_assert(sizeof(OPT32) == 224, "IMAGE_OPTIONAL_HEADER32");
static bool path_in_dir(const char *p, const std::string &dir)
{
    return p && !dir.empty() && !strncmp(p, dir.c_str(), dir.size()) && (p[dir.size()] == '/' || p[dir.size()] == 0);
}
static std::string normalize_unix_logical(const char *path)
{
    std::string full;
    if (!path || !*path) return full;
    if (path[0] == '/') full = path;
    else {
        char *cwd = getcwd(nullptr, 0);
        if (!cwd) return path;
        full = std::string(cwd) + "/" + path;
        free(cwd);
    }
    std::vector<std::string> parts;
    for (size_t i = 0; i < full.size(); ) {
        while (i < full.size() && full[i] == '/') i++;
        size_t j = i;
        while (j < full.size() && full[j] != '/') j++;
        if (j > i) {
            std::string seg = full.substr(i, j - i);
            if (seg == "..") { if (!parts.empty()) parts.pop_back(); }
            else if (seg != ".") parts.push_back(std::move(seg));
        }
        i = j;
    }
    std::string out = "/";
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out.push_back('/');
        out += parts[i];
    }
    return out;
}
/* Compute m->win_path: if path lies logically inside <tt_prefix>/drive_c/ (without escaping via ..)
 * and realpath() leaves drive_c/ (e.g. a symlink inside drive_c/ pointing outside), keep the C:\...
 * logical path so PEB FullDllName and MemoryMappedFilenameInformation never leak Z:\... */
static char *module_win_path(const char *path, const char *real)
{
    if (tt_prefix && *tt_prefix && path && *path) {
        std::string dc = normalize_unix_logical((std::string(tt_prefix) + "/drive_c").c_str());
        if (!real || !path_in_dir(real, dc)) {
            std::string norm = normalize_unix_logical(path);
            if (path_in_dir(norm.c_str(), dc)) {
                std::string rel = norm.size() > dc.size() ? norm.substr(dc.size()) : "/";
                std::string w = "C:" + rel;
                for (char &c : w) if (c == '/') c = '\\';
                return strdup(w.c_str());
            }
        }
    }
    return tt_unix_to_win(real ? real : path);
}

static __attribute__((unused)) tt_module *map_il_only(const char *path, const uint8_t *file, size_t fsize, DWORD *err)
{
    *err = 193;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const uint8_t *ntp = file + dos->e_lfanew;
    const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(ntp + 4);
    const OPT32 *oh = (const OPT32 *)(ntp + 24);
    if (fh->SizeOfOptionalHeader < sizeof(OPT32)) return NULL;
    /* the checks map_pe makes: headers and every section inside the image, the section table inside the file */
    size_t sec_off = (size_t)dos->e_lfanew + 24 + fh->SizeOfOptionalHeader;
    size_t size = ((size_t)oh->SizeOfImage + 0xFFF) & ~(size_t)0xFFF;   /* page-rounded, as map_pe */
    if (!size || oh->SizeOfHeaders > size || sec_off + (size_t)fh->NumberOfSections * 40 > fsize)
        return NULL;
    /* the PE32+ headers are wider: they must not reach a section */
    size_t new_hdr_end = (size_t)dos->e_lfanew + 24 + 240 + (size_t)fh->NumberOfSections * 40;
    bool code = oh->SizeOfCode || oh->AddressOfEntryPoint || (oh->SectionAlignment & 0xFFF);
    const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(file + sec_off);
    for (int i = 0; i < fh->NumberOfSections; i++) {
        if ((size_t)sec[i].VirtualAddress + (sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData) > size) {
            IMAGE_LOG("%s: section %d lies outside the image\n", path, i);
            return NULL;
        }
        if (sec[i].VirtualAddress < new_hdr_end) return NULL;
        code = code || (sec[i].Characteristics & 0x20000000 /* IMAGE_SCN_MEM_EXECUTE */);
    }
    auto rva_to_file = [&](DWORD rva) -> const uint8_t * {
        for (int i = 0; i < fh->NumberOfSections; i++) {
            size_t vsz = sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData;
            if ((size_t)rva >= sec[i].VirtualAddress && (size_t)rva - sec[i].VirtualAddress < vsz) {
                size_t delta = (size_t)(rva - sec[i].VirtualAddress);
                size_t off = 0;
                if (delta >= sec[i].SizeOfRawData || !tt::checked_add((size_t)sec[i].PointerToRawData, delta, &off))
                    return NULL;
                return (off <= fsize && fsize - off >= 72) ? file + off : NULL;
            }
        }
        return NULL;
    };
    const IMAGE_DATA_DIRECTORY &clr = oh->DataDirectory[14];
    const uint8_t *cor = oh->NumberOfRvaAndSizes > 14 && clr.VirtualAddress && clr.Size >= 72 ? rva_to_file(clr.VirtualAddress) : NULL;
    DWORD cor_flags = cor ? tt_pe_rd32(cor + 16) : 0;
    if ((cor_flags & 1) ? (cor_flags & 2) : code) {            /* ILONLY without 32BITREQUIRED, or no code at all */
        IMAGE_LOG("%s: 32-bit image with native code or x86 requirement (COR flags %#x)\n", path, cor_flags);
        return NULL;
    }
    if (new_hdr_end > size) return NULL;
    uint8_t *base = (uint8_t *)tt_vm_map(NULL, size, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN | TT_VM_HEADROOM);
    if (!base) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    memcpy(base, file, dos->e_lfanew + 24);                     /* DOS header, stub, signature, file header */
    for (int i = 0; i < fh->NumberOfSections; i++) {
        size_t off, len = tt_pe_section_bytes(oh->SectionAlignment, sec[i].VirtualSize, sec[i].VirtualAddress, sec[i].SizeOfRawData,
                                              sec[i].PointerToRawData, size, fsize, &off);
        if (len) memcpy(base + sec[i].VirtualAddress, file + off, len);
    }
    IMAGE_NT_HEADERS_N *nt = (IMAGE_NT_HEADERS_N *)(base + dos->e_lfanew);
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER_N);
    IMAGE_OPTIONAL_HEADER_N *o = &nt->OptionalHeader;
    memset(o, 0, sizeof *o);
    o->Magic = 0x20B; o->MajorLinkerVersion = oh->MajorLinker; o->MinorLinkerVersion = oh->MinorLinker;
    o->SizeOfCode = oh->SizeOfCode; o->SizeOfInitializedData = oh->SizeOfInitializedData; o->SizeOfUninitializedData = oh->SizeOfUninitializedData;
    o->AddressOfEntryPoint = 0; o->BaseOfCode = oh->BaseOfCode; o->ImageBase = (ULONGLONG)(uintptr_t)base;
    o->SectionAlignment = oh->SectionAlignment; o->FileAlignment = oh->FileAlignment;
    o->MajorOperatingSystemVersion = oh->MajorOs; o->MinorOperatingSystemVersion = oh->MinorOs;
    o->MajorImageVersion = oh->MajorImage; o->MinorImageVersion = oh->MinorImage;
    o->MajorSubsystemVersion = oh->MajorSub; o->MinorSubsystemVersion = oh->MinorSub;
    o->SizeOfImage = oh->SizeOfImage; o->SizeOfHeaders = oh->SizeOfHeaders; o->CheckSum = oh->CheckSum;
    o->Subsystem = oh->Subsystem; o->DllCharacteristics = oh->DllCharacteristics;
    o->SizeOfStackReserve = oh->StackReserve; o->SizeOfStackCommit = oh->StackCommit;
    o->SizeOfHeapReserve = oh->HeapReserve; o->SizeOfHeapCommit = oh->HeapCommit;
    o->NumberOfRvaAndSizes = 16;
    memcpy(o->DataDirectory, oh->DataDirectory, std::min<DWORD>(oh->NumberOfRvaAndSizes, 16) * sizeof(IMAGE_DATA_DIRECTORY));
    o->DataDirectory[DIR_IMPORT].VirtualAddress = o->DataDirectory[DIR_IMPORT].Size = 0;   /* mscoree!_CorDllMain is not needed */
    o->DataDirectory[DIR_BASERELOC].VirtualAddress = o->DataDirectory[DIR_BASERELOC].Size = 0;
    o->DataDirectory[9].VirtualAddress = o->DataDirectory[9].Size = 0;                      /* TLS */
    o->DataDirectory[12].VirtualAddress = o->DataDirectory[12].Size = 0;                    /* IAT */
    memcpy((uint8_t *)o + sizeof *o, sec, (size_t)fh->NumberOfSections * 40);              /* the section table follows */
    tt_module *m = module_alloc(path);
    if (!m) { tt_vm_unmap(base, size); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    m->base = base; m->size = size;
    m->unix_path = realpath(path, NULL);
    extern void tt_share_image_add(const void *key, const char *path);
    tt_share_image_add(base, m->unix_path);
    char *wp = module_win_path(path, m->unix_path);
    m->win_path = tt_ldr_dup_win_path(wp); free(wp);
    m->entry = NULL; m->tls_index = -1; m->refcount = 1;
    *err = 0;
    TT_TRACE("%s: IL-only 32-bit image mapped as PE32+ at %p\n", path, base);
    return m;
}


tt_module *tt_loader::module_alloc(const char *path)
{
    char full[tt::module_name_max];
    base_name_lower(path, full, sizeof full, false);
    size_t n = strlen(full) + 1;
    constexpr size_t room = sizeof(tt_module::name);
    tt_module *m = (tt_module *)calloc(1, sizeof *m + (n >= room ? n : 0));
    if (!m) return NULL;
    memcpy(m->name, full, n < room ? n : room - 1);
    if (n >= room) memcpy((void *)(m + 1), full, n);
    return m;
}

/* ------------------------------------------------------------------ image cache
 * Most PE files use a FileAlignment of 0x200, so a section's file offset and its address differ
 * modulo the page size and the file cannot be mapped as it is: the loader copied every section
 * into anonymous memory, touching every page of the image (Godot's 172 MB executable: ~45k page
 * faults and ~40 ms before its entry point, and 172 MB of private memory per process). Windows
 * pages images in lazily from the file.
 *
 * Images of TITANIA_IMAGE_CACHE_MIN bytes or more (default 1 MiB) are laid out once, as they are in
 * memory, in a file under $XDG_CACHE_HOME/titania/images and mapped from there (MAP_PRIVATE):
 * pages arrive from the page cache when touched, relocations and writes copy only the pages they
 * change, and processes running the same image share its clean pages. The file name hashes the
 * source's path, device, inode, size, modification and change time, so a changed file gets a new entry
 * (a program can set the modification time back); a file whose change time proves nothing gets none
 * (util/ctime_proof.h). An entry is <hash>.new, only for this boot, until the disk has all of it: after a
 * power loss it could have its size and hold zeros. image_cache_keep makes it <hash>.img. The
 * directory is trimmed to TITANIA_IMAGE_CACHE_MB (default 4096) by access time when an entry is
 * added. TITANIA_IMAGE_CACHE=0 turns it off. */
struct img_sec { size_t va, off, len; };

static const char *image_cache_dir(void)
{
    static const char *const dir = []() -> const char * {   /* once: images are mapped with and without the loader lock */
        tt::KeepErrno keep_errno;
        std::string d;
        const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
        if (x && *x) { mkdir(x, 0700); d = std::string(x) + "/titania"; }
        else if (h && *h) d = std::string(h) + "/.cache/titania";
        else return NULL;
        mkdir(d.c_str(), 0700);
        d += "/images";
        mkdir(d.c_str(), 0700);
        struct statvfs vs;
        if (statvfs(d.c_str(), &vs) || (vs.f_flag & ST_NOEXEC)) return NULL;
        return strdup(d.c_str());
    }();
    return dir;
}

static void image_cache_trim(const char *dir, uint64_t cap)
{
    static bool trim_running;
    if (__atomic_exchange_n(&trim_running, true, __ATOMIC_ACQ_REL)) return;
    struct Clear { ~Clear() { __atomic_store_n(&trim_running, false, __ATOMIC_RELEASE); } } clear;
    DIR *dp = opendir(dir);
    if (!dp) return;
    struct ent { std::string name; time_t at; uint64_t sz; };
    std::vector<ent> v; uint64_t total = 0;
    while (struct dirent *de = readdir(dp)) {
        if (de->d_name[0] == '.') continue;
        struct stat st;
        if (fstatat(dirfd(dp), de->d_name, &st, 0) || !S_ISREG(st.st_mode)) continue;
        uint64_t sz = (uint64_t)st.st_blocks * 512;
        if (!tt::try_vec_grow(v, v.size() + 1) || !tt::try_alloc_probe(strlen(de->d_name) + 1)) { total += sz; continue; }
        v.push_back({ de->d_name, st.st_atime > st.st_mtime ? st.st_atime : st.st_mtime, sz });
        total += sz;
    }
    if (total > cap) {
        std::sort(v.begin(), v.end(), [](const ent &a, const ent &b) { return a.at < b.at; });
        for (const ent &e : v) {
            if (total <= cap * 3 / 4) break;
            if (!unlinkat(dirfd(dp), e.name.c_str(), 0)) total -= e.sz;   /* a mapped entry stays valid until unmapped */
        }
    }
    closedir(dp);
}

/* `titania --clean-cache`: delete the image cache (its entries and .tmp-* leftovers, then the
 * directory, and $XDG_CACHE_HOME/titania when that is empty). Running processes keep the entries
 * they mapped. Prints what it freed; 0 on success (also when there is no cache), 1 on errors. */
int tt_image_cache_clean(void)
{
    char d[4096], top[4096];
    const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
    if (x && *x) snprintf(top, sizeof top, "%s/titania", x);
    else if (h && *h) snprintf(top, sizeof top, "%s/.cache/titania", h);
    else { fprintf(stderr, "titania: neither XDG_CACHE_HOME nor HOME is set\n"); return 1; }
    snprintf(d, sizeof d, "%s/images", top);
    DIR *dp = opendir(d);
    if (!dp) { printf("no image cache at %s\n", d); return 0; }
    uint64_t bytes = 0; unsigned n = 0, failed = 0;
    while (struct dirent *de = readdir(dp)) {
        size_t l = strlen(de->d_name);
        bool entry = l > 4 && (!strcmp(de->d_name + l - 4, ".img") || !strcmp(de->d_name + l - 4, ".new")), tmp = !strncmp(de->d_name, ".tmp-", 5);
        if (!entry && !tmp) continue;   /* only what the cache writes */
        struct stat st;
        if (fstatat(dirfd(dp), de->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        if (unlinkat(dirfd(dp), de->d_name, 0)) { failed++; continue; }
        bytes += (uint64_t)st.st_blocks * 512; n++;
    }
    closedir(dp);
    bool gone = !rmdir(d);
    if (gone) rmdir(top);   /* only when empty */
    printf("removed %u image cache entr%s (%.1f MiB) from %s%s\n", n, n == 1 ? "y" : "ies", bytes / 1048576.0, d,
           gone ? "" : " (the directory holds other files and was kept)");
    if (failed) { fprintf(stderr, "titania: %u entries could not be removed\n", failed); return 1; }
    return 0;
}

static int image_cache_open(const char *name, size_t size)
{
    int fd;
    do { fd = open(name, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size != size)) { close(fd); fd = -1; unlink(name); }
    return fd;
}

struct img_job {
    img_job *next;
    const char *dir;
    uint64_t fresh, kept;
    struct timespec due;
};
static pthread_mutex_t g_img_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_img_cv = PTHREAD_COND_INITIALIZER;
static img_job *g_img_head = nullptr, *g_img_tail = nullptr;
static const char *g_img_trim_dir = nullptr;
static uint64_t g_img_trim_cap = 0;
static bool g_img_trim_pending = false;
static bool g_img_worker_running = false;
static pthread_once_t g_img_atfork_once = PTHREAD_ONCE_INIT;

static void image_cache_atfork_child(void)
{
    g_img_mu = PTHREAD_MUTEX_INITIALIZER;
    g_img_cv = PTHREAD_COND_INITIALIZER;
    g_img_head = g_img_tail = nullptr;
    g_img_trim_dir = nullptr;
    g_img_trim_cap = 0;
    g_img_trim_pending = false;
    g_img_worker_running = false;
}

static bool img_ts_reached(const struct timespec &now, const struct timespec &due)
{
    return now.tv_sec > due.tv_sec || (now.tv_sec == due.tv_sec && now.tv_nsec >= due.tv_nsec);
}

/* Single reusable background worker for .new -> .img fsync/rename and coalesced cache trim (never blocks startup or loader lock). */
static void *image_cache_worker(void *)
{
    pthread_mutex_lock(&g_img_mu);
    for (;;) {
        if (g_img_trim_pending) {
            const char *tdir = g_img_trim_dir;
            uint64_t tcap = g_img_trim_cap;
            g_img_trim_pending = false;
            pthread_mutex_unlock(&g_img_mu);
            image_cache_trim(tdir, tcap);
            pthread_mutex_lock(&g_img_mu);
            continue;
        }
        if (!g_img_head) {
            if (tt_process_is_shutting_down() || __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
                g_img_worker_running = false;
                pthread_mutex_unlock(&g_img_mu);
                return NULL;
            }
            struct timespec idle_ts = {};
            clock_gettime(CLOCK_MONOTONIC, &idle_ts);
            idle_ts.tv_sec += 2;
            int rc = pthread_cond_clockwait(&g_img_cv, &g_img_mu, CLOCK_MONOTONIC, &idle_ts);
            if (rc == ETIMEDOUT && !g_img_head && !g_img_trim_pending) {
                g_img_worker_running = false;
                pthread_mutex_unlock(&g_img_mu);
                return NULL;
            }
            continue;
        }
        struct timespec now = {};
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (!img_ts_reached(now, g_img_head->due)) {
            struct timespec due = g_img_head->due;
            pthread_cond_clockwait(&g_img_cv, &g_img_mu, CLOCK_MONOTONIC, &due);
            continue;
        }
        img_job *j = g_img_head;
        g_img_head = j->next;
        if (!g_img_head) g_img_tail = nullptr;
        pthread_mutex_unlock(&g_img_mu);

        char suf_f[32], suf_k[32];
        snprintf(suf_f, sizeof suf_f, "/%016llx.new", (unsigned long long)j->fresh);
        snprintf(suf_k, sizeof suf_k, "/%016llx.img", (unsigned long long)j->kept);
        std::string fresh = std::string(j->dir) + suf_f;
        std::string kept = std::string(j->dir) + suf_k;
        free(j);
        int fd = tt_open_regular_ro(fresh.c_str());
        if (fd >= 0) {
            if (tt_fd_sync(fd, true)) unlink(fresh.c_str());
            else rename(fresh.c_str(), kept.c_str());
            close(fd);
        }
        pthread_mutex_lock(&g_img_mu);
    }
}

static void image_cache_enqueue(const char *dir, uint64_t fresh, uint64_t kept, uint64_t trim_cap, bool do_trim)
{
    pthread_once(&g_img_atfork_once, [] { pthread_atfork(nullptr, nullptr, image_cache_atfork_child); });
    img_job *job = (img_job *)malloc(sizeof *job);
    if (!job) {
        if (do_trim && !tt_loader_lock_held()) image_cache_trim(dir, trim_cap);
        return;
    }
    job->next = nullptr;
    job->dir = dir;
    job->fresh = fresh;
    job->kept = kept;
    clock_gettime(CLOCK_MONOTONIC, &job->due);
    job->due.tv_sec += 1;   /* not beside the program's own start; a program that ends sooner leaves it to the next one */

    bool need_spawn = false;
    {
        tt::ScopedLock l(g_img_mu);
        if (g_img_tail) g_img_tail->next = job;
        else g_img_head = job;
        g_img_tail = job;
        if (do_trim) {
            g_img_trim_dir = dir;
            g_img_trim_cap = trim_cap;
            g_img_trim_pending = true;
        }
        if (!g_img_worker_running) {
            g_img_worker_running = true;
            need_spawn = true;
        } else {
            pthread_cond_signal(&g_img_cv);
        }
    }
    if (need_spawn) {
        pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 64 << 10);
        int rc = pthread_create(&t, &a, image_cache_worker, NULL);
        pthread_attr_destroy(&a);
        if (rc) {
            img_job *orphan = nullptr;
            bool run_trim = false;
            const char *tdir = nullptr;
            uint64_t tcap = 0;
            {
                tt::ScopedLock l(g_img_mu);
                g_img_worker_running = false;
                orphan = g_img_head;
                g_img_head = g_img_tail = nullptr;
                if (g_img_trim_pending && !tt_loader_lock_held()) {
                    tdir = g_img_trim_dir;
                    tcap = g_img_trim_cap;
                    g_img_trim_pending = false;
                    run_trim = true;
                }
            }
            while (orphan) {
                img_job *next = orphan->next;
                free(orphan);
                orphan = next;
            }
            if (run_trim) image_cache_trim(tdir, tcap);
        }
    }
}

/* map the image at base from its cache entry (creating it); 1: mapped, 0: copy as before, -1: base lost */
static int image_cache_map(const char *path, const char *real_path, int src, const struct stat *st, const uint8_t *file, uint8_t *base, size_t size,
                           size_t hdr, const img_sec *secs, int nsec)
{
    const char *e = getenv("TITANIA_IMAGE_CACHE");
    if (e && !strcmp(e, "0")) return 0;
    const char *mn = getenv("TITANIA_IMAGE_CACHE_MIN");
    size_t min = mn ? (size_t)strtoull(mn, NULL, 0) : (size_t)1 << 20;
    if (size < min) return 0;
    const char *dir = image_cache_dir();
    if (!dir) return 0;
    const char *real = real_path ? real_path : path;
    uint64_t h = TT_FNV1A_64_OFFSET;
    auto mix = [&h](const void *p, size_t n) { h = tt_fnv1a_64_update(h, p, n); };
    static const char layout[] = "titania-image-v3";
    mix(layout, sizeof layout); mix(real, strlen(real));
    mix(&st->st_dev, sizeof st->st_dev); mix(&st->st_ino, sizeof st->st_ino); mix(&st->st_size, sizeof st->st_size);
    mix(&st->st_mtim, sizeof st->st_mtim); mix(&st->st_ctim, sizeof st->st_ctim); mix(&size, sizeof size);
    char suf[32];
    snprintf(suf, sizeof suf, "/%016llx.img", (unsigned long long)h);
    std::string name = std::string(dir) + suf;
    int fd = image_cache_open(name.c_str(), size);
    const bool kept = fd >= 0;
    const uint64_t kept_hash = h;
    if (!kept) {
        char boot[37];
        if (!tt_ctime_proof(src, *st) || !tt_boot_id(boot)) return 0;
        mix(boot, sizeof boot);
        snprintf(suf, sizeof suf, "/%016llx.new", (unsigned long long)h);
        name = std::string(dir) + suf;
        fd = image_cache_open(name.c_str(), size);
    }
    bool created = false;
    uint64_t trim_cap = 0;
    if (fd < 0) {
        /* lay the image out: headers at 0, every section at its address, holes read as zeros */
        int t;
        do { t = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600); } while (t < 0 && errno == EINTR);
        std::string tmpname;
        if (t < 0) { tmpname = std::string(dir) + "/.tmp-XXXXXX"; t = mkostemp(tmpname.data(), O_CLOEXEC); }
        if (t < 0) return 0;
        int ft;
        do { ft = ftruncate(t, (off_t)size); } while (ft < 0 && errno == EINTR);
        bool ok = ft == 0;
        size_t fsize = (size_t)st->st_size;
        if (ok && hdr) {
            size_t hlen = hdr < fsize ? hdr : fsize;
            ok = tt_pwrite_all(t, file, hlen, 0);
        }
        for (int i = 0; ok && i < nsec; i++) {
            size_t len = secs[i].len;
            if (!len || secs[i].off >= fsize || secs[i].va >= size) continue;
            if (len > fsize - secs[i].off) len = fsize - secs[i].off;
            if (len > size - secs[i].va) len = size - secs[i].va;
            ok = tt_pwrite_all(t, file + secs[i].off, len, secs[i].va);
        }
        if (ok) {
            if (!tmpname.empty()) ok = rename(tmpname.c_str(), name.c_str()) == 0;
            else {
                char proc[64]; snprintf(proc, sizeof proc, "/proc/self/fd/%d", t);
                ok = linkat(AT_FDCWD, proc, AT_FDCWD, name.c_str(), AT_SYMLINK_FOLLOW) == 0 || errno == EEXIST;
            }
        }
        if (!ok) {
            if (!tmpname.empty()) unlink(tmpname.c_str());
            close(t);
            return 0;
        }
        fd = t;   /* the same contents, whichever name won */
        const char *cm = getenv("TITANIA_IMAGE_CACHE_MB");
        trim_cap = (cm ? strtoull(cm, NULL, 0) : 4096ull) << 20;
        created = true;
        TT_TRACE("image cache: %s laid out as %s\n", path, name.c_str());
    }
    struct statvfs vs;
    if (fstatvfs(fd, &vs) || (vs.f_flag & ST_NOEXEC)) { close(fd); return 0; }
    if (!kept) image_cache_enqueue(dir, h, kept_hash, trim_cap, created);
    static const bool test_mapfail = [] {
        const char *th = getenv("TITANIA_TEST_HOOKS"), *tf = getenv("TITANIA_TEST_IMGCACHE_MAPFAIL");
        return th && !strcmp(th, "1") && tf && !strcmp(tf, "1");
    }();
    void *m;
#ifdef __x86_64__
    auto do_mmap = tt_anticheat_eos_game() ? raw_mmap : mmap;
#else
    auto do_mmap = mmap;
#endif
    if (__builtin_expect(test_mapfail, 0)) { munmap(base, size); m = MAP_FAILED; }
    else m = do_mmap(base, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    if (m != base) {   /* failed MAP_FIXED may have unmapped [base, base+size): restore anonymous RW before caller memcpy */
        if (m != MAP_FAILED) munmap(m, size);
        void *a = do_mmap(base, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (a != base) {
            if (a != MAP_FAILED) munmap(a, size);
            return -1;
        }
        return 0;
    }
    return 1;
}

/* the part of a PE file the loader reads: up to the end of the headers or of the last section's raw data,
 * whichever is further; the whole file when its headers cannot be read (map_pe's checks then reject it) */
static off_t pe_mapped_length(int fd, off_t size)
{
    if (size < 0) return size;
    std::unique_ptr<uint8_t[]> h(new (std::nothrow) uint8_t[4096]);
    if (!h) return size;
    ssize_t rn = tt_pread_some(fd, h.get(), 4096, 0);
    if (rn < 0x40) return size;
    size_t n = (size_t)rn;
    uint32_t pe = 0; uint16_t nsec = 0, optsz = 0;
    if (!tt_pe_parse_coff(h.get(), n, &pe, nullptr, &nsec, &optsz)) return size;
    uint64_t sec = (uint64_t)pe + 24 + optsz;
    if (sec + 40ull * nsec > (uint64_t)n || (uint64_t)pe + 24 + 64 > (uint64_t)n) return size;
    uint32_t hdrs = tt_pe_rd32(h.get() + pe + 24 + 60);   /* SizeOfHeaders: the same offset in PE32 and PE32+ */
    uint64_t end = hdrs > sec + 40ull * nsec ? hdrs : sec + 40ull * nsec;
    for (unsigned i = 0; i < nsec; i++) {
        uint32_t raw = tt_pe_rd32(h.get() + sec + 40 * i + 16), ptr = tt_pe_rd32(h.get() + sec + 40 * i + 20);
        if (raw && (uint64_t)ptr + raw > end) end = (uint64_t)ptr + raw;
    }
    end = (end + 0xFFF) & ~0xFFFull;
    return end < (uint64_t)size ? (off_t)end : size;
}

/* The header pages of an image come from the image file itself, as Windows backs an image by its file (an image
 * section) and Wine maps the headers from it (ntdll/unix/virtual.c map_image_into_view): /proc/self/maps then
 * names the file at the image base, which is how Easy Anti-Cheat's EOS Linux module finds the executable of the
 * process it runs in (bug: every image page was anonymous or the image cache's file, and the bootstrapper ended
 * with "Failed to get the process' path", launcher code 208). The content stays what the loader laid out: the
 * mapping is private and written at once (the rest of the last page past SizeOfHeaders zeroed, as an anonymous
 * layout has it), so the pages are the process's own copies and a later change of the file does not show
 * through; the area keeps naming the file. Only when no section starts inside those pages (SectionAlignment
 * below the page size), nor from a noexec mount. A failure leaves the laid-out copy. */
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
static void map_headers_from_file(int fd, const uint8_t *file, uint8_t *base, size_t size_of_headers, const IMAGE_SECTION_HEADER *sec, int nsec)
{
    size_t hdr = (size_of_headers + 0xFFF) & ~(size_t)0xFFF;
    if (!size_of_headers) return;
    for (int i = 0; i < nsec; i++) if (sec[i].VirtualAddress < hdr) return;
    /* a file on a noexec mount maps without the right to become executable: VirtualProtect(PAGE_EXECUTE_*) over the
     * whole image (packers, hook libraries) would fail on the header pages (review 102 F3): keep the copy there */
    struct statvfs vs;
    if (fstatvfs(fd, &vs) || (vs.f_flag & ST_NOEXEC)) return;
#ifdef __x86_64__
    /* On EOS EAC game children, bypass hooked libc!mmap until TID==PID finishes PRCTL #3 + core DLLs. */
    const bool bypass_hook = tt_anticheat_eos_game() && !tt_anticheat_game_named();
    auto nt_mmap = bypass_hook ? nullptr : tt_unixlib_ntdll_mmap();
    auto map_fn = bypass_hook ? raw_mmap : (nt_mmap ? nt_mmap : mmap);
    auto fb_mmap = bypass_hook ? raw_mmap : mmap;
#else
    auto nt_mmap = tt_unixlib_ntdll_mmap();
    auto map_fn = nt_mmap ? nt_mmap : mmap;
    auto fb_mmap = mmap;
#endif
    void *p = map_fn(base, hdr, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    if (p != base) {   /* a failed MAP_FIXED may have unmapped the range already: the laid-out copy again */
        if (p != MAP_FAILED) munmap(p, hdr);
        if (fb_mmap(base, hdr, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == base) memcpy(base, file, size_of_headers);
        return;
    }
    memset(base + size_of_headers, 0, hdr - size_of_headers);
    for (size_t o = 0; o < size_of_headers; o += 0x1000) { volatile uint8_t *b = base + o; *b = *b; }   /* private copies now */
}

/* Base relocations, checked block by block (review R1): the directory, each block and each fixup lie inside
 * the image. Only a block on the last page needs a check per fixup. Every type through ntdll's
 * LdrProcessRelocationBlock (HIGHADJ consumes the entry after it); an unknown type fails, as on Windows. */
WINAPI USHORT *tt_LdrProcessRelocationBlock(void *page, UINT count, USHORT *relocs, INT_PTR delta);
static bool apply_relocations(uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *rd, INT_PTR delta)
{
    if (!rd->VirtualAddress || !rd->Size) return true;
    if (!rva_in(size, rd->VirtualAddress, rd->Size)) return false;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    uint64_t lfanew = (uint32_t)dos->e_lfanew;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(base + lfanew);
    uint64_t sec_end = lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader + 40ull * nt->FileHeader.NumberOfSections;
    uint64_t hdr_end = std::max<uint64_t>(0x40, nt->OptionalHeader.SizeOfHeaders);
    uint8_t *p = base + rd->VirtualAddress, *end = p + rd->Size;
    while (end - p >= 8) {
        DWORD page, blk;
        memcpy(&page, p, 4); memcpy(&blk, p + 4, 4);
        if (!blk) break;                                    /* padding after the last block */
        if (blk < 8 || blk > (size_t)(end - p) || page >= size) return false;
        UINT count = (blk - 8) / 2;
        /* Snapshot fixup entries before applying so a self-modifying block overlapping its own fixup array
         * cannot rewrite unchecked entries mid-pass. */
        USHORT sbuf[256];
        std::vector<USHORT> vbuf;
        USHORT *e = sbuf;
        if (count > 256) {
            if (!tt::try_vec_grow(vbuf, count)) return false;
            vbuf.resize(count);
            e = vbuf.data();
        }
        if (count) memcpy(e, p + 8, (size_t)count * sizeof(USHORT));
        bool near_end = size - page < 0x1000 + 8;
        bool near_hdr = page < hdr_end || (page < sec_end && (uint64_t)page + 0x1008 > lfanew);
        if (near_end || near_hdr) {
            for (UINT k = 0; k < count; k++) {
                static const BYTE width[16] = { 0, 2, 2, 4, 2, 0, 0, 0, 0, 0, 8 };
                BYTE ty = e[k] >> 12;
                BYTE w = width[ty];
                size_t off = e[k] & 0xFFF;
                if (w) {
                    if (off + w > size - page) return false;
                    uint64_t lo = (uint64_t)page + off, hi = lo + w;
                    if (lo < hdr_end || (lo < sec_end && hi > lfanew)) return false;
                }
                if (ty == 4) k++;                           /* HIGHADJ: the next entry is its low half, not a fixup */
            }
        }
        if (!tt_LdrProcessRelocationBlock(base + page, count, e, delta)) return false;
        p += blk;
    }
    return true;
}
/* the TLS directory and the addresses in it (relocated) inside the image */
bool tt_loader::tls_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *td)
{
    if (!td->Size) return true;                             /* tls_register ignores it then */
    if (!rva_in(size, td->VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY_N))) return false;
    const IMAGE_TLS_DIRECTORY_N *t = (const IMAGE_TLS_DIRECTORY_N *)(base + td->VirtualAddress);
    auto in = [&](uint64_t va, uint64_t len) { return va >= (uintptr_t)base && rva_in(size, va - (uintptr_t)base, len); };
    if (t->EndAddressOfRawData < t->StartAddressOfRawData) return false;
    if ((t->StartAddressOfRawData || t->EndAddressOfRawData) && !in(t->StartAddressOfRawData, t->EndAddressOfRawData - t->StartAddressOfRawData)) return false;
    if (t->AddressOfIndex) {
        if (!in(t->AddressOfIndex, 4)) return false;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        uint64_t lfanew = (uint32_t)dos->e_lfanew;
        const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(base + lfanew);
        uint64_t sec_end = lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader + 40ull * nt->FileHeader.NumberOfSections;
        uint64_t hdr_end = std::max<uint64_t>(0x40, nt->OptionalHeader.SizeOfHeaders);
        uint64_t idx_rva = (uint64_t)(t->AddressOfIndex - (uintptr_t)base);
        if (idx_rva < hdr_end || (idx_rva < sec_end && idx_rva + 4 > lfanew)) return false;
    }
    return !t->AddressOfCallBacks || in(t->AddressOfCallBacks, sizeof(PE_ULONG_PTR));
}

/* the image size of a file whose DOS and NT headers map_pe accepted (page-aligned SizeOfImage), 0 unless the headers
 * and every section lie inside the image and the section table inside the file (STATUS_INVALID_IMAGE_FORMAT); headers
 * past the end of the file read as zeros (Windows: kernel32:loader 1118, upack-style images);
 * tests/fuzz/pe_fuzz.cpp runs it on any bytes */
static size_t pe_image_size(const char *path, const uint8_t *file, size_t fsize)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(file + dos->e_lfanew);
    const IMAGE_OPTIONAL_HEADER_N *oh = &nt->OptionalHeader;
    size_t size = (oh->SizeOfImage + 0xFFF) & ~0xFFFul;
    size_t sec_off = (size_t)dos->e_lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader;
    size_t sec_end = sec_off + (size_t)nt->FileHeader.NumberOfSections * 40;   /* the section table is read from the image too */
    if (!size || oh->SizeOfHeaders > size || sec_end > fsize || sec_end > size) return 0;
    const IMAGE_SECTION_HEADER *s = (const IMAGE_SECTION_HEADER *)(file + sec_off);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t vs = s[i].VirtualSize ? s[i].VirtualSize : s[i].SizeOfRawData;
        if ((uint64_t)s[i].VirtualAddress + vs > size) { IMAGE_LOG("%s: section %d lies outside the image\n", path, i); return 0; }
    }
    return size;
}

/* Windows' image section checks (NtCreateSection SEC_IMAGE: STATUS_INVALID_IMAGE_FORMAT, ERROR_BAD_EXE_FORMAT; Windows
 * 26100 oracle p10.ldr.img.*) the layout code does not make itself: SectionAlignment and FileAlignment powers of two, the
 * section table and every section's raw data inside the file (a truncated file), a section-less image claiming space
 * past its headers, SizeOfHeaders and every section inside SizeOfImage. PE32 and PE32+ alike (an image resource may be
 * of the other architecture: these fields have the same offsets). The caller checked e_lfanew + 24 + 64 <= fsize.
 * Bug: such images loaded (a section left zeros, DllMain then faulted: ERROR_NOACCESS instead of 0xc1). */
bool tt_loader::pe_image_ok(const uint8_t *file, size_t fsize)
{
    uint32_t pe, salign, falign, soi, soh;
    uint16_t nsec, optsz;
    memcpy(&pe, file + 0x3c, 4);
    const uint8_t *fh = file + pe + 4, *opt = fh + 20;
    memcpy(&nsec, fh + 2, 2); memcpy(&optsz, fh + 16, 2);
    memcpy(&salign, opt + 32, 4); memcpy(&falign, opt + 36, 4); memcpy(&soi, opt + 56, 4); memcpy(&soh, opt + 60, 4);
    auto pow2 = [](uint32_t v) { return v && !(v & (v - 1)); };
    uint64_t sec = (uint64_t)pe + 24 + optsz, size = ((uint64_t)soi + 0xFFF) & ~0xFFFull;
    if (!pow2(salign) || !pow2(falign) || !soi || soh > size) return false;
    if (!nsec && salign >= 0x1000 && soi > (((uint64_t)soh + salign - 1) & ~(uint64_t)(salign - 1))) return false;
    if (sec + 40ull * nsec > fsize) return false;
    for (unsigned i = 0; i < nsec; i++) {
        uint32_t vs, va, raw, ptr;
        const uint8_t *s = file + sec + 40ull * i;
        memcpy(&vs, s + 8, 4); memcpy(&va, s + 12, 4); memcpy(&raw, s + 16, 4); memcpy(&ptr, s + 20, 4);
        if ((raw && (uint64_t)ptr + raw > fsize) || (uint64_t)va + (vs ? vs : raw) > size) return false;
    }
    return true;
}

/* The headers the loader reads from the laid-out image (DOS and NT headers, the section table) must be the file's
 * ones it checked: a section whose RVA lies in the header pages overwrites them (bug: a section over the header
 * page gave e_lfanew a new value and pe_dir() read outside the image; found by tests/fuzz/pe_fuzz.cpp). Sections
 * laid out over the headers with the same bytes (file alignment = section alignment) still load. */
static bool pe_headers_intact(const uint8_t *base, size_t size, const uint8_t *file)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(file + dos->e_lfanew);
    size_t sec_end = (size_t)dos->e_lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader + (size_t)nt->FileHeader.NumberOfSections * 40;
    /* only what was copied as headers: a section table reaching past SizeOfHeaders loads as before */
    if (memcmp(base, file, std::min<size_t>(sec_end, nt->OptionalHeader.SizeOfHeaders))) return false;   /* pe_image_size: inside both */
    /* With a small SizeOfHeaders (0 is legal) little or nothing is compared, so the headers read from the image
     * from here on (nt_headers, pe_dir, the section table) are bounded by the image itself, as RtlImageNtHeader
     * does on Windows (bug, review 143 M1: SizeOfHeaders 0 and a section at VA 0 with e_lfanew 0x7ff00000 made
     * pe_dir read outside the image). Headers anywhere in the image still load. */
    uint32_t lf; memcpy(&lf, base + 0x3c, 4);   /* size >= one page */
    if ((uint64_t)lf + sizeof(IMAGE_NT_HEADERS_N) > size) return false;   /* covers all 16 data directories */
    const IMAGE_NT_HEADERS_N *mn = (const IMAGE_NT_HEADERS_N *)(base + lf);
    if ((uint64_t)lf + 24 + mn->FileHeader.SizeOfOptionalHeader + 40ull * mn->FileHeader.NumberOfSections > size) return false;
    return mn->OptionalHeader.SizeOfHeaders <= size;   /* protect_sections mprotects that many bytes */
}

/* NtCreateSection's status for a file without a PE signature, which LdrLoadDll returns (Windows 26100: kernel32:loader 710) */
static NTSTATUS not_pe_status(const uint8_t *f, size_t n)
{
    if (n < 2 || f[0] != 'M' || f[1] != 'Z') return (NTSTATUS)0xC000012F;   /* STATUS_INVALID_IMAGE_NOT_MZ */
    uint32_t lf = 0;
    if (n >= 0x40) memcpy(&lf, f + 0x3C, 4);
    if (n >= 0x40 && (uint64_t)lf + 2 <= n && f[lf] == 'N' && f[lf + 1] == 'E') {
        uint8_t type = (uint64_t)lf + 0x36 < n ? f[lf + 0x36] : 0;   /* ne_exetyp */
        return (NTSTATUS)(type == 2 ? 0xC0000131 /* WIN_16 */ : type == 5 ? 0xC0000130 /* PROTECT */ : 0xC000011B /* NE_FORMAT */);
    }
    if (n >= 0x40 && (uint64_t)lf + 4 <= n && !memcmp(f + lf, "PE\0\0", 4))
        return (NTSTATUS)0xC000007B;   /* STATUS_INVALID_IMAGE_FORMAT: truncated PE headers */
    return (NTSTATUS)0xC0000130;   /* STATUS_INVALID_IMAGE_PROTECT: a truncated MZ header or no "PE" there */
}
__thread NTSTATUS tt_loader::image_status;
uintptr_t tt_vm_place_top(void);         /* kernel32_vm.cpp */
int tt_builtin_image_view_fill(uint8_t *base, size_t size);   /* loader.cpp */
/* no file at the path: ERROR_MOD_NOT_FOUND; no right to read it, no memory, no descriptor left: that */
static DWORD map_errno(int e) { return e == ENOENT || e == ENOTDIR ? (DWORD)ERROR_MOD_NOT_FOUND : tt_errno_to_win(e); }
tt_module *tt_loader::map_pe(const char *path, DWORD *err)
{
    tt::KeepErrno keep_errno;
    image_status = 0;
    int fd;
    do { fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) { *err = map_errno(errno); return NULL; }
    if (!::tt_share_image_can_map(path)) { close(fd); *err = 32 /* ERROR_SHARING_VIOLATION */; return NULL; }
    struct stat st;
    if (fstat(fd, &st) != 0) { *err = map_errno(errno); close(fd); return NULL; }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        if (S_ISDIR(st.st_mode)) { *err = ERROR_ACCESS_DENIED; return NULL; }
        *err = 193; /* ERROR_BAD_EXE_FORMAT */
        image_status = (NTSTATUS)0xC0000130;
        return NULL;
    }
    /* only the headers and the sections' raw data are mapped, not data appended after them (an installer's
     * payload: Inno Setup's 1.6 GiB 4Classic setup did not fit a 32-bit process's free address space and its
     * load failed with ERROR_MOD_NOT_FOUND); st.st_size is that length from here on */
    st.st_size = pe_mapped_length(fd, st.st_size);
    if (st.st_size < (off_t)sizeof(IMAGE_DOS_HEADER)) {   /* ERROR_BAD_EXE_FORMAT (minimal 0-section PE is 268-328 B) */
        uint8_t h[2] = {};
        ssize_t n = tt_pread_some(fd, h, sizeof h, 0);
        close(fd); *err = 193; image_status = not_pe_status(h, n > 0 ? (size_t)n : 0);
        return NULL;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX - 0xFFFu) {   /* exceeds address space / mmap page-rounded size_t */
        uint8_t h[2] = {};
        ssize_t n = tt_pread_some(fd, h, sizeof h, 0);
        close(fd); *err = 193; /* ERROR_BAD_EXE_FORMAT */
        image_status = (n >= 2 && h[0] == 'M' && h[1] == 'Z') ? (NTSTATUS)0xC000007B : not_pe_status(h, n > 0 ? (size_t)n : 0);
        return NULL;
    }
#ifdef __x86_64__
    uint8_t *file = (uint8_t *)(tt_anticheat_eos_game()
        ? raw_mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0)
        : mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0));
#else
    uint8_t *file = ((uint8_t*)mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0));
#endif
    struct FdClose { int fd; ~FdClose() { close(fd); } } fd_guard{ fd };   /* open until the headers are mapped from it */
    if (file == MAP_FAILED) { *err = map_errno(errno); return NULL; }
    struct Unmap { uint8_t *p; size_t n; ~Unmap() { munmap(p, n); } } file_guard{ file, (size_t)st.st_size };
    auto bad = [err](NTSTATUS s = (NTSTATUS)0xC000007B /* STATUS_INVALID_IMAGE_FORMAT */) -> tt_module * {
        *err = 193; /* ERROR_BAD_EXE_FORMAT */ image_status = s; return NULL;
    };
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)file;
    if (dos->e_magic != 0x5A4D) return bad(not_pe_status(file, (size_t)st.st_size));
    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS_N) > (size_t)st.st_size) return bad(not_pe_status(file, (size_t)st.st_size));
    IMAGE_NT_HEADERS_N *nt = ((IMAGE_NT_HEADERS_N*)(void *)(file + dos->e_lfanew));
    if (nt->Signature != 0x4550) return bad(not_pe_status(file, (size_t)st.st_size));
    if (!pe_image_ok(file, (size_t)st.st_size)) return bad();
    if (st.st_size < 0x200 && nt->OptionalHeader.SectionAlignment < 0x1000) return bad();
#ifdef __x86_64__
    if (nt->FileHeader.Machine == 0x14C && nt->OptionalHeader.Magic == 0x10B) {   /* .NET IL-only images run as PE32+ */
        tt_module *m = map_il_only(path, file, (size_t)st.st_size, err);
        if (m || *err != 193) return m;
    }
#endif
    if (nt->FileHeader.Machine != PE_MACHINE || nt->OptionalHeader.Magic != PE_MAGIC) {
        IMAGE_LOG("%s: a %s image (machine %#x) cannot be loaded into a %s process\n", path,
               nt->FileHeader.Machine == 0x14C ? "32-bit" : nt->FileHeader.Machine == 0x8664 ? "64-bit" : "foreign",
               nt->FileHeader.Machine, TT_64 ? "64-bit" : "32-bit");
        return bad();
    }
    IMAGE_OPTIONAL_HEADER_N *oh = &nt->OptionalHeader;
    size_t size = pe_image_size(path, file, (size_t)st.st_size);
    if (!size) return bad();
    /* address space from the runtime's allocator (kernel32.cpp tt_vm_map: the preferred base may lie in its pools) */
    const bool fixed = nt->FileHeader.Characteristics & 1 /* RELOCS_STRIPPED */;
    /* it has only this one place: whoever takes it holds the loader lock, or a load under the lock finds it taken (map_pe_unlocked) */
    if (fixed && !tt_loader_lock_held()) { *err = 0; return NULL; }
    const bool too_high = !fixed && oh->ImageBase > tt_vm_place_top();   /* a program that is not large-address-aware, a DLL linked for more */
    uint8_t *base = (oh->ImageBase & 0xFFFF) || !oh->ImageBase || too_high ? NULL : (uint8_t *)tt_vm_map((void *)oh->ImageBase, size, PROT_READ | PROT_WRITE, 0);
    if (!base) {
        /* Windows refuses only images marked RELOCS_STRIPPED; one without that flag and without fixups
         * (forwarder-only DLLs such as python3.dll) has nothing to patch and maps anywhere */
        if (fixed) {
            IMAGE_LOG("%s: preferred base %#llx unavailable and image has no relocations\n", path, (unsigned long long)oh->ImageBase);
            return bad();
        }
        /* on the 64 KiB allocation granularity, from the top of the address space: where Windows relocates images */
        base = (uint8_t *)tt_vm_map(NULL, size, PROT_READ | PROT_WRITE, TT_VM_TOP_DOWN | TT_VM_HEADROOM);
        if (!base) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    }
    IMAGE_SECTION_HEADER *sec = ((IMAGE_SECTION_HEADER*)(void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader));
    std::vector<img_sec> secs;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t off, len = tt_pe_section_bytes(oh->SectionAlignment, sec[i].VirtualSize, sec[i].VirtualAddress, sec[i].SizeOfRawData,
                                              sec[i].PointerToRawData, size, (size_t)st.st_size, &off);
        if (len) {
            if (!tt::try_vec_grow(secs, secs.size() + 1)) { tt_vm_unmap(base, size); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
            secs.push_back({ sec[i].VirtualAddress, off, len });
        }
    }
    size_t hdr_len = std::min<size_t>(oh->SizeOfHeaders, (size_t)st.st_size);   /* the rest of SizeOfHeaders: zeros */
#ifdef __x86_64__
    /* Skip .img cache for the main EXE on EOS EAC games so VMAs back from the real .exe (replayed on TID==PID). */
    const bool skip_imgcache = (!tt_main_module && tt_anticheat_eos_game());
#else
    const bool skip_imgcache = false;
#endif
    struct FreePath { char *p; ~FreePath() { free(p); } } rp_guard{ realpath(path, NULL) };
    int cached = skip_imgcache ? 0 : image_cache_map(path, rp_guard.p, fd, &st, file, base, size, hdr_len, secs.data(), (int)secs.size());
    if (cached < 0) { tt_vm_unmap(base, size); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    if (!cached) {
        memcpy(base, file, hdr_len);
        for (const img_sec &x : secs) memcpy(base + x.va, file + x.off, x.len);
    }
    map_headers_from_file(fd, file, base, hdr_len, sec, nt->FileHeader.NumberOfSections);
    if (!pe_headers_intact(base, size, file)) {
        IMAGE_LOG("%s: a section overwrites the headers\n", path);
        tt_vm_unmap(base, size);
        return bad();
    }
    /* relocations: a malformed block fails the load with STATUS_INVALID_IMAGE_FORMAT (ERROR_BAD_EXE_FORMAT) instead of
     * writing outside the image. The TLS directory is checked where it is registered (tls_dir_ok). */
    int64_t delta = (int64_t)((uint64_t)(uintptr_t)base - (uint64_t)oh->ImageBase);   /* wraps: an ImageBase past INT64_MAX (found by pe_fuzz) */
    if (delta && (!apply_relocations(base, size, pe_dir(base, DIR_BASERELOC), (INT_PTR)delta) || !pe_headers_intact(base, size, file))) {
        IMAGE_LOG("%s: relocations outside the image\n", path);
        tt_vm_unmap(base, size);
        return bad();
    }
    if (delta) ((IMAGE_NT_HEADERS_N *)(base + dos->e_lfanew))->OptionalHeader.ImageBase = (ULONGLONG)(uintptr_t)base;
    {   /* a builtin's system32 file under another name: its thunks' table from its directory (loader.cpp, review 216 M2) */
        if (tt_builtin_image_view_fill(base, size) < 0) {
            IMAGE_LOG("%s: a system DLL file of another runtime\n", path);
            tt_vm_unmap(base, size);
            return bad();
        }
    }
    tt_module *m = module_alloc(path);
    if (!m) { tt_vm_unmap(base, size); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    m->base = base; m->size = size;
    m->original_base = (uintptr_t)oh->ImageBase;
    m->relocated = (delta != 0);
    m->unix_path = rp_guard.p; rp_guard.p = NULL;
    tt_share_image_add(base, m->unix_path);   /* a running image: no writing, no deleting (share.cpp) */
    char *wp = module_win_path(path, m->unix_path);
    m->win_path = tt_ldr_dup_win_path(wp); free(wp);
    m->entry = oh->AddressOfEntryPoint ? base + oh->AddressOfEntryPoint : NULL;
    m->tls_index = -1;
    m->refcount = 1;
    const IMAGE_DATA_DIRECTORY *ed = pe_dir(base, DIR_EXCEPTION);
    if (ed->Size && rva_in(size, ed->VirtualAddress, ed->Size)) {   /* one outside the image is ignored: no unwind data */
        m->pdata = (RUNTIME_FUNCTION *)(base + ed->VirtualAddress); m->npdata = ed->Size / sizeof(RUNTIME_FUNCTION);
    }
    return m;
}

void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags);   /* kernel32_vm.cpp */
void tt_loader::protect_sections(tt_module *m)
{
    tt::KeepErrno keep_errno;
    if (!m->size) return;
    IMAGE_NT_HEADERS_N *nt = nt_headers(m->base);
    IMAGE_SECTION_HEADER *sec = ((IMAGE_SECTION_HEADER*)(void *)((uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader));
    size_t npages = (m->size + 0xFFFul) >> 12;
    /* per-page mask: bit0=R, bit1=W, bit2=X, bit3=touched by header/section (0=unmapped gap -> READONLY) */
    std::vector<uint8_t> pp(npages, 0);
    size_t hdr_pages = (std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, m->size) + 0xFFFul) >> 12;
    for (size_t p = 0; p < hdr_pages; p++) pp[p] |= 0x09u;   /* touched + R */
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t vs = sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData;
        size_t va = sec[i].VirtualAddress;
        if (!vs || va >= m->size) continue;
        size_t hi = vs > m->size - va ? m->size : va + vs;
        size_t p0 = va >> 12, p1 = std::min<size_t>(npages, (hi + 0xFFFu) >> 12);
        DWORD ch = sec[i].Characteristics;
        uint8_t mask = 0x08u;
        if (ch & SCN_MEM_READ) mask |= 0x01u;
        if (ch & SCN_MEM_WRITE) mask |= 0x02u;
        if (ch & SCN_MEM_EXECUTE) mask |= 0x04u;
        for (size_t p = p0; p < p1; p++) pp[p] |= mask;
    }
    /* bit4=read-only page the loader has bound imports in: the process's own copy, no longer the file's (probe_images, *.iat.ws) */
    const IMAGE_DATA_DIRECTORY *iat = pe_dir(m->base, 12 /* IMAGE_DIRECTORY_ENTRY_IAT */);
    if (!m->exe_as_library && pe_dir(m->base, DIR_IMPORT)->Size && iat->Size && rva_in(m->size, iat->VirtualAddress, iat->Size))
        for (size_t p = iat->VirtualAddress >> 12; p <= ((size_t)iat->VirtualAddress + iat->Size - 1) >> 12; p++)
            if ((pp[p] & 0x0Au) == 0x08u) pp[p] |= 0x10u;
    tt_memory_register(m->base, m->size, 0x02, 0x1000000 /* MEM_IMAGE */, m->base);
    for (size_t p = 0; p < npages; ) {
        uint8_t mask = pp[p];
        size_t q = p + 1;
        while (q < npages && pp[q] == mask) q++;
        uint8_t *start = m->base + (p << 12);
        size_t len = (q - p) << 12;
        if (!(mask & 0x08u)) {
            tt_eos_pre_p3_mprotect(start, len, PROT_READ);
        } else {
            int lp = 0;
            DWORD wp = 0x01; /* PAGE_NOACCESS */
            if (mask & 0x04u) {
                lp = PROT_READ | PROT_EXEC;
                wp = (mask & 0x02u) ? 0x80 : ((mask & 0x01u) ? 0x20 : 0x10);
            } else if (mask & 0x02u) {
                lp = PROT_READ;
                wp = 0x08;
            } else if (mask & 0x01u) {
                lp = PROT_READ;
                wp = 0x02;
            }
            tt_eos_pre_p3_mprotect(start, len, lp ? lp : PROT_NONE);
            tt_memory_register_flags(start, len, wp, 0x1000000, m->base, mask & 0x10u ? 64 /* written */ : 0);
        }
        p = q;
    }
}

