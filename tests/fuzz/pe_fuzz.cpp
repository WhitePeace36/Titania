/* PE images as the loader validates them (src/loader.cpp): map_pe's DOS/NT header checks and
 * pe_image_size; the image laid out as map_pe does (headers, then each section's raw data), relocated by
 * a delta (apply_relocations), the TLS directory (tls_dir_ok), exports (find_export by every name and
 * by ordinal; depth 32, the most, so a forwarder is checked but not loaded), imports (import_dir_ok, then
 * image_imports with the delay-load table), the resource tree (res_root_at, res_locate at every level
 * for common types, names and languages); and file_scan, the redistributable scan that reads imports
 * and the manifest from the file. Images bigger than 64 MiB are not laid out. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/loader.cpp"
#include "../../src/loader_image.cpp"
#include "../../src/loader_api.cpp"
#include <sys/mman.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

static volatile uintptr_t sink;

static void exports(tt_module *m)
{
    const IMAGE_DATA_DIRECTORY *dd = pe_dir(m->base, DIR_EXPORT);
    if (dd->Size && export_dir_ok(m->base, m->size, dd)) {
        const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(m->base + dd->VirtualAddress);
        const DWORD *names = (const DWORD *)(m->base + ed->AddressOfNames);
        for (DWORD i = 0; i < ed->NumberOfNames && i < 64; i++)
            if (rva_str(m->base, m->size, names[i])) sink += (uintptr_t)find_export(m, (const char *)m->base + names[i], 0, 32);
        for (DWORD o = ed->Base; o < ed->Base + 4 && o <= 0xFFFF; o++) sink += (uintptr_t)find_export(m, nullptr, (WORD)o, 32);
    }
    sink += (uintptr_t)find_export(m, "DllMain", 0, 32);
    sink += (uintptr_t)find_export(m, "zzzz", 0, 32);
    sink += (uintptr_t)find_export(m, nullptr, 1, 32);
}

static void resources(uint8_t *base, size_t size)
{
    res_ctx c;
    if (!res_root_at(base, size, &c)) return;
    static const uintptr_t types[] = { 1, 2, 3, 4, 5, 6, 10, 14, 16, 24 };
    static const WCHAR named[] = { 'P', 'N', 'G', 0 };
    static const WORD langs[] = { 0, 0x409, 0x407, 0x800 };
    for (uintptr_t t : types)
        for (uintptr_t n = 1; n <= 3; n++)
            for (WORD l : langs)
                for (ULONG level = 0; level <= 3; level++) {
                    void *out = nullptr;
                    if (!res_locate(&c, (LPCWSTR)t, (LPCWSTR)n, l, level, level < 3, &out) && level == 3) {
                        const RES_DATA *d = (const RES_DATA *)out;
                        const uint8_t *p = base + d->OffsetToData;
                        if (d->Size) sink += p[0] + p[d->Size - 1];
                    }
                }
    void *out;
    res_locate(&c, named, named, 0, 3, false, &out);
    res_locate(&c, (LPCWSTR)(uintptr_t)10, named, 0x409, 3, false, &out);
    /* every directory entry's id, as the enumeration functions read them */
    int n;
    if (RES_DIR *d = res_dir(c, 0, &n)) {
        RES_ENTRY *e = (RES_ENTRY *)(d + 1);
        WCHAR buf[64];
        for (int i = 0; i < n && i < 64; i++) sink += (uintptr_t)res_id(c, &e[i], buf, 64);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* the redistributable scan reads the file */
    int fd = memfd_create("pe", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data, size) != (ssize_t)size) abort();
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    std::vector<std::string> imps; std::string manifest;
    file_scan(path, imps, manifest);
    size_t mapped = (size_t)pe_mapped_length(fd, (off_t)size);
    close(fd);
    if (mapped > size) abort();
    /* map_pe */
    std::vector<uint8_t> f(data, data + mapped);
    const uint8_t *file = f.data();
    if (mapped < 0x200) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file;
    if (dos->e_magic != 0x5A4D || dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS_N) > mapped) return 0;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(file + dos->e_lfanew);
    if (nt->Signature != 0x4550 || nt->FileHeader.Machine != PE_MACHINE || nt->OptionalHeader.Magic != PE_MAGIC) return 0;
    size_t isize = pe_image_size("fuzz", file, mapped);
    if (!isize || isize > (64u << 20)) return 0;
    const IMAGE_OPTIONAL_HEADER_N *oh = &nt->OptionalHeader;
    uint8_t *base = (uint8_t *)calloc(1, isize);   /* exactly the image: ASan sees a read or write past it */
    memcpy(base, file, std::min<size_t>(oh->SizeOfHeaders, mapped));   /* as map_pe: headers past the file's end are zeros */
    const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)((const uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t raw = sec[i].SizeOfRawData;
        if (sec[i].VirtualSize && raw > sec[i].VirtualSize) raw = sec[i].VirtualSize;
        if (raw && sec[i].PointerToRawData + raw <= mapped) memcpy(base + sec[i].VirtualAddress, file + sec[i].PointerToRawData, raw);
    }
    /* map_pe refuses an image whose sections overwrite the headers it checked (pe_headers_intact) */
    if (!pe_headers_intact(base, isize, file)) { free(base); return 0; }
    tt_module m = {};
    m.base = base; m.size = isize; m.tls_index = -1;
    snprintf(m.name, sizeof m.name, "fuzz.dll");
    INT_PTR delta = (INT_PTR)((uintptr_t)base - (uintptr_t)oh->ImageBase);   /* as map_pe: wraps */
    if (apply_relocations(base, isize, pe_dir(base, DIR_BASERELOC), delta)) {
        tls_dir_ok(base, isize, pe_dir(base, DIR_TLS));
        exports(&m);
        std::vector<std::string> out;
        image_imports(&m, out);
        resources(base, isize);
    }
    free(base);
    return 0;
}
