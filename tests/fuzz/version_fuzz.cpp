/* Version resources (src/version.cpp): the input is a PE file. GetFileVersionInfoSize/GetFileVersionInfo read its
 * RT_VERSION block (headers, section table, resource directory), then VerQueryValueW/A walk the VS_VERSIONINFO tree
 * in the caller's buffer, and every value is read to the length returned, as programs do. Byte 0 chooses how much
 * of the size GetFileVersionInfoSize asked for the caller gives (programs pass smaller buffers: a truncated block). */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "version.cpp"
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

bool tt_builtin_image_at(const char *) { return false; }
__attribute__((weak)) bool tt_is_builtin_dll(const char *) { return false; }

static volatile unsigned sink;
static void touch(const void *p, size_t n) { for (size_t i = 0; i < n; i++) sink += ((const uint8_t *)p)[i]; }

static void query_w(void *block, const char16_t *path, bool text)
{
    void *v = nullptr; UINT len = 0;
    if (tt_VerQueryValueW(block, (const WCHAR *)path, &v, &len) && v) touch(v, text ? (size_t)len * 2 : len);   /* characters for a string */
}
static void query_a(void *block, const char *path)
{
    void *v = nullptr; UINT len = 0;
    if (tt_VerQueryValueA(block, path, &v, &len) && v) touch(v, len);
}

/* FUZZ_WRITE_SEEDS=DIR: a minimal PE32 whose only section is a resource tree (RT_VERSION / 1 / 0x409) */
static void put32(std::vector<uint8_t> &o, size_t at, uint32_t v) { memcpy(&o[at], &v, 4); }
static void put16(std::vector<uint8_t> &o, size_t at, uint16_t v) { memcpy(&o[at], &v, 2); }
static void write_seed(const char *dir)
{
    node root; root.key = u"VS_VERSION_INFO"; root.text = false;
    uint32_t ffi[13] = { 0xFEEF04BD, 0x10000, 0x00010002, 0x00030004, 0x00010002, 0x00030004, 0x3F, 0, 4, 1, 0, 0, 0 };
    root.value.assign((uint8_t *)ffi, (uint8_t *)ffi + sizeof ffi);
    node sfi; sfi.key = u"StringFileInfo"; sfi.text = true;
    node table; table.key = u"040904b0"; table.text = true;
    table.children.push_back(str(u"ProductName", "Fuzz Game"));
    table.children.push_back(str(u"FileVersion", "1.2.3.4"));
    sfi.children.push_back(table);
    node vfi; vfi.key = u"VarFileInfo"; vfi.text = true;
    node tr; tr.key = u"Translation"; tr.text = false;
    uint16_t lang[2] = { 0x409, 0x4b0 };
    tr.value.assign((uint8_t *)lang, (uint8_t *)lang + 4);
    vfi.children.push_back(tr);
    root.children.push_back(sfi); root.children.push_back(vfi);
    std::vector<uint8_t> block;
    emit(root, block);

    const size_t pe = 64, opt = pe + 24, sec = opt + 224, raw = 0x200, rva = 0x1000;
    std::vector<uint8_t> f(raw + 88 + block.size(), 0);
    f[0] = 'M'; f[1] = 'Z'; put32(f, 0x3C, pe);
    memcpy(&f[pe], "PE\0\0", 4); put16(f, pe + 4, 0x14C); put16(f, pe + 6, 1); put16(f, pe + 20, 224);
    put16(f, opt, 0x10B); put32(f, opt + 92, 16); put32(f, opt + 96 + 2 * 8, rva); put32(f, opt + 96 + 2 * 8 + 4, 88 + block.size());
    memcpy(&f[sec], ".rsrc", 5); put32(f, sec + 8, 88 + block.size()); put32(f, sec + 12, rva); put32(f, sec + 16, 88 + block.size()); put32(f, sec + 20, raw);
    const uint32_t ids[3] = { 16, 1, 0x409 };
    for (int i = 0; i < 3; i++) {   /* three directory levels of one id entry each, then the data entry */
        size_t d = raw + i * 24;
        put16(f, d + 14, 1); put32(f, d + 16, ids[i]); put32(f, d + 20, (i < 2 ? 0x80000000u : 0) | (uint32_t)((i + 1) * 24));
    }
    put32(f, raw + 72, rva + 88); put32(f, raw + 76, block.size());
    memcpy(&f[raw + 88], block.data(), block.size());
    for (int sel = 0; sel < 2; sel++) {
        char p[4096];
        snprintf(p, sizeof p, "%s/pe32_%d", dir, sel);
        FILE *o = fopen(p, "wb");
        if (!o) abort();
        fputc(sel ? 3 : 0, o);
        fwrite(f.data(), 1, f.size(), o);
        fclose(o);
    }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    if (const char *d = getenv("FUZZ_WRITE_SEEDS")) { write_seed(d); exit(0); }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    int fd = memfd_create("version_fuzz", MFD_CLOEXEC);
    if (fd < 0) abort();
    if (in.n && write(fd, in.p, in.n) != (ssize_t)in.n) abort();
    char path[64]; WCHAR wpath[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    for (size_t i = 0; i <= strlen(path); i++) wpath[i] = (WCHAR)path[i];

    std::string s; uint32_t ms, ls;
    tt_pe_version_string(path, u"ProductName", s);
    tt_pe_file_version(path, &ms, &ls);

    DWORD h, need = tt_GetFileVersionInfoSizeW(wpath, &h);
    if (need) {
        /* all of it, the block and the tail's header, a part of the block, a few bytes */
        DWORD n = (sel & 3) == 0 ? need : (sel & 3) == 1 ? (need - 8) / 3 + 8 : (sel & 3) == 2 ? (need - 8) / 3 * (sel >> 2) / 64 : sel >> 2;
        void *buf = malloc(n ? n : 1);   /* exactly n bytes: ASan sees a read or write past the caller's buffer */
        if (!buf) abort();
        if (tt_GetFileVersionInfoW(wpath, 0, n, buf) && n >= 2) {
            query_w(buf, u"\\", false);
            query_w(buf, u"\\VarFileInfo\\Translation", false);
            query_w(buf, u"\\StringFileInfo\\040904b0\\ProductName", true);
            query_w(buf, u"StringFileInfo\\\\040904B0\\FileVersion\\", true);
            /* the ANSI copies go to the tail after the block: only a buffer of the size asked for has one, and
             * VerQueryValueA cannot know (as on Windows, where it converts into the spare half) */
            if (n == need) {
            query_a(buf, "\\");
            query_a(buf, "\\VarFileInfo\\Translation");
            query_a(buf, "\\StringFileInfo\\040904b0\\ProductName");
            query_a(buf, "\\StringFileInfo\\040904b0\\FileVersion");
            }
        }
        free(buf);
    }
    close(fd);
    return 0;
}
