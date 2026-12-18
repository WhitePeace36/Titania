/* LZMS block codec (src/lzms.cpp) + LZ32/SZDD LZSS decompressor (src/lzexpand.cpp):
 * exercises tt_lzms_decompress, tt_lzms_compress round-trip, x86_filter, and full
 * SZDD header + LZInit / LZSeek / LZRead / LZClose over an in-memory fake kernel32 file. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "lzexpand.cpp"
#include "cab.h"
#include <stdlib.h>

namespace {
const uint8_t *g_lz_data = nullptr;
size_t g_lz_size = 0;
size_t g_lz_pos = 0;

WINAPI BOOL fake_ReadFile(HANDLE h, void *buf, DWORD n, DWORD *got, void *)
{
    if (got) *got = 0;
    if (h != (HANDLE)(LONG_PTR)4) { tt_set_last_error(6); return FALSE; }
    size_t avail = g_lz_pos < g_lz_size ? g_lz_size - g_lz_pos : 0;
    size_t take = n < avail ? n : avail;
    if (take && buf) memcpy(buf, g_lz_data + g_lz_pos, take);
    g_lz_pos += take;
    if (got) *got = (DWORD)take;
    return TRUE;
}
WINAPI DWORD fake_SetFilePointer(HANDLE h, LONG dist, LONG *hi, DWORD method)
{
    if (hi) *hi = 0;
    if (h != (HANDLE)(LONG_PTR)4) { tt_set_last_error(6); return 0xFFFFFFFFu; }
    int64_t base = method == 0 ? 0 : method == 1 ? (int64_t)g_lz_pos : (int64_t)g_lz_size;
    int64_t np = base + (int64_t)dist;
    if (np < 0) return 0xFFFFFFFFu;
    g_lz_pos = (size_t)np;
    return (DWORD)g_lz_pos;
}
WINAPI BOOL fake_CloseHandle(HANDLE) { return TRUE; }
} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "kernel32")) {
        if (!strcmp(fn, "ReadFile")) return (void *)fake_ReadFile;
        if (!strcmp(fn, "SetFilePointer")) return (void *)fake_SetFilePointer;
        if (!strcmp(fn, "CloseHandle")) return (void *)fake_CloseHandle;
    }
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    if ((mode & 3) == 0) {
        /* LZMS decompress with exact-sized input and output buffers */
        uint32_t out_sz = in.u32() % 32768u;
        if (out_sz == 0) out_sz = 1;
        std::vector<uint8_t> src(in.p, in.p + in.n);
        std::vector<uint8_t> dst(out_sz, 0);
        tt_lzms_decompress(src.data(), src.size(), dst.data(), dst.size());
    } else if ((mode & 3) == 1) {
        /* LZMS compress -> decompress round-trip check (small bounded inputs) */
        size_t n = in.n > 4096 ? 4096 : in.n;
        std::vector<uint8_t> src(in.p, in.p + n);
        std::vector<uint8_t> comp;
        if (tt_lzms_compress(src.data(), src.size(), (mode & 4) != 0, comp) && !src.empty()) {
            std::vector<uint8_t> rt(src.size(), 0);
            if (!tt_lzms_decompress(comp.data(), comp.size(), rt.data(), rt.size()) ||
                memcmp(rt.data(), src.data(), src.size()) != 0)
                abort();
        }
    } else {
        /* SZDD / LZSS via LZInit / LZSeek / LZRead / LZClose */
        std::vector<uint8_t> file_buf(in.p, in.p + in.n);
        g_lz_data = file_buf.data();
        g_lz_size = file_buf.size();
        g_lz_pos = 0;
        int h = tt_LZInit(4);
        if (h >= 0) {
            char out[512];
            tt_LZRead(h, out, sizeof out);
            int off = (int)(int8_t)(mode >> 2);
            tt_LZSeek(h, off, (mode & 3) % 3);
            tt_LZRead(h, out, 128);
            tt_LZSeek(h, 0, 0);
            tt_LZRead(h, out, 64);
            tt_LZClose(h);
        }
    }
    return 0;
}
