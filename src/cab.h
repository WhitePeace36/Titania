/*
 * Cabinet (.cab) files, host-side: header/folder/file parsing and streaming extraction (stored,
 * MSZIP and LZX folders; Quantum is reported as unsupported). Used by the Windows Installer
 * (src/msi_*.cpp: embedded and external Media cabinets) and cabinet.dll's FDI.
 */
#pragma once
#include "titania.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

struct tt_cab_file {
    std::string name;          /* UTF-8 (names without _A_NAME_IS_UTF are taken as Latin-1) */
    uint32_t size = 0, offset = 0;
    uint16_t folder = 0, date = 0, time = 0, attribs = 0;
};

struct tt_cab {
    /* reads exactly n bytes at off (relative to the start of the cabinet); false on a short read */
    std::function<bool(uint64_t off, void *buf, size_t n)> read;
    struct folder { uint32_t data_off = 0; uint16_t ndata = 0, comp = 0; };
    struct segment { const tt_cab *cab = nullptr; uint32_t data_off = 0; uint16_t ndata = 0; };
    std::vector<folder> folders;
    std::vector<std::vector<segment>> folder_segs;
    std::vector<std::unique_ptr<tt_cab>> chain;
    std::vector<tt_cab_file> files;
    uint32_t size = 0;
    uint16_t flags = 0, set_id = 0, index = 0;
    uint8_t res_folder = 0, res_data = 0;
    std::string prev_cab, next_cab, error;

    /* parse the header, folders and files; false (error set) when it is not a cabinet */
    bool open();
    /* follow cfhdrNEXT_CABINET continuation cabinets using open_next(next_cab_name, next_cab),
     * merging continued folders and new files into this cabinet; false (error set) on failure */
    bool open_chain(const std::function<bool(const std::string &next_name, tt_cab &next_out)> &open_next);
    /* decompress every folder that holds a wanted file (want: by index into files; empty = all) and
     * hand the bytes to out(file index, data, n, last): chunks in order, a final call with
     * last = true (n may be 0). out returning false stops. Files continued from or into another
     * cabinet are skipped with an error. */
    bool extract(const std::function<bool(size_t idx, const uint8_t *data, size_t n, bool last)> &out,
                 const std::vector<bool> &want = {});
};

/* LZX as cabinets store it (src/lzx.cpp): one decoder per folder, one call per CFDATA block */
struct tt_lzx {
    struct state;
    state *s;
    tt_lzx();
    ~tt_lzx();
    tt_lzx(const tt_lzx &) = delete;
    tt_lzx &operator=(const tt_lzx &) = delete;
    bool init(int window_bits);   /* 15..21, from the folder's compression type (bits 8-12) */
    /* the block's n compressed bytes -> exactly ulen (<= 32768) bytes; false: corrupt data */
    bool frame(const uint8_t *in, size_t n, uint8_t *out, size_t ulen);   /* after a false: false for good */
private:
    bool frame_impl(const uint8_t *in, size_t n, uint8_t *out, size_t ulen);
};

/* a cabinet in memory */
inline void tt_cab_from_memory(tt_cab &c, const uint8_t *data, size_t n)
{
    c.read = [data, n](uint64_t off, void *buf, size_t len) { if (off > n || len > n - off) return false; memcpy(buf, data + off, len); return true; };
}
/* a cabinet file (the descriptor stays owned by the caller) */
void tt_cab_from_fd(tt_cab &c, int fd, uint64_t base = 0);

/* [MS-XCA] raw XPRESS (3) / XPRESS_HUFF (4) codecs of cabinet.dll's Compression API, shared with ntdll's
 * RtlCompressBuffer / RtlDecompressBuffer(Ex). Decompress writes into dst (max_out bytes; a null dst only counts)
 * and sets *produced: TT_XCA_FULL when the output would exceed max_out (dst then holds the first max_out bytes). */
enum tt_xca_result { TT_XCA_OK, TT_XCA_BAD, TT_XCA_FULL };
bool tt_xca_compress(unsigned format, const uint8_t *in, size_t n, bool max_effort, std::vector<uint8_t> &out);
tt_xca_result tt_xca_decompress(unsigned format, const uint8_t *in, size_t n, uint8_t *dst, size_t max_out, size_t *produced);

#include "util/try_alloc.h"

/* LZMS raw blocks (src/lzms.cpp) of the Compression API's COMPRESS_ALGORITHM_LZMS. A block does not record its
 * size: decompress writes exactly out_size bytes (<= 1 GiB) to out (garbage on failure); false on corrupt or
 * truncated data, or when its small working state cannot be allocated. */
bool tt_lzms_compress(const uint8_t *in, size_t n, bool max_effort, tt::TryBuf &out);
bool tt_lzms_decompress(const uint8_t *in, size_t in_size, uint8_t *out, size_t out_size);
