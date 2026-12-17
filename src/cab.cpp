/*
 * Cabinet files ([MS-CAB]): CFHEADER, CFFOLDER, CFFILE and CFDATA, extracted folder by folder in
 * one pass. MSZIP blocks are raw deflate streams ("CK" + data) whose history carries over from the
 * previous block (zlib with the last 32 KiB as the preset dictionary); LZX folders go through
 * src/lzx.cpp, one frame per block.
 */
#include "cab.h"
#include <errno.h>
#include <unistd.h>
#include <zlib.h>
#include <algorithm>

void tt_cab_from_fd(tt_cab &c, int fd, uint64_t base)
{
    c.read = [fd, base](uint64_t off, void *buf, size_t n) {
        uint8_t *p = (uint8_t *)buf;
        while (n) {
            ssize_t r = pread(fd, p, n, (off_t)(base + off));
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return false;
            p += r; n -= (size_t)r; off += (uint64_t)r;
        }
        return true;
    };
}

namespace {
uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

/* a NUL-terminated name of at most 1023 bytes, read in blocks up to cbCabinet (bug: one read per
   byte, two FDI callbacks each); a cabinet shorter than its cbCabinet falls back to single bytes */
bool read_sz(tt_cab &c, uint64_t &off, std::string &out)
{
    out.clear();
    char buf[256];
    bool bytewise = false;
    while (out.size() < 1024) {
        size_t n = bytewise || c.size <= off ? 1 : (size_t)std::min<uint64_t>(sizeof buf, c.size - off);
        if (!c.read(off, buf, n)) {
            if (n == 1) return false;
            bytewise = true;
            continue;
        }
        if (const char *z = (const char *)memchr(buf, 0, n)) {
            size_t len = (size_t)(z - buf);
            if (out.size() + len >= 1024) return false;
            out.append(buf, len);
            off += len + 1;
            return true;
        }
        out.append(buf, n);
        off += n;
    }
    return false;
}
std::string latin1_to_utf8(const std::string &s)
{
    std::string o;
    for (unsigned char ch : s) {
        if (ch < 0x80) o += (char)ch;
        else { o += (char)(0xC0 | ch >> 6); o += (char)(0x80 | (ch & 0x3F)); }
    }
    return o;
}
} // namespace

bool tt_cab::open()
{
    uint8_t h[36];
    if (!this->read || !this->read(0, h, sizeof h) || memcmp(h, "MSCF", 4)) { error = "not a cabinet"; return false; }
    size = rd32(h + 8);
    uint32_t files_off = rd32(h + 16);
    uint16_t nfolders = rd16(h + 26), nfiles = rd16(h + 28);
    flags = rd16(h + 30); set_id = rd16(h + 32); index = rd16(h + 34);
    if (h[25] != 1) { error = "unsupported cabinet version"; return false; }
    uint64_t off = 36;
    uint16_t res_header = 0;
    if (flags & 4 /* cfhdrRESERVE_PRESENT */) {
        uint8_t r[4];
        if (!this->read(off, r, 4)) { error = "truncated header"; return false; }
        res_header = rd16(r); res_folder = r[2]; res_data = r[3];
        off += 4 + res_header;
    }
    std::string disk;
    if (flags & 1 /* cfhdrPREV_CABINET */) { if (!read_sz(*this, off, prev_cab) || !read_sz(*this, off, disk)) { error = "truncated header"; return false; } }
    if (flags & 2 /* cfhdrNEXT_CABINET */) { if (!read_sz(*this, off, next_cab) || !read_sz(*this, off, disk)) { error = "truncated header"; return false; } }
    folders.resize(nfolders);
    for (auto &f : folders) {
        uint8_t r[8];
        if (!this->read(off, r, 8)) { error = "truncated folder table"; return false; }
        f.data_off = rd32(r); f.ndata = rd16(r + 4); f.comp = rd16(r + 6);
        off += 8 + res_folder;
    }
    off = files_off;
    files.resize(nfiles);
    for (auto &f : files) {
        uint8_t r[16];
        if (!this->read(off, r, 16)) { error = "truncated file table"; return false; }
        f.size = rd32(r); f.offset = rd32(r + 4); f.folder = rd16(r + 8); f.date = rd16(r + 10); f.time = rd16(r + 12); f.attribs = rd16(r + 14);
        off += 16;
        if (!read_sz(*this, off, f.name)) { error = "truncated file name"; return false; }
        if (!(f.attribs & 0x80 /* _A_NAME_IS_UTF */)) f.name = latin1_to_utf8(f.name);
    }
    return true;
}

bool tt_cab::extract(const std::function<bool(size_t, const uint8_t *, size_t, bool)> &out, const std::vector<bool> &want)
{
    bool ok = true;
    for (size_t fi = 0; fi < folders.size() && ok; fi++) {
        /* the files of this folder in folder order */
        std::vector<size_t> list;
        for (size_t i = 0; i < files.size(); i++) {
            if (files[i].folder != fi) {
                if (files[i].folder >= 0xFFFD && (want.empty() || (i < want.size() && want[i])) && fi == 0) {
                    error = "file " + files[i].name + " continues across cabinets (not supported)";
                    ok = false;
                }
                continue;
            }
            if (want.empty() || (i < want.size() && want[i])) list.push_back(i);
        }
        if (list.empty()) continue;
        std::stable_sort(list.begin(), list.end(), [this](size_t a, size_t b) { return files[a].offset < files[b].offset; });
        uint64_t need_end = 0;
        for (size_t i : list) need_end = std::max<uint64_t>(need_end, (uint64_t)files[i].offset + files[i].size);
        const folder &fo = folders[fi];
        int type = fo.comp & 0xF;
        if (type != 0 && type != 1 && type != 3) {
            error = type == 2 ? "Quantum-compressed cabinets are not supported" : "unknown cabinet compression";
            return false;
        }
        tt_lzx lzx;
        if (type == 3 && !lzx.init((fo.comp >> 8) & 0x1F)) { error = "bad LZX window size"; return false; }
        z_stream zs = {};
        bool zinit = false;
        std::vector<uint8_t> hist;   /* MSZIP history: the last 32 KiB of output */
        std::vector<uint8_t> in, outb(32768 + 6144);
        uint64_t off = fo.data_off, pos = 0;   /* pos: folder offset of the next output byte */
        size_t next = 0;                         /* first file of list not yet finished */
        std::vector<bool> done(list.size());
        for (uint16_t b = 0; b < fo.ndata && ok && next < list.size() && pos < need_end; b++) {
            uint8_t dh[8];
            if (!this->read(off, dh, 8)) { error = "truncated data block"; ok = false; break; }
            uint16_t clen = rd16(dh + 4), ulen = rd16(dh + 6);
            off += 8 + res_data;
            if (!ulen) { error = "data block continues in the next cabinet (not supported)"; ok = false; break; }
            in.resize(clen);
            if (!this->read(off, in.data(), clen)) { error = "truncated data block"; ok = false; break; }
            off += clen;
            const uint8_t *data;
            if (type == 0) {
                if (clen != ulen) { error = "bad stored block"; ok = false; break; }
                data = in.data();
            } else if (type == 3) {
                if (ulen > 32768 || !lzx.frame(in.data(), clen, outb.data(), ulen)) { error = "corrupt LZX block"; ok = false; break; }
                data = outb.data();
            } else {
                if (clen < 2 || in[0] != 'C' || in[1] != 'K') { error = "bad MSZIP block signature"; ok = false; break; }
                if (!zinit) { if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) { error = "zlib"; ok = false; break; } zinit = true; }
                else inflateReset(&zs);
                if (!hist.empty()) inflateSetDictionary(&zs, hist.data(), (uInt)hist.size());
                zs.next_in = in.data() + 2; zs.avail_in = clen - 2;
                zs.next_out = outb.data(); zs.avail_out = (uInt)outb.size();
                int r = inflate(&zs, Z_FINISH);
                if ((r != Z_STREAM_END && r != Z_OK && r != Z_BUF_ERROR) || outb.size() - zs.avail_out != ulen) { error = "corrupt MSZIP block"; ok = false; break; }
                data = outb.data();
                if (ulen >= 32768) hist.assign(data + ulen - 32768, data + ulen);
                else {
                    hist.insert(hist.end(), data, data + ulen);
                    if (hist.size() > 32768) hist.erase(hist.begin(), hist.end() - 32768);
                }
            }
            /* route [pos, pos + ulen) to the files that overlap it */
            uint64_t bend = pos + ulen;
            for (size_t k = next; k < list.size() && ok; k++) {
                if (done[k]) continue;
                const tt_cab_file &f = files[list[k]];
                uint64_t fs = f.offset, fe = fs + f.size;
                if (fs > bend || (fs == bend && f.size)) break;
                uint64_t a = std::max(fs, pos), e = std::min(fe, bend);
                if (e > a) ok = out(list[k], data + (a - pos), (size_t)(e - a), false);
                if (ok && fe <= bend) { ok = out(list[k], nullptr, 0, true); done[k] = true; }
            }
            while (next < list.size() && done[next]) next++;
            pos = bend;
        }
        if (zinit) inflateEnd(&zs);
        /* zero-length files at the end, or a folder shorter than its files claim */
        for (size_t k = next; k < list.size() && ok; k++) {
            if (done[k]) continue;
            const tt_cab_file &f = files[list[k]];
            if (f.offset + (uint64_t)f.size <= pos) { ok = out(list[k], nullptr, 0, true); continue; }
            error = "file " + f.name + " extends past its folder's data";
            ok = false;
        }
    }
    return ok;
}
