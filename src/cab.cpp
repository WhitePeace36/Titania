/*
 * Cabinet files ([MS-CAB]): CFHEADER, CFFOLDER, CFFILE and CFDATA, extracted folder by folder in
 * one pass. MSZIP blocks are raw deflate streams ("CK" + data) whose history carries over from the
 * previous block (zlib with the last 32 KiB as the preset dictionary); LZX folders go through
 * src/lzx.cpp, one frame per block.
 */
#include "cab.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/unwind_undo.h"
#include <errno.h>
#include <unistd.h>
#include <zlib.h>
#include <algorithm>
#include <new>

void tt_cab_from_fd(tt_cab &c, int fd, uint64_t base)
{
    c.read = [fd, base](uint64_t off, void *buf, size_t n) {
        uint64_t pos = 0;
        if (__builtin_add_overflow(base, off, &pos)) return false;
        return tt_pread_all(fd, buf, n, pos);
    };
}

namespace {
inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }

/* a NUL-terminated name read in blocks up to cbCabinet (bug: one read per
   byte, two FDI callbacks each); a cabinet shorter than its cbCabinet falls back to single bytes */
bool read_sz(tt_cab &c, uint64_t &off, std::string &out)
{
    out.clear();
    char buf[256];
    bool bytewise = false;
    for (;;) {
        size_t n = bytewise || c.size <= off ? 1 : (size_t)std::min<uint64_t>(sizeof buf, c.size - off);
        if (!c.read(off, buf, n)) {
            if (n == 1) return false;
            bytewise = true;
            continue;
        }
        if (const char *z = (const char *)memchr(buf, 0, n)) {
            size_t len = (size_t)(z - buf);
            size_t total = 0;
            uint64_t next_off = 0;
            if (!tt::checked_add(out.size(), len, &total) || !tt::try_str_reserve(out, total) ||
                __builtin_add_overflow(off, (uint64_t)(len + 1u), &next_off))
                return false;
            out.append(buf, len);
            off = next_off;
            return true;
        }
        size_t total = 0;
        uint64_t next_off = 0;
        if (!tt::checked_add(out.size(), n, &total) || !tt::try_str_reserve(out, total) ||
            __builtin_add_overflow(off, (uint64_t)n, &next_off))
            return false;
        out.append(buf, n);
        off = next_off;
    }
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
    if (!tt::try_vec_grow(folders, nfolders)) { error = "out of memory"; return false; }
    folders.resize(nfolders);
    for (auto &f : folders) {
        uint8_t r[8];
        if (!this->read(off, r, 8)) { error = "truncated folder table"; return false; }
        f.data_off = rd32(r); f.ndata = rd16(r + 4); f.comp = rd16(r + 6);
        off += 8 + res_folder;
    }
    off = files_off;
    if (!tt::try_vec_grow(files, nfiles)) { error = "out of memory"; return false; }
    files.resize(nfiles);
    for (auto &f : files) {
        uint8_t r[16];
        if (!this->read(off, r, 16)) { error = "truncated file table"; return false; }
        f.size = rd32(r); f.offset = rd32(r + 4); f.folder = rd16(r + 8); f.date = rd16(r + 10); f.time = rd16(r + 12); f.attribs = rd16(r + 14);
        off += 16;
        if (!read_sz(*this, off, f.name)) { error = "truncated file name"; return false; }
        if (!(f.attribs & 0x80 /* _A_NAME_IS_UTF */)) {
            tt::AU u(f.name.c_str(), tt_file_cp());
            if (!u.c_str()) { error = "out of memory"; return false; }
            size_t ulen = strlen(u.c_str());
            if (!tt::try_str_reserve(f.name, ulen)) { error = "out of memory"; return false; }
            f.name.assign(u.c_str(), ulen);
        }
    }
    folder_segs.clear();
    if (!tt::try_vec_grow(folder_segs, folders.size())) { error = "out of memory"; return false; }
    folder_segs.resize(folders.size());
    for (size_t i = 0; i < folders.size(); i++) {
        if (!tt::try_vec_grow(folder_segs[i], 1)) { error = "out of memory"; return false; }
        folder_segs[i].push_back({ this, folders[i].data_off, folders[i].ndata });
    }
    return true;
}

bool tt_cab::open_chain(const std::function<bool(const std::string &, tt_cab &)> &open_next)
{
    if (!(flags & 2 /* cfhdrNEXT_CABINET */)) return true;
    /* remap CONTINUED_TO_NEXT files in the head cabinet to its last folder */
    if (!folders.empty()) {
        uint16_t last_f = (uint16_t)(folders.size() - 1);
        for (auto &f : files)
            if (f.folder == 0xFFFE) f.folder = last_f;
    }
    const tt_cab *prev = this;
    for (int hops = 0; hops < 0xFFFF && prev->index < 0xFFFF && (prev->flags & 2 /* cfhdrNEXT_CABINET */); hops++) {
        std::unique_ptr<tt_cab> nc(new (std::nothrow) tt_cab());
        if (!nc) { error = "out of memory"; return false; }
        if (!open_next(prev->next_cab, *nc)) {
            error = nc->error.empty() ? ("cannot open continuation cabinet " + prev->next_cab) : nc->error;
            return false;
        }
        if (!nc->open()) { error = nc->error; return false; }
        if (!(nc->flags & 1 /* cfhdrPREV_CABINET */) || nc->set_id != prev->set_id ||
            nc->index != (uint16_t)(prev->index + 1) || nc->folders.empty()) {
            error = "invalid continuation cabinet " + prev->next_cab;
            return false;
        }
        bool cont_folder = false;
        for (const auto &nf : nc->files) {
            if (nf.folder == 0xFFFD || nf.folder == 0xFFFF ||
                ((nf.folder == 0 || nf.folder == 0xFFFE) && nf.offset > 0)) {
                cont_folder = true;
                break;
            }
        }
        size_t base_folder = folders.size();
        if (!tt::try_vec_grow(chain, chain.size() + 1)) {
            error = "out of memory";
            return false;
        }
        if (cont_folder && !folders.empty()) {
            if (nc->folders[0].comp != folders.back().comp) {
                error = "continuation folder compression mismatch";
                return false;
            }
            if (folders.size() + (nc->folders.size() - 1) > 0xFFFCu) {
                error = "too many cabinet folders";
                return false;
            }
            size_t add_f = nc->folders.size() - 1;
            if (!tt::try_vec_grow(folder_segs.back(), folder_segs.back().size() + 1) ||
                !tt::try_vec_grow(folders, folders.size() + add_f) ||
                !tt::try_vec_grow(folder_segs, folder_segs.size() + add_f)) {
                error = "out of memory";
                return false;
            }
            base_folder = folders.size() - 1;
            folder_segs.back().push_back({ nc.get(), nc->folders[0].data_off, nc->folders[0].ndata });
            for (size_t j = 1; j < nc->folders.size(); j++) {
                std::vector<segment> seg;
                if (!tt::try_vec_grow(seg, 1)) { error = "out of memory"; return false; }
                seg.push_back({ nc.get(), nc->folders[j].data_off, nc->folders[j].ndata });
                folders.push_back(nc->folders[j]);
                folder_segs.push_back(std::move(seg));
            }
        } else {
            if (folders.size() + nc->folders.size() > 0xFFFCu) {
                error = "too many cabinet folders";
                return false;
            }
            if (!tt::try_vec_grow(folders, folders.size() + nc->folders.size()) ||
                !tt::try_vec_grow(folder_segs, folder_segs.size() + nc->folders.size())) {
                error = "out of memory";
                return false;
            }
            for (size_t j = 0; j < nc->folders.size(); j++) {
                std::vector<segment> seg;
                if (!tt::try_vec_grow(seg, 1)) { error = "out of memory"; return false; }
                seg.push_back({ nc.get(), nc->folders[j].data_off, nc->folders[j].ndata });
                folders.push_back(nc->folders[j]);
                folder_segs.push_back(std::move(seg));
            }
        }
        for (const auto &nf : nc->files) {
            if (nf.folder == 0xFFFD || nf.folder == 0xFFFF) continue;   /* already present in prev */
            tt_cab_file copy;
            if (!tt::try_str_reserve(copy.name, nf.name.size()) ||
                !tt::try_vec_grow(files, files.size() + 1)) {
                error = "out of memory";
                return false;
            }
            copy.name = nf.name;
            copy.size = nf.size;
            copy.offset = nf.offset;
            copy.folder = nf.folder;
            copy.date = nf.date;
            copy.time = nf.time;
            copy.attribs = nf.attribs;
            if (copy.folder == 0xFFFE) {
                if (folders.empty()) { error = "invalid continuation folder"; return false; }
                copy.folder = (uint16_t)(folders.size() - 1);
            } else {
                if (copy.folder >= nc->folders.size() || base_folder + copy.folder > 0xFFFCu) {
                    error = "invalid file folder index in continuation cabinet";
                    return false;
                }
                copy.folder = (uint16_t)(base_folder + copy.folder);
            }
            files.push_back(std::move(copy));
        }
        prev = nc.get();
        chain.push_back(std::move(nc));
    }
    if (prev->flags & 2 /* cfhdrNEXT_CABINET */) {
        error = "cabinet chain too long";
        return false;
    }
    return true;
}

bool tt_cab::extract(const std::function<bool(size_t, const uint8_t *, size_t, bool)> &out, const std::vector<bool> &want)
{
    for (size_t i = 0; i < files.size(); i++) {
        if (files[i].folder >= 0xFFFD && (want.empty() || (i < want.size() && want[i]))) {
            error = "file " + files[i].name + " continues across cabinets (not supported)";
            return false;
        }
    }
    struct ExtractState {
        std::vector<size_t> list;
        std::unique_ptr<tt_lzx> lzx;
        z_stream zs{};
        bool zinit = false;
        std::vector<uint8_t> hist, in, split_in, outb;
        std::vector<bool> done;
        std::vector<segment> fallback_segs;
        void reset_zlib() { if (zinit) { inflateEnd(&zs); zinit = false; zs = {}; } }
        ~ExtractState() { reset_zlib(); }
    };
    auto *es = new (std::nothrow) ExtractState();
    if (!es) { error = "out of memory"; return false; }
    std::unique_ptr<ExtractState> es_own(es);
    tt::UnwindUndo es_undo(es, [](void *p) { delete static_cast<ExtractState *>(p); });
    if (!tt::try_vec_grow(es->outb, 32768 + 6144)) { error = "out of memory"; return false; }
    es->outb.resize(32768 + 6144);

    bool ok = true;
    for (size_t fi = 0; fi < folders.size() && ok; fi++) {
        /* the files of this folder in folder order */
        auto &list = es->list;
        list.clear();
        for (size_t i = 0; i < files.size(); i++) {
            if (files[i].folder != fi) continue;
            if (want.empty() || (i < want.size() && want[i])) {
                if (!tt::try_vec_grow(list, list.size() + 1)) { error = "out of memory"; return false; }
                list.push_back(i);
            }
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
        es->reset_zlib();
        es->lzx.reset();
        if (type == 3) {
            es->lzx.reset(new (std::nothrow) tt_lzx());
            if (!es->lzx || !es->lzx->init((fo.comp >> 8) & 0x1F)) { error = "bad LZX window size"; return false; }
        }
        auto &hist = es->hist;
        auto &in = es->in;
        auto &split_in = es->split_in;
        auto &outb = es->outb;
        auto &done = es->done;
        hist.clear(); in.clear(); split_in.clear();
        if (!tt::try_vec_grow(done, list.size())) { error = "out of memory"; return false; }
        done.assign(list.size(), false);
        uint64_t pos = 0;            /* pos: folder offset of the next output byte */
        size_t next = 0;             /* first file of list not yet finished */
        const std::vector<segment> *segs_ptr;
        if (fi < folder_segs.size()) {
            segs_ptr = &folder_segs[fi];
        } else {
            if (!tt::try_vec_grow(es->fallback_segs, 1)) { error = "out of memory"; return false; }
            es->fallback_segs.assign(1, { this, fo.data_off, fo.ndata });
            segs_ptr = &es->fallback_segs;
        }
        const auto &segs = *segs_ptr;
        for (size_t si = 0; si < segs.size() && ok && next < list.size() && pos < need_end; si++) {
            const tt_cab *scab = segs[si].cab;
            uint64_t off = segs[si].data_off;
            for (uint16_t b = 0; b < segs[si].ndata && ok && next < list.size() && pos < need_end; b++) {
                uint8_t dh[8];
                if (!scab->read(off, dh, 8)) { error = "truncated data block"; ok = false; break; }
                uint16_t clen = rd16(dh + 4), ulen = rd16(dh + 6);
                off += 8 + scab->res_data;
                if (!tt::try_vec_grow(in, clen)) { error = "out of memory"; ok = false; break; }
                in.resize(clen);
                if (clen && !scab->read(off, in.data(), clen)) { error = "truncated data block"; ok = false; break; }
                off += clen;
                if (!ulen) {
                    if (si + 1 >= segs.size()) { error = "data block continues in the next cabinet (not supported)"; ok = false; break; }
                    if (split_in.size() + clen > 65535u) { error = "split data block too large"; ok = false; break; }
                    if (!tt::try_vec_grow(split_in, split_in.size() + clen)) { error = "out of memory"; ok = false; break; }
                    split_in.insert(split_in.end(), in.begin(), in.end());
                    continue;
                }
                const uint8_t *in_ptr = in.data();
                size_t in_len = clen;
                if (!split_in.empty()) {
                    if (split_in.size() + clen > 65535u) { error = "split data block too large"; ok = false; break; }
                    if (!tt::try_vec_grow(split_in, split_in.size() + clen)) { error = "out of memory"; ok = false; break; }
                    split_in.insert(split_in.end(), in.begin(), in.end());
                    in_ptr = split_in.data();
                    in_len = split_in.size();
                }
                const uint8_t *data;
                if (type == 0) {
                    if (in_len != ulen) { error = "bad stored block"; ok = false; break; }
                    data = in_ptr;
                } else if (type == 3) {
                    if (ulen > 32768 || !es->lzx->frame(in_ptr, in_len, outb.data(), ulen)) { error = "corrupt LZX block"; ok = false; break; }
                    data = outb.data();
                } else {
                    if (in_len < 2 || in_ptr[0] != 'C' || in_ptr[1] != 'K') { error = "bad MSZIP block signature"; ok = false; break; }
                    if (!es->zinit) { if (inflateInit2(&es->zs, -MAX_WBITS) != Z_OK) { error = "zlib"; ok = false; break; } es->zinit = true; }
                    else inflateReset(&es->zs);
                    if (!hist.empty()) inflateSetDictionary(&es->zs, hist.data(), (uInt)hist.size());
                    es->zs.next_in = const_cast<Bytef *>(in_ptr + 2); es->zs.avail_in = (uInt)(in_len - 2);
                    es->zs.next_out = outb.data(); es->zs.avail_out = (uInt)outb.size();
                    int r = inflate(&es->zs, Z_FINISH);
                    if ((r != Z_STREAM_END && r != Z_OK && r != Z_BUF_ERROR) || outb.size() - es->zs.avail_out != ulen) { error = "corrupt MSZIP block"; ok = false; break; }
                    data = outb.data();
                    if (ulen >= 32768) {
                        if (!tt::try_vec_grow(hist, 32768)) { error = "out of memory"; ok = false; break; }
                        hist.assign(data + ulen - 32768, data + ulen);
                    } else {
                        if (!tt::try_vec_grow(hist, hist.size() + ulen)) { error = "out of memory"; ok = false; break; }
                        hist.insert(hist.end(), data, data + ulen);
                        if (hist.size() > 32768) hist.erase(hist.begin(), hist.end() - 32768);
                    }
                }
                split_in.clear();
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
        }
        es->reset_zlib();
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
