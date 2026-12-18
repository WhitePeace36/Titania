/* Compound File Binary structured storage (src/cfb.cpp) & ESENT persisted database loader
 * (src/esent.cpp). Byte 0 selects CFB read+overlay+commit vs ESENT load_database_from_disk. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "cfb.h"
#include "esent.cpp"
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {

static volatile unsigned sink;

static void walk_cfb(cfb::Tree &t, uint32_t node, int depth, int &budget)
{
    if (depth > 32 || budget <= 0) return;
    budget--;
    cfb::Info inf;
    if (t.info(node, inf) != S_OK) return;
    if (inf.type == cfb::T_STREAM) {
        size_t want = inf.size > 65536 ? 65536 : (size_t)inf.size;
        std::vector<uint8_t> buf(want);
        size_t got = 0;
        if (t.read(node, 0, buf.data(), want, &got) == S_OK) {
            for (size_t i = 0; i < got; i += 64) sink += buf[i];
        }
        return;
    }
    std::vector<uint32_t> kids;
    if (t.kids(node, kids) != S_OK) return;
    for (uint32_t k : kids) {
        if (budget <= 0) break;
        walk_cfb(t, k, depth + 1, budget);
    }
}

static void fuzz_cfb(const uint8_t *data, size_t size, uint8_t sel)
{
    std::vector<uint8_t> copy(data, data + size);
    cfb::MemBacking mb(copy.data(), copy.size());
    cfb::File f;
    if (f.open(&mb, false) != S_OK) return;

    int budget = 128;
    walk_cfb(f, f.root, 0, budget);

    /* Also exercise writable VecBacking + Overlay mutation + commit + reload */
    if ((sel & 2) && size <= 262144) {
        cfb::VecBacking vb;
        if (vb.write(0, copy.data(), copy.size()) == S_OK) {
            cfb::File wf;
            if (wf.open(&vb, true) == S_OK) {
                cfb::Overlay ov(&wf, wf.root);
                uint32_t snode = 0;
                if (ov.create(ov.root, u"FuzzStream", cfb::T_STREAM, &snode) == S_OK) {
                    const uint8_t payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                    ov.write(snode, 0, payload, sizeof payload);
                }
                if (sel & 4) {
                    wf.begin_shadow();
                    if (ov.apply() == S_OK && wf.flush() == S_OK) ov.finish();
                } else {
                    ov.commit();
                    wf.flush();
                }
                int b2 = 64;
                walk_cfb(wf, wf.root, 0, b2);
            }
        }
    }
}

static void fuzz_esent(const uint8_t *data, size_t size)
{
    int fd = memfd_create("esent_fuzz", MFD_CLOEXEC);
    if (fd < 0) abort();
    if (size && write(fd, data, size) != (ssize_t)size) abort();
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    DatabaseData db;
    if (load_database_from_disk(path, db) == JET_errSuccess) {
        for (const auto &kv : db.tables) {
            sink += (unsigned)kv.second.columns.size() + (unsigned)kv.second.rows.size();
        }
    }
    close(fd);
}

} /* namespace */

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    if (sel & 1)
        fuzz_esent(in.p, in.n);
    else
        fuzz_cfb(in.p, in.n, sel);
    return 0;
}
