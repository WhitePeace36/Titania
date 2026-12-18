/* MMIO RIFF/WAV/AVI chunk parser (src/mmio.cpp): opens fuzz input as a FOURCC_MEM file
 * and drives mmioDescend (FINDCHUNK/FINDRIFF/FINDLIST/raw), mmioRead, mmioSeek, mmioAscend,
 * mmioGetInfo, mmioSetInfo, mmioAdvance, mmioSetBuffer, mmioCreateChunk, mmioWrite, mmioClose. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "mmio.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t flags = in.byte();
    if (in.n > 65536) in.n = 65536;

    /* Split input into command bytes (up to 16 ops) and RIFF payload */
    size_t ops_len = in.n > 32 ? 16 : 0;
    const uint8_t *ops = in.p;
    const uint8_t *payload = in.p + ops_len;
    size_t plen = in.n - ops_len;

    std::vector<char> mem_buf(payload, payload + plen);
    MMIOINFO_ io{};
    io.fccIOProc = FOURCC_MEM;
    if ((flags & 1) && !mem_buf.empty()) {
        io.pchBuffer = mem_buf.data();
        io.cchBuffer = (LONG)mem_buf.size();
    } else {
        io.cchBuffer = (LONG)(plen ? plen : 64);
        io.adwInfo[0] = (flags & 2) ? 64 : 0;   /* expandable */
    }

    HANDLE h = tt_mmioOpenA(nullptr, &io, (flags & 4) ? (MMIO_READWRITE | MMIO_CREATE) : MMIO_READWRITE);
    if (!h) return 0;

    if ((flags & 4) && !mem_buf.empty()) {
        tt_mmioWrite(h, mem_buf.data(), (LONG)mem_buf.size());
        tt_mmioSeek(h, 0, SEEK_SET);
    }

    MMCKINFO_ stack[4] = {};
    int depth = 0;
    char tmp[64];

    /* Always attempt a standard RIFF -> subchunk walk first */
    MMCKINFO_ root{};
    if (tt_mmioDescend(h, &root, nullptr, MMIO_FINDRIFF) == 0) {
        stack[depth++] = root;
        for (int s = 0; s < 16; s++) {
            MMCKINFO_ sub{};
            if (tt_mmioDescend(h, &sub, &root, 0) != 0) break;
            tt_mmioRead(h, tmp, (LONG)std::min<DWORD>(sub.cksize, sizeof tmp));
            if (tt_mmioAscend(h, &sub, 0) != 0) break;
        }
        tt_mmioAscend(h, &root, 0);
        depth = 0;
    }

    /* Drive additional scripted operations from ops[] */
    tt_mmioSeek(h, 0, SEEK_SET);
    for (size_t i = 0; i + 1 < ops_len; i += 2) {
        uint8_t op = ops[i] % 10;
        uint8_t arg = ops[i + 1];
        switch (op) {
        case 0: {   /* Descend raw / FINDCHUNK / FINDRIFF / FINDLIST */
            if (depth >= 4) break;
            MMCKINFO_ ck{};
            UINT dflags = 0;
            if ((arg & 3) == 1) { dflags = MMIO_FINDCHUNK; ck.ckid = (arg & 4) ? FCC('f','m','t',' ') : 0; }
            else if ((arg & 3) == 2) { dflags = MMIO_FINDRIFF; ck.fccType = (arg & 4) ? FCC('W','A','V','E') : 0; }
            else if ((arg & 3) == 3) { dflags = MMIO_FINDLIST; ck.fccType = (arg & 4) ? FCC('I','N','F','O') : 0; }
            const MMCKINFO_ *par = (depth > 0 && (arg & 8)) ? &stack[depth - 1] : nullptr;
            if (tt_mmioDescend(h, &ck, par, dflags) == 0) stack[depth++] = ck;
            break;
        }
        case 1:
            if (depth > 0) { tt_mmioAscend(h, &stack[depth - 1], 0); depth--; }
            break;
        case 2:
            tt_mmioRead(h, tmp, (LONG)(arg % sizeof tmp));
            break;
        case 3:
            tt_mmioSeek(h, (LONG)(int8_t)arg, (int)(ops[i] % 3));
            break;
        case 4: {
            MMIOINFO_ cur{};
            if (tt_mmioGetInfo(h, &cur, 0) == 0) {
                if (cur.pchNext && cur.pchEndRead && cur.pchNext < cur.pchEndRead) cur.pchNext++;
                tt_mmioSetInfo(h, &cur, 0);
            }
            break;
        }
        case 5: {
            MMIOINFO_ cur{};
            if (tt_mmioGetInfo(h, &cur, 0) == 0)
                tt_mmioAdvance(h, &cur, (arg & 1) ? MMIO_WRITE : MMIO_READ);
            break;
        }
        case 6: {
            if (depth < 4) {
                MMCKINFO_ ck{};
                ck.ckid = FCC('d','a','t','a');
                ck.fccType = FCC('W','A','V','E');
                ck.cksize = arg;
                UINT cf = (arg & 1) ? MMIO_CREATERIFF : (arg & 2) ? MMIO_CREATELIST : 0;
                if (tt_mmioCreateChunk(h, &ck, cf) == 0) stack[depth++] = ck;
            }
            break;
        }
        case 7:
            tt_mmioWrite(h, tmp, (LONG)(arg % 16));
            break;
        case 8:
            tt_mmioFlush(h, (arg & 1) ? MMIO_EMPTYBUF : 0);
            break;
        case 9:
            tt_mmioSetBuffer(h, nullptr, (LONG)(arg * 4), 0);
            break;
        }
    }

    tt_mmioClose(h, 0);
    return 0;
}
