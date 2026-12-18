/* AVI / RIFF / WAVE container parser (src/avifil32.cpp): opens fuzzed RIFF AVI/WAVE via
 * memfd_create, parses hdrl/strl/movi/idx1/fmt/data chunks, and exercises stream info,
 * format reads, sample reads, data chunks, and time/sample/keyframe queries. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "avifil32.cpp"
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    tt_AVIFileInit();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 262144) return 0;
    int fd = memfd_create("avi_fuzz", MFD_CLOEXEC);
    if (fd < 0) abort();
    if (size && write(fd, data, size) != (ssize_t)size) abort();

    char path[64];
    WCHAR wpath[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    for (size_t i = 0; i <= strlen(path); i++) wpath[i] = (WCHAR)path[i];

    IAVIFile_ *file = nullptr;
    if (tt_AVIFileOpenW(&file, wpath, OF_READ_, nullptr) == AVIERR_OK_ && file) {
        AVIFILEINFOW_ fi{};
        tt_AVIFileInfoW(file, &fi, sizeof fi);

        LONG dsz = 0;
        tt_AVIFileReadData(file, 0x4F464E49u /* INFO */, nullptr, &dsz);
        if (dsz > 0 && dsz <= 16384) {
            std::vector<uint8_t> dbuf((size_t)dsz);
            tt_AVIFileReadData(file, 0x4F464E49u, dbuf.data(), &dsz);
        }

        DWORD nstreams = fi.dwStreams > 8 ? 8 : fi.dwStreams;
        for (DWORD s = 0; s < nstreams; s++) {
            IAVIStream_ *st = nullptr;
            if (tt_AVIFileGetStream(file, &st, 0, (LONG)s) != AVIERR_OK_ || !st) continue;

            AVISTREAMINFOW_ si{};
            tt_AVIStreamInfoW(st, &si, sizeof si);

            LONG fsz = 0;
            if (tt_AVIStreamReadFormat(st, 0, nullptr, &fsz) == AVIERR_OK_ && fsz > 0 && fsz <= 65536) {
                std::vector<uint8_t> fbuf((size_t)fsz);
                tt_AVIStreamReadFormat(st, 0, fbuf.data(), &fsz);
            }

            LONG start = tt_AVIStreamStart(st);
            LONG len = tt_AVIStreamLength(st);
            tt_AVIStreamSampleToTime(st, start);
            tt_AVIStreamSampleToTime(st, len);
            tt_AVIStreamTimeToSample(st, 1000);
            tt_AVIStreamFindSample(st, start, FIND_KEY_ | FIND_NEXT_);
            tt_AVIStreamFindSample(st, start, FIND_ANY_ | FIND_PREV_);

            uint8_t sbuf[4096];
            LONG got_b = 0, got_s = 0;
            tt_AVIStreamRead(st, start, 4, sbuf, sizeof sbuf, &got_b, &got_s);
            if (len > 1 && start <= INT32_MAX - 10)
                tt_AVIStreamRead(st, start + (len > 10 ? 10 : len - 1), 2, sbuf, sizeof sbuf, &got_b, &got_s);

            LONG sdsz = 0;
            tt_AVIStreamReadData(st, 0x64727473u /* strd */, nullptr, &sdsz);
            if (sdsz > 0 && sdsz <= 16384) {
                std::vector<uint8_t> sdbuf((size_t)sdsz);
                tt_AVIStreamReadData(st, 0x64727473u, sdbuf.data(), &sdsz);
            }

            if (si.fccType == STREAMTYPE_VIDEO) {
                IGetFrame_ *gf = tt_AVIStreamGetFrameOpen(st, nullptr);
                if (gf) {
                    tt_AVIStreamGetFrame(gf, start);
                    tt_AVIStreamGetFrameClose(gf);
                }
            }

            tt_AVIStreamRelease(st);
        }
        tt_AVIFileRelease(file);
    }

    close(fd);
    return 0;
}
