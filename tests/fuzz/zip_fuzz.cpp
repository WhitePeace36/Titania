/* NuGet packages (src/redist.cpp zip_extract): a member out of a ZIP archive, stored or deflated, with the
 * size limit and CRC check. The input is the archive; the member asked for is the first central directory
 * entry's name (the 64 bytes after its header) or a fixed one. Written to a file in $TMPDIR. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/redist.cpp"
#include <sys/mman.h>

char *tt_env_get(const char *) { return nullptr; }

static std::string out_path;
extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    const char *t = getenv("TMPDIR");
    out_path = std::string(t ? t : "/tmp") + "/zip_fuzz_out." + std::to_string(getpid());
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int fd = memfd_create("zip", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data, size) != (ssize_t)size) abort();
    std::string zip = "/proc/self/fd/" + std::to_string(fd);
    /* the first central directory entry's name, when the archive has one where its EOCD says */
    std::string member = "lib/native/x.dll";
    for (size_t i = size >= 22 ? size - 22 : 0; size >= 22; i--) {
        if (!memcmp(data + i, "PK\5\6", 4)) {
            uint32_t cd; memcpy(&cd, data + i + 16, 4);
            if ((uint64_t)cd + 46 <= size && !memcmp(data + cd, "PK\1\2", 4)) {
                uint16_t nl; memcpy(&nl, data + cd + 28, 2);
                if ((uint64_t)cd + 46 + nl <= size) member.assign((const char *)data + cd + 46, nl);
            }
            break;
        }
        if (!i) break;
    }
    if (member.find('\0') != std::string::npos) member.resize(member.find('\0'));
    std::string why;
    if (zip_extract(zip, member.c_str(), out_path, 1 << 20, why)) unlink(out_path.c_str());
    zip_extract(zip, "none", out_path, 16, why);
    close(fd);
    return 0;
}
