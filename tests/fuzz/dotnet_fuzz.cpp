/* .NET programs (src/redist_dotnet.cpp): runtimeconfig.json (parse_json, check_config: frameworks, roll-forward,
 * versions) and the apphost test with a single-file bundle header (apphost_kind on the image and the appended
 * bundle). Byte 0: bit 0 picks the apphost path, else the input is runtimeconfig.json text. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/redist_dotnet.cpp"
#include <sys/mman.h>

char *tt_env_get(const char *) { return nullptr; }
const char *tt_redist_trigger_version(const char *) { return "8.0.0"; }
char *tt_cmdline_a;   /* tt_dotnet_missing, not reached */

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!size) return 0;
    uint8_t sel = data[0]; data++; size--;
    if (!(sel & 1)) {
        std::string text((const char *)data, size);
        Json j;
        parse_json(text, j);
        std::vector<std::string> missing;
        Request rq;
        if (sel & 2) rq.rf_cmdline = RF_MAJOR;
        if (sel & 4) rq.fx_version = "6.0.1";
        check_config(text, "fuzz.runtimeconfig.json", rq, missing);
        return 0;
    }
    /* the image as mapped: at least the 4 KiB header page, SizeOfImage bytes when the headers say more */
    /* SizeOfImage is read from the zero-filled page as apphost_kind reads it (bug: read from the input only when all
     * 4 bytes were in it, so a header cut inside SizeOfImage gave a 4 KiB buffer for a larger image) */
    std::vector<uint8_t> img(0x1000);
    memcpy(img.data(), data, std::min<size_t>(size, 0x1000));
    uint32_t pe; memcpy(&pe, img.data() + 0x3c, 4);
    if (pe <= 0x1000 - 84) {
        uint32_t s; memcpy(&s, img.data() + pe + 24 + 56, 4);
        if (s <= (2u << 20) && s > 0x1000) { img.resize(s); memcpy(img.data(), data, std::min<size_t>(size, s)); }
    }
    int fd = memfd_create("apphost", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data, size) != (ssize_t)size) abort();
    std::string rc;
    int k = apphost_kind(img.data(), "/proc/self/fd/" + std::to_string(fd), rc);
    if (k == 2) {
        if (rc.size() > (1u << 20)) abort();
        std::vector<std::string> missing;
        check_config(rc, "bundle", Request(), missing);
    }
    close(fd);
    return 0;
}
