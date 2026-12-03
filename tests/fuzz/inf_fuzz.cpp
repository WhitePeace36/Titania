/* INF files (src/setupapi_inf.cpp): SetupOpenInfFile on the input (ANSI, UTF-8 or UTF-16), appended
 * to itself, then every section and line read through the query API: line text, string, integer,
 * multi-sz and binary fields (size query, exact and short buffers), %strkey% substitution, line
 * counts, SetupGetInfInformation and the version queries. */
#include "fuzz_common.h"
#include "../../src/setupapi_inf.cpp"
#include <sys/mman.h>

/* %16422% & co. (CSIDL directory ids) and %53% (the profile) */
static LONG WINAPI fake_folder_path(HANDLE, int csidl, HANDLE, DWORD, WCHAR *out)
{
    if (csidl & 1) return (LONG)0x80070057;   /* E_INVALIDARG */
    static const char p[] = "C:\\users\\fuzz";
    for (size_t i = 0; i < sizeof p; i++) out[i] = (WCHAR)p[i];
    return 0;
}
static DWORD WINAPI fake_env(const WCHAR *, WCHAR *, DWORD) { return 0; }
void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(fn, "SHGetFolderPathW")) return (void *)fake_folder_path;
    if (!strcmp(fn, "GetEnvironmentVariableW")) return (void *)fake_env;
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

static void read_line(INFCONTEXT *ctx)
{
    WCHAR buf[512]; char abuf[512]; BYTE bin[256]; DWORD need = 0; INT v;
    tt_SetupGetLineTextW(ctx, nullptr, nullptr, nullptr, nullptr, 0, &need);
    if (need && need <= 512) tt_SetupGetLineTextW(ctx, nullptr, nullptr, nullptr, buf, need, &need);
    tt_SetupGetLineTextA(ctx, nullptr, nullptr, nullptr, abuf, sizeof abuf, &need);
    DWORD n = tt_SetupGetFieldCount(ctx);
    for (DWORD i = 0; i <= n + 1 && i < 64; i++) {
        need = 0;
        if (tt_SetupGetStringFieldW(ctx, i, nullptr, 0, &need) && need) {
            if (need <= 512) tt_SetupGetStringFieldW(ctx, i, buf, need, nullptr);
            if (need > 1) tt_SetupGetStringFieldW(ctx, i, buf, need - 1, nullptr);
        }
        tt_SetupGetStringFieldA(ctx, i, abuf, sizeof abuf, &need);
        tt_SetupGetIntField(ctx, i, &v);
        need = 0;
        if (tt_SetupGetMultiSzFieldW(ctx, i, nullptr, 0, &need) && need && need <= 512) tt_SetupGetMultiSzFieldW(ctx, i, buf, need, nullptr);
        tt_SetupGetMultiSzFieldA(ctx, i, abuf, sizeof abuf, &need);
        need = 0;
        if (tt_SetupGetBinaryField(ctx, i, nullptr, 0, &need) && need && need <= sizeof bin) tt_SetupGetBinaryField(ctx, i, bin, need, nullptr);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int fd = memfd_create("inf", MFD_CLOEXEC);
    if (fd < 0 || write(fd, data, size) != (ssize_t)size) abort();
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    WCHAR wpath[64];
    for (int i = 0; ; i++) { wpath[i] = (WCHAR)path[i]; if (!path[i]) break; }
    UINT err_line = 0;
    void *h = tt_SetupOpenInfFileW(wpath, nullptr, 3 /* INF_STYLE_OLDNT | INF_STYLE_WIN4 */, &err_line);
    if (h != INVALID_HANDLE_VALUE && h) {
        tt_SetupOpenAppendInfFileW(wpath, h, &err_line);
        WCHAR name[256]; DWORD need;
        for (UINT s = 0; s < 64; s++) {
            if (!tt_SetupEnumInfSectionsW(h, s, name, 256, &need)) break;
            tt_SetupGetLineCountW(h, name);
            INFCONTEXT ctx;
            int lines = 0;
            for (BOOL ok = tt_SetupFindFirstLineW(h, name, nullptr, &ctx); ok && lines < 256; ok = tt_SetupFindNextLine(&ctx, &ctx), lines++) read_line(&ctx);
            if (tt_SetupGetLineByIndexW(h, name, 1, &ctx)) read_line(&ctx);
            WCHAR key[] = { 'k', 'e', 'y', 0 };
            if (tt_SetupFindFirstLineW(h, name, key, &ctx)) tt_SetupFindNextMatchLineW(&ctx, key, &ctx);
        }
        DWORD req = 0;
        if (tt_SetupGetInfInformationW(h, 0 /* INFINFO_INF_SPEC_IS_HINF */, nullptr, 0, &req) && req && req < (1u << 20)) {
            SP_INF_INFORMATION *info = (SP_INF_INFORMATION *)malloc(req);
            if (tt_SetupGetInfInformationW(h, 0, info, req, nullptr)) {
                WCHAR buf[256];
                for (UINT i = 0; i < 3; i++) {
                    WCHAR k[] = { 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', 0 };
                    tt_SetupQueryInfVersionInformationW(info, i, k, buf, 256, &need);
                    tt_SetupQueryInfVersionInformationW(info, i, nullptr, buf, 256, &need);
                }
            }
            free(info);
        }
        tt_SetupCloseInfFile(h);
    }
    close(fd);
    return 0;
}
