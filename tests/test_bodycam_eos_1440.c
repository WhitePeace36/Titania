/*
 * Regression test for Bodycam (AppID 2406770) EOS/EAC v1.9.0 Wine/Proton startup parity
 * (Gap 1: %gs + ntdll.so before PRCTL #3, Gap 2: in-place /proc/self/cmdline shift under
 * wine*-preloader, Gap 3: TEB ClientId/RealClientId/GdiClientTID alignment during PRCTL #3
 * & dlopen + clean restoration before waking main PE thread) and P2 helper-spawn siblings
 * (amd_gpu.cpp --vk-devices + display.cpp --vk-gpu-names using tt_runtime_binary_path()
 * and stripping LD_PRELOAD=).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(expr) do { \
    if (!(expr)) { \
        printf("FAIL line %d: %s\n", __LINE__, #expr); \
        fails++; \
    } \
} while (0)

static char *slurp_file(const char *path, DWORD *out_len)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD cap = 16384, len = 0, got = 0;
    char *buf = (char *)malloc(cap + 2);
    if (!buf) { CloseHandle(f); return NULL; }
    while (ReadFile(f, buf + len, cap - len, &got, NULL) && got > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap + 2);
            if (!nb) { free(buf); CloseHandle(f); return NULL; }
            buf = nb;
        }
    }
    CloseHandle(f);
    buf[len] = 0;
    buf[len + 1] = 0;
    if (out_len) *out_len = len;
    return buf;
}

static const char *ananicy_extract_cmd(const char *arg0)
{
    size_t len = strlen(arg0);
    int ends_exe = (len >= 4 && memcmp(arg0 + len - 4, ".exe", 4) == 0);
    const char *last = NULL;
    for (const char *p = arg0; *p; p++) {
        if (*p == '/' || (ends_exe && *p == '\\')) last = p;
    }
    return last ? last + 1 : arg0;
}

static void check_cmdline_comm(const char *want_cmd, const char *want_comm,
                               const char *want_a1, const char *want_a2, const char *want_a3)
{
    DWORD clen = 0, mlen = 0;
    char *cmdl = slurp_file("Z:\\proc\\self\\cmdline", &clen);
    char *comm = slurp_file("Z:\\proc\\self\\comm", &mlen);
    CHECK(cmdl != NULL && clen > 0);
    CHECK(comm != NULL && mlen > 0);
    if (cmdl && clen > 0) {
        const char *ext = ananicy_extract_cmd(cmdl);
        if (strcmp(ext, want_cmd) != 0)
            printf("  cmdline[0]='%s' -> '%s' (want '%s')\n", cmdl, ext, want_cmd);
        CHECK(strcmp(ext, want_cmd) == 0);
        size_t pos = strlen(cmdl) + 1;
        const char *args[3] = { want_a1, want_a2, want_a3 };
        for (int i = 0; i < 3; i++) {
            if (!args[i]) break;
            if (pos >= clen || strcmp(cmdl + pos, args[i]) != 0)
                printf("  cmdline[%d]='%s' (want '%s')\n", i + 1, pos < clen ? cmdl + pos : "<eof>", args[i]);
            CHECK(pos < clen && strcmp(cmdl + pos, args[i]) == 0);
            if (pos < clen) pos += strlen(cmdl + pos) + 1;
        }
    }
    if (comm && mlen > 0) {
        if (comm[mlen - 1] == '\n') comm[mlen - 1] = 0;
        if (strcmp(comm, want_comm) != 0)
            printf("  comm='%s' (want '%s')\n", comm, want_comm);
        CHECK(strcmp(comm, want_comm) == 0);
    }
    free(cmdl);
    free(comm);
}

static void check_teb_tids(void)
{
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    CHECK(pid != 0 && tid != 0);
#ifdef _WIN64
    uint8_t *teb = NULL;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL);
    if (teb) {
        uint64_t cid_pid = *(const uint64_t *)(teb + 0x40);
        uint64_t cid_tid = *(const uint64_t *)(teb + 0x48);
        uint64_t real_tid = *(const uint64_t *)(teb + 0x7E0);
        uint32_t gdi_tid = *(const uint32_t *)(teb + 0x7F4);
        CHECK(cid_pid == (uint64_t)pid);
        CHECK(cid_tid == (uint64_t)tid);
        CHECK(real_tid == (uint64_t)tid);
        CHECK(gdi_tid == (uint32_t)tid);
        /* Titania runs the main PE thread distinct from the original thread, proving borrowed TIDs were restored. */
        CHECK(tid != pid);
    }
#else
    uint8_t *teb = NULL;
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(teb));
    CHECK(teb != NULL);
    if (teb) {
        uint32_t cid_pid = *(const uint32_t *)(teb + 0x20);
        uint32_t cid_tid = *(const uint32_t *)(teb + 0x24);
        CHECK(cid_pid == (uint32_t)pid);
        CHECK(cid_tid == (uint32_t)tid);
    }
#endif
}

static void check_ntdll_so_mapped(int want)
{
    DWORD mlen = 0;
    char *maps = slurp_file("Z:\\proc\\self\\maps", &mlen);
    CHECK(maps != NULL && mlen > 0);
#ifdef _WIN64
    const char *unix_path = "/x86_64-unix/ntdll.so";
    int has_unix = (maps && strstr(maps, unix_path) != NULL) ? 1 : 0;
    int has_any = (maps && strstr(maps, "/ntdll.so") != NULL) ? 1 : 0;
    int has_exec = 0;
    if (maps && want > 0) {
        const char *needle = want == 1 ? unix_path : "/ntdll.so";
        for (const char *p = maps; p && *p; ) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            const char *sp = (const char *)memchr(p, ' ', len);
            if (sp && (size_t)(sp - p) + 4 < len && memcmp(sp + 1, "r-x", 3) == 0) {
                const char *hit = strstr(p, needle);
                if (hit && (size_t)(hit - p) < len) { has_exec = 1; break; }
            }
            p = nl ? nl + 1 : NULL;
        }
    }
    int ok = want == 1 ? (has_unix && has_exec) : (want == 2 ? (has_any && !has_unix && has_exec) : !has_any);
    if (!ok) printf("  maps ntdll.so want=%d has_unix=%d has_any=%d has_exec=%d\n", want, has_unix, has_any, has_exec);
    CHECK(ok);
#else
    if (want == 0) {
        int has_any = (maps && strstr(maps, "/ntdll.so") != NULL) ? 1 : 0;
        if (has_any) printf("  i386 maps unexpectedly had /ntdll.so\n");
        CHECK(!has_any);
    }
#endif
    free(maps);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *want_cmd = "test_bodycam_eos_1440.exe";
    const char *want_comm = "test_bodycam_eo";

    if (argc >= 2 && !strcmp(argv[1], "--eos-child")) {
        check_cmdline_comm(want_cmd, want_comm, "--eos-child",
                           argc >= 3 ? argv[2] : NULL, argc >= 4 ? argv[3] : NULL);
        check_teb_tids();
        check_ntdll_so_mapped(1);
        if (!fails) printf("EOS_CHILD OK\n");
        return fails ? 1 : 0;
    }

    if (argc >= 2 && !strcmp(argv[1], "--eos-fallback")) {
        check_cmdline_comm(want_cmd, want_comm, "--eos-fallback", NULL, NULL);
        check_teb_tids();
        check_ntdll_so_mapped(2);
        if (!fails) printf("EOS_FALLBACK OK\n");
        return fails ? 1 : 0;
    }

    if (argc >= 2 && !strcmp(argv[1], "--eos-gpa")) {
        check_cmdline_comm(want_cmd, want_comm, "--eos-gpa",
                           argc >= 3 ? argv[2] : NULL, NULL);
        check_teb_tids();
        check_ntdll_so_mapped(1);
#ifdef _WIN64
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        CHECK(k32 != NULL);
        DWORD (WINAPI *gcpid)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetCurrentProcessId");
        CHECK(gcpid != NULL && gcpid() == GetCurrentProcessId());
        FARPROC got_empty = GetProcAddress((HMODULE)(uintptr_t)0xe08, "");
        if (got_empty != (FARPROC)(uintptr_t)0x1440e08ULL)
            printf("  GetProcAddress(0xe08, \"\") = %p (want 0x1440e08)\n", (void *)got_empty);
        CHECK(got_empty == (FARPROC)(uintptr_t)0x1440e08ULL);
        static const unsigned char sentinel[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
        FARPROC got = GetProcAddress((HMODULE)(uintptr_t)0xe08, (LPCSTR)sentinel);
        if (got != (FARPROC)(uintptr_t)0x1440e08ULL)
            printf("  GetProcAddress(0xe08, sentinel) = %p (want 0x1440e08)\n", (void *)got);
        CHECK(got == (FARPROC)(uintptr_t)0x1440e08ULL);
        if (argc >= 3 && !strcmp(argv[2], "--check-ntdll-hook")) {
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            int32_t (WINAPI *ny)(void) = nt ? (int32_t (WINAPI *)(void))GetProcAddress(nt, "NtYieldExecution") : NULL;
            int32_t yr = ny ? ny() : 0;
            if (yr != 0x1440E081)
                printf("  NtYieldExecution() = 0x%x (want 0x1440E081)\n", (unsigned)yr);
            CHECK(yr == 0x1440E081);
        }
#endif
        if (!fails) printf("EOS_GPA OK\n");
        return fails ? 1 : 0;
    }

    if (argc >= 2 && !strcmp(argv[1], "--plain-child")) {
        check_cmdline_comm(want_cmd, want_comm, "--plain-child",
                           argc >= 3 ? argv[2] : NULL, NULL);
        check_teb_tids();
        check_ntdll_so_mapped(0);
        if (!fails) printf("PLAIN_CHILD OK\n");
        return fails ? 1 : 0;
    }

    if (argc >= 2 && !strcmp(argv[1], "--helper-probe")) {
        check_cmdline_comm(want_cmd, want_comm, "--helper-probe", NULL, NULL);
        DISPLAY_DEVICEA dd;
        memset(&dd, 0, sizeof dd);
        dd.cb = sizeof dd;
        /* Cold XDG_RUNTIME_DIR/prefix forces display.cpp probe_vk_gpu_names_child (--vk-gpu-names). */
        EnumDisplayDevicesA(NULL, 0, &dd, 0);
        /* Loading bundled DXVK dxgi.dll with no seen Vulkan device forces amd_gpu.cpp tt_vk_has_device (--vk-devices). */
        HMODULE dxgi = LoadLibraryA("dxgi.dll");
        if (dxgi) FreeLibrary(dxgi);
        if (!fails) printf("HELPER_PROBE OK\n");
        return fails ? 1 : 0;
    }

    check_cmdline_comm(want_cmd, want_comm, NULL, NULL, NULL);
    check_teb_tids();
    if (!fails) printf("TEST_BODYCAM_EOS_1440 OK\n");
    return fails ? 1 : 0;
}
