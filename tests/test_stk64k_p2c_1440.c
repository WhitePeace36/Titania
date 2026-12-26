/*
 * Regression test for SIB-STK64K-23 & SIB-STK64K-24 (w1440-stk64k-p2-core):
 * Guest-callable functions in process_env, file_path, loader_image, kernel32_ext,
 * unixlib, rasapi32, ws2_32_sock, dplay, and mssign32 must keep compiled stack
 * frames < 4096 B so calling them on freshly created 4 KiB-commit threads
 * (CreateThread(..., 4096, ..., 0, ...)) neither skips guard pages nor exhausts
 * tight stacks (e.g. recursive tt_win_to_unix_ex, stacked GetTempPathW, RAS merge).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ras.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

#define UP4(x) (((DWORD)(x) + 3u) & ~3u)
#define STACK_LIMIT ((ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit)

typedef DWORD (*api_probe_fn)(void *arg);

/* Descend legitimately in 256-byte steps until SP is within ~400 bytes of StackLimit,
 * then invoke fn(arg) and record how many bytes StackLimit had to grow. */
struct thr_wrap {
    api_probe_fn fn;
    void *arg;
    SIZE_T grown;
};

static __attribute__((noinline)) DWORD call_near_limit(struct thr_wrap *w)
{
    volatile char pad[256];
    pad[0] = 1;
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR lim = STACK_LIMIT;
    if (sp > lim + 512)
        return call_near_limit(w);
    ULONG_PTR before = STACK_LIMIT;
    DWORD rc = w->fn(w->arg);
    ULONG_PTR after = STACK_LIMIT;
    w->grown = (before > after) ? (SIZE_T)(before - after) : 0;
    return rc;
}

static DWORD WINAPI thr_entry(void *p)
{
    return call_near_limit((struct thr_wrap *)p);
}

static void run_on_4k_thread(api_probe_fn fn, void *arg, const char *name, SIZE_T max_grow)
{
    struct thr_wrap w;
    w.fn = fn;
    w.arg = arg;
    w.grown = (SIZE_T)-1;
    HANDLE h = CreateThread(NULL, 4096, thr_entry, &w, 0, NULL);
    if (!h) {
        CHECK(0, "%s: CreateThread failed (%lu)", name, GetLastError());
        return;
    }
    DWORD wr = WaitForSingleObject(h, 15000);
    DWORD code = 0xDEADu;
    if (wr != WAIT_OBJECT_0 || !GetExitCodeThread(h, &code)) {
        CHECK(0, "%s: thread wait/exit failed (w=%lu err=%lu)", name, wr, GetLastError());
        CloseHandle(h);
        return;
    }
    CloseHandle(h);
    CHECK(code == 0, "%s: thread exited with 0x%lx", name, code);
    CHECK(w.grown <= max_grow, "%s: stack grew %lu B (limit %lu B)",
          name, (unsigned long)w.grown, (unsigned long)max_grow);
}

struct scratch_bufs {
    WCHAR wp[512];
    char ap[512];
    WCHAR orig[512];
    WIN32_FILE_ATTRIBUTE_DATA fad;
    SOCKET sock;
    HMODULE self_mod;
    const WCHAR *del_path;
};

/* 1. file_path.cpp: GetTempPathW / GetTempPathA (was 16.5 KiB stacked!) */
static DWORD thr_temp_path(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    DWORD nw = GetTempPathW(512, b->wp);
    if (!nw || nw >= 512 || b->wp[nw - 1] != L'\\') return 11;
    DWORD na = GetTempPathA(512, b->ap);
    if (!na || na >= 512 || b->ap[na - 1] != '\\') return 12;
    return 0;
}

/* 2. process_env.cpp + file_path.cpp: recursive tt_win_to_unix_ex (was 13.6 KiB/frame x2 = 27 KiB!),
 *    resolve_ci_ex, GetFileAttributesW/ExW */
static DWORD thr_file_attrs(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    DWORD a = GetFileAttributesW(L"\\SystemRoot\\system32");
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) return 21;
    if (!GetFileAttributesExW(L"\\SystemRoot\\system32", GetFileExInfoStandard, &b->fad)) return 22;
    if (!(b->fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return 23;
    DWORD miss = GetFileAttributesW(L"C:\\windows\\no_such_stk64k_1440_probe");
    if (miss != INVALID_FILE_ATTRIBUTES) return 24;
    return 0;
}

/* 3a. file_path.cpp: u8_SetCurrentDirectory bare drive (was 8.3 KiB) + directory switch */
static DWORD thr_set_cwd_bare(void *arg)
{
    (void)arg;
    return SetCurrentDirectoryW(L"C:") ? 0 : 33;
}

static DWORD thr_set_cwd_dir(void *arg)
{
    (void)arg;
    return SetCurrentDirectoryW(L"C:\\windows") ? 0 : 34;
}

/* 3b. file_path.cpp + process_env.cpp: GetCurrentDirectoryW/A, GetLogicalDrives, GetVolumeInformationW */
static DWORD thr_cwd_vol(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    DWORD n0 = GetCurrentDirectoryW(512, b->orig);
    if (!n0 || n0 >= 512) return 31;
    DWORD na = GetCurrentDirectoryA(512, b->ap);
    if (!na || na >= 512) return 32;
    DWORD drives = GetLogicalDrives();
    if (!(drives & (1u << 2))) return 35;
    DWORD maxc = 0, flags = 0;
    if (!GetVolumeInformationW(L"C:\\", NULL, 0, NULL, &maxc, &flags, b->wp, 64)) return 36;
    return 0;
}

/* 4. file_path.cpp: DeleteFileW -> file_mic_blocks_delete (was 10.5 KiB) */
static DWORD thr_delete_file(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    return DeleteFileW(b->del_path) ? 0 : 41;
}

/* 5. kernel32_ext.cpp: tt_local_mapped_filename (8.5 KiB), K32GetMappedFileNameW/A,
 *    K32GetModuleFileNameExW/A */
static DWORD thr_psapi_mapped(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    DWORD n1 = K32GetMappedFileNameW(GetCurrentProcess(), (void *)b->self_mod, b->wp, 512);
    if (!n1 || n1 >= 512) return 52;
    DWORD n2 = K32GetMappedFileNameA(GetCurrentProcess(), (void *)b->self_mod, b->ap, 512);
    if (!n2 || n2 >= 512) return 53;
    DWORD n3 = K32GetModuleFileNameExW(GetCurrentProcess(), b->self_mod, b->wp, 512);
    if (!n3 || n3 >= 512) return 54;
    DWORD n4 = K32GetModuleFileNameExA(GetCurrentProcess(), b->self_mod, b->ap, 512);
    if (!n4 || n4 >= 512) return 55;
    return 0;
}

/* 6. ws2_32_sock.cpp: tt_ioctlsocket(FIONREAD) tracked UDP recvmmsg path (was 8.3 KiB x64 / 6.3 KiB i386) */
static DWORD thr_ws2_ioctl(void *arg)
{
    struct scratch_bufs *b = (struct scratch_bufs *)arg;
    u_long avail1 = 0, avail2 = 0;
    if (ioctlsocket(b->sock, FIONREAD, &avail1) != 0 || avail1 != 5) return 65;
    if (ioctlsocket(b->sock, FIONREAD, &avail2) != 0 || avail2 != 5) return 66;
    return 0;
}

/* 7. rasapi32.cpp: set_entry_props<WCHAR>/<char> smaller older RASENTRY update (was 13.5 KiB W / 7.0 KiB A) */
typedef DWORD (WINAPI *ras_set_w_t)(const WCHAR *, const WCHAR *, RASENTRYW *, DWORD, BYTE *, DWORD);
typedef DWORD (WINAPI *ras_set_a_t)(const char *, const char *, RASENTRYA *, DWORD, BYTE *, DWORD);
typedef DWORD (WINAPI *ras_get_w_t)(const WCHAR *, const WCHAR *, RASENTRYW *, DWORD *, BYTE *, DWORD *);
typedef DWORD (WINAPI *ras_get_a_t)(const char *, const char *, RASENTRYA *, DWORD *, BYTE *, DWORD *);

struct ras_ctx {
    WCHAR pbk_w[512];
    char pbk_a[512];
    DWORD full_w;
    DWORD full_a;
    ras_set_w_t pSetW;
    ras_set_a_t pSetA;
    ras_get_w_t pGetW;
    BYTE *buf_w;
    BYTE *buf_a;
};

static DWORD thr_ras_set_w(void *arg)
{
    struct ras_ctx *rc = (struct ras_ctx *)arg;
    RASENTRYW *ew = (RASENTRYW *)rc->buf_w;
    DWORD s400w = UP4(offsetof(RASENTRYW, dwSubEntries));
    ew->dwSize = s400w;
    ew->dwfOptions = 0x0001u;
    lstrcpyW(ew->szLocalPhoneNumber, L"10.0.0.2");
    DWORD r = rc->pSetW(rc->pbk_w, L"StkEntryW", ew, s400w, NULL, 0);
    return r == 0 ? 0 : 75;
}

static DWORD thr_ras_set_a(void *arg)
{
    struct ras_ctx *rc = (struct ras_ctx *)arg;
    RASENTRYA *ea = (RASENTRYA *)rc->buf_a;
    DWORD s400a = UP4(offsetof(RASENTRYA, dwSubEntries));
    ea->dwSize = s400a;
    lstrcpyA(ea->szLocalPhoneNumber, "10.0.0.4");
    DWORD r = rc->pSetA(rc->pbk_a, "StkEntryA", ea, s400a, NULL, 0);
    return r == 0 ? 0 : 78;
}

        /* 1. R1#1 + R2#1: K32GetProcessMemoryInfo & GlobalMemoryStatusEx (exercises tt_proc_numbers incl. overlong line) */
        static DWORD thr_proc_mem_info(void *arg)
        {
            (void)arg;
            PROCESS_MEMORY_COUNTERS_EX pmc;
            memset(&pmc, 0, sizeof pmc);
            pmc.cb = sizeof pmc;
            if (!K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc)) return 81;
            if (pmc.WorkingSetSize == 0) return 82;
            MEMORYSTATUSEX ms;
            memset(&ms, 0, sizeof ms);
            ms.dwLength = sizeof ms;
            if (!GlobalMemoryStatusEx(&ms)) return 86;
            if (ms.ullTotalPhys != 1048576ull * 1024ull || ms.ullAvailPhys != 524288ull * 1024ull) return 87;
            if (ms.ullAvailPageFile != (1048576ull - 262144ull) * 1024ull) return 88;
            return 0;
        }

        /* 2. R1#3: DefineDosDeviceW target >= 1024 chars (no artificial 1024-byte cap) */
        static DWORD thr_long_dosdev(void *arg)
        {
            const WCHAR *probe = (const WCHAR *)arg;
            DWORD a = GetFileAttributesW(probe);
            if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) return 83;
            return 0;
        }

        /* 3. R1#2: K32GetModuleFileNameExA/W on a local DLL whose path is >= 512 WCHARs */
        struct long_mod_ctx {
            HMODULE mod;
            DWORD expected_len;
            WCHAR out_w[1024];
            char out_a[1024];
        };

        static DWORD thr_long_mod_name(void *arg)
        {
            struct long_mod_ctx *c = (struct long_mod_ctx *)arg;
            DWORD nw = K32GetModuleFileNameExW(GetCurrentProcess(), c->mod, c->out_w, 1024);
            if (nw != c->expected_len) return 84;
            DWORD na = K32GetModuleFileNameExA(GetCurrentProcess(), c->mod, c->out_a, 1024);
            if (na != c->expected_len) return 85;
            return 0;
        }

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    struct scratch_bufs *b = (struct scratch_bufs *)calloc(1, sizeof *b);
    CHECK(b != NULL, "calloc scratch");
    b->self_mod = GetModuleHandleW(NULL);

    /* 1-3: TempPath, FileAttributes (recursive \SystemRoot\), CWD+Volume */
    run_on_4k_thread(thr_temp_path, b, "GetTempPathW/A", 8192);
    run_on_4k_thread(thr_file_attrs, b, "GetFileAttributesW/ExW", 12288);
    {
        WCHAR saved_cwd[512];
        DWORD sn = GetCurrentDirectoryW(512, saved_cwd);
        CHECK(sn > 0 && sn < 512, "GetCurrentDirectoryW save: %lu", sn);
        CHECK(SetCurrentDirectoryW(L"C:\\"), "SetCurrentDirectoryW(C:\\)");
        run_on_4k_thread(thr_set_cwd_bare, b, "SetCurrentDirectoryW(C:)", 8192);
        run_on_4k_thread(thr_set_cwd_dir, b, "SetCurrentDirectoryW(C:\\windows)", 20480);
        if (sn > 0 && sn < 512) SetCurrentDirectoryW(saved_cwd);
    }
    run_on_4k_thread(thr_cwd_vol, b, "CWD+Volume", 8192);

    /* 4: DeleteFileW -> file_mic_blocks_delete (note: share.cpp SIB-STK64K-13 adds ~8.5 KiB outside this wave) */
    WCHAR tmpdir[512], delpath[512];
    DWORD tn = GetTempPathW(512, tmpdir);
    CHECK(tn > 0 && tn < 450, "GetTempPathW main: %lu", tn);
    wsprintfW(delpath, L"%sstk64k_p2c_del_%lu.tmp", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(delpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW delpath");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        b->del_path = delpath;
        run_on_4k_thread(thr_delete_file, b, "DeleteFileW", 12288);
    }

    /* 5: K32GetMappedFileName / K32GetModuleFileNameEx */
    run_on_4k_thread(thr_psapi_mapped, b, "K32GetMappedFileName/ModuleFileNameEx", 8192);

    /* 6: Pre-bind UDP socket and send 5 bytes on main thread, then ioctlsocket(FIONREAD) on 4 KiB thread */
    b->sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(b->sock != INVALID_SOCKET, "socket");
    if (b->sock != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof sa;
        CHECK(bind(b->sock, (struct sockaddr *)&sa, sizeof sa) == 0 &&
              getsockname(b->sock, (struct sockaddr *)&sa, &slen) == 0 &&
              sendto(b->sock, "hello", 5, 0, (struct sockaddr *)&sa, sizeof sa) == 5, "udp setup");
        run_on_4k_thread(thr_ws2_ioctl, b, "ioctlsocket(FIONREAD)", 8192);
        char rx[16];
        CHECK(recv(b->sock, rx, sizeof rx, 0) == 5 && memcmp(rx, "hello", 5) == 0, "udp recv");
        closesocket(b->sock);
    }

    /* 7: Pre-load rasapi32 and create initial entries on main thread, then run smaller-RASENTRY merge on 4 KiB thread */
    struct ras_ctx *rc = (struct ras_ctx *)calloc(1, sizeof *rc);
    CHECK(rc != NULL, "calloc ras_ctx");
    wsprintfW(rc->pbk_w, L"%sstk64k_p2c_%lu.pbk", tmpdir, GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, rc->pbk_w, -1, rc->pbk_a, 512, NULL, NULL);
    HMODULE rmod = LoadLibraryA("rasapi32.dll");
    CHECK(rmod != NULL, "LoadLibraryA(rasapi32)");
    if (rmod && rc) {
        rc->pSetW = (ras_set_w_t)(void *)GetProcAddress(rmod, "RasSetEntryPropertiesW");
        rc->pSetA = (ras_set_a_t)(void *)GetProcAddress(rmod, "RasSetEntryPropertiesA");
        rc->pGetW = (ras_get_w_t)(void *)GetProcAddress(rmod, "RasGetEntryPropertiesW");
        ras_get_a_t pGetA = (ras_get_a_t)(void *)GetProcAddress(rmod, "RasGetEntryPropertiesA");
        if (rc->pSetW && rc->pSetA && rc->pGetW && pGetA) {
            rc->pGetW(NULL, NULL, NULL, &rc->full_w, NULL, NULL);
            pGetA(NULL, NULL, NULL, &rc->full_a, NULL, NULL);
            CHECK(rc->full_w >= sizeof(RASENTRYW) && rc->full_a >= sizeof(RASENTRYA),
                  "RASENTRY sizes w=%lu a=%lu", rc->full_w, rc->full_a);
            rc->buf_w = (BYTE *)calloc(1, rc->full_w + 64);
            rc->buf_a = (BYTE *)calloc(1, rc->full_a + 64);
            RASENTRYW *ew = (RASENTRYW *)rc->buf_w;
            ew->dwSize = rc->full_w;
            ew->dwType = 2; /* RASET_Vpn */
            ew->dwfOptions = 0x100000u;
            lstrcpyW(ew->szLocalPhoneNumber, L"10.0.0.1");
            CHECK(rc->pSetW(rc->pbk_w, L"StkEntryW", ew, rc->full_w, NULL, 0) == 0, "RAS create W");

            RASENTRYA *ea = (RASENTRYA *)rc->buf_a;
            ea->dwSize = rc->full_a;
            ea->dwType = 2;
            lstrcpyA(ea->szLocalPhoneNumber, "10.0.0.3");
            CHECK(rc->pSetA(rc->pbk_a, "StkEntryA", ea, rc->full_a, NULL, 0) == 0, "RAS create A");

            /* rasapi32_pbk.cpp::read_fd (SIB-STK64K-21, separate wave) uses 16.4 KiB; verify merge runs cleanly on 4 KiB thread */
            run_on_4k_thread(thr_ras_set_w, rc, "RasSetEntryPropertiesW(merge)", 24576);
            run_on_4k_thread(thr_ras_set_a, rc, "RasSetEntryPropertiesA(merge)", 24576);

            /* Verify merge preserved high dwfOptions bit and updated phone number */
            memset(rc->buf_w, 0, rc->full_w);
            ew->dwSize = rc->full_w;
            DWORD cb = rc->full_w;
            DWORD gr = rc->pGetW(rc->pbk_w, L"StkEntryW", ew, &cb, NULL, NULL);
            CHECK(gr == 0 && (ew->dwfOptions & 0x100001u) == 0x100001u &&
                  lstrcmpW(ew->szLocalPhoneNumber, L"10.0.0.2") == 0,
                  "RAS verify W merge: r=%lu opts=0x%lx", gr, ew->dwfOptions);

            free(rc->buf_w);
            free(rc->buf_a);
        }
        FreeLibrary(rmod);
    }
    DeleteFileW(rc->pbk_w);
    free(rc);
    free(b);

    /* 8. R1#1: K32GetProcessMemoryInfo (exercises tt_proc_numbers in util/proc_numbers.h) */
    run_on_4k_thread(thr_proc_mem_info, NULL, "K32GetProcessMemoryInfo", 8192);

    /* 9. R1#3: DefineDosDeviceW target >= 1024 bytes resolved via tt_win_to_unix_ex on 4 KiB thread */
    {
        WCHAR base_dir[256];
        wsprintfW(base_dir, L"%sstk64k_dd_%lu", tmpdir, GetCurrentProcessId());
        WCHAR cur[2048];
        lstrcpyW(cur, L"\\\\?\\");
        lstrcatW(cur, base_dir);
        BOOL mkok = CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
        for (int i = 0; mkok && i < 18; i++) {
            lstrcatW(cur, L"\\d12345678901234567890123456789012345678901234567890123456789");
            mkok = CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
        }
        CHECK(mkok && lstrlenW(cur + 4) > 1050, "long dir create (len=%d err=%lu)", lstrlenW(cur + 4), GetLastError());
        if (mkok) {
            WCHAR fpath[2048];
            lstrcpyW(fpath, cur);
            lstrcatW(fpath, L"\\ping.txt");
            HANDLE hdd = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hdd != INVALID_HANDLE_VALUE, "CreateFileW long dir ping.txt (%lu)", GetLastError());
            if (hdd != INVALID_HANDLE_VALUE) {
                CloseHandle(hdd);
                /* Map drive Q: to >1050-char target (without \\?\ prefix so tt_win_to_unix_ex uses dos_tgt) */
                CHECK(DefineDosDeviceW(0, L"Q:", cur + 4), "DefineDosDeviceW Q: long (%lu)", GetLastError());
                run_on_4k_thread(thr_long_dosdev, (void *)L"Q:\\ping.txt", "DefineDosDeviceW(>1024B)", 12288);
                CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", NULL), "DefineDosDeviceW remove Q:");
                DeleteFileW(fpath);
            }
            /* R1#2: copy our own PE into a >= 540-char path with DLL flag set and LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)
             * so K32GetModuleFileNameExW/A must grow past the 512-WCHAR SBO without truncating! */
            WCHAR self_path[512];
            DWORD sl = GetModuleFileNameW(NULL, self_path, 512);
            if (sl > 0 && sl < 512) {
                WCHAR mod_dir[2048];
                lstrcpyW(mod_dir, L"\\\\?\\");
                lstrcatW(mod_dir, base_dir);
                for (int i = 0; i < 9; i++)
                    lstrcatW(mod_dir, L"\\d12345678901234567890123456789012345678901234567890123456789");
                lstrcatW(mod_dir, L"\\longmod.dll");
                CHECK(lstrlenW(mod_dir + 4) >= 540, "longmod path len=%d", lstrlenW(mod_dir + 4));
                BOOL copied = CopyFileW(self_path, mod_dir, FALSE);
                CHECK(copied, "CopyFileW longmod.dll (%lu)", GetLastError());
                if (copied) {
                    /* Flip IMAGE_FILE_DLL (0x2000) in COFF Characteristics so LoadLibraryExW accepts it as a DLL */
                    HANDLE hm_f = CreateFileW(mod_dir, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                    if (hm_f != INVALID_HANDLE_VALUE) {
                        DWORD pe_off = 0, rd = 0;
                        WORD ch = 0;
                        SetFilePointer(hm_f, 0x3C, NULL, FILE_BEGIN);
                        if (ReadFile(hm_f, &pe_off, 4, &rd, NULL) && rd == 4) {
                            SetFilePointer(hm_f, (LONG)(pe_off + 22), NULL, FILE_BEGIN);
                            if (ReadFile(hm_f, &ch, 2, &rd, NULL) && rd == 2) {
                                ch |= 0x2000u; /* IMAGE_FILE_DLL */
                                SetFilePointer(hm_f, (LONG)(pe_off + 22), NULL, FILE_BEGIN);
                                WriteFile(hm_f, &ch, 2, &rd, NULL);
                            }
                        }
                        CloseHandle(hm_f);
                    }
                    HMODULE lm = LoadLibraryExW(mod_dir + 4, NULL, DONT_RESOLVE_DLL_REFERENCES);
                    CHECK(lm != NULL, "LoadLibraryExW longmod.dll (%lu)", GetLastError());
                    if (lm) {
                        struct long_mod_ctx *lmc = (struct long_mod_ctx *)calloc(1, sizeof *lmc);
                        CHECK(lmc != NULL, "calloc long_mod_ctx");
                        if (lmc) {
                            lmc->mod = lm;
                            lmc->expected_len = GetModuleFileNameW(lm, lmc->out_w, 1024);
                            CHECK(lmc->expected_len >= 540 && lmc->expected_len < 1024,
                                  "GetModuleFileNameW longmod len=%lu", lmc->expected_len);
                            memset(lmc->out_w, 0, sizeof lmc->out_w);
                            run_on_4k_thread(thr_long_mod_name, lmc, "K32GetModuleFileNameExA/W(>=540)", 8192);
                            CHECK(lstrlenA(lmc->out_a) == (int)lmc->expected_len &&
                                  lstrlenW(lmc->out_w) == (int)lmc->expected_len,
                                  "longmod A/W len mismatch: a=%d w=%d exp=%lu",
                                  lstrlenA(lmc->out_a), lstrlenW(lmc->out_w), lmc->expected_len);
                            free(lmc);
                        }
                        FreeLibrary(lm);
                    }
                    DeleteFileW(mod_dir);
                }
            }
            /* Clean up nested dirs */
            for (;;) {
                RemoveDirectoryW(cur);
                WCHAR *slp = wcsrchr(cur, L'\\');
                if (!slp || slp <= cur + 4) break;
                *slp = 0;
                if (lstrlenW(cur) < lstrlenW(base_dir) + 4) break;
            }
        }
    }

    WSACleanup();
    if (fails) {
        printf("TEST_STK64K_P2C_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_STK64K_P2C_1440 OK\n");
    return 0;
}
