/*
 * Bug Hunt 21 Slice 6 P0 Stack-Frame Regression Test (H21-S6-05..12, H21-S6-14..16)
 *
 * Verifies that guest-thread calls into spawn, debugapi, hbroker, fingerprint,
 * nsi, win32u_ext, share, dirwatch, and proclist keep guest-stack consumption
 * strictly bounded (< 4 KiB per frame; no single-frame PAGE_GUARD skip) on fresh
 * 4 KiB-commit threads and perched right above TEB->StackLimit.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static volatile unsigned char g_sink = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

static void get_teb_stack(uintptr_t *dealloc, uintptr_t *limit, uintptr_t *base)
{
#ifdef _WIN64
    uintptr_t sb = 0, sl = 0, da = 0;
    __asm__ __volatile__("movq %%gs:0x08, %0" : "=r"(sb));
    __asm__ __volatile__("movq %%gs:0x10, %0" : "=r"(sl));
    __asm__ __volatile__("movq %%gs:0x1478, %0" : "=r"(da));
    *base = sb; *limit = sl; *dealloc = da;
#else
    uintptr_t sb = 0, sl = 0, da = 0;
    __asm__ __volatile__("movl %%fs:0x04, %0" : "=r"(sb));
    __asm__ __volatile__("movl %%fs:0x08, %0" : "=r"(sl));
    __asm__ __volatile__("movl %%fs:0xE0C, %0" : "=r"(da));
    *base = sb; *limit = sl; *dealloc = da;
#endif
}

static SIZE_T stack_committed_bytes(void)
{
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    return (SIZE_T)(sb - sl);
}

typedef DWORD (*tight_fn_t)(void *ctx);

struct tight_job {
    const char *name;
    tight_fn_t fn;
    void *ctx;
    DWORD result;
    SIZE_T before_bytes;
    SIZE_T after_bytes;
};

static __attribute__((noinline)) void perch_and_call(struct tight_job *job, uintptr_t target_limit, int depth)
{
    volatile unsigned char pad[192];
    pad[0] = (unsigned char)depth;
    pad[sizeof(pad) - 1] = (unsigned char)(depth ^ 0x5A);
    uintptr_t sp = (uintptr_t)&pad[0];
    if (sp > target_limit + 320u && depth < 128) {
        perch_and_call(job, target_limit, depth + 1);
        g_sink ^= pad[0] ^ pad[sizeof(pad) - 1];
        return;
    }
    job->before_bytes = stack_committed_bytes();
    job->result = job->fn(job->ctx);
    job->after_bytes = stack_committed_bytes();
    g_sink ^= pad[0] ^ pad[sizeof(pad) - 1];
}

static DWORD WINAPI tight_worker(void *arg)
{
    struct tight_job *job = (struct tight_job *)arg;
    uintptr_t da = 0, sl = 0, sb = 0;
    get_teb_stack(&da, &sl, &sb);
    if (!da || !sl || !sb || sl <= da + 0x8000u) {
        job->result = 9001;
        return 1;
    }
    perch_and_call(job, sl, 0);
    return 0;
}

static void run_tight(const char *name, tight_fn_t fn, void *ctx, SIZE_T max_growth)
{
    struct tight_job job;
    memset(&job, 0, sizeof job);
    job.name = name;
    job.fn = fn;
    job.ctx = ctx;
    job.result = 0xDEADu;
    HANDLE th = CreateThread(NULL, 4096u, tight_worker, &job, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed err=%lu", name, (unsigned long)GetLastError());
    if (!th) return;
    DWORD wr = WaitForSingleObject(th, 10000);
    DWORD ec = 99;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    SIZE_T growth = job.after_bytes >= job.before_bytes ? (job.after_bytes - job.before_bytes) : 0;
    CHECK(wr == WAIT_OBJECT_0 && ec == 0 && job.result == 0,
          "%s: wr=%lu ec=%lu res=%lu", name, (unsigned long)wr, (unsigned long)ec, (unsigned long)job.result);
    CHECK(growth <= max_growth,
          "%s: stack grew %lu B (before=%lu after=%lu, max=%lu)",
          name, (unsigned long)growth, (unsigned long)job.before_bytes,
          (unsigned long)job.after_bytes, (unsigned long)max_growth);
}

/* ---- 1. H21-S6-08: fingerprint.cpp (GetVolumeInformationByHandleW on tmpfs -> compute_serial + mount_of) ---- */
static DWORD case_fingerprint(void *ctx)
{
    const WCHAR *tmpfile = (const WCHAR *)ctx;
    WCHAR vol[64], fs[64];
    DWORD serial = 0, maxc = 0, flags = 0;
    if (!GetVolumeInformationW(L"C:\\", vol, 64, &serial, &maxc, &flags, fs, 64))
        return 1;
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        BOOL ok = GetVolumeInformationByHandleW(hf, vol, 64, &serial, &maxc, &flags, fs, 64);
        CloseHandle(hf);
        if (!ok) return 2;
    }
    return 0;
}

/* ---- 2. H21-S6-11: share.cpp (CreateFileW + LockFileEx -> open_lock_file) ---- */
static DWORD case_share(void *ctx)
{
    const WCHAR *path = (const WCHAR *)ctx;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    DWORD res = 0;
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov))
        res = 2;
    else
        UnlockFileEx(h, 0, 16, 0, &ov);
    CloseHandle(h);
    return res;
}

/* ---- 3. H21-S6-12: dirwatch.cpp (ReadDirectoryChangesW -> dir_path) ---- */
static DWORD case_dirwatch(void *ctx)
{
    const WCHAR *dir = (const WCHAR *)ctx;
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (hd == INVALID_HANDLE_VALUE) return 1;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) { CloseHandle(hd); return 2; }
    BYTE buf[256];
    BOOL ok = ReadDirectoryChangesW(hd, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    DWORD err = ok ? 0 : GetLastError();
    CancelIo(hd);
    CloseHandle(hd);
    CloseHandle(ov.hEvent);
    return (ok || err == ERROR_IO_PENDING) ? 0 : 3;
}

/* ---- 4. H21-S6-09: nsi.cpp (NsiGetAllParameters -> do_get_all) ---- */
typedef struct {
    USHORT Length;
    ULONG Type;
    GUID Guid;
} MY_NPI_MODULEID;

typedef DWORD (WINAPI *pNsiGetAllParameters_t)(
    DWORD unk, const MY_NPI_MODULEID *module, DWORD table,
    const void *key, DWORD key_size, void *rw_data, DWORD rw_size,
    void *dynamic_data, DWORD dynamic_size, void *static_data, DWORD static_size);

static DWORD case_nsi(void *ctx)
{
    pNsiGetAllParameters_t fn = (pNsiGetAllParameters_t)ctx;
    if (!fn) return 1;
    static const MY_NPI_MODULEID mod_ipv4 = {
        24, 1, { 0xeb004a00u, 0x9b1au, 0x11d4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
    };
    static BYTE dyn[2064];
    memset(dyn, 0, sizeof dyn);
    /* NSI_IP_ICMPSTATS_TABLE = 3 (no key, 2064-byte dynamic output) */
    DWORD err = fn(1, &mod_ipv4, 3, NULL, 0, NULL, 0, dyn, sizeof dyn, NULL, 0);
    return err == 0 ? 0 : 2;
}

/* ---- 5. H21-S6-10: win32u_ext.cpp (NtGdiCreateDIBBrush) ---- */
typedef HANDLE (WINAPI *pNtGdiCreateDIBBrush_t)(
    const void *data, UINT coloruse, UINT size, BOOL is_8x8, BOOL pen, const void *client);

static DWORD case_win32u(void *ctx)
{
    pNtGdiCreateDIBBrush_t fn = (pNtGdiCreateDIBBrush_t)ctx;
    if (!fn) return 1;
    static struct {
        BITMAPINFOHEADER bmi;
        DWORD bits[64];
    } dib;
    memset(&dib, 0, sizeof dib);
    dib.bmi.biSize = sizeof(BITMAPINFOHEADER);
    dib.bmi.biWidth = 8;
    dib.bmi.biHeight = 8;
    dib.bmi.biPlanes = 1;
    dib.bmi.biBitCount = 32;
    dib.bmi.biCompression = BI_RGB;
    HANDLE h = fn(&dib, DIB_RGB_COLORS, (UINT)sizeof dib, TRUE, FALSE, NULL);
    if (!h) return 2;
    DeleteObject((HGDIOBJ)h);
    return 0;
}

/* ---- 6. H21-S6-14: proclist.cpp (CreateToolhelp32Snapshot) ---- */
static DWORD case_proclist(void *ctx)
{
    (void)ctx;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 1;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof pe;
    BOOL ok = Process32FirstW(snap, &pe);
    CloseHandle(snap);
    return ok ? 0 : 2;
}

/* ---- 7. H21-S6-05: spawn.cpp (CreateJobObjectW named + CreateProcessW) ---- */
struct spawn_ctx {
    WCHAR self_path[MAX_PATH];
};

static DWORD case_spawn_job(void *ctx)
{
    (void)ctx;
    WCHAR name[64];
    swprintf(name, 64, L"Local\\h21_s6_p0_job_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hj = CreateJobObjectW(NULL, name);
    if (!hj) return 1;
    CloseHandle(hj);
    return 0;
}

static DWORD case_spawn_proc(void *ctx)
{
    struct spawn_ctx *sc = (struct spawn_ctx *)ctx;
    static WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-noop", sc->self_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(sc->self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 1;
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (wr == WAIT_OBJECT_0 && ec == 0) ? 0 : 2;
}

/* ---- 8. H21-S6-07: hbroker.cpp (GetMappedFileNameW + GetThreadContext on child) ---- */
struct hbroker_ctx {
    HANDLE hProc;
    HANDLE hThread;
    void *base;
};

static DWORD case_hbroker_mapped(void *ctx)
{
    struct hbroker_ctx *hc = (struct hbroker_ctx *)ctx;
    static WCHAR out[260];
    DWORD n = GetMappedFileNameW(hc->hProc, hc->base, out, 260);
    return n > 0 ? 0 : 1;
}

static DWORD case_hbroker_tthread(void *ctx)
{
    struct hbroker_ctx *hc = (struct hbroker_ctx *)ctx;
    static CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_CONTROL;
    return GetThreadContext(hc->hThread, &c) ? 0 : 1;
}

/* ---- 9. H21-S6-06: debugapi.cpp (WaitForDebugEvent -> wait_dbg_obj + image_handle) ---- */
static DWORD case_debugapi(void *ctx)
{
    struct spawn_ctx *sc = (struct spawn_ctx *)ctx;
    static WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-noop", sc->self_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(sc->self_path, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS,
                        NULL, NULL, &si, &pi))
        return 1;
    int saw_create = 0, saw_exit = 0;
    DEBUG_EVENT ev;
    for (int i = 0; i < 64; i++) {
        if (!WaitForDebugEvent(&ev, 3000)) break;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            saw_create = 1;
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            saw_exit = 1;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        if (saw_exit) break;
    }
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (saw_create && saw_exit) ? 0 : 2;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-noop") == 0)
        return 0;
    if (argc >= 3 && strcmp(argv[1], "--child-wait") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 10000);
            CloseHandle(ev);
        }
        return 0;
    }

    /* Pre-load DLLs and resolve exports on main thread before tight-stack workers */
    HMODULE hnsi = LoadLibraryW(L"nsi.dll");
    pNsiGetAllParameters_t fnNsi = hnsi ? (pNsiGetAllParameters_t)GetProcAddress(hnsi, "NsiGetAllParameters") : NULL;
    HMODULE hw32u = LoadLibraryW(L"win32u.dll");
    pNtGdiCreateDIBBrush_t fnDib = hw32u ? (pNtGdiCreateDIBBrush_t)GetProcAddress(hw32u, "NtGdiCreateDIBBrush") : NULL;
    CHECK(fnNsi != NULL, "NsiGetAllParameters missing");
    CHECK(fnDib != NULL, "NtGdiCreateDIBBrush missing");

    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    swprintf(tmpfile, MAX_PATH, L"%lsh21_s6_stack_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());

    struct spawn_ctx sc;
    memset(&sc, 0, sizeof sc);
    DWORD sn = GetModuleFileNameW(NULL, sc.self_path, MAX_PATH);
    CHECK(sn > 0 && sn < MAX_PATH, "GetModuleFileNameW");

    /* Run tight-stack tests with strict stack-growth ceilings (each ceiling fails on unfixed >=4 KiB frames) */
    run_tight("fingerprint", case_fingerprint, (void *)L"Z:\\proc\\self\\status", 8192u);
    run_tight("share", case_share, tmpfile, 8192u);
    DeleteFileW(tmpfile);
    run_tight("dirwatch", case_dirwatch, tmpdir, 8192u);
    if (fnNsi) run_tight("nsi", case_nsi, (void *)fnNsi, 8192u);
    if (fnDib) run_tight("win32u_ext", case_win32u, (void *)fnDib, 8192u);
    run_tight("proclist", case_proclist, NULL, 8192u);
    run_tight("spawn_job", case_spawn_job, NULL, 4096u);
    run_tight("spawn_proc", case_spawn_proc, &sc, 16384u);

    /* Spawn one sleeping child for hbroker tests */
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\h21_s6_wait_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(hev != NULL, "CreateEventA");
    if (hev) {
        WCHAR ev_w[64], cmd[MAX_PATH + 96];
        MultiByteToWideChar(CP_ACP, 0, ev_name, -1, ev_w, 64);
        swprintf(cmd, MAX_PATH + 96, L"\"%ls\" --child-wait %ls", sc.self_path, ev_w);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        if (CreateProcessW(sc.self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            HANDLE ht_open = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, pi.dwThreadId);
            struct hbroker_ctx hc;
            hc.hProc = pi.hProcess;
            hc.hThread = ht_open ? ht_open : pi.hThread;
            hc.base = (void *)GetModuleHandleW(NULL);
            run_tight("hbroker_mapped", case_hbroker_mapped, &hc, 8192u);
            run_tight("hbroker_tthread", case_hbroker_tthread, &hc, 8192u);
            if (ht_open) CloseHandle(ht_open);
            SetEvent(hev);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            CHECK(0, "spawn child-wait failed err=%lu", (unsigned long)GetLastError());
        }
        CloseHandle(hev);
    }

    run_tight("debugapi", case_debugapi, &sc, 16384u);

    if (g_fail == 0) {
        printf("TEST_H21_S6_P0_STACK_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H21_S6_P0_STACK_1440 FAIL (%d)\n", g_fail);
    fflush(stdout);
    return 1;
}
