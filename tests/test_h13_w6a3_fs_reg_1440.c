/*
 * Hunt-13 Wave 6A-3 regression tests (H13K-9, H13K-13, H13K-14, H13K-15):
 *   - H13K-9:  file_reparse.cpp rebind() dup3 EINTR retry + preserve tt_object share/delete/link state on dup3 failure
 *   - H13K-13: loader_api.cpp LdrRegisterDllNotification fault-safe cookie write under tt_loader_lock + nothrow load_datafile
 *   - H13K-14: file_reparse.cpp tt_reparse_link_{read,write,truncate} fault-safe guest copies + fallible allocations (no SIGABRT)
 *   - H13K-15: registry.cpp load_tree() fallible regf hive buffer allocation (ERROR_NOT_ENOUGH_MEMORY, no SIGABRT)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((LONG)0xC0000005L)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((LONG)0x80000001L)
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000Cu
#endif
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4u
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT 0x000900A8u
#endif
#ifndef FSCTL_DELETE_REPARSE_POINT
#define FSCTL_DELETE_REPARSE_POINT 0x000900ACu
#endif
#ifndef ERROR_NOT_A_REPARSE_POINT
#define ERROR_NOT_A_REPARSE_POINT 4390u
#endif

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG (WINAPI *LdrRegNotif_t)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
typedef LONG (WINAPI *LdrUnregNotif_t)(void *);

static volatile LONG g_notif_hits;
static void WINAPI dummy_dll_notif(ULONG reason, const void *data, void *ctx)
{
    (void)reason; (void)data; (void)ctx;
    InterlockedIncrement(&g_notif_hits);
}

typedef struct {
    void *page;
    SIZE_T size;
    HANDLE ready;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipCtx;

static DWORD WINAPI page_flipper(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD old = 0;
    if (c->ready) SetEvent(c->ready);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (InterlockedCompareExchange(&c->pause, 0, 0)) {
            InterlockedExchange(&c->paused, 1);
            Sleep(0);
            continue;
        }
        InterlockedExchange(&c->paused, 0);
        VirtualProtect(c->page, c->size, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, c->size, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, c->size, PAGE_READWRITE, &old);
    return 0;
}

static void build_rel_symlink_buf(BYTE *buf, DWORD *out_len, const WCHAR *target)
{
    WORD tlen = (WORD)(wcslen(target) * sizeof(WCHAR));
    WORD data_len = (WORD)(12u + tlen * 2u);
    memset(buf, 0, 8u + data_len);
    *(DWORD *)(buf + 0) = IO_REPARSE_TAG_SYMLINK;
    *(WORD *)(buf + 4) = data_len;
    *(WORD *)(buf + 6) = 0;
    *(WORD *)(buf + 8) = tlen;   /* SubstituteNameOffset */
    *(WORD *)(buf + 10) = tlen;  /* SubstituteNameLength */
    *(WORD *)(buf + 12) = 0;     /* PrintNameOffset */
    *(WORD *)(buf + 14) = tlen;  /* PrintNameLength */
    *(DWORD *)(buf + 16) = 1u;   /* SYMLINK_FLAG_RELATIVE */
    memcpy(buf + 20, target, tlen);
    memcpy(buf + 20 + tlen, target, tlen);
    *out_len = 8u + data_len;
}

static void build_del_symlink_buf(BYTE *buf, DWORD *out_len)
{
    memset(buf, 0, 8);
    *(DWORD *)(buf + 0) = IO_REPARSE_TAG_SYMLINK;
    *(WORD *)(buf + 4) = 0;
    *(WORD *)(buf + 6) = 0;
    *out_len = 8;
}

static void make_temp_dir(WCHAR *dir, DWORD cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, cap, L"%lsh13_w6a3_%ls_%lu", tmp, tag, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
}

/* ---- H13K-13: LdrRegisterDllNotification fault-safe cookie + load_datafile ---- */
static void test_h13k13_ldr_notif(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LdrRegNotif_t pReg = (LdrRegNotif_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    LdrUnregNotif_t pUnreg = (LdrUnregNotif_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(pReg && pUnreg, "resolve Ldr*DllNotification");
    if (!pReg || !pUnreg) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc cookie page");
    if (!page) return;

    /* Guard page must return STATUS_GUARD_PAGE_VIOLATION */
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
    LONG gst = pReg(0, dummy_dll_notif, NULL, (void **)page);
    CHECK(gst == STATUS_GUARD_PAGE_VIOLATION, "guard cookie status=%#lx", (unsigned long)gst);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Concurrent VirtualProtect race: must never fatal-fault under tt_loader_lock or leak */
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    FlipCtx fc = { page, 4096, ready, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread page_flipper");
    if (th) {
        if (ready) WaitForSingleObject(ready, 5000);
        DWORD start = GetTickCount();
        int ok_cnt = 0, av_cnt = 0, batch = 0;
        void **slots = (void **)page;
        for (int i = 0; i < 40000; i++) {
            LONG st = pReg(0, dummy_dll_notif, (void *)(ULONG_PTR)0x1234, &slots[batch]);
            if (st == STATUS_SUCCESS) {
                ok_cnt++;
                batch++;
                if (batch == 256) {
                    InterlockedExchange(&fc.pause, 1);
                    while (!InterlockedCompareExchange(&fc.paused, 0, 0)) Sleep(0);
                    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                    for (int k = 0; k < batch; k++) {
                        CHECK(slots[k] != NULL, "cookie non-null on success");
                        if (slots[k]) CHECK(pUnreg(slots[k]) == STATUS_SUCCESS, "unregister cookie=%p", slots[k]);
                    }
                    batch = 0;
                    InterlockedExchange(&fc.pause, 0);
                }
            } else {
                CHECK(st == STATUS_ACCESS_VIOLATION, "unexpected LdrRegisterDllNotification st=%#lx", (unsigned long)st);
                av_cnt++;
            }
            if (GetTickCount() - start > 200 && ok_cnt >= 20 && av_cnt >= 20) break;
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        for (int k = 0; k < batch; k++) {
            CHECK(slots[k] != NULL, "cookie non-null on success");
            if (slots[k]) CHECK(pUnreg(slots[k]) == STATUS_SUCCESS, "unregister cookie=%p", slots[k]);
        }
        CHECK(ok_cnt > 0 && av_cnt > 0, "race exercised both outcomes (ok=%d av=%d)", ok_cnt, av_cnt);
    }
    if (ready) CloseHandle(ready);
    VirtualFree(page, 0, MEM_RELEASE);

    /* Verify no leaked notification callbacks remain */
    InterlockedExchange(&g_notif_hits, 0);
    HMODULE ver = LoadLibraryW(L"version.dll");
    if (ver) FreeLibrary(ver);
    CHECK(InterlockedCompareExchange(&g_notif_hits, 0, 0) == 0, "leaked dll notification hits=%ld", g_notif_hits);

    /* Exercise load_datafile paths (AS_DATAFILE & AS_IMAGE_RESOURCE) on a fresh copy of our PE */
    WCHAR me[MAX_PATH], dir[MAX_PATH], copy_path[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"df");
    GetModuleFileNameW(NULL, me, MAX_PATH);
    swprintf(copy_path, MAX_PATH, L"%ls\\self_copy.dll", dir);
    if (CopyFileW(me, copy_path, FALSE)) {
        HMODULE h1 = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(h1 != NULL && (((ULONG_PTR)h1 & 1u) != 0), "LoadLibraryExW AS_DATAFILE");
        if (h1) CHECK(FreeLibrary(h1), "FreeLibrary AS_DATAFILE");

        HMODULE h2 = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        CHECK(h2 != NULL && (((ULONG_PTR)h2 & 2u) != 0), "LoadLibraryExW AS_IMAGE_RESOURCE");
        if (h2) CHECK(FreeLibrary(h2), "FreeLibrary AS_IMAGE_RESOURCE");

        HMODULE h3 = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE);
        CHECK(h3 != NULL && (((ULONG_PTR)h3 & 1u) != 0), "LoadLibraryExW AS_DATAFILE_EXCLUSIVE");
        if (h3) CHECK(FreeLibrary(h3), "FreeLibrary AS_DATAFILE_EXCLUSIVE");

        DeleteFileW(copy_path);
    } else {
        CHECK(0, "CopyFileW for datafile test");
    }
    RemoveDirectoryW(dir);
}

/* ---- H13K-14: tt_reparse_link_{read,write,truncate} fault-safe copies & caps ---- */
static void test_h13k14_reparse_link_race(void)
{
    WCHAR dir[MAX_PATH], fpath[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"rp");
    swprintf(fpath, MAX_PATH, L"%ls\\link.dat", dir);

    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW link.dat");
    if (h == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    BYTE rbuf[256];
    DWORD rlen = 0, ret = 0;
    build_rel_symlink_buf(rbuf, &rlen, L"target.dat");
    CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "FSCTL_SET_REPARSE_POINT");

    /* Basic write / seek / read / truncate round-trip */
    const char payload[] = "H13K14_REPARSE_OK";
    DWORD nw = 0, nr = 0;
    CHECK(WriteFile(h, payload, (DWORD)sizeof(payload), &nw, NULL) && nw == sizeof(payload), "WriteFile link");
    LARGE_INTEGER z = { 0 }, sz = { 0 };
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN), "seek 0");
    char back[64] = { 0 };
    CHECK(ReadFile(h, back, (DWORD)sizeof(payload), &nr, NULL) && nr == sizeof(payload) && !memcmp(back, payload, sizeof(payload)), "ReadFile link");

    /* SIB-ALIM-15: >64 MiB sparse truncate succeeds via memfd-backed ReparseData */
    LARGE_INTEGER big = { .QuadPart = 65LL * 1024 * 1024 };
    CHECK(SetFilePointerEx(h, big, NULL, FILE_BEGIN), "seek 65M");
    CHECK(SetEndOfFile(h), "SetEndOfFile >64M must succeed");

    LARGE_INTEGER grow = { .QuadPart = 16384 };
    CHECK(SetFilePointerEx(h, grow, NULL, FILE_BEGIN) && SetEndOfFile(h), "SetEndOfFile 16K");
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 16384, "GetFileSizeEx 16K got %lld", (long long)sz.QuadPart);

    /* Concurrent VirtualProtect mid-buffer race on WriteFile and ReadFile (512 KiB) */
    const DWORD bufsz = 512u * 1024u;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, bufsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 512K");
    if (buf) {
        memset(buf, 0x5A, bufsz);
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        FlipCtx fc = { buf + (bufsz / 2u), 4096, ready, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread reparse flipper");
        if (th) {
            if (ready) WaitForSingleObject(ready, 5000);
            DWORD start = GetTickCount();
            int wok = 0, wfail = 0, rok = 0, rfail = 0;
            for (int i = 0; i < 600; i++) {
                SetFilePointerEx(h, z, NULL, FILE_BEGIN);
                if (WriteFile(h, buf, bufsz, &nw, NULL)) {
                    CHECK(nw == bufsz, "WriteFile nw=%lu", nw);
                    wok++;
                } else {
                    wfail++;
                }
                if (GetTickCount() - start > 150 && wok > 0 && wfail > 0) break;
            }
            /* Ensure link holds 512 KiB so ReadFile exercises full copy */
            InterlockedExchange(&fc.pause, 1);
            while (!InterlockedCompareExchange(&fc.paused, 0, 0)) Sleep(0);
            DWORD old = 0;
            VirtualProtect(buf + (bufsz / 2u), 4096, PAGE_READWRITE, &old);
            SetFilePointerEx(h, z, NULL, FILE_BEGIN);
            CHECK(WriteFile(h, buf, bufsz, &nw, NULL) && nw == bufsz, "seed 512K for ReadFile race");
            InterlockedExchange(&fc.pause, 0);

            start = GetTickCount();
            for (int i = 0; i < 600; i++) {
                SetFilePointerEx(h, z, NULL, FILE_BEGIN);
                if (ReadFile(h, buf, bufsz, &nr, NULL)) {
                    CHECK(nr == bufsz, "ReadFile nr=%lu", nr);
                    rok++;
                } else {
                    rfail++;
                }
                if (GetTickCount() - start > 150 && rok > 0 && rfail > 0) break;
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(wok + wfail > 0 && rok + rfail > 0, "reparse race ran (w=%d/%d r=%d/%d)", wok, wfail, rok, rfail);
        }
        if (ready) CloseHandle(ready);
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* Shrink back to payload and delete reparse point: restored regular file must keep data */
    LARGE_INTEGER plen = { .QuadPart = (LONGLONG)sizeof(payload) };
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN) && WriteFile(h, payload, (DWORD)sizeof(payload), &nw, NULL), "rewrite payload");
    CHECK(SetFilePointerEx(h, plen, NULL, FILE_BEGIN) && SetEndOfFile(h), "shrink to payload");
    BYTE dbuf[16];
    DWORD dlen = 0;
    build_del_symlink_buf(dbuf, &dlen);
    CHECK(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, dbuf, dlen, NULL, 0, &ret, NULL), "FSCTL_DELETE_REPARSE_POINT");
    memset(back, 0, sizeof(back));
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN) && ReadFile(h, back, (DWORD)sizeof(payload), &nr, NULL) &&
          nr == sizeof(payload) && !memcmp(back, payload, sizeof(payload)), "restored file keeps reparse data");

    CloseHandle(h);
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---- H13K-9: rebind() under SuspendThread signals + EINTR/EBUSY hook verification ---- */
typedef struct {
    HANDLE target;
    volatile LONG stop;
} SuspCtx;

static DWORD WINAPI suspender_thread(void *arg)
{
    SuspCtx *c = (SuspCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (SuspendThread(c->target) != (DWORD)-1)
            ResumeThread(c->target);
        Sleep(1);
    }
    return 0;
}

static void test_h13k9_rebind_eintr(void)
{
    WCHAR dir[MAX_PATH], fpath[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"rbe");
    swprintf(fpath, MAX_PATH, L"%ls\\eintr.dat", dir);

    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW eintr.dat");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE rbuf[256], gbuf[256], dbuf[16];
        DWORD rlen = 0, dlen = 0, ret = 0;
        build_rel_symlink_buf(rbuf, &rlen, L"tgt.dat");
        build_del_symlink_buf(dbuf, &dlen);
        /* Injected EINTR on dup3 must be retried transparently */
        CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "SET_REPARSE under dup3 EINTR");
        CHECK(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, gbuf, sizeof(gbuf), &ret, NULL), "GET_REPARSE after dup3 EINTR retry");
        CHECK(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, dbuf, dlen, NULL, 0, &ret, NULL), "DELETE_REPARSE after dup3 EINTR retry");
        CloseHandle(h);
        CHECK(GetFileAttributesW(fpath) == INVALID_FILE_ATTRIBUTES, "DELETE_ON_CLOSE honored after rebind EINTR retry");
    }
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

static void test_h13k9_rebind_ebusy(void)
{
    WCHAR dir[MAX_PATH], fpath[MAX_PATH], hlink[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"rbb");
    swprintf(fpath, MAX_PATH, L"%ls\\orig.dat", dir);
    swprintf(hlink, MAX_PATH, L"%ls\\hard.dat", dir);

    /* Open with FILE_SHARE_READ only (denies write) + DELETE_ON_CLOSE */
    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW orig.dat");
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(CreateHardLinkW(hlink, fpath, NULL), "CreateHardLinkW hard.dat");
        BYTE rbuf[256], gbuf[256];
        DWORD rlen = 0, ret = 0;
        build_rel_symlink_buf(rbuf, &rlen, L"tgt.dat");
        /* Injected EBUSY on dup3: must fail with ERROR_ACCESS_DENIED AND preserve o->u.file share + non-link state */
        SetLastError(0);
        BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "SET_REPARSE under dup3 EBUSY must fail ACCESS_DENIED (ok=%d)", ok);

        SetLastError(0);
        BOOL gok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, gbuf, sizeof(gbuf), &ret, NULL);
        CHECK(!gok && GetLastError() == ERROR_NOT_A_REPARSE_POINT, "handle must remain non-link after rebind EBUSY (gok=%d)", gok);

        /* Original inode's share lock (denying write) MUST still be active through h */
        SetLastError(0);
        HANDLE h2 = CreateFileW(hlink, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
              "share lock must remain intact after rebind EBUSY (h2=%p)", h2);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

        CloseHandle(h);

        /* After CloseHandle(h), share lock is released so opening hard.dat for write succeeds */
        HANDLE h3 = CreateFileW(hlink, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h3 != INVALID_HANDLE_VALUE, "hard.dat writable after CloseHandle(h)");
        if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
    }
    DeleteFileW(fpath);
    DeleteFileW(hlink);
    RemoveDirectoryW(dir);
}

static void test_h13k9_rebind(void)
{
    WCHAR dir[MAX_PATH], fpath[MAX_PATH], finalp[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"rb");
    swprintf(fpath, MAX_PATH, L"%ls\\rebind.dat", dir);

    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW rebind.dat");
    if (h != INVALID_HANDLE_VALUE) {
        HANDLE self_th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
        SuspCtx sc = { self_th, 0 };
        HANDLE sth = self_th ? CreateThread(NULL, 0, suspender_thread, &sc, 0, NULL) : NULL;

        BYTE rbuf[256], gbuf[256], dbuf[16];
        DWORD rlen = 0, dlen = 0, ret = 0;
        build_rel_symlink_buf(rbuf, &rlen, L"tgt.dat");
        build_del_symlink_buf(dbuf, &dlen);
        for (int i = 0; i < 15; i++) {
            CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "SET_REPARSE iter %d", i);
            CHECK(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, gbuf, sizeof(gbuf), &ret, NULL) && ret >= 20, "GET_REPARSE iter %d", i);
            CHECK(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, dbuf, dlen, NULL, 0, &ret, NULL), "DELETE_REPARSE iter %d", i);
        }
        if (sth) {
            InterlockedExchange(&sc.stop, 1);
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
        }
        if (self_th) CloseHandle(self_th);

        DWORD flen = GetFinalPathNameByHandleW(h, finalp, MAX_PATH, FILE_NAME_NORMALIZED);
        CHECK(flen > 0 && wcsstr(finalp, L"rebind.dat") != NULL, "GetFinalPathNameByHandleW after rebind");
        CloseHandle(h);
        CHECK(GetFileAttributesW(fpath) == INVALID_FILE_ATTRIBUTES, "DELETE_ON_CLOSE preserved across rebind");
    }
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---- H13K-15 & H13K-14 OOM: regf load_tree + reparse_link_truncate/write under tight VA ---- */
static void test_h13k15_and_oom(void)
{
    WCHAR dir[MAX_PATH], good_hiv[MAX_PATH], big_hiv[MAX_PATH], link_path[MAX_PATH], pad_path[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"oom");
    swprintf(good_hiv, MAX_PATH, L"%ls\\good.hiv", dir);
    swprintf(big_hiv, MAX_PATH, L"%ls\\big.hiv", dir);
    swprintf(link_path, MAX_PATH, L"%ls\\oomlink.dat", dir);
    swprintf(pad_path, MAX_PATH, L"%ls\\oompad.dat", dir);

    /* 1. Verify normal regf save + load_tree round-trip still works */
    HKEY hk = NULL;
    LONG r = RegLoadAppKeyW(good_hiv, &hk, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegLoadAppKeyW create good.hiv r=%ld", r);
    if (hk) {
        DWORD val = 0x1315CAFEu;
        CHECK(RegSetValueExW(hk, L"Mark", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS, "RegSetValueExW");
        RegCloseKey(hk);
        hk = NULL;
        r = RegLoadAppKeyW(good_hiv, &hk, KEY_READ, 0, 0);
        CHECK(r == ERROR_SUCCESS && hk != NULL, "RegLoadAppKeyW reload good.hiv r=%ld", r);
        if (hk) {
            DWORD out = 0, cb = sizeof(out), ty = 0;
            CHECK(RegQueryValueExW(hk, L"Mark", NULL, &ty, (BYTE *)&out, &cb) == ERROR_SUCCESS &&
                  ty == REG_DWORD && out == 0x1315CAFEu, "reload regf value=%#lx", (unsigned long)out);
            RegCloseKey(hk);
        }
    }

    /* 2. Create 200 MiB sparse regf file (4 KiB on disk) */
    HANDLE hf = CreateFileW(big_hiv, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create big.hiv");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        const char sig[4] = { 'r', 'e', 'g', 'f' };
        LARGE_INTEGER sz = { .QuadPart = 200LL * 1024 * 1024 };
        CHECK(WriteFile(hf, sig, 4, &nw, NULL) && nw == 4, "write regf sig");
        CHECK(SetFilePointerEx(hf, sz, NULL, FILE_BEGIN) && SetEndOfFile(hf), "sparse extend big.hiv to 200M");
        CloseHandle(hf);
    }

    /* 3. Create file symlink handles for H13K-14 OOM checks */
    BYTE rbuf[256];
    DWORD rlen = 0, ret = 0;
    build_rel_symlink_buf(rbuf, &rlen, L"tgt.dat");
    HANDLE hl = CreateFileW(link_path, GENERIC_READ | GENERIC_WRITE | DELETE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE hpad = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE | DELETE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, CREATE_ALWAYS,
                              FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hl != INVALID_HANDLE_VALUE && hpad != INVALID_HANDLE_VALUE, "create oomlink/oompad");
    if (hl != INVALID_HANDLE_VALUE)
        CHECK(DeviceIoControl(hl, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "SET_REPARSE oomlink");
    if (hpad != INVALID_HANDLE_VALUE)
        CHECK(DeviceIoControl(hpad, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "SET_REPARSE oompad");

    /* 4. Drain address space with 16 MiB then 4 MiB MEM_RESERVE chunks until <4 MiB left (under prlimit --as),
     *    then release one 4 MiB chunk so small allocations succeed while 60 MiB / 200 MiB fail OOM. */
    void *chunks[512];
    int nchunks = 0;
    while (nchunks < 512) {
        void *p = VirtualAlloc(NULL, 16u << 20, MEM_RESERVE, PAGE_NOACCESS);
        if (!p) break;
        chunks[nchunks++] = p;
    }
    while (nchunks < 512) {
        void *p = VirtualAlloc(NULL, 4u << 20, MEM_RESERVE, PAGE_NOACCESS);
        if (!p) break;
        chunks[nchunks++] = p;
    }
    CHECK(nchunks < 512, "RLIMIT_AS must bound address space (got %d chunks)", nchunks);
    if (nchunks > 0) VirtualFree(chunks[--nchunks], 0, MEM_RELEASE);

    /* H13K-15: load_tree must return ERROR_NOT_ENOUGH_MEMORY instead of SIGABRT */
    hk = NULL;
    r = RegLoadAppKeyW(big_hiv, &hk, KEY_READ, 0, 0);
    CHECK(r == ERROR_NOT_ENOUGH_MEMORY && hk == NULL, "RegLoadAppKeyW 200M OOM expected 8 got %ld", r);
    if (hk) RegCloseKey(hk);

    /* Consume any remaining ~40-64 MiB host reserve with hpad (40 MiB) so hl's 60 MiB request is guaranteed OOM */
    if (hpad != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER pos40 = { .QuadPart = 40LL * 1024 * 1024 };
        if (SetFilePointerEx(hpad, pos40, NULL, FILE_BEGIN)) (void)SetEndOfFile(hpad);
    }

    /* SIB-ALIM-15 / H13K-14: memfd-backed reparse_link handles 60 MiB sparsely under tight RLIMIT_AS without SIGABRT */
    if (hl != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER pos60 = { .QuadPart = 60LL * 1024 * 1024 };
        CHECK(SetFilePointerEx(hl, pos60, NULL, FILE_BEGIN), "seek 60M");
        CHECK(SetEndOfFile(hl), "SetEndOfFile 60M sparse must succeed without VA exhaustion");
        DWORD nw = 0;
        const char small_msg[16] = "OOM_WRITE_TEST!";
        CHECK(SetFilePointerEx(hl, pos60, NULL, FILE_BEGIN), "seek 60M for write");
        CHECK(WriteFile(hl, small_msg, sizeof(small_msg), &nw, NULL) && nw == sizeof(small_msg),
              "WriteFile at 60M sparse must succeed cleanly");
        LARGE_INTEGER z0 = { 0 };
        SetFilePointerEx(hl, z0, NULL, FILE_BEGIN);
        SetEndOfFile(hl);
    }

    if (hpad != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER z = { 0 };
        SetFilePointerEx(hpad, z, NULL, FILE_BEGIN);
        SetEndOfFile(hpad);
        CloseHandle(hpad);
    }
    while (nchunks > 0) VirtualFree(chunks[--nchunks], 0, MEM_RELEASE);
    if (hl != INVALID_HANDLE_VALUE) CloseHandle(hl);
    DeleteFileW(good_hiv);
    DeleteFileW(big_hiv);
    DeleteFileW(link_path);
    DeleteFileW(pad_path);
    RemoveDirectoryW(dir);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "rebind_eintr")) {
        test_h13k9_rebind_eintr();
        if (g_fails) return 1;
        printf("TEST_H13_W6A3_REBIND_EINTR OK\n");
        return 0;
    }
    if (!strcmp(mode, "rebind_ebusy")) {
        test_h13k9_rebind_ebusy();
        if (g_fails) return 1;
        printf("TEST_H13_W6A3_REBIND_EBUSY OK\n");
        return 0;
    }
    /* Run OOM first before worker threads create extra glibc arenas */
    if (!strcmp(mode, "all") || !strcmp(mode, "oom")) test_h13k15_and_oom();
    if (!strcmp(mode, "all") || !strcmp(mode, "ldr")) test_h13k13_ldr_notif();
    if (!strcmp(mode, "all") || !strcmp(mode, "reparse_race")) test_h13k14_reparse_link_race();
    if (!strcmp(mode, "all") || !strcmp(mode, "rebind")) test_h13k9_rebind();

    if (g_fails) {
        printf("TEST_H13_W6A3_FS_REG_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6A3_FS_REG_1440 OK\n");
    return 0;
}
