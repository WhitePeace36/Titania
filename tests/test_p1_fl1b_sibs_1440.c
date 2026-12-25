/*
 * Regression test for FL-1b (P1) + KR3-5-SIB1 & KR3-5-SIB2:
 *   1. FL-1b: IMFByteStream::Flush() on a writable MFCreateFile stream must
 *      propagate real fdatasync errors (ENOSPC -> 0x80070070, EIO -> 0x8007045D)
 *      via tt_fd_sync, succeed on normal writable files, succeed on read-only
 *      streams without syncing, and return E_INVALIDARG after Close().
 *   2. KR3-5-SIB1: ReOpenFile(..., FILE_FLAG_WRITE_THROUGH) on a regular file
 *      must set Linux O_DSYNC and FileModeInformation (0x22 / 0x02), must NOT
 *      inherit O_DSYNC when reopened without FILE_FLAG_WRITE_THROUGH, and must
 *      succeed on non-regular files (NUL) without O_DSYNC.
 *   3. KR3-5-SIB2: NtWriteFileGather after post-open NtSetInformationFile
 *      (FileModeInformation |= FILE_WRITE_THROUGH) must invoke fdatasync and
 *      propagate ENOSPC (STATUS_DISK_FULL) / EIO (STATUS_IO_DEVICE_ERROR),
 *      stop syncing once cleared, and skip redundant fdatasync when O_DSYNC
 *      was already set at open time.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef union {
    void *Buffer;
    ULONGLONG Alignment;
} FILE_SEG_ELEM_;

typedef struct IMFByteStream_ IMFByteStream_;
typedef struct IMFByteStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStream_ *);
    ULONG   (WINAPI *Release)(IMFByteStream_ *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_ *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_ *, ULONGLONG *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_ *, ULONGLONG);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_ *, ULONGLONG *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_ *, ULONGLONG);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_ *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_ *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(IMFByteStream_ *, BYTE *, ULONG, void *, void *);
    HRESULT (WINAPI *EndRead)(IMFByteStream_ *, void *, ULONG *);
    HRESULT (WINAPI *Write)(IMFByteStream_ *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(IMFByteStream_ *, const BYTE *, ULONG, void *, void *);
    HRESULT (WINAPI *EndWrite)(IMFByteStream_ *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(IMFByteStream_ *, int, LONGLONG, DWORD, ULONGLONG *);
    HRESULT (WINAPI *Flush)(IMFByteStream_ *);
    HRESULT (WINAPI *Close)(IMFByteStream_ *);
} IMFByteStreamVtbl_;
struct IMFByteStream_ { const IMFByteStreamVtbl_ *vtbl; };

typedef HRESULT (WINAPI *pMFCreateFile_t)(DWORD, DWORD, DWORD, const WCHAR *, IMFByteStream_ **);
typedef HANDLE  (WINAPI *pReOpenFile_t)(HANDLE, DWORD, DWORD, DWORD);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationFile_t)(HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pNtSetInformationFile_t)(HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pNtWriteFileGather_t)(
    HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
    const FILE_SEG_ELEM_ *, ULONG, const LARGE_INTEGER *, const ULONG *);

static pMFCreateFile_t pMFCreateFile;
static pReOpenFile_t pReOpenFile;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtSetInformationFile_t pNtSetInformationFile;
static pNtWriteFileGather_t pNtWriteFileGather;

#define LINUX_O_DSYNC 010000UL /* 0x1000 on Linux x86_64 and i386 */
#define MF_ACCESSMODE_READ_      1u
#define MF_ACCESSMODE_WRITE_     2u
#define MF_ACCESSMODE_READWRITE_ 3u
#define MF_OPENMODE_FAIL_IF_NOT_EXIST_ 0u
#define MF_OPENMODE_DELETE_IF_EXIST_   4u

static ULONG query_mode(HANDLE h, NTSTATUS_ *st_out)
{
    IO_STATUS_BLOCK_ io;
    ULONG mode = 0xDEADBEEFu;
    memset(&io, 0, sizeof io);
    NTSTATUS_ st = pNtQueryInformationFile(h, &io, &mode, sizeof mode, 16 /* FileModeInformation */);
    if (st_out) *st_out = st;
    return mode;
}

static NTSTATUS_ set_mode(HANDLE h, ULONG mode)
{
    IO_STATUS_BLOCK_ io;
    memset(&io, 0, sizeof io);
    return pNtSetInformationFile(h, &io, &mode, sizeof mode, 16 /* FileModeInformation */);
}

/* Locate the Linux FD backing `h` via Z:\proc\self\fdinfo\* by matching its inode.
 * Callers must ensure only one handle in this process refers to that inode. */
static int fdinfo_flags_for_handle(HANDLE h, unsigned long *flags_out)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(h, &fi)) return 0;
    unsigned long long want_ino = ((unsigned long long)fi.nFileIndexHigh << 32) | fi.nFileIndexLow;

    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(L"Z:\\proc\\self\\fdinfo\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;

    int found = 0;
    do {
        if (fd.cFileName[0] < L'0' || fd.cFileName[0] > L'9') continue;
        WCHAR p[64];
        swprintf(p, 64, L"Z:\\proc\\self\\fdinfo\\%ls", fd.cFileName);
        HANDLE ih = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        if (ih == INVALID_HANDLE_VALUE) continue;
        char buf[1024];
        DWORD n = 0;
        BOOL ok = ReadFile(ih, buf, sizeof(buf) - 1, &n, NULL);
        CloseHandle(ih);
        if (!ok || !n) continue;
        buf[n] = '\0';

        unsigned long fl = 0;
        unsigned long long ino = 0;
        int got_fl = 0, got_ino = 0;
        char *line = buf;
        while (*line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "flags:", 6) == 0) {
                fl = strtoul(line + 6, NULL, 8);
                got_fl = 1;
            } else if (strncmp(line, "ino:", 4) == 0) {
                ino = strtoull(line + 4, NULL, 10);
                got_ino = 1;
            }
            if (!nl) break;
            line = nl + 1;
        }
        if (got_fl && got_ino && ino == want_ino) {
            *flags_out = fl;
            found = 1;
            break;
        }
    } while (FindNextFileW(f, &fd));

    FindClose(f);
    return found;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE mf = LoadLibraryA("mfplat.dll");
    pMFCreateFile = mf ? (pMFCreateFile_t)(void *)GetProcAddress(mf, "MFCreateFile") : NULL;
    pReOpenFile = (pReOpenFile_t)(void *)GetProcAddress(k32, "ReOpenFile");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    pNtSetInformationFile = (pNtSetInformationFile_t)(void *)GetProcAddress(nt, "NtSetInformationFile");
    pNtWriteFileGather = (pNtWriteFileGather_t)(void *)GetProcAddress(nt, "NtWriteFileGather");

    CHECK(pMFCreateFile && pReOpenFile && pNtQueryInformationFile && pNtSetInformationFile && pNtWriteFileGather,
          "imports mf=%p", (void *)mf);
    if (fails) return 1;

    DWORD pid = GetCurrentProcessId();
    WCHAR dirw[MAX_PATH], path[MAX_PATH];
    swprintf(dirw, MAX_PATH, L"C:\\fl1b_sibs_%lu", (unsigned long)pid);
    CHECK(CreateDirectoryW(dirw, NULL), "CreateDirectoryW err=%lu", GetLastError());

    /* ---- 1. FL-1b: IMFByteStream::Flush() error propagation ---- */
    {
        /* 1a. Normal writable file: Flush returns S_OK; after Close returns E_INVALIDARG */
        IMFByteStream_ *bs = NULL;
        ULONG done = 0;
        swprintf(path, MAX_PATH, L"%ls\\mf_ok.bin", dirw);
        HRESULT hr = pMFCreateFile(MF_ACCESSMODE_READWRITE_, MF_OPENMODE_DELETE_IF_EXIST_, 0, path, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFile normal hr=%#lx", (unsigned long)hr);
        if (bs) {
            hr = bs->vtbl->Write(bs, (const BYTE *)"hello-mf", 8, &done);
            CHECK(hr == S_OK && done == 8, "MF Write normal hr=%#lx done=%lu", (unsigned long)hr, done);
            hr = bs->vtbl->Flush(bs);
            CHECK(hr == S_OK, "MF Flush normal hr=%#lx", (unsigned long)hr);
            hr = bs->vtbl->Close(bs);
            CHECK(hr == S_OK, "MF Close normal hr=%#lx", (unsigned long)hr);
            hr = bs->vtbl->Flush(bs);
            CHECK(hr == E_INVALIDARG, "MF Flush after Close hr=%#lx want E_INVALIDARG", (unsigned long)hr);
            bs->vtbl->Release(bs);
        }
        DeleteFileW(path);

        /* 1b. ENOSPC on fdatasync (syncfail.so matches tt_syncfail_full) -> 0x80070070 */
        bs = NULL;
        swprintf(path, MAX_PATH, L"%ls\\tt_syncfail_full_mf.bin", dirw);
        hr = pMFCreateFile(MF_ACCESSMODE_WRITE_, MF_OPENMODE_DELETE_IF_EXIST_, 0, path, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFile full hr=%#lx", (unsigned long)hr);
        if (bs) {
            done = 0;
            hr = bs->vtbl->Write(bs, (const BYTE *)"diskfull", 8, &done);
            CHECK(hr == S_OK && done == 8, "MF Write full hr=%#lx", (unsigned long)hr);
            hr = bs->vtbl->Flush(bs);
            CHECK(hr == (HRESULT)0x80070070u,
                  "MF Flush ENOSPC got %#lx want 0x80070070 (ERROR_DISK_FULL)", (unsigned long)hr);
            bs->vtbl->Close(bs);
            bs->vtbl->Release(bs);
        }
        DeleteFileW(path);

        /* 1c. EIO on fdatasync (syncfail.so matches tt_syncfail_io) -> 0x8007045D */
        bs = NULL;
        swprintf(path, MAX_PATH, L"%ls\\tt_syncfail_io_mf.bin", dirw);
        hr = pMFCreateFile(MF_ACCESSMODE_READWRITE_, MF_OPENMODE_DELETE_IF_EXIST_, 0, path, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFile io hr=%#lx", (unsigned long)hr);
        if (bs) {
            done = 0;
            hr = bs->vtbl->Write(bs, (const BYTE *)"ioerr!!!", 8, &done);
            CHECK(hr == S_OK && done == 8, "MF Write io hr=%#lx", (unsigned long)hr);
            hr = bs->vtbl->Flush(bs);
            CHECK(hr == (HRESULT)0x8007045Du,
                  "MF Flush EIO got %#lx want 0x8007045D (ERROR_IO_DEVICE)", (unsigned long)hr);
            bs->vtbl->Close(bs);
            bs->vtbl->Release(bs);
        }

        /* 1d. Read-only MFCreateFile on tt_syncfail_io_mf.bin: Flush skips fdatasync -> S_OK */
        bs = NULL;
        hr = pMFCreateFile(MF_ACCESSMODE_READ_, MF_OPENMODE_FAIL_IF_NOT_EXIST_, 0, path, &bs);
        CHECK(hr == S_OK && bs != NULL, "MFCreateFile ro hr=%#lx", (unsigned long)hr);
        if (bs) {
            hr = bs->vtbl->Flush(bs);
            CHECK(hr == S_OK, "MF Flush ro got %#lx want S_OK", (unsigned long)hr);
            bs->vtbl->Close(bs);
            bs->vtbl->Release(bs);
        }
        DeleteFileW(path);
    }

    /* ---- 2. KR3-5-SIB1: ReOpenFile with FILE_FLAG_WRITE_THROUGH ---- */
    {
        const DWORD all_share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        swprintf(path, MAX_PATH, L"%ls\\reopen_wt.dat", dirw);
        HANDLE h_plain = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, all_share, NULL,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h_plain != INVALID_HANDLE_VALUE, "CreateFileW plain err=%lu", GetLastError());
        if (h_plain != INVALID_HANDLE_VALUE) {
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h_plain, &fl) && (fl & LINUX_O_DSYNC) == 0,
                  "plain open should not have O_DSYNC (flags=0%lo)", fl);

            /* 2a. ReOpenFile WITH FILE_FLAG_WRITE_THROUGH -> O_DSYNC + mode 0x22 */
            HANDLE h_wt = pReOpenFile(h_plain, GENERIC_READ | GENERIC_WRITE, all_share, FILE_FLAG_WRITE_THROUGH);
            CHECK(h_wt != INVALID_HANDLE_VALUE, "ReOpenFile WT err=%lu", GetLastError());
            CloseHandle(h_plain);
            if (h_wt != INVALID_HANDLE_VALUE) {
                NTSTATUS_ qst = -1;
                ULONG m = query_mode(h_wt, &qst);
                CHECK(qst == 0 && m == 0x22u, "ReOpenFile WT mode st=%#lx m=%#lx", (long)qst, m);
                fl = 0;
                CHECK(fdinfo_flags_for_handle(h_wt, &fl), "fdinfo ReOpenFile WT");
                CHECK((fl & LINUX_O_DSYNC) != 0, "ReOpenFile WT missing O_DSYNC (flags=0%lo)", fl);
                DWORD wr = 0;
                CHECK(WriteFile(h_wt, "reopenwt", 8, &wr, NULL) && wr == 8,
                      "WriteFile ReOpenFile WT err=%lu", GetLastError());

                /* 2b. ReOpenFile WITH FILE_FLAG_OVERLAPPED | FILE_FLAG_WRITE_THROUGH -> O_DSYNC + mode 0x02 */
                HANDLE h_ovl = pReOpenFile(h_wt, GENERIC_READ | GENERIC_WRITE, all_share,
                                           FILE_FLAG_OVERLAPPED | FILE_FLAG_WRITE_THROUGH);
                CHECK(h_ovl != INVALID_HANDLE_VALUE, "ReOpenFile ovl WT err=%lu", GetLastError());
                CloseHandle(h_wt);
                if (h_ovl != INVALID_HANDLE_VALUE) {
                    m = query_mode(h_ovl, &qst);
                    CHECK(qst == 0 && m == 0x02u, "ReOpenFile ovl WT mode st=%#lx m=%#lx", (long)qst, m);
                    fl = 0;
                    CHECK(fdinfo_flags_for_handle(h_ovl, &fl) && (fl & LINUX_O_DSYNC) != 0,
                          "ReOpenFile ovl WT missing O_DSYNC (flags=0%lo)", fl);

                    /* 2c. ReOpenFile read-only WITH FILE_FLAG_WRITE_THROUGH -> O_DSYNC + mode 0x22 */
                    HANDLE h_ro = pReOpenFile(h_ovl, GENERIC_READ, all_share, FILE_FLAG_WRITE_THROUGH);
                    CHECK(h_ro != INVALID_HANDLE_VALUE, "ReOpenFile ro WT err=%lu", GetLastError());
                    CloseHandle(h_ovl);
                    if (h_ro != INVALID_HANDLE_VALUE) {
                        m = query_mode(h_ro, &qst);
                        CHECK(qst == 0 && m == 0x22u, "ReOpenFile ro WT mode st=%#lx m=%#lx", (long)qst, m);
                        fl = 0;
                        CHECK(fdinfo_flags_for_handle(h_ro, &fl) && (fl & LINUX_O_DSYNC) != 0,
                              "ReOpenFile ro WT missing O_DSYNC (flags=0%lo)", fl);

                        /* 2d. ReOpenFile WITHOUT FILE_FLAG_WRITE_THROUGH -> O_DSYNC cleared, mode 0x20 */
                        HANDLE h_back = pReOpenFile(h_ro, GENERIC_READ | GENERIC_WRITE, all_share, 0);
                        CHECK(h_back != INVALID_HANDLE_VALUE, "ReOpenFile plain err=%lu", GetLastError());
                        CloseHandle(h_ro);
                        if (h_back != INVALID_HANDLE_VALUE) {
                            m = query_mode(h_back, &qst);
                            CHECK(qst == 0 && m == 0x20u, "ReOpenFile plain mode st=%#lx m=%#lx", (long)qst, m);
                            fl = 0;
                            CHECK(fdinfo_flags_for_handle(h_back, &fl) && (fl & LINUX_O_DSYNC) == 0,
                                  "ReOpenFile plain inherited O_DSYNC (flags=0%lo)", fl);
                            CloseHandle(h_back);
                        }
                    }
                }
            }
        }
        DeleteFileW(path);

        /* 2e. ReOpenFile on NUL WITH FILE_FLAG_WRITE_THROUGH: succeeds without O_DSYNC */
        HANDLE h_nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, all_share, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h_nul != INVALID_HANDLE_VALUE, "CreateFileW NUL err=%lu", GetLastError());
        if (h_nul != INVALID_HANDLE_VALUE) {
            HANDLE h_nul2 = pReOpenFile(h_nul, GENERIC_READ | GENERIC_WRITE, all_share, FILE_FLAG_WRITE_THROUGH);
            CHECK(h_nul2 != INVALID_HANDLE_VALUE, "ReOpenFile NUL WT err=%lu", GetLastError());
            CloseHandle(h_nul);
            if (h_nul2 != INVALID_HANDLE_VALUE) {
                NTSTATUS_ qst = -1;
                ULONG m = query_mode(h_nul2, &qst);
                CHECK(qst == 0 && m == 0x22u, "ReOpenFile NUL WT mode st=%#lx m=%#lx", (long)qst, m);
                DWORD wr = 0;
                CHECK(WriteFile(h_nul2, "nul!", 4, &wr, NULL) && wr == 4,
                      "WriteFile ReOpenFile NUL WT err=%lu", GetLastError());
                CloseHandle(h_nul2);
            }
        }
    }

    /* ---- 3. KR3-5-SIB2: NtWriteFileGather post-open dynamic FILE_WRITE_THROUGH ---- */
    {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc page");
        if (page) {
            memset(page, 0xA5, 4096);
            FILE_SEG_ELEM_ segs[2];
            memset(segs, 0, sizeof segs);
            segs[0].Buffer = page;
            LARGE_INTEGER off;
            off.QuadPart = 0;
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL, "CreateEventW");

            /* 3a. tt_syncfail_full_wfg.bin: plain -> OK; post-open WT -> STATUS_DISK_FULL; cleared -> OK */
            swprintf(path, MAX_PATH, L"%ls\\tt_syncfail_full_wfg.bin", dirw);
            HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                   FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW wfg full err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                IO_STATUS_BLOCK_ iosb;
                memset(&iosb, 0xCC, sizeof iosb);
                NTSTATUS_ st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK(st == 0 && iosb.u.Status == 0 && iosb.Information == 4096,
                      "wfg before dyn-wt st=%#lx iosb=%#lx info=%lu",
                      (long)st, (long)iosb.u.Status, (unsigned long)iosb.Information);

                CHECK(set_mode(h, 0x02u) == 0 && query_mode(h, NULL) == 0x0Au,
                      "set_mode dyn-wt mode=%#lx", query_mode(h, NULL));
                SetEvent(ev);
                memset(&iosb, 0xCC, sizeof iosb);
                st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK((ULONG)st == 0xC000007Fu,
                      "wfg dyn-wt ENOSPC got %#lx want 0xC000007F (STATUS_DISK_FULL)", (unsigned long)st);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT,
                      "wfg dyn-wt error should not signal event");

                CHECK(set_mode(h, 0x00u) == 0 && query_mode(h, NULL) == 0x08u,
                      "clear dyn-wt mode=%#lx", query_mode(h, NULL));
                memset(&iosb, 0xCC, sizeof iosb);
                st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK(st == 0 && iosb.u.Status == 0 && iosb.Information == 4096,
                      "wfg after clearing dyn-wt st=%#lx", (long)st);
                CloseHandle(h);
            }
            DeleteFileW(path);

            /* 3b. tt_syncfail_io_wfg.bin: post-open WT -> STATUS_IO_DEVICE_ERROR (0xC0000185) */
            swprintf(path, MAX_PATH, L"%ls\\tt_syncfail_io_wfg.bin", dirw);
            h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW wfg io err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                CHECK(set_mode(h, 0x02u) == 0, "set_mode wfg io");
                IO_STATUS_BLOCK_ iosb;
                memset(&iosb, 0xCC, sizeof iosb);
                NTSTATUS_ st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK((ULONG)st == 0xC0000185u,
                      "wfg dyn-wt EIO got %#lx want 0xC0000185 (STATUS_IO_DEVICE_ERROR)", (unsigned long)st);
                CloseHandle(h);
            }
            DeleteFileW(path);

            /* 3c. Normal file with post-open WT -> succeeds and signals event */
            swprintf(path, MAX_PATH, L"%ls\\wfg_ok.bin", dirw);
            h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW wfg ok err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                CHECK(set_mode(h, 0x02u) == 0, "set_mode wfg ok");
                ResetEvent(ev);
                IO_STATUS_BLOCK_ iosb;
                memset(&iosb, 0, sizeof iosb);
                NTSTATUS_ st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK(st == 0 && iosb.u.Status == 0 && iosb.Information == 4096,
                      "wfg dyn-wt normal st=%#lx info=%lu", (long)st, (unsigned long)iosb.Information);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "wfg dyn-wt normal event signaled");
                CloseHandle(h);
            }
            DeleteFileW(path);

            /* 3d. Open-time FILE_FLAG_WRITE_THROUGH already sets O_DSYNC -> no redundant fdatasync */
            swprintf(path, MAX_PATH, L"%ls\\tt_syncfail_io_wfg_dsync.bin", dirw);
            h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW wfg dsync err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                unsigned long fl = 0;
                CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                      "wfg open-time WT missing O_DSYNC (flags=0%lo)", fl);
                IO_STATUS_BLOCK_ iosb;
                memset(&iosb, 0, sizeof iosb);
                NTSTATUS_ st = pNtWriteFileGather(h, ev, NULL, NULL, &iosb, segs, 4096, &off, NULL);
                CHECK(st == 0 && iosb.u.Status == 0 && iosb.Information == 4096,
                      "wfg open-time O_DSYNC should not call redundant fdatasync (st=%#lx)", (long)st);
                CloseHandle(h);
            }
            DeleteFileW(path);

            if (ev) CloseHandle(ev);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    RemoveDirectoryW(dirw);

    if (fails) {
        printf("TEST_P1_FL1B_SIBS_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P1_FL1B_SIBS_1440 OK\n");
    return 0;
}
