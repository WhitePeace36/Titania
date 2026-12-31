/*
 * Regression tests for PerfHunt 1 Lock/Stall Sibling P1-P2 fixes (w1440-sib-ph1-lck1):
 *   - SIB-PH1-LCK-01: clipboard.cpp OpenClipboard/CloseClipboard/SetClipboardData off-lock gates
 *   - SIB-PH1-LCK-03: credman.cpp off-lock CredWrite/Read/Enumerate/Delete + session init
 *   - SIB-PH1-LCK-04: devenum.cpp sync_nodes UnwindUndo + tt_devenum_ensure_pnp_registry off-lock
 *   - SIB-PH1-LCK-05 + SIB-PH1-CAP-08: ntdll.cpp NtQueryDirectoryFile off-lock scan + symlink literal fast path + dir FD reuse
 *   - SIB-PH1-LCK-07: msi_ext.cpp MsiDatabaseExportW, kernel32_p3_ext.cpp DefineDosDeviceW, crypt_msg.cpp DPAPI key off-lock
 *   - SIB-PH1-LCK-08: atom.cpp shared_map_slow off-lock init
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincred.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_T;

typedef struct _IO_STATUS_BLOCK_T {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef struct _FILE_NAMES_INFORMATION_T {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    ULONG FileNameLength;
    WCHAR FileName[1];
} FILE_NAMES_INFORMATION_T;

typedef NTSTATUS (NTAPI *PFN_NtQueryDirectoryFile)(
    HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
    IO_STATUS_BLOCK_T *IoStatusBlock, PVOID FileInformation, ULONG Length,
    ULONG FileInformationClass, BOOLEAN ReturnSingleEntry,
    UNICODE_STRING_T *FileName, BOOLEAN RestartScan);

typedef UINT (WINAPI *PFN_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *PFN_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *PFN_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *PFN_MsiDatabaseExportW)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiCloseHandle)(DWORD);
typedef DWORD (WINAPI *PFN_MsiCreateRecord)(UINT);
typedef UINT (WINAPI *PFN_MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiRecordSetStreamW)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
typedef UINT (WINAPI *PFN_MsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *PFN_MsiSummaryInfoPersist)(DWORD);
typedef UINT (WINAPI *PFN_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *PFN_MsiApplyPatchW)(LPCWSTR, LPCWSTR, INT, LPCWSTR);

static volatile LONG g_stop_susp = 0;

typedef struct {
    HANDLE targets[4];
    int count;
} SuspArgs;

static DWORD WINAPI susp_thread(LPVOID p)
{
    SuspArgs *a = (SuspArgs *)p;
    while (!InterlockedCompareExchange(&g_stop_susp, 0, 0)) {
        for (int i = 0; i < a->count; i++) {
            if (a->targets[i]) {
                DWORD r = SuspendThread(a->targets[i]);
                if (r != (DWORD)-1) {
                    Sleep(0);
                    ResumeThread(a->targets[i]);
                }
            }
        }
        Sleep(1);
    }
    return 0;
}

/* ---- 1. SIB-PH1-LCK-08: Global atom concurrent cold-init ---- */
static DWORD WINAPI atom_worker(LPVOID p)
{
    int id = (int)(INT_PTR)p;
    WCHAR name[64];
    for (int i = 0; i < 40; i++) {
        swprintf(name, 64, L"TitaniaSibAtom_%d_%d", id, i);
        ATOM a = GlobalAddAtomW(name);
        if (!a) return 1;
        ATOM f = GlobalFindAtomW(name);
        if (f != a) return 2;
        WCHAR got[64] = {0};
        UINT len = GlobalGetAtomNameW(a, got, 64);
        if (len == 0 || _wcsicmp(got, name) != 0) return 3;
        if (GlobalDeleteAtom(a) != 0) return 4;
    }
    return 0;
}

static void test_atoms(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, atom_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "atom CreateThread %d", i);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 10000);
    CHECK(w == WAIT_OBJECT_0, "atom threads wait rc=%lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "atom worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

/* ---- 2. SIB-PH1-LCK-01: Clipboard open/reopen/set/close + suspend stress ---- */
static DWORD WINAPI clip_worker(LPVOID p)
{
    int id = (int)(INT_PTR)p;
    for (int i = 0; i < 30; i++) {
        /* SetClipboardData when closed must fail cleanly via shm_read_hdr off clip_lock */
        if (i % 5 == 0) {
            SetLastError(0);
            HANDLE bad = SetClipboardData(CF_UNICODETEXT, NULL);
            if (bad != NULL) return 10;
        }
        if (OpenClipboard(NULL)) {
            /* Test re-open (again == true path) without raw unlock/relock */
            if (!OpenClipboard(NULL)) { CloseClipboard(); return 11; }
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 32);
            if (hg) {
                WCHAR *buf = (WCHAR *)GlobalLock(hg);
                if (buf) {
                    swprintf(buf, 16, L"C_%d_%d", id, i);
                    GlobalUnlock(hg);
                    if (!SetClipboardData(CF_UNICODETEXT, hg)) GlobalFree(hg);
                } else {
                    GlobalFree(hg);
                }
            }
            CloseClipboard();
        }
        (void)IsClipboardFormatAvailable(CF_UNICODETEXT);
    }
    return 0;
}

static void test_clipboard(void)
{
    /* Verify basic single-thread round-trip (including re-open) */
    CHECK(OpenClipboard(NULL), "OpenClipboard(NULL) first");
    CHECK(OpenClipboard(NULL), "OpenClipboard(NULL) reopen");
    CHECK(EmptyClipboard(), "EmptyClipboard");
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 32);
    CHECK(hg != NULL, "GlobalAlloc");
    if (hg) {
        WCHAR *s = (WCHAR *)GlobalLock(hg);
        wcscpy(s, L"hello_lck01");
        GlobalUnlock(hg);
        CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData");
    }
    CHECK(CloseClipboard(), "CloseClipboard");
    CHECK(OpenClipboard(NULL), "OpenClipboard verify");
    HANDLE got = GetClipboardData(CF_UNICODETEXT);
    CHECK(got != NULL, "GetClipboardData");
    if (got) {
        const WCHAR *s = (const WCHAR *)GlobalLock(got);
        CHECK(s && wcscmp(s, L"hello_lck01") == 0, "clipboard text mismatch");
        if (s) GlobalUnlock(got);
    }
    CHECK(CloseClipboard(), "CloseClipboard verify");

    /* Concurrent threads + suspender */
    HANDLE th[3];
    SuspArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.count = 3;
    InterlockedExchange(&g_stop_susp, 0);
    for (int i = 0; i < 3; i++) {
        th[i] = CreateThread(NULL, 0, clip_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        sa.targets[i] = th[i];
    }
    HANDLE sth = CreateThread(NULL, 0, susp_thread, &sa, 0, NULL);
    DWORD w = WaitForMultipleObjects(3, th, TRUE, 15000);
    InterlockedExchange(&g_stop_susp, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CHECK(w == WAIT_OBJECT_0, "clipboard stress wait rc=%lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "clipboard worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

/* ---- 3. SIB-PH1-LCK-03: CredMan concurrent read/write/preserve/delete + suspend ---- */
static DWORD WINAPI cred_worker(LPVOID p)
{
    int id = (int)(INT_PTR)p;
    WCHAR target[64];
    swprintf(target, 64, L"TitaniaSibCred_%d", id);
    for (int i = 0; i < 6; i++) {
        char secret[32];
        snprintf(secret, sizeof secret, "sec_%d_%d", id, i);
        CREDENTIALW c;
        memset(&c, 0, sizeof c);
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = target;
        c.CredentialBlobSize = (DWORD)strlen(secret);
        c.CredentialBlob = (LPBYTE)secret;
        c.Persist = (i & 1) ? CRED_PERSIST_LOCAL_MACHINE : CRED_PERSIST_SESSION;
        c.UserName = (LPWSTR)L"user1";
        if (!CredWriteW(&c, 0)) return 20;

        /* Test CRED_PRESERVE_CREDENTIAL_BLOB */
        c.CredentialBlobSize = 0;
        c.CredentialBlob = NULL;
        c.Comment = (LPWSTR)L"updated";
        if (!CredWriteW(&c, CRED_PRESERVE_CREDENTIAL_BLOB)) return 21;

        PCREDENTIALW rd = NULL;
        if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &rd) || !rd) return 22;
        int match = (rd->CredentialBlobSize == strlen(secret) &&
                     memcmp(rd->CredentialBlob, secret, rd->CredentialBlobSize) == 0);
        CredFree(rd);
        if (!match) return 23;

        DWORD cnt = 0;
        PCREDENTIALW *list = NULL;
        if (CredEnumerateW(L"TitaniaSibCred_*", 0, &cnt, &list)) {
            CredFree(list);
        }
        if (!CredDeleteW(target, CRED_TYPE_GENERIC, 0)) return 24;
    }
    return 0;
}

static void test_credman(void)
{
    HANDLE th[3];
    SuspArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.count = 3;
    InterlockedExchange(&g_stop_susp, 0);
    for (int i = 0; i < 3; i++) {
        th[i] = CreateThread(NULL, 0, cred_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        sa.targets[i] = th[i];
    }
    HANDLE sth = CreateThread(NULL, 0, susp_thread, &sa, 0, NULL);
    DWORD w = WaitForMultipleObjects(3, th, TRUE, 15000);
    InterlockedExchange(&g_stop_susp, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CHECK(w == WAIT_OBJECT_0, "credman stress wait rc=%lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "credman worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

/* ---- 4. SIB-PH1-LCK-04: DevEnum PnP registry + sync_nodes + suspend ---- */
static DWORD WINAPI devenum_worker(LPVOID p)
{
    (void)p;
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\ControlSet001\\Enum\\ACPI\\PNP0A08\\0", 0, KEY_READ, &hk);
    if (rc != ERROR_SUCCESS || !hk) return 30;
    WCHAR val[128] = {0};
    DWORD cb = sizeof val, typ = 0;
    rc = RegQueryValueExW(hk, L"Class", NULL, &typ, (LPBYTE)val, &cb);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || _wcsicmp(val, L"System") != 0) return 31;

    HDEVINFO di = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (di == INVALID_HANDLE_VALUE) return 32;
    SP_DEVINFO_DATA did;
    did.cbSize = sizeof did;
    BOOL any = SetupDiEnumDeviceInfo(di, 0, &did);
    SetupDiDestroyDeviceInfoList(di);
    return any ? 0 : 33;
}

static void test_devenum(void)
{
    HANDLE th[3];
    SuspArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.count = 3;
    InterlockedExchange(&g_stop_susp, 0);
    for (int i = 0; i < 3; i++) {
        th[i] = CreateThread(NULL, 0, devenum_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        sa.targets[i] = th[i];
    }
    HANDLE sth = CreateThread(NULL, 0, susp_thread, &sa, 0, NULL);
    DWORD w = WaitForMultipleObjects(3, th, TRUE, 15000);
    InterlockedExchange(&g_stop_susp, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CHECK(w == WAIT_OBJECT_0, "devenum stress wait rc=%lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "devenum worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

/* ---- 5. SIB-PH1-LCK-05 + SIB-PH1-CAP-08: NtQueryDirectoryFile off-lock scan + symlink literal fast path ---- */
typedef struct {
    PFN_NtQueryDirectoryFile fn;
    HANDLE hdir;
} DirStressArgs;

static DWORD WINAPI dir_stress_worker(LPVOID p)
{
    DirStressArgs *a = (DirStressArgs *)p;
    BYTE buf[4096];
    for (int i = 0; i < 20; i++) {
        IO_STATUS_BLOCK_T iosb;
        memset(&iosb, 0, sizeof iosb);
        NTSTATUS st = a->fn(a->hdir, NULL, NULL, NULL, &iosb, buf, sizeof buf,
                            12 /* FileNamesInformation */, FALSE, NULL, TRUE);
        if (st != 0) return 40;
    }
    return 0;
}

static void test_nt_query_dir(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    PFN_NtQueryDirectoryFile pNtQueryDir = hnt ? (PFN_NtQueryDirectoryFile)GetProcAddress(hnt, "NtQueryDirectoryFile") : NULL;
    CHECK(pNtQueryDir != NULL, "GetProcAddress NtQueryDirectoryFile");
    if (!pNtQueryDir) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], lpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%ls\\tt_sib_lck05_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    swprintf(fpath, MAX_PATH, L"%ls\\AlphaFile.txt", dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create AlphaFile.txt");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "abc", 3, &wr, NULL);
        /* Also test NtQueryDirectoryFile on a non-directory handle (ENOTDIR fallback -> STATUS_INVALID_PARAMETER) */
        BYTE fbuf[256];
        IO_STATUS_BLOCK_T fiosb;
        UNICODE_STRING_T fmask;
        WCHAR fm[] = L"AlphaFile.txt";
        fmask.Buffer = fm;
        fmask.Length = (USHORT)(wcslen(fm) * sizeof(WCHAR));
        fmask.MaximumLength = fmask.Length + sizeof(WCHAR);
        NTSTATUS fst = pNtQueryDir(hf, NULL, NULL, NULL, &fiosb, fbuf, sizeof fbuf, 12, TRUE, &fmask, TRUE);
        CHECK(fst == (NTSTATUS)0xC000000D, "NtQueryDirectoryFile on file handle expected STATUS_INVALID_PARAMETER, got 0x%08lX", (unsigned long)fst);
        CloseHandle(hf);
    }

    /* Populate 150 filler files so scans exercise real directory iteration & sort */
    for (int i = 0; i < 150; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\item_%03d.dat", dir, i);
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    /* Create a symlink to AlphaFile.txt and query it via exact + different-case literal mask */
    swprintf(lpath, MAX_PATH, L"%ls\\SymLinkOne.txt", dir);
    BOOL sym_ok = CreateSymbolicLinkW(lpath, fpath, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */);
    if (!sym_ok) sym_ok = CreateSymbolicLinkW(lpath, fpath, 0);
    CHECK(sym_ok, "CreateSymbolicLinkW err=%lu", (unsigned long)GetLastError());

    HANDLE hdir = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "open temp dir err=%lu", (unsigned long)GetLastError());
    if (hdir != INVALID_HANDLE_VALUE) {
        BYTE buf[1024];
        IO_STATUS_BLOCK_T iosb;
        UNICODE_STRING_T us;

        /* 1. Exact-case literal symlink query */
        WCHAR m1[] = L"SymLinkOne.txt";
        us.Buffer = m1; us.Length = (USHORT)(wcslen(m1) * 2); us.MaximumLength = us.Length + 2;
        memset(&iosb, 0, sizeof iosb);
        NTSTATUS st = pNtQueryDir(hdir, NULL, NULL, NULL, &iosb, buf, sizeof buf, 12, TRUE, &us, TRUE);
        CHECK(st == 0, "literal symlink exact query st=0x%08lX", (unsigned long)st);
        if (st == 0) {
            FILE_NAMES_INFORMATION_T *fni = (FILE_NAMES_INFORMATION_T *)buf;
            CHECK(fni->FileNameLength == wcslen(m1) * 2 && wcsncmp(fni->FileName, m1, wcslen(m1)) == 0,
                  "literal symlink exact name mismatch");
        }

        /* 2. Case-insensitive literal symlink query -> must return actual on-disk casing */
        WCHAR m2[] = L"symlinkone.TXT";
        us.Buffer = m2; us.Length = (USHORT)(wcslen(m2) * 2); us.MaximumLength = us.Length + 2;
        memset(&iosb, 0, sizeof iosb);
        st = pNtQueryDir(hdir, NULL, NULL, NULL, &iosb, buf, sizeof buf, 12, TRUE, &us, TRUE);
        CHECK(st == 0, "literal symlink ci query st=0x%08lX", (unsigned long)st);
        if (st == 0) {
            FILE_NAMES_INFORMATION_T *fni = (FILE_NAMES_INFORMATION_T *)buf;
            CHECK(fni->FileNameLength == wcslen(m1) * 2 && wcsncmp(fni->FileName, m1, wcslen(m1)) == 0,
                  "literal symlink ci spelling mismatch");
        }

        /* 3. Nonexistent literal query -> STATUS_NO_SUCH_FILE or STATUS_NO_MORE_FILES on restart */
        WCHAR m3[] = L"DefinitelyMissing_999.txt";
        us.Buffer = m3; us.Length = (USHORT)(wcslen(m3) * 2); us.MaximumLength = us.Length + 2;
        memset(&iosb, 0, sizeof iosb);
        st = pNtQueryDir(hdir, NULL, NULL, NULL, &iosb, buf, sizeof buf, 12, TRUE, &us, TRUE);
        CHECK(st == (NTSTATUS)0x80000006 /* STATUS_NO_MORE_FILES */ || st == (NTSTATUS)0xC000000F /* STATUS_NO_SUCH_FILE */,
              "missing literal query st=0x%08lX", (unsigned long)st);

        /* 4. Concurrent full directory scans on shared handle + suspender */
        HANDLE hdir2 = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hdir2 != INVALID_HANDLE_VALUE, "open temp dir2 err=%lu", (unsigned long)GetLastError());
        if (hdir2 != INVALID_HANDLE_VALUE) {
            DirStressArgs dsa = { pNtQueryDir, hdir2 };
            HANDLE th[3];
            SuspArgs sa;
            memset(&sa, 0, sizeof sa);
            sa.count = 3;
            InterlockedExchange(&g_stop_susp, 0);
            for (int i = 0; i < 3; i++) {
                th[i] = CreateThread(NULL, 0, dir_stress_worker, &dsa, 0, NULL);
                sa.targets[i] = th[i];
            }
            HANDLE sth = CreateThread(NULL, 0, susp_thread, &sa, 0, NULL);
            DWORD w = WaitForMultipleObjects(3, th, TRUE, 15000);
            InterlockedExchange(&g_stop_susp, 1);
            if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
            CHECK(w == WAIT_OBJECT_0, "dir stress wait rc=%lu", (unsigned long)w);
            for (int i = 0; i < 3; i++) {
                DWORD ec = 99;
                GetExitCodeThread(th[i], &ec);
                CHECK(ec == 0, "dir worker %d exit=%lu", i, (unsigned long)ec);
                CloseHandle(th[i]);
            }
            CloseHandle(hdir2);
        }
        CloseHandle(hdir);
    }

    /* Cleanup temp directory */
    DeleteFileW(lpath);
    DeleteFileW(fpath);
    for (int i = 0; i < 150; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\item_%03d.dat", dir, i);
        DeleteFileW(p);
    }
    RemoveDirectoryW(dir);
}

/* ---- 6. SIB-PH1-LCK-07: DefineDosDeviceW, DPAPI key, MsiDatabaseExportW off-lock ---- */
static DWORD WINAPI dosdev_dpapi_worker(LPVOID p)
{
    int id = (int)(INT_PTR)p;
    WCHAR dev[64], tgt[128], out[256];
    swprintf(dev, 64, L"TitaniaSibDev_%d", id);
    swprintf(tgt, 128, L"C:\\Windows");
    for (int i = 0; i < 10; i++) {
        if (!DefineDosDeviceW(0, dev, tgt)) return 50;
        DWORD n = QueryDosDeviceW(dev, out, 256);
        if (n == 0) return 51;
        if (!DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL)) return 52;
    }

    /* DPAPI CryptProtectData / CryptUnprotectData (exercises dpapi_key() off-lock) */
    BYTE plain[16] = "dpapi_offlock!!";
    DATA_BLOB inb = { sizeof plain, plain }, enc = {0, NULL}, dec = {0, NULL};
    if (!CryptProtectData(&inb, L"sib", NULL, NULL, NULL, 0, &enc)) return 53;
    if (!CryptUnprotectData(&enc, NULL, NULL, NULL, NULL, 0, &dec)) { LocalFree(enc.pbData); return 54; }
    int ok = (dec.cbData == sizeof plain && memcmp(dec.pbData, plain, sizeof plain) == 0);
    LocalFree(enc.pbData);
    LocalFree(dec.pbData);
    return ok ? 0 : 55;
}

static void test_lck07(void)
{
    HANDLE th[3];
    SuspArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.count = 3;
    InterlockedExchange(&g_stop_susp, 0);
    for (int i = 0; i < 3; i++) {
        th[i] = CreateThread(NULL, 0, dosdev_dpapi_worker, (LPVOID)(INT_PTR)i, 0, NULL);
        sa.targets[i] = th[i];
    }
    HANDLE sth = CreateThread(NULL, 0, susp_thread, &sa, 0, NULL);
    DWORD w = WaitForMultipleObjects(3, th, TRUE, 15000);
    InterlockedExchange(&g_stop_susp, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CHECK(w == WAIT_OBJECT_0, "dosdev/dpapi stress wait rc=%lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "dosdev/dpapi worker %d exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }

    /* MsiDatabaseExportW off-lock _ForceCodepage + Binary stream export */
    HMODULE hmsi = LoadLibraryW(L"msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary msi.dll");
    if (hmsi) {
        PFN_MsiOpenDatabaseW pOpen = (PFN_MsiOpenDatabaseW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
        PFN_MsiDatabaseOpenViewW pView = (PFN_MsiDatabaseOpenViewW)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
        PFN_MsiViewExecute pExec = (PFN_MsiViewExecute)GetProcAddress(hmsi, "MsiViewExecute");
        PFN_MsiDatabaseExportW pExport = (PFN_MsiDatabaseExportW)GetProcAddress(hmsi, "MsiDatabaseExportW");
        PFN_MsiCloseHandle pClose = (PFN_MsiCloseHandle)GetProcAddress(hmsi, "MsiCloseHandle");
        PFN_MsiCreateRecord pRec = (PFN_MsiCreateRecord)GetProcAddress(hmsi, "MsiCreateRecord");
        PFN_MsiRecordSetStringW pSetStr = (PFN_MsiRecordSetStringW)GetProcAddress(hmsi, "MsiRecordSetStringW");
        PFN_MsiRecordSetStreamW pSetStrm = (PFN_MsiRecordSetStreamW)GetProcAddress(hmsi, "MsiRecordSetStreamW");
        if (pOpen && pView && pExec && pExport && pClose && pRec && pSetStr && pSetStrm) {
            WCHAR tmp[MAX_PATH], dir[MAX_PATH], dbp[MAX_PATH], binp[MAX_PATH], idt1[MAX_PATH], idt2[MAX_PATH], ibdp[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            swprintf(dir, MAX_PATH, L"%ls\\tt_sib_msi_%lu", tmp, (unsigned long)GetCurrentProcessId());
            CreateDirectoryW(dir, NULL);
            swprintf(dbp, MAX_PATH, L"%ls\\test.msi", dir);
            swprintf(binp, MAX_PATH, L"%ls\\src.bin", dir);
            HANDLE hb = CreateFileW(binp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hb != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hb, "MSI_BLOB_DATA_1234", 18, &wr, NULL);
                CloseHandle(hb);
            }
            DWORD hdb = 0;
            UINT r = pOpen(dbp, (LPCWSTR)(INT_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
            CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW r=%u", r);
            if (r == ERROR_SUCCESS && hdb) {
                DWORD hv = 0;
                r = pView(hdb, L"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT PRIMARY KEY `Name`)", &hv);
                CHECK(r == ERROR_SUCCESS, "CREATE TABLE Binary r=%u", r);
                if (hv) { CHECK(pExec(hv, 0) == ERROR_SUCCESS, "exec create"); pClose(hv); }

                hv = 0;
                r = pView(hdb, L"INSERT INTO `Binary` (`Name`, `Data`) VALUES (?, ?)", &hv);
                CHECK(r == ERROR_SUCCESS, "INSERT Binary r=%u", r);
                if (hv) {
                    DWORD hr = pRec(2);
                    pSetStr(hr, 1, L"BlobOne");
                    pSetStrm(hr, 2, binp);
                    CHECK(pExec(hv, hr) == ERROR_SUCCESS, "exec insert");
                    pClose(hr);
                    pClose(hv);
                }

                CHECK(pExport(hdb, L"_ForceCodepage", dir, L"_ForceCodepage.idt") == ERROR_SUCCESS, "export _ForceCodepage");
                CHECK(pExport(hdb, L"Binary", dir, L"Binary.idt") == ERROR_SUCCESS, "export Binary");
                pClose(hdb);

                swprintf(idt1, MAX_PATH, L"%ls\\_ForceCodepage.idt", dir);
                swprintf(idt2, MAX_PATH, L"%ls\\Binary.idt", dir);
                swprintf(ibdp, MAX_PATH, L"%ls\\Binary\\BlobOne.ibd", dir);
                CHECK(GetFileAttributesW(idt1) != INVALID_FILE_ATTRIBUTES, "_ForceCodepage.idt exists");
                CHECK(GetFileAttributesW(idt2) != INVALID_FILE_ATTRIBUTES, "Binary.idt exists");
                HANDLE hi = CreateFileW(ibdp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hi != INVALID_HANDLE_VALUE, "BlobOne.ibd exists");
                if (hi != INVALID_HANDLE_VALUE) {
                    char data[32] = {0};
                    DWORD rd = 0;
                    CHECK(ReadFile(hi, data, sizeof data, &rd, NULL) && rd == 18 && memcmp(data, "MSI_BLOB_DATA_1234", 18) == 0,
                          "BlobOne.ibd content mismatch rd=%lu", (unsigned long)rd);
                    CloseHandle(hi);
                }
                DeleteFileW(ibdp);
                WCHAR sub[MAX_PATH];
                swprintf(sub, MAX_PATH, L"%ls\\Binary", dir);
                RemoveDirectoryW(sub);
                DeleteFileW(idt1);
                DeleteFileW(idt2);
            }
            DeleteFileW(binp);
            DeleteFileW(dbp);
            RemoveDirectoryW(dir);
        }

        /* Review #1 regression: uncompressed admin network-image patch CAB extraction (stable unique_ptr<tt_cab>) */
        PFN_MsiGetSummaryInformationW pGetSi = (PFN_MsiGetSummaryInformationW)GetProcAddress(hmsi, "MsiGetSummaryInformationW");
        PFN_MsiSummaryInfoSetPropertyW pSetSi = (PFN_MsiSummaryInfoSetPropertyW)GetProcAddress(hmsi, "MsiSummaryInfoSetPropertyW");
        PFN_MsiSummaryInfoPersist pPersistSi = (PFN_MsiSummaryInfoPersist)GetProcAddress(hmsi, "MsiSummaryInfoPersist");
        PFN_MsiDatabaseCommit pCommit = (PFN_MsiDatabaseCommit)GetProcAddress(hmsi, "MsiDatabaseCommit");
        PFN_MsiApplyPatchW pApplyPatch = (PFN_MsiApplyPatchW)GetProcAddress(hmsi, "MsiApplyPatchW");
        if (pOpen && pClose && pGetSi && pSetSi && pPersistSi && pCommit && pApplyPatch) {
            WCHAR exe_dir[MAX_PATH] = {0};
            GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
            WCHAR *sl = wcsrchr(exe_dir, L'\\');
            if (sl) *sl = 0;
            WCHAR base_msi[MAX_PATH], patch_msp[MAX_PATH];
            swprintf(base_msi, MAX_PATH, L"%ls\\msp_base.msi", exe_dir);
            swprintf(patch_msp, MAX_PATH, L"%ls\\msp_patch1.msp", exe_dir);
            if (GetFileAttributesW(base_msi) != INVALID_FILE_ATTRIBUTES &&
                GetFileAttributesW(patch_msp) != INVALID_FILE_ATTRIBUTES) {
                WCHAR tmp[MAX_PATH], adir[MAX_PATH], amsi[MAX_PATH], asub[MAX_PATH], la[MAX_PATH], lb[MAX_PATH];
                GetTempPathW(MAX_PATH, tmp);
                swprintf(adir, MAX_PATH, L"%ls\\tt_sib_netimg_%lu", tmp, (unsigned long)GetCurrentProcessId());
                CreateDirectoryW(adir, NULL);
                swprintf(amsi, MAX_PATH, L"%ls\\app.msi", adir);
                CHECK(CopyFileW(base_msi, amsi, FALSE), "copy msp_base.msi for netimg");
                DWORD hdb = 0, hsi = 0;
                CHECK(pOpen(amsi, (LPCWSTR)(INT_PTR)1 /* MSIDBOPEN_TRANSACT */, &hdb) == ERROR_SUCCESS, "open netimg msi");
                if (hdb) {
                    CHECK(pGetSi(hdb, NULL, 1, &hsi) == ERROR_SUCCESS, "get netimg si");
                    if (hsi) {
                        CHECK(pSetSi(hsi, 15, 3 /* VT_I4 */, 4 /* AdminImage uncompressed */, NULL, NULL) == ERROR_SUCCESS, "set admin wc");
                        CHECK(pPersistSi(hsi) == ERROR_SUCCESS, "persist admin si");
                        pClose(hsi);
                    }
                    CHECK(pCommit(hdb) == ERROR_SUCCESS, "commit netimg msi");
                    pClose(hdb);
                }
                swprintf(asub, MAX_PATH, L"%ls\\Titania Patch Test", adir);
                CreateDirectoryW(asub, NULL);
                swprintf(la, MAX_PATH, L"%ls\\a.txt", asub);
                swprintf(lb, MAX_PATH, L"%ls\\b.txt", asub);
                HANDLE ha = CreateFileW(la, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (ha != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(ha, "version 1\r\n", 11, &wr, NULL); CloseHandle(ha); }

                UINT pr = pApplyPatch(patch_msp, amsi, 1 /* INSTALLTYPE_NETWORK_IMAGE */, NULL);
                CHECK(pr == ERROR_SUCCESS, "MsiApplyPatchW(INSTALLTYPE_NETWORK_IMAGE) r=%u", pr);
                char buf[64] = {0};
                DWORD rd = 0;
                HANDLE ra = CreateFileW(la, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(ra != INVALID_HANDLE_VALUE && ReadFile(ra, buf, sizeof buf - 1, &rd, NULL) && rd == 11 && memcmp(buf, "version 2\r\n", 11) == 0,
                      "netimg extracted a.txt mismatch rd=%lu", (unsigned long)rd);
                if (ra != INVALID_HANDLE_VALUE) CloseHandle(ra);
                memset(buf, 0, sizeof buf); rd = 0;
                HANDLE rb = CreateFileW(lb, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(rb != INVALID_HANDLE_VALUE && ReadFile(rb, buf, sizeof buf - 1, &rd, NULL) && rd == 20 && memcmp(buf, "added by the patch\r\n", 20) == 0,
                      "netimg extracted b.txt mismatch rd=%lu", (unsigned long)rd);
                if (rb != INVALID_HANDLE_VALUE) CloseHandle(rb);

                DeleteFileW(la); DeleteFileW(lb); RemoveDirectoryW(asub); DeleteFileW(amsi); RemoveDirectoryW(adir);
            }
        }
        FreeLibrary(hmsi);
    }
}

/* ---- 7. Review #2/#3/#4 regression: TerminateThread during single-flight gates leaves no stuck gate/OFD lock ---- */
static DWORD WINAPI term_victim(LPVOID p)
{
    int kind = (int)(INT_PTR)p;
    for (;;) {
        if (kind == 0) {
            if (OpenClipboard(NULL)) { EmptyClipboard(); CloseClipboard(); }
        } else if (kind == 1) {
            WCHAR out[128];
            DefineDosDeviceW(0, L"TitaniaTermDev", L"C:\\Windows");
            QueryDosDeviceW(L"TitaniaTermDev", out, 128);
            DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"TitaniaTermDev", NULL);
        } else {
            ATOM a = GlobalAddAtomW(L"TitaniaTermAtom");
            if (a) GlobalDeleteAtom(a);
        }
    }
    return 0;
}

static void test_terminate_gates(void)
{
    for (int kind = 0; kind < 3; kind++) {
        for (int iter = 0; iter < 4; iter++) {
            HANDLE h = CreateThread(NULL, 0, term_victim, (LPVOID)(INT_PTR)kind, 0, NULL);
            CHECK(h != NULL, "term_victim CreateThread kind=%d", kind);
            if (h) {
                Sleep(2);
                TerminateThread(h, 1);
                CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "term_victim wait kind=%d", kind);
                CloseHandle(h);
            }
        }
    }
    /* Verify every subsystem gate & OFD lock is still live and deadlock-free after TerminateThread */
    CHECK(OpenClipboard(NULL), "post-term OpenClipboard");
    CHECK(CloseClipboard(), "post-term CloseClipboard");
    CHECK(DefineDosDeviceW(0, L"TitaniaPostTermDev", L"C:\\Windows"), "post-term DefineDosDeviceW add");
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"TitaniaPostTermDev", NULL), "post-term DefineDosDeviceW del");
    ATOM a = GlobalAddAtomW(L"TitaniaPostTermAtom");
    CHECK(a != 0, "post-term GlobalAddAtomW");
    if (a) CHECK(GlobalDeleteAtom(a) == 0, "post-term GlobalDeleteAtom");
}

int main(void)
{
    test_atoms();
    test_clipboard();
    test_credman();
    test_devenum();
    test_nt_query_dir();
    test_lck07();
    test_terminate_gates();
    if (g_fails) {
        fprintf(stderr, "TEST_SIB_PH1_LCK1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_PH1_LCK1_1440 OK\n");
    return 0;
}
