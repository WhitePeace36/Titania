/*
 * sweep113_oracle.c - open file and volume questions of wave 1440 (frame and row format: q1440.h).
 *   volume        a 64 MB NTFS and a FAT32 volume in one virtual disk (diskpart, needs an administrator): what fails
 *                 on a full volume, across volumes, on FAT32, on views whose volume goes away, on a read-only disk
 *   rename, link  MoveFileEx, FileRenameInfo, CreateHardLink, ReplaceFile without a second volume
 *   names         components of 255 and 256 characters
 *   load          LoadLibrary and CreateProcess on files that cannot be read or are no images
 *   commit        more memory than the commit limit; a 32-bit process without address space
 * Only the volume this program made (by its label) is ever filled; the disk is detached and its file deleted at the end.
 */
#include "q1440.h"
#include <aclapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

typedef NTS (WINAPI *ntsec_t)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTS (WINAPI *ntset_t)(HANDLE, Iosb *, void *, ULONG, int);
typedef NTS (WINAPI *ntwrite_t)(HANDLE, HANDLE, void *, void *, Iosb *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTS (WINAPI *ntcreate_t)(HANDLE *, DWORD, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);

static BYTE g_data[0x100000];
static WCHAR *P(int slot, const WCHAR *root, const WCHAR *name)
{
    static WCHAR p[6][700];
    _snwprintf(p[slot], 700, L"%ls\\%ls", root, name);
    return p[slot];
}
static HANDLE mk(const WCHAR *path, DWORD size)
{
    DWORD n;
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    while (h != INVALID_HANDLE_VALUE && size) { DWORD z = size > sizeof g_data ? (DWORD)sizeof g_data : size; if (!WriteFile(h, g_data, z, &n, NULL) || !n) break; size -= n; }
    return h;
}
static void mkc(const WCHAR *path, DWORD size) { HANDLE h = mk(path, size); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
static LONGLONG size_of(const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &d)) return -1;
    return ((LONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
static void privilege(const WCHAR *name)
{
    TOKEN_PRIVILEGES tp;
    HANDLE t;
    tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    if (LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(t);
}
static BOOL rename_to(const WCHAR *from, const WCHAR *to, int cls, DWORD flags)     /* cls 3 FileRenameInfo, 22 FileRenameInfoEx */
{
    static union { BYTE b[sizeof(FILE_RENAME_INFO) + 1400]; FILE_RENAME_INFO ri; } u;
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BOOL r;
    DWORD e;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    memset(&u, 0, sizeof u);
    memcpy(u.b, &flags, 4);
    u.ri.FileNameLength = (DWORD)(wcslen(to) * 2);
    memcpy(u.b + offsetof(FILE_RENAME_INFO, FileName), to, u.ri.FileNameLength + 2);
    r = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)cls, &u, sizeof u);
    e = GetLastError();
    CloseHandle(h);
    SetLastError(e);
    return r;
}

/* ==== the volumes ==== */
static WCHAR g_n[8] = L"Q:", g_f[8] = L"R:", g_vhd[MAX_PATH];
static int is_ours(const WCHAR *drive, const WCHAR *label)
{
    WCHAR r[8], l[64] = L"";
    ULARGE_INTEGER tot;
    _snwprintf(r, 8, L"%ls\\", drive);
    return GetVolumeInformationW(r, l, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(l, label) && GetDiskFreeSpaceExW(r, NULL, &tot, NULL) && tot.QuadPart < (label[5] == L'F' ? 7000ULL : 400ULL) << 20;
}
static DWORD diskpart(const WCHAR *script)
{
    WCHAR f[MAX_PATH], cmd[MAX_PATH + 40];
    char a[1600];
    DWORD n, code = 0xFFFF;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE h = CreateFileW(path_in(f, L"dp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WideCharToMultiByte(CP_ACP, 0, script, -1, a, sizeof a, NULL, NULL);
    WriteFile(h, a, (DWORD)strlen(a), &n, NULL);
    CloseHandle(h);
    _snwprintf(cmd, MAX_PATH + 40, L"diskpart.exe /s \"%ls\"", f);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0x10000 | GetLastError();
    if (WaitForSingleObject(pi.hProcess, 14000)) TerminateProcess(pi.hProcess, 1);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}
/* 0 detach, 1 attach read-only for good; the result is a Win32 error */
static DWORD disk(int attach)
{
    struct { ULONG device; GUID vendor; } type;
    PF(DWORD, (WINAPI *open_))(void *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
    PF(DWORD, (WINAPI *att))(HANDLE, void *, DWORD, ULONG, void *, OVERLAPPED *);
    PF(DWORD, (WINAPI *det))(HANDLE, DWORD, ULONG);
    HMODULE m = LoadLibraryW(L"virtdisk.dll");
    HANDLE h = NULL;
    DWORD e;
    if (!m) return GetLastError();
    open_ = GET(m, "OpenVirtualDisk"); att = GET(m, "AttachVirtualDisk"); det = GET(m, "DetachVirtualDisk");
    memset(&type, 0, sizeof type);
    e = open_(&type, g_vhd, attach ? 0x000D0000 : 0x003F0000, 0, NULL, &h);
    if (e) return 0x10000 | e;
    e = attach ? att(h, NULL, 1 | 4, 0, NULL, NULL) : det(h, 0, 0);
    CloseHandle(h);
    return e;
}
static ULONGLONG free_kb(const WCHAR *drive)
{
    ULARGE_INTEGER a;
    a.QuadPart = 0;
    GetDiskFreeSpaceExW(drive, &a, NULL, NULL);
    return a.QuadPart >> 10;
}
static DWORD fill(const WCHAR *path)       /* until nothing more goes in; returns the last error */
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL);
    DWORD z = sizeof g_data, n, e = 0;
    SetFilePointer(h, 0, NULL, FILE_END);
    while (z >= 512) if (!WriteFile(h, g_data, z, &n, NULL)) { e = GetLastError(); z /= 2; }
    CloseHandle(h);
    return e;
}
static BOOL set_size(HANDLE h, int how, LONGLONG v)
{
    LARGE_INTEGER z;
    z.QuadPart = v;
    if (how == 0) return SetFilePointerEx(h, z, NULL, FILE_BEGIN) && SetEndOfFile(h);
    return SetFileInformationByHandle(h, how == 1 ? FileEndOfFileInfo : FileAllocationInfo, &z, sizeof z);
}
static const char *const g_how[] = { "SetEndOfFile", "FileEndOfFileInfo", "FileAllocationInfo" };
static void put_xp(char *d) { sprintf(d, "params=%lu [%llX, addr=%d, %llX]", g_xn, (unsigned long long)g_xp[0], g_xp[1] != 0, (unsigned long long)g_xp[2]); }

static void grp_volume(int arg)
{
    WCHAR script[900], tmp[MAX_PATH];
    HANDLE h, h2, s;
    DWORD n = 0, code, e;
    int i, k;
    ULONGLONG before, after;
    ntsec_t ncs = GET(g_nt, "NtCreateSection");
    ntset_t nset = GET(g_nt, "NtSetInformationFile");
    ntwrite_t nwr = GET(g_nt, "NtWriteFile");
    LARGE_INTEGER z;
    char x[200];
    (void)arg;
    path_in(g_vhd, L"v.vhdx");
    if (!is_ours(g_n, L"Q1440N")) {
        if ((GetLogicalDrives() >> 16) & 3) { INFO("setup", "drive letters taken"); return; }
        _snwprintf(script, 900, L"create vdisk file=\"%ls\" maximum=6000 type=expandable\r\nselect vdisk file=\"%ls\"\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary size=64\r\n"
                   L"format fs=ntfs quick label=Q1440N\r\nassign letter=Q\r\ncreate partition primary\r\nformat fs=fat32 quick label=Q1440F\r\nassign letter=R\r\n", g_vhd, g_vhd);
        code = diskpart(script);
        for (i = 0; i < 20 && !is_ours(g_n, L"Q1440N"); i++) Sleep(100);
        INFO("setup", "diskpart=%lu ntfs=%d fat32=%d", code, is_ours(g_n, L"Q1440N"), is_ours(g_f, L"Q1440F"));
        if (!is_ours(g_n, L"Q1440N")) return;
    }
    /* --- space reserved or not, on a volume with room --- */
    for (i = 0; i < 3; i++) for (k = 0; k < 2; k++) {
        LONGLONG want;
        if (!CASE("reserve.%s.%s", g_how[i], k ? "more_than_free" : "half_of_free")) continue;
        h = mk(P(0, g_n, L"r.bin"), 5000);
        before = free_kb(g_n);
        want = k ? (LONGLONG)(before << 10) + (1 << 20) : (LONGLONG)(before << 9);
        CALL(set_size(h, i, want));
        after = free_kb(g_n);
        ROW("asked_kb=%lld free_before_kb=%llu taken_kb=%lld", want >> 10, before, (LONGLONG)(before - after));
        CloseHandle(h);
        DeleteFileW(P(0, g_n, L"r.bin"));
    }
    if (CASE("reserve.then_fill")) {       /* half reserved by SetEndOfFile, the rest filled: does a write inside still work? */
        h = mk(P(0, g_n, L"r.bin"), 5000);
        set_size(h, 0, (LONGLONG)(free_kb(g_n) << 9));
        e = fill(P(1, g_n, L"rest.bin"));
        SetFilePointer(h, 0x800000, NULL, FILE_BEGIN);
        CALL(WriteFile(h, g_data, 0x10000, &n, NULL));
        ROW("fill_error=%lu written=%lu", e, n);
        CloseHandle(h);
        DeleteFileW(P(0, g_n, L"r.bin")); DeleteFileW(P(1, g_n, L"rest.bin"));
    }
    if (CASE("partial_write")) {           /* one write larger than the room */
        set_size(h = mk(P(0, g_n, L"r.bin"), 0), 2, (LONGLONG)(free_kb(g_n) << 10) - 300 * 1024);
        h2 = mk(P(1, g_n, L"p.bin"), 0);
        n = 0x5555;
        CALL(WriteFile(h2, g_data, sizeof g_data, &n, NULL));
        ROW("written=%lu file_size=%lld", n, size_of(P(1, g_n, L"p.bin")));
        CloseHandle(h2); CloseHandle(h);
        DeleteFileW(P(0, g_n, L"r.bin")); DeleteFileW(P(1, g_n, L"p.bin"));
    }
    /* --- a full volume --- */
    CreateDirectoryW(P(0, g_n, L"dir"), NULL);
    mkc(P(0, g_n, L"old.bin"), 20000);
    mkc(P(0, g_n, L"src.bin"), 20000);
    mkc(P(0, g_n, L"in.ini"), 0);
    mkc(path_in(tmp, L"big.bin"), 1 << 20);
    {
        HANDLE sp = mk(P(0, g_n, L"sparse.bin"), 0), hv = mk(P(1, g_n, L"view.bin"), 0);
        BYTE *v;
        HKEY app = NULL, sw;
        LONG rr;
        DeviceIoControl(sp, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
        CloseHandle(hv);
        hv = CreateFileW(P(1, g_n, L"view.bin"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);      /* its pages are not in the cache */
        for (i = 0; i < 8; i++) { void *raw = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); WriteFile(hv, raw, 0x100000, &n, NULL); VirtualFree(raw, 0, MEM_RELEASE); }
        CloseHandle(hv);
        rr = RegLoadAppKeyW(P(2, g_n, L"app.hiv"), &app, KEY_ALL_ACCESS, 0, 0);
        e = fill(P(3, g_n, L"fill.bin"));
        INFO("full.start", "app_hive=%ld fill_error=%lu free_kb=%llu", rr, e, free_kb(g_n));
#define REFILL() fill(P(3, g_n, L"fill.bin"))
        h = CreateFileW(P(0, g_n, L"old.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        for (i = 0; i < 3; i++) if (CASE("full.WriteFile.append.%d", i == 0 ? 1 << 20 : i == 1 ? 65536 : 1)) {
            SetFilePointer(h, i == 2 ? 20480 : 0, NULL, i == 2 ? FILE_BEGIN : FILE_END);
            n = 0x5555;
            CALL(WriteFile(h, g_data, i == 0 ? 1 << 20 : i == 1 ? 65536 : 1, &n, NULL));
            ROW("written=%lu size=%lld", n, size_of(P(0, g_n, L"old.bin")));
        }
        if (CASE("full.WriteFile.overwrite")) { SetFilePointer(h, 0, NULL, FILE_BEGIN); CALL(WriteFile(h, g_data, 4096, &n, NULL)); ROW("written=%lu", n); }
        if (CASE("full.NtWriteFile.append")) { Iosb io = { { 0x5555 }, 0x5555 }; z.QuadPart = 1 << 20; CALL(nwr(h, NULL, NULL, NULL, &io, g_data, 65536, &z, NULL)); ROWST("iosb=%08lX info=%llX", (unsigned long)io.Status, (unsigned long long)io.Information); }
        if (CASE("full.WriteFile.overlapped")) {
            OVERLAPPED ov;
            BOOL g;
            LONGLONG r;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov.Offset = 1 << 20;
            h2 = CreateFileW(P(0, g_n, L"old.bin"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            CALL(WriteFile(h2, g_data, 65536, NULL, &ov));
            r = g_ret; e = g_err;
            g = -1; code = 0;
            if (r || e == ERROR_IO_PENDING) { CALL(GetOverlappedResult(h2, &ov, &n, TRUE)); g = (BOOL)g_ret; code = g_err; g_ret = r; g_err = e; }
            ROW("result=%d/%lu internal=%08lX", g, code == SEED ? 0 : code, (unsigned long)ov.Internal);
            CloseHandle(h2);
        }
        for (i = 0; i < 3; i++) if (CASE("full.%s", g_how[i])) { CALL(set_size(h, i, 4 << 20)); ROW("size=%lld", size_of(P(0, g_n, L"old.bin"))); }
        for (i = 0; i < 2; i++) if (CASE("full.NtSetInformationFile.%d", 19 + i)) { Iosb io = { { 0x5555 }, 0 }; z.QuadPart = 4 << 20; CALL(nset(h, &io, &z, 8, 19 + i)); ROWST(NULL); }
        if (CASE("full.CreateFileMapping.extend")) { CALL((s = CreateFileMappingW(h, NULL, PAGE_READWRITE, 0, 4 << 20, NULL)) != NULL); if (s) CloseHandle(s); ROW("size=%lld", size_of(P(0, g_n, L"old.bin"))); }
        if (CASE("full.NtCreateSection.extend")) { s = NULL; z.QuadPart = 4 << 20; CALL(ncs(&s, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, SEC_COMMIT, h)); if (s) CloseHandle(s); ROWST(NULL); }
        CloseHandle(h);
        if (CASE("full.sparse.SetEndOfFile")) { CALL(set_size(sp, 0, 16 << 20)); ROW(NULL); }
        if (CASE("full.sparse.WriteFile")) { SetFilePointer(sp, 1 << 20, NULL, FILE_BEGIN); CALL(WriteFile(sp, g_data, 65536, &n, NULL)); ROW("written=%lu", n); }
        s = CreateFileMappingW(sp, NULL, PAGE_READWRITE, 0, 0, NULL);
        v = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (CASE("full.sparse.view.read_hole")) { if (!v) SKIPROW("no_view"); else { CALL(((volatile BYTE *)v)[0x200000]); put_xp(x); ROW("%s", g_exc ? x : "-"); } }
        if (CASE("full.sparse.view.write_hole")) { if (!v) SKIPROW("no_view"); else { CALL(((volatile BYTE *)v)[0x300000] = 9); put_xp(x); ROW("%s", g_exc ? x : "-"); } }
        if (CASE("full.sparse.FlushViewOfFile")) { if (!v) SKIPROW("no_view"); else { CALL(FlushViewOfFile(v, 0)); ROW(NULL); } }
        if (CASE("full.sparse.FlushFileBuffers")) { CALL(FlushFileBuffers(sp)); ROW(NULL); }
        if (v) UnmapViewOfFile(v);
        if (s) CloseHandle(s);
        CloseHandle(sp);
        REFILL();
        if (CASE("full.CreateFile.new")) { CALL((h2 = CreateFileW(P(0, g_n, L"new.txt"), GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL)) != INVALID_HANDLE_VALUE); if (g_ret) CloseHandle(h2); ROW(NULL); }
        REFILL();
        if (CASE("full.CopyFile")) { CALL(CopyFileW(tmp, P(0, g_n, L"copy.bin"), FALSE)); ROW("target_size=%lld", size_of(P(0, g_n, L"copy.bin"))); }
        REFILL();
        if (CASE("full.CopyFile.over_existing")) { CALL(CopyFileW(tmp, P(0, g_n, L"src.bin"), FALSE)); ROW("target_size=%lld", size_of(P(0, g_n, L"src.bin"))); }
        REFILL();
        if (CASE("full.MoveFileEx.from_other_volume")) { CALL(MoveFileExW(tmp, P(0, g_n, L"moved.bin"), MOVEFILE_COPY_ALLOWED)); ROW("source=%d target_size=%lld", size_of(tmp) >= 0, size_of(P(0, g_n, L"moved.bin"))); }
        REFILL();
        mkc(P(4, g_n, L"r1.bin"), 0);
        for (i = 0; i < 2; i++) if (CASE("full.ReplaceFile.%s", i ? "backup" : "plain")) {
            CALL(ReplaceFileW(P(0, g_n, L"old.bin"), P(4, g_n, L"r1.bin"), i ? P(5, g_n, L"r2.bin") : NULL, 0, NULL, NULL));
            ROW("replaced_size=%lld", size_of(P(0, g_n, L"old.bin")));
            mkc(P(4, g_n, L"r1.bin"), 0);
        }
        REFILL();
        if (CASE("full.WritePrivateProfileString")) {
            static WCHAR v2[16001];
            for (i = 0; i < 16000; i++) v2[i] = L'x';
            CALL(WritePrivateProfileStringW(L"s", L"k", v2, P(0, g_n, L"in.ini")));
            ROW("size=%lld", size_of(P(0, g_n, L"in.ini")));
        }
        REFILL();
        if (CASE("full.RegSaveKeyEx")) {
            privilege(L"SeBackupPrivilege");
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies", 0, KEY_READ, &sw);
            CALL(RegSaveKeyExW(sw, P(0, g_n, L"save.hiv"), NULL, REG_LATEST_FORMAT));
            g_err = SEED;
            ROW("target_size=%lld", size_of(P(0, g_n, L"save.hiv")));
            RegCloseKey(sw);
        }
        REFILL();
        if (CASE("full.RegSetValueEx")) { if (!app) SKIPROW("no_hive"); else { CALL(RegSetValueExW(app, L"v", 0, REG_BINARY, g_data, 600000)); g_err = SEED; ROW(NULL); } }
        REFILL();
        if (CASE("full.RegFlushKey")) { if (!app) SKIPROW("no_hive"); else { CALL(RegFlushKey(app)); g_err = SEED; ROW(NULL); } }
        if (app) RegCloseKey(app);
        REFILL();
        if (CASE("full.CreateDirectory.until_it_fails")) {
            WCHAR d[32];
            for (i = 0; i < 3000; i++) { _snwprintf(d, 32, L"dir\\directory%04d", i); CALL(CreateDirectoryW(P(0, g_n, d), NULL)); if (!g_ret) break; }
            ROW("failed=%d", i < 3000);
        }
        REFILL();
        if (CASE("full.CreateHardLink.until_it_fails")) {
            WCHAR d[32];
            for (i = 0; i < 1100; i++) { _snwprintf(d, 32, L"dir\\link%04d", i); CALL(CreateHardLinkW(P(0, g_n, d), P(1, g_n, L"old.bin"), NULL)); if (!g_ret) break; }
            ROW("failed=%d", i < 1100);
        }
        DeleteFileW(P(3, g_n, L"fill.bin"));
        mkc(P(0, g_n, L"src.bin"), 20000);
    }
    /* --- across volumes --- */
    mkc(P(0, g_n, L"a.txt"), 10);
    mkc(path_in(tmp, L"o.txt"), 10);
    if (CASE("cross.MoveFileEx.0")) { CALL(MoveFileExW(tmp, P(1, g_n, L"m1.txt"), 0)); ROW(NULL); }
    if (CASE("cross.MoveFileEx.COPY_ALLOWED")) { CALL(MoveFileExW(tmp, P(1, g_n, L"m2.txt"), MOVEFILE_COPY_ALLOWED)); ROW("source=%d target=%d", size_of(tmp) >= 0, size_of(P(1, g_n, L"m2.txt")) >= 0); }
    mkc(tmp, 10);
    if (CASE("cross.MoveFileEx.COPY_ALLOWED.target_exists")) { CALL(MoveFileExW(tmp, P(1, g_n, L"a.txt"), MOVEFILE_COPY_ALLOWED)); ROW(NULL); }
    if (CASE("cross.MoveFileEx.COPY_ALLOWED.missing_parent")) { CALL(MoveFileExW(tmp, P(1, g_n, L"none\\a.txt"), MOVEFILE_COPY_ALLOWED)); ROW(NULL); }
    for (i = 0; i < 3; i++) {       /* the copy works, the source cannot be deleted */
        static const char *const cn[] = { "source_open_no_delete_sharing", "source_readonly", "source_open_no_sharing" };
        if (!CASE("cross.MoveFileEx.COPY_ALLOWED.%s", cn[i])) continue;
        mkc(tmp, 10);
        h = i == 1 ? NULL : CreateFileW(tmp, GENERIC_READ, i == 0 ? FILE_SHARE_READ : 0, NULL, OPEN_EXISTING, 0, NULL);
        if (i == 1) SetFileAttributesW(tmp, FILE_ATTRIBUTE_READONLY);
        CALL(MoveFileExW(tmp, P(1, g_n, L"m3.txt"), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING));
        ROW("source=%d target=%d", GetFileAttributesW(tmp) != INVALID_FILE_ATTRIBUTES, size_of(P(1, g_n, L"m3.txt")) >= 0);
        if (h) CloseHandle(h);
        SetFileAttributesW(tmp, FILE_ATTRIBUTE_NORMAL);
        SetFileAttributesW(P(1, g_n, L"m3.txt"), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(P(1, g_n, L"m3.txt"));
    }
    mkc(tmp, 10);
    for (i = 0; i < 2; i++) if (CASE("cross.MoveFileEx.directory.%s", i ? "COPY_ALLOWED" : "0")) {
        WCHAR d[MAX_PATH];
        CreateDirectoryW(path_in(d, L"xd"), NULL);
        CALL(MoveFileExW(d, P(1, g_n, L"xd"), i ? MOVEFILE_COPY_ALLOWED : 0));
        ROW(NULL);
    }
    for (i = 0; i < 2; i++) if (CASE("cross.%s", i ? "FileRenameInfoEx" : "FileRenameInfo")) { CALL(rename_to(tmp, P(1, g_n, L"ri.txt"), i ? 22 : 3, 0)); ROW(NULL); }
    if (CASE("cross.CreateHardLink")) { CALL(CreateHardLinkW(P(1, g_n, L"hl.txt"), tmp, NULL)); ROW(NULL); }
    if (CASE("cross.ReplaceFile")) { CALL(ReplaceFileW(P(1, g_n, L"a.txt"), tmp, NULL, 0, NULL, NULL)); ROW("source=%d target=%d", size_of(tmp) >= 0, size_of(P(1, g_n, L"a.txt")) >= 0); }
    if (CASE("cross.ReplaceFile.backup")) { mkc(P(2, g_n, L"b.txt"), 5); CALL(ReplaceFileW(P(1, g_n, L"a.txt"), P(2, g_n, L"b.txt"), path_in(script, L"bak.txt"), 0, NULL, NULL)); ROW(NULL); }
    /* --- FAT32 --- */
    if (is_ours(g_f, L"Q1440F")) {
        mkc(P(0, g_f, L"a.txt"), 10);
        if (CASE("fat32.CreateHardLink")) { CALL(CreateHardLinkW(P(1, g_f, L"l.txt"), P(0, g_f, L"a.txt"), NULL)); ROW(NULL); }
        h = mk(P(0, g_f, L"b.bin"), 10);
        for (i = 0; i < 4; i++) {
            static const LONGLONG at[] = { 0xFFFFFFFFLL, 0x100000000LL, 0x10000000000LL, 0x7FFFFFFFFFFFFFFELL };
            if (CASE("fat32.WriteFile.at.%llX", at[i])) { z.QuadPart = at[i]; SetFilePointerEx(h, z, NULL, FILE_BEGIN); CALL(WriteFile(h, g_data, 1, &n, NULL)); ROW(NULL); }
            if (i && CASE("fat32.SetEndOfFile.%llX", at[i])) { CALL(set_size(h, 0, at[i])); ROW(NULL); }
        }
        if (CASE("fat32.ReplaceFile.backup")) { mkc(P(1, g_f, L"c.txt"), 5); CALL(ReplaceFileW(P(0, g_f, L"a.txt"), P(1, g_f, L"c.txt"), P(2, g_f, L"d.txt"), 0, NULL, NULL)); ROW(NULL); }
        CloseHandle(h);
    }
    /* --- views whose volume goes away --- */
    for (k = 0; k < 2; k++) {
        HANDLE vol;
        BYTE *v;
        static const char *const kn[] = { "dismount", "detach" };
        h = CreateFileW(P(0, g_n, L"view.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        s = CreateFileMappingW(h, NULL, PAGE_READWRITE, 0, 0, NULL);
        v = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (CASE("gone.%s.before", kn[k])) { if (!v) SKIPROW("no_view"); else { CALL(((volatile BYTE *)v)[0]); ROW(NULL); } }
        if (k == 0) {
            vol = CreateFileW(L"\\\\.\\Q:", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
            if (CASE("gone.dismount.call")) { CALL(DeviceIoControl(vol, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &n, NULL)); ROW(NULL); }
            else DeviceIoControl(vol, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &n, NULL);
            CloseHandle(vol);
        } else {
            code = disk(0);
            INFO("gone.detach.call", "error=%lX still_there=%d", code, is_ours(g_n, L"Q1440N"));
        }
        for (i = 0; i < 3; i++) if (CASE("gone.%s.%s", kn[k], i == 0 ? "read_page" : i == 1 ? "write_page" : "read_page_again")) {
            if (!v) { SKIPROW("no_view"); continue; }
            if (i == 1) CALL(((volatile BYTE *)v)[0x500000] = 1); else CALL(((volatile BYTE *)v)[i ? 0x400000 : 0x600000]);
            put_xp(x);
            ROW("%s", g_exc ? x : "-");
        }
        if (CASE("gone.%s.ReadProcessMemory", kn[k])) { SIZE_T got = 0; if (!v) SKIPROW("no_view"); else { CALL(ReadProcessMemory(GetCurrentProcess(), v + 0x700000, g_data, 4096, &got)); ROW("read=%llu", (unsigned long long)got); } }
        if (CASE("gone.%s.WriteFile_from_view", kn[k])) {
            if (!v) SKIPROW("no_view");
            else { h2 = mk(path_in(tmp, L"wv.bin"), 0); CALL(WriteFile(h2, v + 0x780000, 4096, &n, NULL)); ROW(NULL); CloseHandle(h2); }
        }
        if (CASE("gone.%s.ReadFile", kn[k])) { SetFilePointer(h, 0x300000, NULL, FILE_BEGIN); CALL(ReadFile(h, g_data, 4096, &n, NULL)); ROW(NULL); }
        if (CASE("gone.%s.WriteFile", kn[k])) { SetFilePointer(h, 0x300000, NULL, FILE_BEGIN); CALL(WriteFile(h, g_data, 4096, &n, NULL)); ROW(NULL); }
        if (CASE("gone.%s.FlushViewOfFile", kn[k])) { if (!v) SKIPROW("no_view"); else { CALL(FlushViewOfFile(v, 0)); ROW(NULL); } }
        if (CASE("gone.%s.CreateFile", kn[k])) { CALL((h2 = CreateFileW(P(1, g_n, L"src.bin"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE); if (g_ret) CloseHandle(h2); ROW(NULL); }
        if (v) UnmapViewOfFile(v);
        if (s) CloseHandle(s);
        CloseHandle(h);
    }
    /* --- the same disk, read-only --- */
    code = disk(1);
    for (i = 0; i < 40 && !is_ours(g_n, L"Q1440N"); i++) Sleep(100);
    INFO("readonly.setup", "error=%lX there=%d", code, is_ours(g_n, L"Q1440N"));
    if (!code && is_ours(g_n, L"Q1440N")) {
        mkc(path_in(tmp, L"o.txt"), 10);
        if (CASE("readonly.CreateFile.new")) { CALL(CreateFileW(P(0, g_n, L"n.txt"), GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL) != INVALID_HANDLE_VALUE); ROW(NULL); }
        if (CASE("readonly.CreateFile.write")) { CALL(CreateFileW(P(0, g_n, L"src.bin"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE); ROW(NULL); }
        if (CASE("readonly.DeleteFile")) { CALL(DeleteFileW(P(0, g_n, L"src.bin"))); ROW(NULL); }
        if (CASE("readonly.CreateDirectory")) { CALL(CreateDirectoryW(P(0, g_n, L"nd"), NULL)); ROW(NULL); }
        if (CASE("readonly.RemoveDirectory")) { CALL(RemoveDirectoryW(P(0, g_n, L"dir\\directory0000"))); ROW(NULL); }
        if (CASE("readonly.MoveFile")) { CALL(MoveFileExW(P(0, g_n, L"src.bin"), P(1, g_n, L"src2.bin"), 0)); ROW(NULL); }
        if (CASE("readonly.CopyFile")) { CALL(CopyFileW(tmp, P(0, g_n, L"cp.txt"), FALSE)); ROW(NULL); }
        if (CASE("readonly.CreateHardLink")) { CALL(CreateHardLinkW(P(1, g_n, L"hl2"), P(0, g_n, L"src.bin"), NULL)); ROW(NULL); }
        if (CASE("readonly.SetFileAttributes")) { CALL(SetFileAttributesW(P(0, g_n, L"src.bin"), FILE_ATTRIBUTE_HIDDEN)); ROW(NULL); }
    }
    code = disk(0);
    for (i = 0; i < 20 && !DeleteFileW(g_vhd); i++) Sleep(100);
    INFO("remove", "error=%lX file_deleted=%d", code, i < 20);
}

/* ==== renames, links and replacing on one volume ==== */
static void grp_rename(int arg)
{
    static const char *const cn[] = { "missing_source", "missing_parent", "source_parent_is_a_file", "target_parent_is_a_file", "directory_into_itself", "directory_into_its_child", "target_open_no_sharing",
        "target_open_no_delete_sharing", "target_open_full_sharing", "target_readonly", "target_is_directory", "directory_over_file", "directory_over_empty_directory", "directory_over_full_directory",
        "source_open_no_sharing", "source_readonly", "name_256", "name_255", "empty_target", "trailing_slash", "bad_character", "target_mapped", "directory_with_open_file", "parent_has_no_access" };
    static const char *const hn[] = { "MoveFileEx.0", "MoveFileEx.REPLACE", "MoveFileEx.REPLACE_COPY", "FileRenameInfo.replace", "FileRenameInfoEx.posix_replace" };
    WCHAR d[MAX_PATH], name[300];
    int c, k, i;
    (void)arg;
    for (c = 0; c < 24; c++) for (k = 0; k < 5; k++) {
        WCHAR *a, *b;
        HANDLE h = NULL, s = NULL;
        if (!CASE("%s.%s", hn[k], cn[c])) continue;
        _snwprintf(name, 300, L"rn%d_%d", c, k);
        CreateDirectoryW(path_in(d, name), NULL);
        CreateDirectoryW(P(0, d, L"dir"), NULL); CreateDirectoryW(P(0, d, L"dir\\sub"), NULL); CreateDirectoryW(P(0, d, L"empty"), NULL); CreateDirectoryW(P(0, d, L"full"), NULL);
        mkc(P(0, d, L"full\\x"), 1); mkc(P(0, d, L"a"), 3); mkc(P(0, d, L"b"), 4);
        a = P(1, d, c == 0 ? L"none" : c == 2 ? L"b\\a" : c == 4 || c == 5 || (c >= 11 && c <= 13) || c == 22 ? L"dir" : L"a");
        for (i = 0; i < 256; i++) name[i] = L'n';
        name[c == 16 ? 256 : 255] = 0;
        b = P(2, d, c == 1 ? L"none\\x" : c == 3 ? L"b\\x" : c == 4 ? L"dir\\in" : c == 5 ? L"dir\\sub\\in" : c == 10 ? L"empty" : c == 12 ? L"empty" : c == 13 ? L"full" : c == 16 || c == 17 ? name :
              c == 19 ? L"new\\" : c == 20 ? L"n?w" : c == 22 ? L"dir2" : c == 23 ? L"full\\new" : L"b");
        if (c == 18) b[0] = 0;
        if (c >= 6 && c <= 8) h = CreateFileW(b, GENERIC_READ, c == 6 ? 0 : c == 7 ? 3 : 7, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 9) SetFileAttributesW(b, FILE_ATTRIBUTE_READONLY);
        if (c == 14) h = CreateFileW(a, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 15) SetFileAttributesW(a, FILE_ATTRIBUTE_READONLY);
        if (c == 21) { HANDLE f = CreateFileW(b, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); s = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL); CloseHandle(f); }
        if (c == 22) h = CreateFileW(P(3, d, L"dir\\f"), GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
        if (c == 23) {
            PSECURITY_DESCRIPTOR sd;
            ACL acl;
            SECURITY_DESCRIPTOR sdb;
            (void)sd;
            InitializeAcl(&acl, sizeof acl, ACL_REVISION);
            InitializeSecurityDescriptor(&sdb, 1);
            SetSecurityDescriptorDacl(&sdb, TRUE, &acl, FALSE);
            SetFileSecurityW(P(3, d, L"full"), DACL_SECURITY_INFORMATION, &sdb);
        }
        if (k < 3) CALL(MoveFileExW(a, b, k == 0 ? 0 : k == 1 ? MOVEFILE_REPLACE_EXISTING : MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED));
        else CALL(rename_to(a, b, k == 3 ? 3 : 22, k == 3 ? 1 : 3));
        ROW("source=%d target=%d", GetFileAttributesW(a) != INVALID_FILE_ATTRIBUTES, b[0] && GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES);
        if (s) CloseHandle(s);
        if (h) CloseHandle(h);
        if (c == 23) { SECURITY_DESCRIPTOR sdb; InitializeSecurityDescriptor(&sdb, 1); SetSecurityDescriptorDacl(&sdb, TRUE, NULL, FALSE); SetFileSecurityW(P(3, d, L"full"), DACL_SECURITY_INFORMATION, &sdb); }
        rmtree(d);
    }
}
static void grp_link(int arg)
{
    static const char *const cn[] = { "missing_source", "missing_parent", "existing_target", "existing_directory", "source_directory", "same_name", "source_open_no_sharing", "name_256" };
    static const char *const rn[] = { "plain", "backup", "replaced_missing", "replacement_missing", "both_missing", "replaced_parent_missing", "backup_parent_missing", "backup_exists", "backup_open",
        "replaced_open_no_delete", "replaced_open_no_delete.backup", "replaced_open_no_sharing", "replacement_open_no_delete", "replacement_open_no_delete.backup", "replacement_open_no_sharing", "replaced_readonly",
        "replacement_readonly", "same_file", "replaced_is_directory", "replacement_is_directory", "replaced_mapped", "backup_is_directory", "backup_same_as_replaced", "replaced_open_no_delete.IGNORE_MERGE" };
    WCHAR d[MAX_PATH], name[300];
    int c, i;
    (void)arg;
    for (c = 0; c < 8; c++) {
        HANDLE h = NULL;
        WCHAR *a, *b;
        if (!CASE("CreateHardLink.%s", cn[c])) continue;
        _snwprintf(name, 300, L"hl%d", c);
        CreateDirectoryW(path_in(d, name), NULL); CreateDirectoryW(P(0, d, L"dir"), NULL); mkc(P(0, d, L"a"), 3); mkc(P(0, d, L"b"), 4);
        for (i = 0; i < 256; i++) name[i] = L'n';
        name[256] = 0;
        a = P(1, d, c == 0 ? L"none" : c == 4 ? L"dir" : L"a");
        b = P(2, d, c == 1 ? L"none\\x" : c == 2 ? L"b" : c == 3 ? L"dir" : c == 5 ? L"a" : c == 7 ? name : L"new");
        if (c == 6) h = CreateFileW(a, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CALL(CreateHardLinkW(b, a, NULL));
        ROW(NULL);
        if (h) CloseHandle(h);
    }
    if (CASE("CreateHardLink.until_the_limit")) {
        WCHAR n2[32];
        CreateDirectoryW(path_in(d, L"many"), NULL);
        mkc(P(1, d, L"a"), 3);
        for (i = 1; i < 1100; i++) { _snwprintf(n2, 32, L"l%d", i); CALL(CreateHardLinkW(P(0, d, n2), P(1, d, L"a"), NULL)); if (!g_ret) break; }
        ROW("links=%d", i);
    }
    for (c = 0; c < 24; c++) {
        HANDLE h = NULL, s = NULL;
        WCHAR *a, *b, *k = NULL;        /* replaced, replacement, backup */
        if (!CASE("ReplaceFile.%s", rn[c])) continue;
        _snwprintf(name, 300, L"rf%d", c);
        CreateDirectoryW(path_in(d, name), NULL); CreateDirectoryW(P(0, d, L"dir"), NULL); mkc(P(0, d, L"a"), 3); mkc(P(0, d, L"b"), 4);
        a = P(1, d, c == 2 || c == 4 ? L"none" : c == 5 ? L"none\\a" : c == 18 ? L"dir" : L"a");
        b = P(2, d, c == 3 || c == 4 ? L"none2" : c == 17 ? L"a" : c == 19 ? L"dir" : L"b");
        if (c == 1 || c == 10 || c == 13) k = P(3, d, L"bak");
        if (c == 6) k = P(3, d, L"none\\bak");
        if (c == 7 || c == 8) { k = P(3, d, L"bak"); mkc(k, 9); if (c == 8) h = CreateFileW(k, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); }
        if (c == 21) k = P(3, d, L"dir");
        if (c == 22) k = P(3, d, L"a");
        if (c == 9 || c == 10 || c == 23) h = CreateFileW(a, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 11) h = CreateFileW(a, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 12 || c == 13) h = CreateFileW(b, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 14) h = CreateFileW(b, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == 15) SetFileAttributesW(a, FILE_ATTRIBUTE_READONLY);
        if (c == 16) SetFileAttributesW(b, FILE_ATTRIBUTE_READONLY);
        if (c == 20) { HANDLE f = CreateFileW(a, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); s = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL); CloseHandle(f); }
        CALL(ReplaceFileW(a, b, k, c == 23 ? REPLACEFILE_IGNORE_MERGE_ERRORS : 0, NULL, NULL));
        ROW("replaced_size=%lld replacement_size=%lld backup_size=%lld", size_of(a), size_of(b), k ? size_of(k) : -2);
        if (s) CloseHandle(s);
        if (h) CloseHandle(h);
    }
}
static void grp_names(int arg)
{
    int i, j, deep;
    ntcreate_t ncf = GET(g_nt, "NtCreateFile");
    (void)arg;
    for (deep = 0; deep < 2; deep++) for (j = 255; j <= 256; j++) {      /* as the last component and as a folder on the way */
        static WCHAR n[600], p[1200], nt[1200];
        for (i = 0; i < j; i++) n[i] = L'n';
        n[j] = 0;
        if (deep) wcscat(n, L"\\x");
        _snwprintf(p, 1200, L"\\\\?\\%ls\\%ls", g_dir, n);
#define NM(what) CASE("%s.%s.%d", what, deep ? "folder" : "last", j)
        if (NM("CreateFile.new")) { HANDLE h; CALL((h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL)) != INVALID_HANDLE_VALUE); if (g_ret) CloseHandle(h); ROW(NULL); }
        if (NM("CreateFile.existing")) { CALL(CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE); ROW(NULL); }
        if (NM("GetFileAttributes")) { CALL(GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES); ROW(NULL); }
        if (NM("CreateDirectory")) { CALL(CreateDirectoryW(p, NULL)); if (g_ret) RemoveDirectoryW(p); ROW(NULL); }
        if (NM("DeleteFile")) { CALL(DeleteFileW(p)); ROW(NULL); }
        if (NM("RemoveDirectory")) { CALL(RemoveDirectoryW(p)); ROW(NULL); }
        if (NM("FindFirstFile")) { WIN32_FIND_DATAW fd; CALL(FindFirstFileW(p, &fd) != INVALID_HANDLE_VALUE); ROW(NULL); }
        if (NM("CopyFile")) { WCHAR a[MAX_PATH]; mkc(path_in(a, L"nm.txt"), 3); CALL(CopyFileW(a, p, FALSE)); if (g_ret) DeleteFileW(p); ROW(NULL); }
        if (NM("MoveFile")) { WCHAR a[MAX_PATH]; mkc(path_in(a, L"nm.txt"), 3); CALL(MoveFileW(a, p)); if (g_ret) DeleteFileW(p); ROW(NULL); }
        if (NM("LoadLibrary")) { CALL(LoadLibraryW(p) != NULL); ROW(NULL); }
        if (NM("CreateFile.without_prefix")) { CALL(CreateFileW(p + 4, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE); ROW(NULL); }
        for (i = 0; i < 2; i++) if (NM(i ? "NtCreateFile.new" : "NtCreateFile.existing")) {
            UStr u;
            OAttr oa;
            Iosb io;
            HANDLE h = NULL;
            wcscpy(nt, L"\\??\\"); wcscat(nt, p + 4);
            u.Buffer = nt; u.Length = (USHORT)(wcslen(nt) * 2); u.MaximumLength = u.Length;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40;
            CALL(ncf(&h, GENERIC_READ | SYNCHRONIZE | DELETE, &oa, &io, NULL, 0, 7, i ? 2 : 1, 0x1060, NULL, 0));
            if (h) CloseHandle(h);
            ROWST(NULL);
        }
    }
    {   /* past the largest file on the system volume (nothing is allocated) */
        static const LONGLONG at[] = { 0xFFFFFFF0000LL, 0xFFFFFFF0000LL - 1, 0x100000000000LL, 0x7FFFFFFFFFFFFFF0LL };
        WCHAR a[MAX_PATH];
        DWORD n;
        for (i = 0; i < 4; i++) for (j = 0; j < 2; j++) if (CASE("past_largest_file.%s.%llX", j ? "sparse" : "normal", at[i])) {
            LARGE_INTEGER z;
            HANDLE h = CreateFileW(path_in(a, L"huge.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
            BOOL sp;
            if (j) DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
            z.QuadPart = at[i];
            sp = SetFilePointerEx(h, z, NULL, FILE_BEGIN);
            CALL(WriteFile(h, "x", 1, &n, NULL));
            GetFileSizeEx(h, &z);
            ROW("pointer=%d size=%lld", sp, z.QuadPart);
            CloseHandle(h);
        }
    }
}

/* ==== files that cannot be read or are no images ==== */
static void grp_load(int arg)
{
    static const char *const kn[] = { "unreadable", "text", "empty", "headers_only", "directory", "missing", "missing_folder", "other_machine", "open_no_sharing" };
    WCHAR p[MAX_PATH], self[MAX_PATH], nm[32];
    int k, i;
    (void)arg;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    for (k = 0; k < 9; k++) {
        HANDLE hold = NULL, h;
        DWORD n;
        _snwprintf(nm, 32, k == 6 ? L"none\\l%d_%d.dll" : L"l%d_%d.dll", k, g_from);
        path_in(p, nm);
        if (k == 0) {       /* nobody may read it; the descriptor is part of the creation */
            SECURITY_DESCRIPTOR sd;
            SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
            ACL acl;
            InitializeSecurityDescriptor(&sd, 1); InitializeAcl(&acl, sizeof acl, ACL_REVISION); SetSecurityDescriptorDacl(&sd, TRUE, &acl, FALSE);
            h = CreateFileW(p, GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
            WriteFile(h, "MZ", 2, &n, NULL);
            CloseHandle(h);
        }
        if (k == 1) { h = mk(p, 0); WriteFile(h, "this is only text, long enough to be more than a DOS header needs it to be......", 80, &n, NULL); CloseHandle(h); }
        if (k == 2) mkc(p, 0);
        if (k == 3 || k == 7 || k == 8) {
            CopyFileW(self, p, FALSE);
            h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (k == 3) { SetFilePointer(h, 0x400, NULL, FILE_BEGIN); SetEndOfFile(h); }
            if (k == 7) { DWORD off = 0; WORD m = IMAGE_FILE_MACHINE_ARMNT; SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL); SetFilePointer(h, (LONG)off + 4, NULL, FILE_BEGIN); WriteFile(h, &m, 2, &n, NULL); }
            CloseHandle(h);
            if (k == 8) hold = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        }
        if (k == 4) CreateDirectoryW(p, NULL);
        for (i = 0; i < 4; i++) {
            static const DWORD fl[] = { 0, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE };
            static const char *const fn[] = { "LoadLibrary", "LoadLibraryEx.datafile", "LoadLibraryEx.image_resource", "LoadLibraryEx.datafile_exclusive" };
            HMODULE m;
            if (!CASE("%s.%s", fn[i], kn[k])) continue;
            CALL((m = LoadLibraryExW(p, NULL, fl[i])) != NULL);
            ROW(NULL);
            if (m) FreeLibrary(m);
        }
        for (i = 0; i < 2; i++) if (CASE("CreateProcess.%s.%s", i ? "command_line" : "application", kn[k])) {
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            WCHAR cmd[MAX_PATH + 4];
            memset(&si, 0, sizeof si);
            si.cb = sizeof si;
            _snwprintf(cmd, MAX_PATH + 4, L"\"%ls\"", p);
            CALL(CreateProcessW(i ? NULL : p, i ? cmd : NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
            if (g_ret) TerminateProcess(pi.hProcess, 0);
            ROW(NULL);
        }
        if (hold) CloseHandle(hold);
    }
}

/* ==== more than there is ==== */
static void grp_commit(int arg)
{
    MEMORYSTATUSEX ms = { sizeof ms, 0, 0, 0, 0, 0, 0, 0, 0 };
    SIZE_T z;
    void *r, *p;
    HANDLE s;
    LARGE_INTEGER q;
    ntsec_t ncs = GET(g_nt, "NtCreateSection");
    PF(NTS, (WINAPI *nta))(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG) = GET(g_nt, "NtAllocateVirtualMemory");
    (void)arg;
    GlobalMemoryStatusEx(&ms);
    q.QuadPart = (LONGLONG)ms.ullTotalPageFile * 32;
    if (CASE("section.CreateFileMapping.commit")) { CALL((s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, (DWORD)q.HighPart, q.LowPart, NULL)) != NULL); if (s) CloseHandle(s); ROW(NULL); }
    if (CASE("section.NtCreateSection.commit")) { s = NULL; CALL(ncs(&s, SECTION_ALL_ACCESS, NULL, &q, PAGE_READWRITE, SEC_COMMIT, NULL)); if (s) CloseHandle(s); ROWST(NULL); }
#ifdef _WIN64
    z = (SIZE_T)q.QuadPart;
    if (CASE("VirtualAlloc.reserve_commit")) { PCALL(VirtualAlloc(NULL, z, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)); g_ret = g_ret != 0; ROW(NULL); }
    r = VirtualAlloc(NULL, z, MEM_RESERVE, PAGE_READWRITE);
    if (CASE("VirtualAlloc.commit")) { if (!r) SKIPROW("no_reserve"); else { PCALL(VirtualAlloc(r, z, MEM_COMMIT, PAGE_READWRITE)); g_ret = g_ret != 0; ROW(NULL); } }
    if (CASE("NtAllocateVirtualMemory.commit")) { if (!r) SKIPROW("no_reserve"); else { p = r; CALL(nta(GetCurrentProcess(), &p, 0, &z, MEM_COMMIT, PAGE_READWRITE)); ROWST(NULL); } }
    if (CASE("HeapAlloc")) { PCALL(HeapAlloc(GetProcessHeap(), 0, z)); g_ret = g_ret != 0; ROW(NULL); }
#else
    /* a process without free addresses: the heap has some room left */
    r = HeapAlloc(GetProcessHeap(), 0, 200000);
    HeapFree(GetProcessHeap(), 0, r);
    for (z = 0x10000000; z >= 0x10000; z /= 2) while (VirtualAlloc(NULL, z, MEM_RESERVE, PAGE_NOACCESS)) {}
    if (CASE("no_addresses.LoadLibrary")) { CALL(LoadLibraryW(L"msxml6.dll") != NULL); ROW(NULL); }
    if (CASE("no_addresses.LoadLibraryEx.datafile")) { CALL(LoadLibraryExW(L"msxml6.dll", NULL, LOAD_LIBRARY_AS_DATAFILE) != NULL); ROW(NULL); }
    if (CASE("no_addresses.VirtualAlloc")) { PCALL(VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)); g_ret = g_ret != 0; ROW(NULL); }
    if (CASE("no_addresses.NtAllocateVirtualMemory")) { p = NULL; z = 0x10000; CALL(nta(GetCurrentProcess(), &p, 0, &z, MEM_RESERVE, PAGE_READWRITE)); ROWST(NULL); }
    if (CASE("no_addresses.CreateThread")) { HANDLE t; CALL((t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)SwitchToThread, NULL, 0, NULL)) != NULL); ROW(NULL); }
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    if (CASE("no_addresses.MapViewOfFile")) { PCALL(MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0)); g_ret = g_ret != 0; ROW(NULL); }
    if (CASE("no_addresses.HeapAlloc.4M")) { PCALL(HeapAlloc(GetProcessHeap(), 0, 4 << 20)); g_ret = g_ret != 0; ROW(NULL); }
    if (CASE("no_addresses.HeapCreate")) { PCALL(HeapCreate(0, 0, 0)); g_ret = g_ret != 0; ROW(NULL); }
#endif
}

#ifndef Q113_PART
static const Group groups[] = {
    { "vol_env", grp_env, 0, 0, 10000 },
    { "rename", grp_rename, 0, 0, 10000 },
    { "link", grp_link, 0, 0, 15000 },
    { "names", grp_names, 0, 0, 10000 },
    { "load", grp_load, 0, 0, 10000 },
    { "commit", grp_commit, 0, 0, 10000 },
    { "volume", grp_volume, 0, 0, 60000 },
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440vol"); }
#endif
