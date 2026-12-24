/* Links and names of files (LINKS): the calls answer and never end the program.
 * argv: files   CreateSymbolicLink to a server and to a volume that is not there (STA-1: access violation), SetVolumeLabel of a root
 *               that is none (PAIR-12), QueryDosDevice of a name with letters outside ASCII (CRR-6), GetMappedFileName of a named section
 *               without a file (SEC-29), a file in a transaction keeps its times and attributes (RH-22, FOL-15)
 *       process what the rights of a process handle allow (W17-11), SetDllDirectory and GetDllDirectory in two threads (SHD-2)
 *       child H sets the event H and waits to be ended */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", e_); fflush(stdout); } } while (0)
static WCHAR base[MAX_PATH];
static const WCHAR *in(const WCHAR *n) { static WCHAR b[8][MAX_PATH]; static int i; WCHAR *r = b[i++ & 7]; swprintf(r, MAX_PATH, L"%ls\\%ls", base, n); return r; }
static void *k32(const char *n) { return (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), n); }

/* ---- files ---- */
#define NO_VOLUME L"Volume{00000000-1111-2222-3333-444444444444}"
static void link_to(const WCHAR *target, DWORD flags, const WCHAR *sub, BOOL ansi)
{
    static BYTE raw[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    struct { DWORD tag; WORD len, res, so, sl, po, pl; DWORD flags; WCHAR text[1]; } *d = (void *)raw;
    const WCHAR *l = in(L"link"), *print = target;
    const DWORD relative = target[1] != '\\';   /* SYMLINK_FLAG_RELATIVE: "\x" is on the volume of the link */
    DWORD n = 0;
    BOOLEAN r;
    SetLastError(0xDEAD);
    if (ansi) {
        char la[MAX_PATH], ta[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, l, -1, la, MAX_PATH, NULL, NULL); WideCharToMultiByte(CP_ACP, 0, target, -1, ta, MAX_PATH, NULL, NULL);
        r = CreateSymbolicLinkA(la, ta, flags);
    } else r = CreateSymbolicLinkW(l, target, flags);
    CHECK(r, "CreateSymbolicLink to %ls, flags %lu", target, flags);
    if (!r) return;
    const DWORD a = GetFileAttributesW(l);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) && !(a & FILE_ATTRIBUTE_DIRECTORY) == !(flags & 1), "%ls: attributes %lx", target, a);
    HANDLE h = CreateFileW(l, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, raw, sizeof raw, &n, NULL), "%ls: no reparse data", target);
    CHECK(n && d->tag == IO_REPARSE_TAG_SYMLINK && d->flags == relative && d->sl == wcslen(sub) * 2 && !memcmp((BYTE *)d->text + d->so, sub, d->sl) &&
          d->pl == wcslen(print) * 2 && !memcmp((BYTE *)d->text + d->po, print, d->pl), "%ls: tag %lx, flags %lu, substitute name %.*ls, print name %.*ls", target, d->tag, d->flags,
          d->sl / 2, (WCHAR *)((BYTE *)d->text + d->so), d->pl / 2, (WCHAR *)((BYTE *)d->text + d->po));
    CloseHandle(h);
    h = CreateFileW(l, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "%ls: opened", target);
    CHECK(flags & 1 ? RemoveDirectoryW(l) : DeleteFileW(l), "%ls: link not deleted", target);
}
static void no_link(const WCHAR *target, DWORD flags)
{
    char la[MAX_PATH], ta[MAX_PATH];
    const WCHAR *l = in(L"link");
    WideCharToMultiByte(CP_ACP, 0, l, -1, la, MAX_PATH, NULL, NULL); WideCharToMultiByte(CP_ACP, 0, target, -1, ta, MAX_PATH, NULL, NULL);
    for (int ansi = 0; ansi < 2; ansi++) {
        SetLastError(0xDEAD);
        CHECK(!(ansi ? CreateSymbolicLinkA(la, ta, flags) : CreateSymbolicLinkW(l, target, flags)) && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateSymbolicLink%c to %ls", ansi ? 'A' : 'W', target);
        CHECK(GetFileAttributesW(l) == INVALID_FILE_ATTRIBUTES, "a link to %ls is left", target);
    }
}
static void links(void)
{
    WCHAR vol[64], t[MAX_PATH];
    link_to(L"\\\\?\\UNC\\server_1440\\share\\dir", 1, L"\\??\\UNC\\server_1440\\share\\dir", FALSE);
    /* as main has always answered; what Windows says is not recorded (LKN-1) */
    no_link(L"\\\\server_1440\\share\\dir", 1);
    no_link(L"\\\\server_1440\\share\\a\\file.txt", 0);
    no_link(L"\\\\?\\" NO_VOLUME L"\\dir", 1);
    no_link(L"\\\\?\\" NO_VOLUME L"\\", 1);
    /* a volume that is there: the link leads to it, with and without the backslash */
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 64), "volume of C:");
    for (int i = 0; i < 2; i++, vol[wcslen(vol) - 1] = 0) {
        CHECK(CreateSymbolicLinkW(in(L"to_c"), vol, 1), "link to %ls", vol);
        swprintf(t, MAX_PATH, L"%ls\\to_c\\windows\\system32", base);
        CHECK(GetFileAttributesW(t) != INVALID_FILE_ATTRIBUTES && (GetFileAttributesW(t) & FILE_ATTRIBUTE_DIRECTORY), "through the link to %ls", vol);
        CHECK(RemoveDirectoryW(in(L"to_c")), "to_c");
    }
    /* (STA-1: these ended the program) */
    no_link(L"\\\\?\\" NO_VOLUME, 1);
    no_link(L"\\\\?\\" NO_VOLUME, 0);
    link_to(L"\\??\\" NO_VOLUME, 1, L"\\??\\" NO_VOLUME, FALSE);   /* (as before STA-1: one backslash, kept as a relative link; not recorded on Windows) */
}
static DWORD volume(const WCHAR *r) { SetLastError(0xDEAD); return GetVolumeInformationW(r, NULL, 0, NULL, NULL, NULL, NULL, 0) ? 0 : GetLastError(); }
static DWORD label(const WCHAR *r) { SetLastError(0xDEAD); return SetVolumeLabelW(r, L"X1440") ? 0 : GetLastError(); }
static DWORD volume_a(const char *r) { SetLastError(0xDEAD); return GetVolumeInformationA(r, NULL, 0, NULL, NULL, NULL, NULL, 0) ? 0 : GetLastError(); }
static DWORD label_a(const char *r) { SetLastError(0xDEAD); return SetVolumeLabelA(r, "X1440") ? 0 : GetLastError(); }
static void labels(void)
{
    /* what Windows 11 26100 answers, x64 and x86, W and A: run21 p38_sweep333 q1440.p2.SetVolumeLabel(*) and q1440.p2.GetVolumeInformation(*) */
    static char q300[301], path300[400] = "C:\\", n259[260], n260[261];
    memset(q300, 'q', 300); memset(n259, 'n', 259); memset(n260, 'n', 260);
    for (int i = 0; i < 6; i++) { memset(path300 + strlen(path300), 'd', 50); strcat(path300, "\\"); }
    strcat(path300, "f");
    const struct { const char *name; DWORD error; } none[] = {
        { "", 3 }, { q300, 3 }, { path300, 3 }, { n259, 3 }, { n260, 3 }, { "C:\\a\x81\x8d.x", 123 }, { "C:\\caf\xe9.x", 123 }, { "caf\xe9", 123 }, { "C:\\nono\\x", 123 },
        { "C:\\tt.ini\\", 267 }, { "C:\\nono\\", 2 }, { " ", 3 }, { "a|b", 123 }, { "#1", 123 }, { "#99999", 123 }, { "C:\\*", 123 }, { "Global\\", 2 }, { "Local\\zz", 123 },
    };
    static WCHAR q40000[40001];
    WCHAR vol[64], got[64] = L"", w[400];
    CHECK(CloseHandle(CreateFileW(L"C:\\tt.ini", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL)), "tt.ini");
    for (int i = 0; i < (int)(sizeof none / sizeof *none); i++) {
        MultiByteToWideChar(CP_ACP, 0, none[i].name, -1, w, 400);
        const DWORD e[] = { label(w), label_a(none[i].name), volume(w), volume_a(none[i].name) };
        for (int k = 0; k < 4; k++) CHECK(e[k] == none[i].error, "%s(%.60s): %lu, Windows %lu", k == 0 ? "SetVolumeLabelW" : k == 1 ? "SetVolumeLabelA" : k == 2 ? "GetVolumeInformationW" : "GetVolumeInformationA", none[i].name, e[k], none[i].error);
    }
    static char a40000[40001];
    for (int i = 0; i < 40000; i++) q40000[i] = a40000[i] = 'q';
    CHECK(label(q40000) == 3 && volume(q40000) == 3, "a name of 40000 characters, W");
    CHECK(label_a(a40000) == 87, "a name of 40000 characters, SetVolumeLabelA");
    DeleteFileW(L"C:\\tt.ini");
    CHECK(GetCurrentDirectoryW(400, w) && SetCurrentDirectoryW(L"C:\\"), "C:\\: %lu", GetLastError());
    CHECK(volume(L"\\") == 3 && volume(L".\\") == 3, "a relative name for the root: %lu, %lu", volume(L"\\"), volume(L".\\"));   /* (as always; not recorded on Windows) */
    CHECK(SetCurrentDirectoryW(w), "%ls: %lu", w, GetLastError());
    /* roots that are none in other ways: refused with one error */
    static const WCHAR *const other[] = { L"Q:\\", L"C:\\windows\\", L"\\\\?\\" NO_VOLUME L"\\" };
    for (int i = 0; i < 3; i++) { const DWORD e = volume(other[i]), l = label(other[i]); CHECK(e && l == e, "SetVolumeLabel(%ls): %lu, GetVolumeInformation %lu", other[i], l, e); }
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 64) && SetVolumeLabelW(vol, L"BYNAME"), "SetVolumeLabel(%ls)", vol);
    CHECK(GetVolumeInformationW(L"C:\\", got, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(got, L"BYNAME"), "label of C: is %ls", got);
    CHECK(SetVolumeLabelW(L"C:", L"BYLETTER") && GetVolumeInformationW(vol, got, 64, NULL, NULL, NULL, NULL, 0) && !wcscmp(got, L"BYLETTER"), "label of %ls is %ls", vol, got);
    CHECK(SetVolumeLabelW(L"C:\\", NULL) && GetVolumeInformationW(L"C:\\", got, 64, NULL, NULL, NULL, NULL, 0) && !*got, "label of C: is %ls", got);
}
static void dos_devices(void)
{
    static const WCHAR to[] = L"C:\\J\u00fcrgen \u20ac", want[] = L"\\??\\C:\\J\u00fcrgen \u20ac\0";   /* with both zeros */
    static const char want_a[] = "\\??\\C:\\J\xfcrgen \x80\0";
    const DWORD n = sizeof want / 2;
    WCHAR w[64]; char a[64];
    CHECK(GetACP() == 1252, "code page %u", GetACP());
    CHECK(DefineDosDeviceW(0, L"Q:", to), "DefineDosDevice");
    memset(w, 0x55, sizeof w); memset(a, 0x55, sizeof a);
    DWORD r = QueryDosDeviceW(L"Q:", w, 64);
    CHECK(r == n && !memcmp(w, want, sizeof want) && w[n] == 0x5555, "QueryDosDeviceW %lu %ls", r, w);
    r = QueryDosDeviceA("Q:", a, 64);
    CHECK(r == n && !memcmp(a, want_a, n) && a[n] == 0x55, "QueryDosDeviceA %lu %s", r, a);
    CHECK(QueryDosDeviceW(L"Q:", w, n) == n && QueryDosDeviceA("Q:", a, n) == n, "exact buffers");
    SetLastError(0);
    CHECK(!QueryDosDeviceW(L"Q:", w, n - 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "one character less");
    SetLastError(0);
    CHECK(!QueryDosDeviceA("Q:", a, n - 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "one byte less");
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", NULL), "remove");
}
static void sections(void)
{
    static const WCHAR *const name[] = { NULL, L"links_1440", L"Local\\links_1440 \u00fc" };
    WCHAR w[MAX_PATH];
    for (int i = 0; i < 3; i++) {
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, name[i]);
        void *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        CHECK(v, "section %d", i);
        for (int closed = 0; v && closed < 2; closed++) {
            SetLastError(0); *w = 0;
            const DWORD n = GetMappedFileNameW(GetCurrentProcess(), v, w, MAX_PATH);
            CHECK(!n && GetLastError() == ERROR_FILE_INVALID, "GetMappedFileName of section %d%s: %lu %ls", i, closed ? ", handle closed" : "", n, w);
            if (!closed) CloseHandle(m);
        }
        UnmapViewOfFile(v);
    }
}
static FILETIME day(WORD y) { SYSTEMTIME s = { y, 3, 0, 4, 5, 6, 7, 0 }; FILETIME f; SystemTimeToFileTime(&s, &f); return f; }
static BOOL put(const WCHAR *p, const char *text, DWORD attrs, const FILETIME *created, const FILETIME *written)
{
    DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    return h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL) && SetFileTime(h, created, NULL, written) && CloseHandle(h) && SetFileAttributesW(p, attrs);
}
static void transactions(void)
{
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    HANDLE (WINAPI *create)(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *) = (void *)GetProcAddress(ktm, "CreateTransaction");
    BOOL (WINAPI *commit)(HANDLE) = (void *)GetProcAddress(ktm, "CommitTransaction");
    BOOL (WINAPI *move)(const WCHAR *, const WCHAR *, void *, void *, DWORD, HANDLE) = k32("MoveFileTransactedW");
    HANDLE (WINAPI *open)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *) = k32("CreateFileTransactedW");
    const FILETIME made = day(2001), born = day(2002);
    static const DWORD attrs[] = { FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE };
    WIN32_FILE_ATTRIBUTE_DATA was, is;
    for (int i = 0; i < 3; i++) for (int set = 0; set < 2; set++) {   /* set 0: the creation time is the one of the disk */
        const WCHAR *a = in(L"tx_a"), *b = in(L"tx_b");
        CHECK(put(a, "moved", attrs[i], set ? &born : NULL, &made) && GetFileAttributesExW(a, GetFileExInfoStandard, &was) && was.dwFileAttributes == attrs[i], "tx_a");
        Sleep(20);   /* (a new creation time would be another one) */
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(move(a, b, NULL, NULL, 0, t) && commit(t), "MoveFileTransacted");
        CloseHandle(t);
        memset(&is, 0, sizeof is);
        CHECK(GetFileAttributesExW(b, GetFileExInfoStandard, &is) && is.nFileSizeLow == 5, "tx_b");
        CHECK(is.dwFileAttributes == attrs[i], "moved file %d: attributes %lx, not %lx", i, is.dwFileAttributes, attrs[i]);
        CHECK(!CompareFileTime(&is.ftLastWriteTime, &made), "moved file %d: another last-write time", i);
        CHECK(!CompareFileTime(&is.ftCreationTime, &was.ftCreationTime), "moved file %d, %d: another creation time", i, set);
        SetFileAttributesW(b, FILE_ATTRIBUTE_NORMAL); DeleteFileW(b);
        SetFileAttributesW(a, FILE_ATTRIBUTE_NORMAL); DeleteFileW(a);
    }
    /* a drive that refuses fchmod (list_faults.so): the transaction goes on */
    CreateDirectoryW(in(L"tt_nochmod"), NULL);
    for (int i = 0; i < 3; i += 2) {
        const WCHAR *a = in(L"tt_nochmod\\a"), *b = in(L"tt_nochmod\\b");
        CHECK(put(a, "moved", attrs[i], &born, &made), "tt_nochmod");
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(move(a, b, NULL, NULL, 0, t) && commit(t) && CloseHandle(t), "MoveFileTransacted without fchmod, attributes %lx", attrs[i]);
        CHECK(GetFileAttributesExW(b, GetFileExInfoStandard, &is) && is.nFileSizeLow == 5 && is.dwFileAttributes == attrs[i], "without fchmod: attributes %lx, not %lx", is.dwFileAttributes, attrs[i]);
        SetFileAttributesW(b, FILE_ATTRIBUTE_NORMAL); DeleteFileW(b); SetFileAttributesW(a, FILE_ATTRIBUTE_NORMAL); DeleteFileW(a);
    }
    CHECK(put(in(L"tt_nochmod\\c"), "opened", FILE_ATTRIBUTE_ARCHIVE, NULL, NULL), "tt_nochmod");
    {
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h = open(in(L"tt_nochmod\\c"), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL, t, NULL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && CloseHandle(h) && commit(t) && CloseHandle(t), "CreateFileTransacted without fchmod");
    }
    CHECK(DeleteFileW(in(L"tt_nochmod\\c")) && RemoveDirectoryW(in(L"tt_nochmod")), "tt_nochmod is left");
    for (int write = 0; write < 2; write++) {   /* opened for writing: only what is written makes it new */
        const WCHAR *a = in(L"tx_c");
        DWORD n;
        CHECK(put(a, "opened", FILE_ATTRIBUTE_ARCHIVE, &born, &made), "tx_c");
        HANDLE t = create(NULL, NULL, 0, 0, 0, 0, NULL), h = open(a, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL, t, NULL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && (!write || WriteFile(h, "O", 1, &n, NULL)), "CreateFileTransacted");
        CHECK(CloseHandle(h) && commit(t) && CloseHandle(t), "commit");
        CHECK(GetFileAttributesExW(a, GetFileExInfoStandard, &is) && !CompareFileTime(&is.ftLastWriteTime, &made) == !write, "opened file, written %d: wrong last-write time", write);
        CHECK(!CompareFileTime(&is.ftCreationTime, &born), "opened file: another creation time");
        DeleteFileW(a);
    }
}

/* ---- process ---- */
static void rights(void)
{
    /* what Windows 11 26100 answers, x64 and x86: run17 p17_sweep212 q1440.limited.*; the columns: DEP policy, file name of the program, base name, list */
    static const struct { DWORD access; BOOL ok[4]; const char *name; } row[] = {
        { PROCESS_QUERY_LIMITED_INFORMATION,                   { 0, 1, 0, 0 }, "QUERY_LIMITED" },
        { PROCESS_QUERY_INFORMATION,                           { 1, 1, 0, 0 }, "QUERY_INFORMATION" },
        { PROCESS_VM_READ,                                     { 0, 0, 0, 0 }, "VM_READ" },
        { PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, { 0, 1, 1, 1 }, "QUERY_LIMITED-VM_READ" },
        { PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,         { 1, 1, 1, 1 }, "QUERY_INFORMATION-VM_READ" },
        { SYNCHRONIZE,                                         { 0, 0, 0, 0 }, "SYNCHRONIZE" },
    };
    static const char *const call[] = { "GetProcessMitigationPolicy(DEP)", "GetModuleFileNameExW(NULL)", "GetModuleBaseNameW(NULL)", "EnumProcessModules" };
    BOOL (WINAPI *policy)(HANDLE, int, void *, SIZE_T) = k32("GetProcessMitigationPolicy");
    WCHAR self[MAX_PATH], cl[MAX_PATH + 40], w[MAX_PATH];
    char a[MAX_PATH];
    HMODULE mods[64]; DWORD need, dep[2];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE up = CreateEventW(&sa, TRUE, FALSE, NULL);
    STARTUPINFOW si = { .cb = sizeof si }; PROCESS_INFORMATION pi;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cl, MAX_PATH + 40, L"\"%ls\" child %lu", self, (DWORD)(DWORD_PTR)up);
    if (!CreateProcessW(self, cl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "child"); return; }
    CHECK(WaitForSingleObject(up, 10000) == WAIT_OBJECT_0, "the child does not run");
    for (int i = 0; i < 6; i++) {
        HANDLE p = OpenProcess(row[i].access, FALSE, pi.dwProcessId);
        CHECK(p, "OpenProcess %s", row[i].name);
        for (int k = 0; k < 4; k++) {
            SetLastError(0xBEEF); *w = 0; need = 0;
            const BOOL r = k == 0 ? policy(p, 0, dep, sizeof dep) : k == 1 ? GetModuleFileNameExW(p, NULL, w, MAX_PATH) && !_wcsicmp(w, self)
                         : k == 2 ? GetModuleBaseNameW(p, NULL, w, MAX_PATH) && !_wcsicmp(w, wcsrchr(self, '\\') + 1) : EnumProcessModules(p, mods, sizeof mods, &need) && need > sizeof *mods;
            const DWORD e = GetLastError();
            CHECK(r == row[i].ok[k] && e == (r ? 0xBEEF : ERROR_ACCESS_DENIED), "%s with %s: %d, last error %lu", call[k], row[i].name, r, e);
        }
        SetLastError(0xBEEF);
        const BOOL r = GetModuleFileNameExA(p, NULL, a, MAX_PATH);
        CHECK(r ? row[i].ok[1] : !row[i].ok[1] && GetLastError() == ERROR_ACCESS_DENIED, "GetModuleFileNameExA with %s: %d", row[i].name, r);
        if (row[i].access == (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)) {   /* of a module: main's answer, not recorded (LKN-4) */
            SetLastError(0xBEEF);
            CHECK(!GetModuleBaseNameW(p, GetModuleHandleW(NULL), w, MAX_PATH) && GetLastError() == ERROR_ACCESS_DENIED, "GetModuleBaseNameW of a module");
        }
        CloseHandle(p);
    }
    TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(up);
}
static WCHAR folder[2][1024];
static LONG stop;
static DWORD WINAPI set_folder(void *which)
{
    for (int i = (int)(INT_PTR)which; !InterlockedCompareExchange(&stop, 0, 0); i ^= 1) SetDllDirectoryW(folder[i]);
    return 0;
}
static void dll_directory(void)
{
    int torn = 0;
    for (int i = 0; i < 2; i++) {
        wcscpy(folder[i], L"C:\\");
        for (int n = 3; n < (i ? 1000 : 700); n++) { folder[i][n] = n % 100 == 50 ? '\\' : L"ab"[i]; folder[i][n + 1] = 0; }
    }
    SetDllDirectoryW(folder[0]);
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, set_folder, (void *)(INT_PTR)i, 0, NULL);
    for (ULONGLONG end = GetTickCount64() + 300; GetTickCount64() < end;) {
        WCHAR w[1200]; char a[1200];
        w[1199] = 0;
        const DWORD n = GetDllDirectoryW(1199, w);
        if (n > 1000 || (wcscmp(w, folder[0]) && wcscmp(w, folder[1])) || n != wcslen(w)) torn++;
        const DWORD m = GetDllDirectoryA(1200, a);
        if ((m != wcslen(folder[0]) && m != wcslen(folder[1])) || strlen(a) != m || strspn(a + 3, a[3] == 'a' ? "a\\" : "b\\") != m - 3) torn++;
    }
    InterlockedExchange(&stop, 1);
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CloseHandle(t[0]); CloseHandle(t[1]);
    CHECK(!torn, "GetDllDirectory: %d times a folder that nobody has set", torn);
    WCHAR w[8];
    CHECK(SetDllDirectoryW(NULL) && !GetDllDirectoryW(8, w) && !*w, "SetDllDirectory(NULL)");
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "child")) { SetEvent((HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 10)); Sleep(30000); return 0; }
    GetTempPathW(MAX_PATH, base);
    swprintf(base + wcslen(base), MAX_PATH - wcslen(base), L"links_1440_%lu", GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    if (!strcmp(what, "process")) { rights(); dll_directory(); }
    else if (!strcmp(what, "files")) { labels(); dos_devices(); sections(); transactions(); links(); }
    else { printf("which part?\n"); return 2; }
    CHECK(RemoveDirectoryW(base), "something is left in %ls", base);
    if (fails) { printf("%d checks failed\n", fails); return 1; }
    printf("TEST_LINKS_1440 OK\n");
    return 0;
}
