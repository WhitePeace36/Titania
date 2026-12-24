/*
 * Large folders that change (run by tests/big_folders.sh):
 *   count      new names, and temporary names used again and again, do not read the folder each time (B-1)
 *   during     files that are renamed, exchanged and made while the folder is read are found (SNR-9, SNR-10)
 *   others     another process makes, links, renames, exchanges and deletes files all the time: what is there is found, what is not is not
 *   stamps     a new file is found although the folder has the time stamp it had when it was read (SNR-20)
 *   flood      the same after more changes than the kernel keeps for a watcher
 *   twins      host names that differ only in case: one goes, the other is found (SNR2-1)
 *   broken     a reading that ended with an error is not the whole folder (SNR-16)
 *   stage, verify   renames at the next start to another file system, and their way to the disk (SNM-1, SNR-5, SNR-6)
 */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { const DWORD e_ = GetLastError(); if (InterlockedIncrement(&fails) <= 20) { printf("FAIL %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf(" (error %lu)\n", e_); } } } while (0)
static WCHAR dir[MAX_PATH], self[MAX_PATH], d[MAX_PATH];

static const WCHAR *name(const WCHAR *f, ...)   /* in d */
{
    static __thread WCHAR b[8][512]; static __thread int i;
    WCHAR *r = b[i++ & 7]; int n = _snwprintf(r, 512, L"%ls\\", d);
    va_list a; va_start(a, f); _vsnwprintf(r + n, 512 - n, f, a); va_end(a);
    return r;
}
static BOOL put(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    return h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL) && CloseHandle(h);
}
static const char *text_of(const WCHAR *p)
{
    static char b[64]; DWORD n = 0; HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return "(missing)";
    ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); b[n] = 0;
    return b;
}
static BOOL there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
/* (a second file beside the first is what a name that was not found leads to) */
static BOOL taken(const WCHAR *p)
{
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS;
}
static DWORD reads(void) { WIN32_FILE_ATTRIBUTE_DATA a = { 0 }; WCHAR p[MAX_PATH]; _snwprintf(p, MAX_PATH, L"%ls\\count", dir); CHECK(GetFileAttributesExW(p, GetFileExInfoStandard, &a)); return a.nFileSizeLow; }
static void folder(const WCHAR *n, int files)
{
    _snwprintf(d, MAX_PATH, L"%ls\\%ls", dir, n);
    CHECK(CreateDirectoryW(d, NULL));
    for (int i = 0; i < files; i++) if (!put(name(L"File_%05d.txt", i), "x")) { CHECK(!"created"); break; }
}

static void count(void)
{
    folder(L"tt_big_count", 1000);
    DWORD at = reads(), now;
    for (int i = 1000; i < 1500; i++) CHECK(put(name(L"File_%05d.txt", i), "x"));
    CHECK((now = reads()) - at <= 3, "500 new files: the folder was read %lu times", now - at);
    at = now;
    for (int i = 0; i < 300; i++) CHECK(put(name(L"Unpack.tmp"), "x") && MoveFileW(name(L"Unpack.tmp"), name(L"Unpacked_%03d.txt", i)));
    CHECK((now = reads()) - at <= 3, "one temporary name 300 times: %lu", now - at);
    for (int i = 0; i < 1500; i += 7) CHECK(there(name(L"FILE_%05d.TXT", i)));
    for (int i = 0; i < 300; i += 7) CHECK(taken(name(L"UNPACKED_%03d.TXT", i)) && !there(name(L"UNPACKED_%03d.TX", i)));
    CHECK(!there(name(L"UNPACK.TMP")) && !there(name(L"file_01500.txt")));
    CHECK(reads() - at <= 6, "looking for names: %lu", reads() - at);
}

static void during(void)
{
    folder(L"tt_big_during", 300);
    CHECK(put(name(L"..\\tt_big_during.arm"), "x") && MoveFileW(name(L"File_00000.txt"), name(L"FILE_00000.txt")));   /* (a name in other letters: the folder is read again) */
    for (int round = 0; round < 2; round++) {   /* and again after a change */
        CHECK(taken(name(L"FILE_00100.TXT")) && taken(name(L"FILE_00200.TXT")) && taken(name(L"MOVED_150.TXT")) && taken(name(L"MID.TXT")), "round %d", round);
        CHECK(!there(name(L"FILE_00150.TXT")) && !there(name(L"..\\tt_big_during.arm")) && taken(name(L"FILE_00299.TXT")), "round %d", round);
        CHECK(put(name(L"Round_%d.txt", round), "x") && taken(name(L"ROUND_%d.TXT", round)));
    }
    /* another folder under the same name, and the first one under another */
    WCHAR first[MAX_PATH], moved[MAX_PATH];
    wcscpy(first, d); _snwprintf(moved, MAX_PATH, L"%ls.old", d);
    CHECK(MoveFileW(first, moved) && !there(name(L"FILE_00100.TXT")) && CreateDirectoryW(first, NULL) && !there(name(L"FILE_00100.TXT")) && put(name(L"Only.txt"), "x") && taken(name(L"ONLY.TXT")));
    wcscpy(d, moved);
    CHECK(taken(name(L"FILE_00100.TXT")) && taken(name(L"MID.TXT")) && !there(name(L"ONLY.TXT")) && put(name(L"Late.txt"), "x") && taken(name(L"LATE.TXT")));
}

static void flood(void)
{
    folder(L"tt_big", 300);
    CHECK(!there(name(L"nothing")) && taken(name(L"FILE_00007.TXT")));
    const DWORD at = reads();
    CHECK(CreateDirectoryW(name(L"..\\tt_big_flood"), NULL) && !there(name(L"..\\tt_big_flood\\nothing")));   /* folder_during.so changes the folder now */
    CHECK(taken(name(L"AFTER_ALL.TXT")) && taken(name(L"FILE_00000.TXT")) && !there(name(L"FILE_X.TXT")));
    CHECK(reads() - at <= 3, "%lu", reads() - at);
}

/* the other process does step i and says so, this one looks at once; its second thread never stops changing the folder */
enum { KINDS = 9, STEPS = 50 * KINDS };
static struct shared { volatile LONG stop, rounds; } *sh;
static HANDLE go, done;
static void partner_step(int i)
{
    const int n = i / KINDS;
    switch (i % KINDS) {
    case 0: CHECK(put(name(L"New_%d.txt", n), "x")); break;
    case 1: CHECK(MoveFileW(name(L"New_%d.txt", n), name(L"Renamed_%d.txt", n))); break;
    case 2: CHECK(CreateDirectoryW(name(L"Fold_%d", n), NULL)); break;
    case 3: CHECK(put(name(L"Over_%d.dat", n), "x") && MoveFileExW(name(L"Fold_%d", n), name(L"Over_%d.dat", n), MOVEFILE_REPLACE_EXISTING)); break;   /* (the two change places) */
    case 4: CHECK(DeleteFileW(name(L"Renamed_%d.txt", n)) && put(name(L"RENAMED_%d.txt", n), "x")); break;
    case 5: CHECK(MoveFileW(name(L"RENAMED_%d.txt", n), name(L"renamed_%d.TXT", n))); break;
    case 6: CHECK(MoveFileW(name(L"renamed_%d.TXT", n), name(L"..\\away_%d", n)) && MoveFileW(name(L"..\\away_%d", n), name(L"Back_%d.txt", n))); break;
    case 7: CHECK(CreateHardLinkW(name(L"Hard_%d.txt", n), name(L"File_00001.txt"), NULL) && CreateSymbolicLinkW(name(L"Soft_%d.txt", n), L"File_00002.txt", 2)); break;
    case 8: CHECK(DeleteFileW(name(L"Back_%d.txt", n)) && RemoveDirectoryW(name(L"Over_%d.dat", n)) && DeleteFileW(name(L"Hard_%d.txt", n)) && DeleteFileW(name(L"Soft_%d.txt", n))); break;
    }
}
static void look(int i)
{
    const int n = i / KINDS;
    switch (i % KINDS) {
    case 0: CHECK(taken(name(L"NEW_%d.TXT", n)), "step %d", i); break;
    case 1: CHECK(taken(name(L"rENAMED_%d.TXT", n)) && !there(name(L"nEW_%d.TXT", n)), "step %d", i); break;
    case 2: CHECK(!CreateDirectoryW(name(L"FOLD_%d", n), NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "step %d", i); break;
    case 3: CHECK(GetFileAttributesW(name(L"OVER_%d.DAT", n)) == FILE_ATTRIBUTE_DIRECTORY && !there(name(L"FOLD_%d", n)), "step %d", i); break;
    case 4: case 5: CHECK(taken(name(L"rEnAmEd_%d.TxT", n)), "step %d", i); break;
    case 6: CHECK(taken(name(L"BACK_%d.TXT", n)) && !there(name(L"rEnAmEd_%d.TxT", n)), "step %d", i); break;
    case 7: CHECK(taken(name(L"HARD_%d.TXT", n)) && taken(name(L"SOFT_%d.TXT", n)), "step %d", i); break;
    case 8: CHECK(!there(name(L"BACK_%d.TXT", n)) && !there(name(L"OVER_%d.DAT", n)) && !there(name(L"HARD_%d.TXT", n)) && !there(name(L"SOFT_%d.TXT", n)), "step %d", i); break;
    }
}
static void open_shared(void)
{
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Local\\ttbf");
    sh = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    go = CreateEventW(NULL, FALSE, FALSE, L"Local\\ttbf_go"); done = CreateEventW(NULL, FALSE, FALSE, L"Local\\ttbf_done");
    CHECK(sh && go && done);
}
static DWORD CALLBACK noise(void *p)
{
    (void)p;
    for (int i = 0; !sh->stop; i++) {
        CHECK(put(name(L"Noise_%d", i), "x") && MoveFileW(name(L"Noise_%d", i), name(L"Noisy_%d", i)) && (i < 50 || DeleteFileW(name(L"Noisy_%d", i - 50))));
        InterlockedIncrement(&sh->rounds);
    }
    return 0;
}
static void partner(void)
{
    _snwprintf(d, MAX_PATH, L"%ls\\tt_big_others", dir);
    open_shared();
    HANDLE t = CreateThread(NULL, 0, noise, NULL, 0, NULL);
    for (int i = 0; !sh->stop && WaitForSingleObject(go, 20000) == WAIT_OBJECT_0 && !sh->stop; i++) {
        partner_step(i);
        SetEvent(done);
    }
    WaitForSingleObject(t, 20000);
}
static PROCESS_INFORMATION start_partner(const WCHAR *what)
{
    WCHAR cl[1024]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    open_shared();
    _snwprintf(cl, 1024, L"\"%ls\" %ls \"%ls\"", self, what, dir);
    CHECK(CreateProcessW(self, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    return pi;
}
static BOOL partner_did(void)
{
    SetEvent(go);
    if (WaitForSingleObject(done, 20000) == WAIT_OBJECT_0) return TRUE;
    CHECK(!"the other process answers");
    return FALSE;
}
static void end_partner(PROCESS_INFORMATION pi)
{
    DWORD code = 99;
    sh->stop = 1; SetEvent(go);
    WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "%lu", code);
}
static DWORD CALLBACK always(void *p)   /* files that nobody touches, and own new ones */
{
    const int t = (int)(INT_PTR)p;
    for (int i = 0; !sh->stop; i++) {
        CHECK(there(name(L"FILE_%05d.TXT", (i * 7 + t) % 300)), "thread %d time %d", t, i);
        CHECK(put(name(L"Own_%d_%d", t, i), "x"), "thread %d time %d", t, i);
        CHECK(taken(name(L"OWN_%d_%d", t, i)), "thread %d time %d", t, i);
        CHECK(!there(name(L"OWN_%d_%d", t, i + 1)), "thread %d time %d", t, i);
        CHECK(DeleteFileW(name(L"oWN_%d_%d", t, i)), "thread %d time %d", t, i);
        CHECK(!there(name(L"OWN_%d_%d", t, i)), "thread %d time %d", t, i);
    }
    return 0;
}
static void others(void)
{
    HANDLE t[2];
    folder(L"tt_big_others", 300);
    PROCESS_INFORMATION pi = start_partner(L"partner");
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, always, (void *)(INT_PTR)i, 0, NULL);
    while (sh->rounds <= 20 && WaitForSingleObject(pi.hProcess, 1) == WAIT_TIMEOUT) {}   /* the other process is at it */
    const LONG before = sh->rounds;
    for (int i = 0; i < STEPS && partner_did(); i++) look(i);
    CHECK(sh->rounds > 20, "%ld", (long)sh->rounds);
    CHECK(sh->rounds > before, "%ld: nothing else changed the folder during the steps", (long)sh->rounds);
    end_partner(pi);
    WaitForMultipleObjects(2, t, TRUE, 20000);
}
static void stamps(void)
{
    char k[16];
    folder(L"tt_big_stamps", 20);
    CHECK(put(name(L"Name_1000"), "x"));
    for (int i = 1000; i < 1100; i++) {
        sprintf(k, "%d", i);
        CHECK(put(name(L"Own_%d", i), "x") && put(name(L"..\\tt_big_stamps.next"), k));
        CHECK(!there(name(L"nothing")) && there(name(L"Fresh_%d", i)));   /* reads the folder; folder_during.so puts Name_<i + 1> in the place of Name_<i> then */
        CHECK(there(name(L"NAME_%d", i + 1)), "%d", i); CHECK(!there(name(L"NAME_%d", i)), "%d", i);
        CHECK(DeleteFileW(name(L"Own_%d", i)) && DeleteFileW(name(L"Fresh_%d", i)));   /* (the folder stays small: a large one is watched, not read) */
    }
}

static void twins(void)
{
    _snwprintf(d, MAX_PATH, L"%ls\\tt_big_twins", dir);   /* (big_folders.sh made it) */
    for (int i = 0; i < 4; i++) CHECK(put(name(L"New_%d.txt", i), "x") && !there(name(L"nothing")));   /* the folder is large and changes */
    for (int i = 1; i <= 10; i++) {
        CHECK(DeleteFileW(i & 1 ? name(L"Save_%d.dat", i) : name(L"SAVE_%d.dat", i)));
        CHECK(taken(name(L"sAvE_%d.dat", i)), "%d", i);
        CHECK(DeleteFileW(i & 1 ? name(L"SAVE_%d.dat", i) : name(L"Save_%d.dat", i)) && !there(name(L"sAvE_%d.dat", i)), "%d", i);
    }
    /* one that comes later */
    CHECK(put(name(L"Late.txt"), "x") && taken(name(L"lATE.txt")));
    CHECK(CreateDirectoryW(name(L"..\\tt_big_twins_twin"), NULL) && !there(name(L"..\\tt_big_twins_twin\\nothing")));   /* folder_during.so makes LATE.txt */
    for (int i = 4; i < 8; i++) CHECK(put(name(L"New_%d.txt", i), "x") && !there(name(L"nothing")));
    CHECK(DeleteFileW(name(L"Late.txt")) && taken(name(L"lATE.txt")));
    CHECK(DeleteFileW(name(L"LATE.txt")) && !there(name(L"lATE.txt")));
}

static void broken(void)
{
    folder(L"tt_big_broken", 40);
    CHECK(put(name(L"..\\tt_big_broken.break"), "x"));
    Sleep(30);   /* the time stamp of the folder is old enough to be trusted */
    there(name(L"nothing"));   /* reads the folder: nine names, then EIO */
    for (int i = 0; i < 40; i++) CHECK(taken(name(L"FILE_%05d.TXT", i)));
    CHECK(!there(name(L"..\\tt_big_broken.break")));
}

/* dir is on another file system than C: */
static const WCHAR SD[] = L"D:P(A;;FA;;;WD)(A;;FR;;;BG)";
static const FILETIME old = { 0x12345680, 0x01D00000 }, year_2040 = { 0xACAF9687, 0x01EC2C81 };
static void stage(void)
{
    WCHAR to[MAX_PATH]; PSECURITY_DESCRIPTOR sd; HANDLE h;
    wcscpy(d, L"C:\\bf");
    CHECK(CreateDirectoryW(d, NULL) && put(name(L"src.txt"), "data") && put(name(L"src.txt:one"), "first") && put(name(L"src.txt:two"), "second"));
    CHECK(put(name(L"one.old"), "1") && put(name(L"two.old"), "2"));
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(SD, 1, &sd, NULL) && SetFileSecurityW(name(L"src.txt"), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd));
    h = CreateFileW(name(L"src.txt"), FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(SetFileTime(h, NULL, NULL, &old) && CloseHandle(h));
    CHECK(SetFileAttributesW(name(L"src.txt"), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY));
    _snwprintf(to, MAX_PATH, L"%ls\\Moved.txt", dir);
    CHECK(put(to, "before") && MoveFileExW(name(L"src.txt"), to, MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING));
    /* a date after January 2038, where the 32-bit times of i386 end */
    CHECK(put(name(L"later.txt"), "later"));
    h = CreateFileW(name(L"later.txt"), FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(SetFileTime(h, NULL, NULL, &year_2040) && CloseHandle(h));
    _snwprintf(to, MAX_PATH, L"%ls\\Later.txt", dir);
    CHECK(MoveFileExW(name(L"later.txt"), to, MOVEFILE_DELAY_UNTIL_REBOOT));
    CHECK(MoveFileExW(name(L"one.old"), name(L"one.new"), MOVEFILE_DELAY_UNTIL_REBOOT) && MoveFileExW(name(L"two.old"), name(L"two.new"), MOVEFILE_DELAY_UNTIL_REBOOT));
    /* the disk refuses the attributes (full) or the new name (broken): the source stays */
    static const WCHAR *const sub[] = { L"tt_full", L"tt_badsync" };
    for (int i = 0; i < 2; i++) {
        _snwprintf(to, MAX_PATH, L"%ls\\%ls\\new", dir, sub[i]);
        CHECK(put(name(L"keep_%d", i), "kept") && put(name(L"keep_%d:s", i), "stream") && SetFileAttributesW(name(L"keep_%d", i), FILE_ATTRIBUTE_HIDDEN));
        CHECK(MoveFileExW(name(L"keep_%d", i), to, MOVEFILE_DELAY_UNTIL_REBOOT));
    }
    wcscpy(d, L"C:\\bfdel");
    CHECK(CreateDirectoryW(d, NULL));
    for (int i = 1; i <= 40; i++) CHECK(put(name(L"f_%02d", i), "x") && MoveFileExW(name(L"f_%02d", i), NULL, MOVEFILE_DELAY_UNTIL_REBOOT));
}
static void verify(void)
{
    BYTE sd[1024]; DWORD n; WCHAR *s = NULL; WIN32_FILE_ATTRIBUTE_DATA a = { 0 };
    wcscpy(d, L"C:\\bf");
    for (int i = 0; i < 2; i++) CHECK(!strcmp(text_of(name(L"keep_%d", i)), "kept") && !strcmp(text_of(name(L"keep_%d:s", i)), "stream"), "%d", i);
    CHECK(there(L"C:\\bfdel")); for (int i = 1; i <= 40; i++) CHECK(!there(name(L"..\\bfdel\\f_%02d", i)), "%d", i);
    CHECK(!there(name(L"src.txt")) && !strcmp(text_of(name(L"one.new")), "1") && !strcmp(text_of(name(L"two.new")), "2"));
    wcscpy(d, dir);
    CHECK(!strcmp(text_of(name(L"Moved.txt")), "data"), "%s", text_of(name(L"Moved.txt")));
    CHECK(!strcmp(text_of(name(L"Moved.txt:one")), "first"), "%s", text_of(name(L"Moved.txt:one")));
    CHECK(!strcmp(text_of(name(L"Moved.txt:two")), "second"), "%s", text_of(name(L"Moved.txt:two")));
    CHECK(GetFileAttributesExW(name(L"Moved.txt"), GetFileExInfoStandard, &a) && (a.dwFileAttributes & 0xF) == 7, "%lX", a.dwFileAttributes);
    CHECK(!memcmp(&a.ftLastWriteTime, &old, sizeof old), "%08lX%08lX", a.ftLastWriteTime.dwHighDateTime, a.ftLastWriteTime.dwLowDateTime);
    CHECK(!strcmp(text_of(name(L"Later.txt")), "later") && GetFileAttributesExW(name(L"Later.txt"), GetFileExInfoStandard, &a));
    CHECK(!memcmp(&a.ftLastWriteTime, &year_2040, sizeof year_2040), "%08lX%08lX", a.ftLastWriteTime.dwHighDateTime, a.ftLastWriteTime.dwLowDateTime);
    CHECK(GetFileSecurityW(name(L"Moved.txt"), DACL_SECURITY_INFORMATION, sd, sizeof sd, &n) && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, DACL_SECURITY_INFORMATION, &s, NULL) && !wcscmp(s, SD), "%ls", s ? s : L"");
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, dir, MAX_PATH); GetModuleFileNameW(NULL, self, MAX_PATH);
    static const struct { const char *n; void (*f)(void); } t[] = { { "count", count }, { "during", during }, { "others", others }, { "stamps", stamps }, { "flood", flood }, { "twins", twins }, { "broken", broken }, { "stage", stage }, { "verify", verify } };
    int ran = 0;
    if (!strcmp(argv[1], "partner")) { partner(); return fails != 0; }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) if (!strcmp(argv[1], t[i].n)) { t[i].f(); ran = 1; }
    printf("big folders %s: %ld failures\n", argv[1], (long)fails);
    return fails || !ran;
}
