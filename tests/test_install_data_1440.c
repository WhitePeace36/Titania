/*
 * The only copy of something is not deleted before its replacement is there (batch INSTALL-DATA). PART:
 *   dead DIR   an installation is killed in the middle: the next one changes no file of it and keeps what it had moved away or changed in C:\Config.Msi, with a
 *              list that says where it belongs; nothing of it is touched while it still runs. DIR "tt_far..." with list_faults.so and $TT_QUOTA_IN=Config.Msi: the backups are beside the files
 *   late       killed when its product is registered: the new files stay, the old ones are only kept
 *   cab        with list_faults.so and $TT_DIE_IN: the same, killed while it unpacks a cabinet
 *   killed     the same before the product is registered, after it with DisableRollback, and for a removal after the product is unregistered
 *   refused    with list_faults.so and $TT_QUOTA_IN=.rbf: no copy of the .ini file can be made: the installation fails, the file is as it was
 *   regs       advpack's saved registry values stay when they cannot be put back, and the caller is told
 *   numbers    two programs that save files under one base name each keep their backups; an .ini file that cannot be written is told
 *   sound      with list_faults.so: every mmio call that has to write its buffer to a full disk says so, mmioClose too
 *   tasks DIR  (the prefix) a task keeps its name when its state cannot be saved under the new one; no folder without its descriptor
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <msi.h>
#include <msiquery.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define GONE(p) (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)
#define D "C:\\ttid"
#define SAVED "C:\\Config.Msi"

static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", dir, leaf);
    return r;
}
static void put(const char *path, const char *text)
{
    DWORD got = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &got, NULL), "%s: %lu", path, GLE);
    CloseHandle(h);
}
static const char *text_of(const char *path)
{
    static char b[4][4000]; static int i;
    char *r = b[i++ & 3]; DWORD n = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return "(none)";
    if (!ReadFile(h, r, 3999, &n, NULL)) n = 0;
    r[n] = 0; CloseHandle(h);
    return r;
}
#define HOLDS(p, t) CHECK(!strcmp(text_of(p), t), "%s holds: %s", p, text_of(p))
/* how many files of dir\mask hold text (NULL: whatever they hold) */
static int with(const char *dir, const char *mask, const char *text)
{
    WIN32_FIND_DATAA f; int n = 0; HANDLE h = FindFirstFileA(in(dir, mask), &f);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do n += !text || strstr(text_of(in(dir, f.cFileName)), text); while (FindNextFileA(h, &f));
    FindClose(h);
    return n;
}
static HANDLE self(const char *args)   /* this program again */
{
    char c[2 * MAX_PATH], me[MAX_PATH]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(c, sizeof c, "\"%s\" %s", me, args);
    CHECK(CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%lu", GLE);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* ---- dead, late, cab, refused ---- */
#define CODE "{7E7A1D01-1440-4A10-9B1D-0D15EA5E1440}"
static void sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0; UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiViewClose(v); MsiCloseHandle(v); }
    CHECK(!r, "%s: %u", q, r);
}
/* installs f1.dat and f2.dat, deletes *.txt in its folder and in SUB, and SUB, changes app.ini; with DIE=1 it starts the action Fail after that */
/* it registers a product; its files are in msi_mszip.cab; two rows that remove a key of app.ini; Fail comes before RegisterProduct; DisableRollback before it;
 * CreateFolders makes SUB; RemoveExistingProducts removes the product that OLDPRODUCT names */
enum { REGISTERS = 1, FROM_CAB = 2, TWO_ROWS = 4, EARLY = 8, NO_ROLLBACK = 16, FOLDER = 32, UPGRADES = 64 };
static const char *pkg = D "\\p.msi";
static void make_package(int how)
{
    static const char *const q[] = {
        "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
        "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)",
        "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
        "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f1', 'C1', 'f1.dat', 6, 1)",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f2', 'C1', 'f2.dat', 6, 2)",
        "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
        "INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 2)",
        "CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255), `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)",
        "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('r1', 'C1', '*.txt', 'WHERE', 1)",
        "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('r2', 'C1', '*.txt', 'SUB', 1)",
        "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('r3', 'C1', '', 'SUB', 1)",
        "CREATE TABLE `IniFile` (`IniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255) NOT NULL, `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `IniFile`)",
        "INSERT INTO `IniFile` (`IniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_`) VALUES ('i', 'app.ini', 'WHERE', 'a', 'key', 'new', 0, 'C1')",
        "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
        "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('Fail', 19, 'fails')",
        "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('Fail', 'DIE', 6500)" };
    static const char *const seq[] = { "'CostInitialize', 800", "'FileCost', 900", "'CostFinalize', 1000", "'InstallInitialize', 1500", "'RemoveFiles', 3500", "'InstallFiles', 4000",
        "'WriteIniValues', 5100", "'InstallExecute', 6400", "'InstallFinalize', 6600" };
    MSIHANDLE db = 0; char c[200];
    static const char *const registers[] = {
        "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" CODE "')", "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'ttid')",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')", "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)", "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6200)",
        "UPDATE `Component` SET `ComponentId` = '{7E7A1D02-1440-4A10-9B1D-0D15EA5E1440}'", "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('UnpublishFeatures', 1800)", "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterUser', 6110)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6150)" };
    static const char *const cab[] = {
        "DELETE FROM `File`", "DELETE FROM `Media`", "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 3, 'msi_mszip.cab')",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_big', 'C1', 'f1.dat', 100000, 16384, 1)",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_text', 'C1', 'f2.dat', 23, 16384, 3)" };
    static const char *const rows[] = {
        "CREATE TABLE `RemoveIniFile` (`RemoveIniFile` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `DirProperty` CHAR(72), `Section` CHAR(96) NOT NULL, `Key` CHAR(128) NOT NULL, `Value` CHAR(255), `Action` SHORT NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveIniFile`)",
        "INSERT INTO `RemoveIniFile` (`RemoveIniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Action`, `Component_`) VALUES ('i1', 'app.ini', 'WHERE', 'a', 'key', 2, 'C1')",
        "INSERT INTO `RemoveIniFile` (`RemoveIniFile`, `FileName`, `DirProperty`, `Section`, `Key`, `Action`, `Component_`) VALUES ('i2', 'app.ini', 'WHERE', 'a', 'key', 2, 'C1')",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveIniValues', 3400)" };
    static const char *const folder[] = {
        "CREATE TABLE `CreateFolder` (`Directory_` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Directory_`, `Component_`)",
        "INSERT INTO `CreateFolder` (`Directory_`, `Component_`) VALUES ('SUB', 'C1')", "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUB', 'TARGETDIR', 'sub')",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CreateFolders', 3700)" };
    static const char *const upgrade[] = {
        "CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)",
        "INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `ActionProperty`) VALUES ('{7E7A1D03-1440-4A10-9B1D-0D15EA5E1440}', '1.0.0', '2.0.0', 256, 'OLDPRODUCT')",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveExistingProducts', 1510)" };
    CHECK(!MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATEDIRECT, &db));
    for (size_t i = 0; i < ARRAYSIZE(q); i++) sql(db, q[i]);
    for (size_t i = 0; i < ARRAYSIZE(seq); i++) { snprintf(c, sizeof c, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (%s)", seq[i]); sql(db, c); }
    if (how & REGISTERS) for (size_t i = 0; i < ARRAYSIZE(registers); i++) sql(db, registers[i]);
    if (how & FROM_CAB) for (size_t i = 0; i < ARRAYSIZE(cab); i++) sql(db, cab[i]);
    if (how & TWO_ROWS) for (size_t i = 0; i < ARRAYSIZE(rows); i++) sql(db, rows[i]);
    if (how & FOLDER) for (size_t i = 0; i < ARRAYSIZE(folder); i++) sql(db, folder[i]);
    if (how & UPGRADES) for (size_t i = 0; i < ARRAYSIZE(upgrade); i++) sql(db, upgrade[i]);
    if (how & EARLY) { sql(db, "UPDATE `InstallExecuteSequence` SET `Sequence` = 6050 WHERE `Action` = 'InstallExecute'"); sql(db, "UPDATE `InstallExecuteSequence` SET `Sequence` = 6080 WHERE `Action` = 'Fail'"); }
    if (how & NO_ROLLBACK) sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('DisableRollback', 5500)");
    CHECK(!MsiDatabaseCommit(db)); MsiCloseHandle(db);
    put(D "\\f1.dat", "new f1"); put(D "\\f2.dat", "new f2");
}
static UINT install(const char *dir, const char *more)
{
    char c[4 * MAX_PATH];
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    snprintf(c, sizeof c, "TARGETDIR=\"%s\" WHERE=\"%s\" SUB=\"%s\\sub\" REINSTALLMODE=amus %s", dir, dir, dir, more);
    return MsiInstallProductA(pkg, c);
}
static INT CALLBACK stops(LPVOID ctx, UINT type, LPCSTR msg)   /* everything is done, nothing is committed: stay there until somebody ends us */
{
    (void)ctx;
    if ((type & 0xFF000000) != INSTALLMESSAGE_ACTIONSTART || !msg || !strstr(msg, ": Fail.")) return 0;
    SetEvent(OpenEventA(EVENT_MODIFY_STATE, FALSE, "ttid_there"));
    Sleep(INFINITE);
    return 0;
}
static void app(const char *dir)
{
    CHECK(CreateDirectoryA(dir, NULL) && CreateDirectoryA(in(dir, "sub"), NULL), "%lu", GLE);
    put(in(dir, "a.txt"), "old a"); put(in(dir, "user.txt"), "old user"); put(in(dir, "sub\\b.txt"), "old b");
    put(in(dir, "app.ini"), "[a]\r\nkey=old\r\n"); put(in(dir, "f1.dat"), "old f1"); put(in(dir, "f2.dat"), "old f2");
}
static char *look(const char *dir, char *o)   /* every name below dir with what the file holds */
{
    WIN32_FIND_DATAA f; HANDLE h = FindFirstFileA(in(dir, "*"), &f);
    *o = 0;
    if (h == INVALID_HANDLE_VALUE) return o;
    do {
        char p[MAX_PATH];
        if (f.cFileName[0] == '.') continue;
        snprintf(p, sizeof p, "%s\\%s", dir, f.cFileName);
        if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { o += sprintf(o, "%s\\\n", f.cFileName); o = look(p, o); }
        else o += sprintf(o, "%s %lu %.300s\n", f.cFileName, f.nFileSizeLow, text_of(p));
    } while (FindNextFileA(h, &f));
    FindClose(h);
    return o;
}
/* how many files of folder\*.rbf are exactly text and have one line that says so in the list of their installation: "N.rbf " or the path of a backup beside its file, then path */
static int listed(const char *folder, const char *text, const char *path)
{
    char dir[MAX_PATH], file[MAX_PATH];   /* (both may be of in, which uses its buffers again) */
    snprintf(dir, sizeof dir, "%s", folder); snprintf(file, sizeof file, "%s", path);
    WIN32_FIND_DATAA f; int n = 0; HANDLE h = FindFirstFileA(in(dir, "*.rbf"), &f);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char line[2 * MAX_PATH], list[MAX_PATH] = "*-list"; const char *no = strchr(f.cFileName, '-'), *all, *at;
        if (strcmp(text_of(in(dir, f.cFileName)), text)) continue;
        if (!strcmp(dir, SAVED) && no) { snprintf(line, sizeof line, "%s %s\r\n", no + 1, file); snprintf(list, sizeof list, "%.*s-list", (int)(no - f.cFileName), f.cFileName); }
        else snprintf(line, sizeof line, "/%s %s\r\n", f.cFileName, file);
        if (with(SAVED, list, line) != 1) continue;
        if (list[0] == '*') { n++; continue; }
        all = text_of(in(SAVED, list)); at = strstr(all, line);
        n += (at == all || at[-1] == '\n') && !strstr(at + 1, line);
    } while (FindNextFileA(h, &f));
    FindClose(h);
    return n;
}
static const char *place(const char *dir, const char *text)   /* where app or the package put it */
{
    return in(dir, strstr(text, " f1") ? "f1.dat" : strstr(text, " f2") ? "f2.dat" : strstr(text, " user") ? "user.txt" : strstr(text, " b") ? "sub\\b.txt" : strstr(text, " a") ? "a.txt" : "app.ini");
}
static int lines(void)   /* of all lists */
{
    WIN32_FIND_DATAA f; int n = 0; HANDLE h = FindFirstFileA(SAVED "\\*-list", &f);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do for (const char *t = text_of(in(SAVED, f.cFileName)); (t = strchr(t, '\n')); t++) n++; while (FindNextFileA(h, &f));
    FindClose(h);
    return n;
}
static char left[20000], now[20000];
/* another product and the same one are installed after an installation was killed: files are as it left them, n old ones are kept with their list */
static void afterwards(const char *dir, int n, const char *const *old)
{
    look(dir, left);
    pkg = D "\\q.msi"; make_package(0);
    MsiEnableLogA(INSTALLLOGMODE_VERBOSE, D "\\log.txt", 0);
    CHECK(!install(D "\\none", ""));
    MsiEnableLogA(0, NULL, 0); CHECK(with(D, "log.txt", "-list says where") == 1, "the log says nothing: %s", text_of(D "\\log.txt"));
    look(dir, now); CHECK(!strcmp(left, now), "it left:\n%safter the next installation:\n%s", left, now);
    pkg = D "\\p.msi";
    UINT r = install(dir, ""); CHECK(!r, "the same product: %u", r);
    for (; *old; old++) {
        CHECK(with(SAVED, "*.rbf", *old) == 1, "%s: %d are kept", *old, with(SAVED, "*.rbf", *old));
        CHECK(listed(SAVED, *old, place(dir, *old)) == 1, "%s: the list does not say where it belongs", *old);
    }
    CHECK(lines() == n, "%d lines", lines());
    CHECK(with(SAVED, "*.rbf", NULL) == n && with(SAVED, "*-list", "f1.dat") == 1, "%d are kept", with(SAVED, "*.rbf", NULL));
    CHECK(with(SAVED, "tt*.", NULL) == 1, "a folder is left");   /* (the list has no extension either) */
}
static void dead(const char *leaf)
{
    char dir[MAX_PATH], c[3 * MAX_PATH];
    const BOOL beside = !strncmp(leaf, "tt_far", 6);
    snprintf(dir, sizeof dir, D "\\%s", leaf);
    const char *kept = beside ? dir : SAVED;
    make_package(0); app(dir);
    HANDLE there = CreateEventA(NULL, FALSE, FALSE, "ttid_there");
    snprintf(c, sizeof c, "stops %s", dir);
    HANDLE h[2] = { there, self(c) };
    CHECK(WaitForMultipleObjects(2, h, FALSE, 30000) == WAIT_OBJECT_0, "the installation did not get there");
    CHECK(GONE(in(dir, "a.txt")) && GONE(in(dir, "sub\\b.txt")) && (beside || GONE(in(dir, "sub"))));
    HOLDS(in(dir, "f1.dat"), "new f1"); HOLDS(in(dir, "app.ini"), "[a]\r\nkey=new\r\n");

    /* it still runs: nothing of it is touched */
    CHECK(!install(D "\\none", ""));
    CHECK(GONE(in(dir, "a.txt")) && GONE(in(dir, "sub\\b.txt"))); HOLDS(in(dir, "f1.dat"), "new f1");
    CHECK(TerminateProcess(h[1], 7) && !WaitForSingleObject(h[1], 10000)); CloseHandle(h[1]);

    /* somebody writes two of its files; what an older Titania left has no list; one died while it deleted its backups; one while it made a copy */
    put(in(dir, "user.txt"), "by the user"); put(in(dir, "f2.dat"), "edited"); put(D "\\whole", "the whole file");
    CreateDirectoryA(SAVED, NULL);
    CHECK(CreateDirectoryA(SAVED "\\ttOLD123", NULL)); put(SAVED "\\ttOLD123\\0.rbf", "of an older version");
    CHECK(CreateDirectoryA(SAVED "\\ttDONE12", NULL)); put(SAVED "\\ttDONE12\\0.rbf", "not needed"); put(SAVED "\\ttDONE12\\done", "");
    CHECK(CreateDirectoryA(SAVED "\\ttPART12", NULL)); put(SAVED "\\ttPART12\\0.rbf", "the wh");
    put(SAVED "\\ttPART12\\list", "0.rbf C:\\ttid\\whole\r\n");
    /* one saved a file twice, for a product it removed and for itself */
    CHECK(CreateDirectoryA(SAVED "\\ttTWO123", NULL)); put(D "\\two", "v3");
    put(SAVED "\\ttTWO123\\0.rbf", "v1"); put(SAVED "\\ttTWO123\\1.rbf", "v2"); put(SAVED "\\ttTWO123\\list", "0.rbf C:\\ttid\\two\r\n1.rbf C:\\ttid\\two\r\n");

    CHECK(!install(D "\\none", ""));
    CHECK(GONE(in(dir, "a.txt")) && GONE(in(dir, "sub\\b.txt")) && (beside || GONE(in(dir, "sub")))); HOLDS(in(dir, "app.ini"), "[a]\r\nkey=new\r\n"); HOLDS(in(dir, "f1.dat"), "new f1");
    HOLDS(in(dir, "user.txt"), "by the user"); HOLDS(in(dir, "f2.dat"), "edited"); HOLDS(D "\\whole", "the whole file");
    HOLDS(D "\\two", "v3");
    CHECK(GONE(SAVED "\\ttTWO123") && GONE(SAVED "\\ttOLD123") && GONE(SAVED "\\ttDONE12") && GONE(SAVED "\\ttPART12"));
    CHECK(!install(D "\\none", ""));   /* and the one after it leaves the kept ones alone */
    static const char *const old[] = { "old a", "old user", "old f1", "old f2", "[a]\r\nkey=old\r\n" };
    for (size_t i = 0; i < ARRAYSIZE(old); i++) {
        CHECK(with(kept, "*.rbf", old[i]) == 1, "%s is lost", old[i]);
        CHECK(listed(kept, old[i], place(dir, old[i])) == 1, "%s: the list does not say where it belongs", old[i]);
    }
    CHECK(with(beside ? in(dir, "sub") : SAVED, "*.rbf", "old b") == 1, "old b is lost");
    CHECK(listed(beside ? in(dir, "sub") : SAVED, "old b", place(dir, "old b")) == 1, "old b: the list does not say where it belongs");
    if (!beside) CHECK(listed(SAVED, "the wh", D "\\whole") == 1 && listed(SAVED, "v1", D "\\two") == 1 && listed(SAVED, "v2", D "\\two") == 1 && lines() == 9, "%d lines", lines());
    if (!beside) CHECK(with(SAVED, "*.rbf", "of an older version") == 1 && with(SAVED, "*.rbf", "the wh") == 1 && with(SAVED, "*.rbf", "v1") == 1 && with(SAVED, "*.rbf", "v2") == 1);   /* (else list_faults.so cuts what is written there) */
    const int saved = 4 + 6 * !beside;
    CHECK(with(SAVED, "*.rbf", NULL) == saved && with(dir, "*.rbf", NULL) == 5 * beside, "%d, %d", with(SAVED, "*.rbf", NULL), with(dir, "*.rbf", NULL));
    CHECK(with(SAVED, "*-list", "user.txt") == 1, "nothing tells where the kept file belongs");

    /* one that succeeds leaves no backup and no empty folder */
    CHECK(!install(dir, "")); HOLDS(in(dir, "f1.dat"), "new f1");
    CHECK(with(dir, "*.rbf", NULL) == 5 * beside && with(SAVED, "*.rbf", NULL) == saved);
    snprintf(dir, sizeof dir, D "\\%s2", leaf); app(dir);
    CHECK(!install(dir, ""));
    CHECK(GONE(in(dir, "sub")), "the empty folder stays"); HOLDS(in(dir, "f1.dat"), "new f1");
    CHECK(!with(dir, "*.rbf", NULL) && with(SAVED, "*.rbf", NULL) == saved);

    /* a folder that RemoveFiles empties and CreateFolders makes is there afterwards, also when the removal of the old version empties it (IDT-1) */
    pkg = D "\\folder.msi"; make_package(FOLDER);
    snprintf(dir, sizeof dir, D "\\%s3", leaf); app(dir);
    CHECK(!install(dir, ""));
    CHECK(!GONE(in(dir, "sub")), "the folder of CreateFolders is gone"); CHECK(GONE(in(dir, "sub\\b.txt")) && !with(in(dir, "sub"), "*.rbf", NULL) && !with(dir, "*.rbf", NULL));
    pkg = D "\\old.msi"; make_package(REGISTERS);
    snprintf(dir, sizeof dir, D "\\%s4", leaf); app(dir);
    snprintf(c, sizeof c, "WHERE=\"%s\"", dir); CHECK(!install(in(dir, "sub"), c)); HOLDS(in(dir, "sub\\f1.dat"), "new f1"); CHECK(DeleteFileA(in(dir, "sub\\b.txt")), "%lu", GLE);
    pkg = D "\\new.msi"; make_package(FOLDER | UPGRADES);
    CHECK(!install(dir, "OLDPRODUCT=" CODE) && MsiQueryProductStateA(CODE) == INSTALLSTATE_UNKNOWN); HOLDS(in(dir, "f1.dat"), "new f1");
    CHECK(!GONE(in(dir, "sub")), "the folder of CreateFolders is gone with the old version");
    CHECK(GONE(in(dir, "sub\\f1.dat")) && !with(in(dir, "sub"), "*.rbf", NULL) && !with(dir, "*.rbf", NULL) && with(SAVED, "*.rbf", NULL) == saved);
}

static void late(void)
{
    const char *dir = D "\\app"; HANDLE there = CreateEventA(NULL, FALSE, FALSE, "ttid_there"); INSTALLSTATE i;
    make_package(REGISTERS);
    /* one that lives and fails after that puts its own files back, as ever */
    app(D "\\app2");
    CHECK(install(D "\\app2", "DIE=1") == ERROR_INSTALL_FAILURE);
    HOLDS(D "\\app2\\f1.dat", "old f1"); HOLDS(D "\\app2\\sub\\b.txt", "old b"); CHECK(GONE(SAVED) && MsiQueryProductStateA(CODE) == INSTALLSTATE_UNKNOWN);
    app(dir);
    HANDLE h[2] = { there, self("stops " D "\\app") };
    CHECK(WaitForMultipleObjects(2, h, FALSE, 30000) == WAIT_OBJECT_0, "the installation did not get there");
    CHECK(TerminateProcess(h[1], 7) && !WaitForSingleObject(h[1], 10000));
    i = MsiQueryProductStateA(CODE); CHECK(i == INSTALLSTATE_DEFAULT, "%d", i);
    pkg = D "\\q.msi"; make_package(0);   /* another product */
    CHECK(!install(D "\\none", ""));
    i = MsiQueryProductStateA(CODE); CHECK(i == INSTALLSTATE_DEFAULT, "%d", i);
    HOLDS(in(dir, "f1.dat"), "new f1"); HOLDS(in(dir, "f2.dat"), "new f2"); HOLDS(in(dir, "app.ini"), "[a]\r\nkey=new\r\n");
    CHECK(GONE(in(dir, "a.txt")) && GONE(in(dir, "sub")));
    CHECK(with(SAVED, "*.rbf", "old f1") == 1 && with(SAVED, "*.rbf", "old a") == 1 && with(SAVED, "*.rbf", NULL) == 6, "%d are kept", with(SAVED, "*.rbf", NULL));
    CHECK(with(SAVED, "*-list", "f1.dat") == 1);
    static const char *const old[] = { "old a", "old user", "old b", "old f1", "old f2", "[a]\r\nkey=old\r\n" };
    for (size_t k = 0; k < ARRAYSIZE(old); k++) CHECK(listed(SAVED, old[k], place(dir, old[k])) == 1, "%s: the list does not say where it belongs", old[k]);
    CHECK(lines() == 6, "%d lines", lines());
}
static void from_cab(void)
{
    const char *dir = D "\\app"; DWORD e = 0;
    make_package(FROM_CAB); app(dir);
    CHECK(CopyFileA("msi_mszip.cab", D "\\msi_mszip.cab", FALSE), "%lu", GLE);
    put(in(dir, "tt_dies"), "");   /* (list_faults.so: once) */
    HANDLE h = self("stops " D "\\app"); CHECK(!WaitForSingleObject(h, 30000) && GetExitCodeProcess(h, &e) && e != 3, "%lu", e);
    CHECK(strcmp(text_of(in(dir, "f1.dat")), "old f1") && GONE(in(dir, "a.txt")), "it did not get there"); HOLDS(in(dir, "f2.dat"), "old f2");
    static const char *const old[] = { "old a", "old user", "old b", "old f1", NULL };
    afterwards(dir, 4, old);
}
static void killed(void)
{
    static const struct { const char *dir; int how, removal, n; const char *old[7]; } t[] = {
        { D "\\early", REGISTERS | EARLY, 0, 6, { "old a", "old user", "old b", "old f1", "old f2", "[a]\r\nkey=old\r\n" } },
        { D "\\norb", REGISTERS | NO_ROLLBACK, 0, 6, { "old a", "old user", "old b", "old f1", "old f2", "[a]\r\nkey=old\r\n" } },
        { D "\\removal", REGISTERS, 1, 3, { "new f1", "new f2" } } };   /* (and the cached package) */
    HANDLE there = CreateEventA(NULL, FALSE, FALSE, "ttid_there");
    for (size_t i = 0; i < ARRAYSIZE(t); i++) {
        const char *dir = t[i].dir; char c[MAX_PATH]; INSTALLSTATE s, want = t[i].how & EARLY || t[i].removal ? INSTALLSTATE_UNKNOWN : INSTALLSTATE_DEFAULT;
        printf("%s\n", dir);
        make_package(t[i].how); app(dir);
        if (t[i].removal) CHECK(!install(dir, ""));
        snprintf(c, sizeof c, "stops %s%s", dir, t[i].removal ? " REMOVE=ALL" : "");
        HANDLE h[2] = { there, self(c) };
        CHECK(WaitForMultipleObjects(2, h, FALSE, 30000) == WAIT_OBJECT_0, "the installation did not get there");
        CHECK(TerminateProcess(h[1], 7) && !WaitForSingleObject(h[1], 10000)); CloseHandle(h[1]);
        s = MsiQueryProductStateA(CODE); CHECK(s == want, "%d", s);
        if (t[i].removal) CHECK(GONE(in(dir, "f1.dat")) && GONE(in(dir, "f2.dat")));
        else HOLDS(in(dir, "f1.dat"), "new f1");
        afterwards(dir, t[i].n, t[i].old);
        s = MsiQueryProductStateA(CODE); CHECK(s == INSTALLSTATE_DEFAULT, "%d", s); HOLDS(in(dir, "f1.dat"), "new f1"); HOLDS(in(dir, "f2.dat"), "new f2");
        /* the next one begins without the product and without kept files */
        CHECK(!install(dir, "REMOVE=ALL"));
        WIN32_FIND_DATAA f; HANDLE l = FindFirstFileA(SAVED "\\tt*", &f);
        if (l != INVALID_HANDLE_VALUE) { do CHECK(DeleteFileA(in(SAVED, f.cFileName)), "%s: %lu", f.cFileName, GLE); while (FindNextFileA(l, &f)); FindClose(l); }
        CHECK(RemoveDirectoryA(SAVED), "%lu", GLE);
    }
}
static void no_backup(void)
{
    const char *dir = D "\\app"; UINT r;
    make_package(TWO_ROWS); app(dir);
    r = install(dir, ""); CHECK(r == ERROR_INSTALL_FAILURE, "%u", r);
    HOLDS(in(dir, "app.ini"), "[a]\r\nkey=old\r\n"); HOLDS(in(dir, "a.txt"), "old a"); HOLDS(in(dir, "sub\\b.txt"), "old b"); HOLDS(in(dir, "f1.dat"), "old f1");
    CHECK(!with(dir, "*.rbf", NULL) && GONE(SAVED));
}

/* ---- regs, numbers ---- */
#define WORK "Software\\ttid_work"
static HRESULT (WINAPI *save_reg)(HWND, PCSTR, HKEY, PCSTR, PCSTR, PCSTR, DWORD), (WINAPI *restore_all)(HWND, PSTR, HKEY), (WINAPI *save_files)(HWND, LPSTR, LPSTR, LPSTR, DWORD),
    (WINAPI *reg_inf)(HWND, PCSTR, PCSTR, PCSTR, HKEY, HKEY, DWORD);
enum { SAVE = 0, RESTORE = 1, REGSECTION = 0x80, REMOVE = 0x1000 };
static void allow(const char *key, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL; HKEY k = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, 1, &sd, NULL), "%lu", GLE);
    LONG e = RegOpenKeyExA(HKEY_CURRENT_USER, key, 0, WRITE_DAC, &k); CHECK(!e, "%ld", e);
    e = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd); CHECK(!e, "%ld", e);
    RegCloseKey(k); LocalFree(sd);
}
#define ALL "D:(A;;KA;;;WD)"
static void set(const char *key, const char *name, const char *v) { LONG e = RegSetKeyValueA(HKEY_CURRENT_USER, key, name, REG_SZ, v, (DWORD)strlen(v) + 1); CHECK(!e, "%s: %ld", name, e); }
static const char *get(const char *key, const char *name)
{
    static char b[100]; DWORD n = sizeof b;
    return RegGetValueA(HKEY_CURRENT_USER, key, name, RRF_RT_ANY, NULL, b, &n) ? "(none)" : b;
}
static DWORD entries(HKEY k) { DWORD n = 99; RegQueryInfoKeyA(k, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL); return n; }
#define IS(name, v) CHECK(!strcmp(get(WORK, name), v), "%s is %s", name, get(WORK, name))
static void regs(void)
{
    HKEY bak = NULL; HRESULT hr;
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\ttid_bak", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &bak, NULL));
    for (int all = 0; all < 2; all++) {   /* the key takes no value: the entry stays, and is good later */
        set(WORK, "one", "before");
        hr = save_reg(NULL, "", bak, "HKCU", WORK, "one", SAVE); CHECK(hr == S_OK, "%08lx", hr);
        hr = save_reg(NULL, "", bak, "HKCU", WORK, "fresh", SAVE); CHECK(hr == S_OK, "%08lx", hr);
        set(WORK, "one", "after"); set(WORK, "fresh", "new");
        allow(WORK, "D:(D;;0x2;;;WD)(A;;KA;;;WD)");
        hr = all ? restore_all(NULL, "", bak) : save_reg(NULL, "", bak, "HKCU", WORK, "one", RESTORE | REMOVE);
        CHECK(hr == E_FAIL && entries(bak) == 2, "%d: %08lx, %lu entries", all, hr, entries(bak));
        if (!all) { hr = save_reg(NULL, "", bak, "HKCU", WORK, "fresh", RESTORE | REMOVE); CHECK(hr == E_FAIL && entries(bak) == 2, "%08lx, %lu entries", hr, entries(bak)); }
        allow(WORK, ALL); IS("one", "after");
        hr = restore_all(NULL, "", bak); CHECK(hr == S_OK && !entries(bak), "%d: %08lx, %lu entries", all, hr, entries(bak));
        IS("one", "before"); IS("fresh", "(none)");
    }
    /* an entry that cannot be read whole: what is there now stays, the entry too */
    static const char *const part[] = { "Data", "Type", "Existed", "ValueName" };
    for (int i = 0; i < 4; i++) {
        char slot[100];
        set(WORK, "one", "before"); hr = save_reg(NULL, "", bak, "HKCU", WORK, "one", SAVE); CHECK(hr == S_OK, "%08lx", hr);
        set(WORK, "one", "after");
        CHECK(!RegEnumKeyA(bak, 0, slot, sizeof slot) && !RegDeleteKeyValueA(bak, slot, part[i]));
        hr = restore_all(NULL, "", bak); CHECK(hr == E_FAIL && entries(bak) == 1, "%s: %08lx, %lu entries", part[i], hr, entries(bak));
        IS("one", "after"); CHECK(!strcmp(get(WORK, NULL), "(none)"));
        RegDeleteTreeA(bak, slot);
    }
    /* a value that cannot be read, or an entry without room, is not saved as "was not there" */
    allow(WORK, "D:(D;;0x1;;;WD)(A;;KA;;;WD)");
    hr = save_reg(NULL, "", bak, "HKCU", WORK, "one", SAVE); CHECK(hr == E_FAIL && !entries(bak), "%08lx, %lu entries", hr, entries(bak));
    allow(WORK, ALL);
    /* a large one */
    const DWORD n = 5u << 20; char *big = VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE); DWORD got = 0; memset(big, 'x', n);
    CHECK(!RegSetKeyValueA(HKEY_CURRENT_USER, WORK, "big", REG_BINARY, big, n));
    hr = save_reg(NULL, "", bak, "HKCU", WORK, "big", SAVE); CHECK(hr == S_OK, "%08lx", hr);
    set(WORK, "big", "small"); hr = restore_all(NULL, "", bak); CHECK(hr == S_OK, "%08lx", hr);
    CHECK(!RegGetValueA(HKEY_CURRENT_USER, WORK, "big", RRF_RT_ANY, NULL, NULL, &got) && got == n, "%lu bytes", got);
    RegDeleteKeyValueA(HKEY_CURRENT_USER, WORK, "big");
    /* DFULL-1: a line of an .inf file that fails is told, the others are done */
    put(D "\\r.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\n[R]\r\nHKCU,\"" WORK "\",\"one\",,\"x\"\r\nHKCU,\"" WORK "2\",\"two\",,\"x\"\r\n");
    set(WORK, "one", "before"); set(WORK "2", "two", "before");
    hr = reg_inf(NULL, "", D "\\r.inf", "R", bak, bak, REGSECTION); CHECK(hr == S_OK && entries(bak) == 2, "%08lx", hr);
    set(WORK, "one", "after"); set(WORK "2", "two", "after");
    allow(WORK, "D:(D;;0x2;;;WD)(A;;KA;;;WD)");
    hr = reg_inf(NULL, "", D "\\r.inf", "R", bak, bak, REGSECTION | RESTORE | REMOVE); CHECK(hr == E_FAIL && entries(bak) == 1, "%08lx, %lu entries", hr, entries(bak));
    IS("one", "after"); CHECK(!strcmp(get(WORK "2", "two"), "before"));
    allow(WORK, ALL);
    hr = reg_inf(NULL, "", D "\\r.inf", "R", bak, bak, REGSECTION | RESTORE | REMOVE); CHECK(hr == S_OK && !entries(bak), "%08lx", hr);
    IS("one", "before");
    RegCloseKey(bak);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\ttid_bak"); RegDeleteTreeA(HKEY_CURRENT_USER, WORK); RegDeleteTreeA(HKEY_CURRENT_USER, WORK "2");
}
static HRESULT files(const char *path, const char *base, DWORD flags)
{
    char list[MAX_PATH + 2] = "", b[20]; if (path) strcpy(list, path); strcpy(b, base);
    return save_files(NULL, path ? list : NULL, D "\\bak", b, flags);
}
static void numbers(void)
{
    static const char *const f[] = { D "\\one", D "\\two" }; char c[MAX_PATH]; HRESULT hr;
    CreateDirectoryA(D "\\bak", NULL);
    for (int i = 0; i < 2; i++) {   /* two programs, one after the other */
        put(f[i], f[i]); snprintf(c, sizeof c, "saves %s", f[i]);
        HANDLE h = self(c); DWORD e = 99; WaitForSingleObject(h, 30000); GetExitCodeProcess(h, &e); CHECK(!e, "%lu", e); CloseHandle(h);
        put(f[i], "changed");
    }
    hr = files(NULL, "bk", RESTORE); CHECK(hr == S_OK, "%08lx", hr);
    HOLDS(f[0], f[0]); HOLDS(f[1], f[1]);
    /* the backup would never be found again */
    CreateDirectoryA(D "\\bak\\noini.ini", NULL);
    hr = files(f[0], "noini", SAVE); CHECK(hr == E_FAIL && !with(D "\\bak", "noini_*.bak", NULL), "%08lx", hr);
    /* recorded on Windows 11 (advpack:files, files.c:149): no folder for the .ini file is no error here */
    hr = ((HRESULT (WINAPI *)(LPCSTR, LPCSTR, LPCSTR, DWORD))(void *)GetProcAddress(GetModuleHandleA("advpack.dll"), "AddDelBackupEntryA"))("one\0two\0", D "\\missing", "foobar", 1 /* AADBE_ADD_ENTRY */);
    CHECK(hr == S_OK, "%08lx", hr);
}

/* ---- sound ---- */
static LONG with_data(int how, HMMIO h)
{
    static char other[64]; MMIOINFO i; MMCKINFO ck = { 0 };
    CHECK(!mmioGetInfo(h, &i, 0));
    if (how == 7) {   /* a chunk whose size is not known before mmioAscend */
        ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
        const UINT r = mmioCreateChunk(h, &ck, 0);
        return r ? (LONG)r : (LONG)mmioAscend(h, &ck, 0);
    }
    memcpy(i.pchNext, "data", 4); i.pchNext += 4; i.dwFlags |= MMIO_DIRTY;
    CHECK(!mmioSetInfo(h, &i, 0));
    switch (how) {
    case 0: return mmioSeek(h, 100000, SEEK_SET);
    case 1: return mmioSeek(h, 0, SEEK_END);
    case 2: return mmioRead(h, other, 4);
    case 3: { char large[9000]; return mmioRead(h, large, sizeof large); }
    case 4: return mmioWrite(h, "more", 4);
    case 5: return (LONG)mmioSetBuffer(h, NULL, 100, 0);
    case 6: return (LONG)mmioAdvance(h, NULL, MMIO_READ);
    case 8: return (LONG)mmioFlush(h, 0);
    }
    return 0;   /* 9: nothing but mmioClose */
}
static void sound(void)
{
    static const LONG bad[] = { -1, -1, -1, -1, -1, 262, 262, 262, 262, 0 }, good[] = { 100000, 4, 0, 0, 4, 0, 0, 0, 0, 0 };
    char p[MAX_PATH];
    for (int full = 0; full < 2; full++) for (int how = 0; how < 10; how++) {
        strcpy(p, full ? D "\\tt_full.wav" : D "\\good.wav");
        HMMIO h = mmioOpenA(p, NULL, MMIO_CREATE | MMIO_READWRITE | MMIO_ALLOCBUF); CHECK(h);
        const LONG r = with_data(how, h);
        CHECK(r == (full ? bad : good)[how], "%s, call %d: %ld", p, how, r);
        const UINT c = mmioClose(h, 0);
        CHECK(c == (full && how != 7 ? 262u /* MMIOERR_CANNOTWRITE */ : 0), "%s, mmioClose after call %d: %u", p, how, c);
        if (!full && how != 7) CHECK(!strncmp(text_of(p), "data", 4), "%d: %s", how, text_of(p));
        DeleteFileA(p);
    }
    strcpy(p, D "\\tt_quota.wav");   /* refused only when the file is closed */
    HMMIO h = mmioOpenA(p, NULL, MMIO_CREATE | MMIO_WRITE); CHECK(h && mmioWrite(h, "data", 4) == 4);
    const UINT c = mmioClose(h, 0); CHECK(c == 262, "%u", c);
}

/* ---- tasks ---- */
static const RPC_CLIENT_INTERFACE sch = { sizeof sch, { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } }, NULL, 0, NULL, 0, NULL, 0 };
static BYTE wire[4096]; static ULONG used;
static void u32(ULONG v) { used = (used + 3) & ~3u; memcpy(wire + used, &v, 4); used += 4; }
static void str(const WCHAR *s, BOOL maybe_null)
{
    const ULONG n = s ? (ULONG)wcslen(s) + 1 : 0;
    if (maybe_null) u32(s ? 0x20000 + used : 0);
    if (!s) return;
    u32(n); u32(0); u32(n); memcpy(wire + used, s, n * 2); used += n * 2;
}
static HRESULT ask(RPC_BINDING_HANDLE h, unsigned proc)   /* the HRESULT is the last thing of every answer */
{
    RPC_MESSAGE m = { 0 }; HRESULT hr = 0x7fffffff;
    m.Handle = h; m.DataRepresentation = 0x10; m.ProcNum = proc; m.BufferLength = used; m.RpcInterfaceInformation = (void *)&sch;
    RPC_STATUS e = I_RpcGetBuffer(&m);
    if (!e) { memcpy(m.Buffer, wire, used); e = I_RpcSendReceive(&m); }
    CHECK(!e, "call %u: %ld", proc, e);
    if (!e && m.BufferLength >= 4) memcpy(&hr, (BYTE *)m.Buffer + m.BufferLength - 4, 4);
    if (!e) I_RpcFreeBuffer(&m);
    used = 0; memset(wire, 0, sizeof wire);
    return hr;
}
static HRESULT get_task(RPC_BINDING_HANDLE h, const WCHAR *path) { str(path, FALSE); str(L"", FALSE); u32(0); return ask(h, 2); }
static HRESULT rename_task(RPC_BINDING_HANDLE h, const WCHAR *path, const WCHAR *to) { str(path, FALSE); str(to, FALSE); u32(0); return ask(h, 14); }
static HRESULT make_folder(RPC_BINDING_HANDLE h, const WCHAR *path) { str(path, FALSE); str(L"D:(A;;FA;;;WD)", TRUE); u32(0); return ask(h, 3); }
static void tasks(const char *prefix)
{
    static const WCHAR xml[] = L"<?xml version=\"1.0\"?>\n<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n<Settings><Enabled>false</Enabled></Settings>\n"
        L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions>\n</Task>\n";
    unsigned char *s = NULL; RPC_BINDING_HANDLE h = NULL; HRESULT hr; char state[MAX_PATH], folder[MAX_PATH];
    CHECK(!RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &s) && !RpcBindingFromStringBindingA(s, &h)); RpcStringFreeA(&s);
    RPC_STATUS e = RpcEpResolveBinding(h, (RPC_IF_HANDLE)&sch); CHECK(!e, "%ld", e);
    str(L"\\ttid_a", TRUE); str(xml, FALSE); u32(2 /* TASK_CREATE */); str(NULL, TRUE); u32(0); u32(0); u32(0);
    hr = ask(h, 1); CHECK(hr == S_OK, "%08lx", hr);
    /* a folder has the name of the file that is to be written */
    snprintf(state, sizeof state, "%s\\tasksched\\state\\%%5Cttid_b", prefix); snprintf(folder, sizeof folder, "%s\\tasksched\\folders\\%%5Cttid_f", prefix);
    CreateDirectoryA(in(prefix, "tasksched\\folders"), NULL);
    CHECK(CreateDirectoryA(state, NULL) && CreateDirectoryA(folder, NULL), "%lu", GLE);
    hr = rename_task(h, L"\\ttid_a", L"ttid_b"); CHECK(hr == E_ACCESSDENIED, "%08lx", hr);
    hr = get_task(h, L"\\ttid_a"); CHECK(hr == S_OK, "%08lx: the task has lost its name", hr);
    hr = get_task(h, L"\\ttid_b"); CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "%08lx", hr);
    hr = make_folder(h, L"\\ttid_f"); CHECK(hr == E_ACCESSDENIED, "%08lx", hr);
    CHECK(RemoveDirectoryA(state) && RemoveDirectoryA(folder), "%lu", GLE);
    hr = rename_task(h, L"\\ttid_a", L"ttid_b"); CHECK(hr == S_OK, "%08lx", hr);
    hr = get_task(h, L"\\ttid_b"); CHECK(hr == S_OK, "%08lx", hr);
    hr = make_folder(h, L"\\ttid_f"); CHECK(hr == S_OK, "%08lx: the folder without a descriptor stayed", hr);
    str(L"\\ttid_b", FALSE); u32(0); hr = ask(h, 13); CHECK(hr == S_OK, "%08lx", hr);
    str(L"\\ttid_f", FALSE); u32(0); hr = ask(h, 13); CHECK(hr == S_OK, "%08lx", hr);
    RpcBindingFree(&h);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE a = LoadLibraryA("advpack.dll");
    save_reg = (void *)GetProcAddress(a, "RegSaveRestoreA"); restore_all = (void *)GetProcAddress(a, "RegRestoreAllA");
    save_files = (void *)GetProcAddress(a, "FileSaveRestoreA"); reg_inf = (void *)GetProcAddress(a, "RegSaveRestoreOnINFA");
    if (!strcmp(part, "saves")) return files(argv[2], "bk", SAVE) != S_OK;
    if (!strcmp(part, "stops")) { MsiSetExternalUIA(stops, INSTALLLOGMODE_ACTIONSTART, NULL); char m[40]; snprintf(m, sizeof m, "%s DIE=1", argc > 3 ? argv[3] : ""); install(argv[2], m); return 3; }
    CHECK(CreateDirectoryA(D, NULL), "%lu", GLE);
    if (!strcmp(part, "dead")) dead(argv[2]);
    else if (!strcmp(part, "late")) late();
    else if (!strcmp(part, "cab")) from_cab();
    else if (!strcmp(part, "killed")) killed();
    else if (!strcmp(part, "refused")) no_backup();
    else if (!strcmp(part, "regs")) regs();
    else if (!strcmp(part, "numbers")) numbers();
    else if (!strcmp(part, "sound")) sound();
    else if (!strcmp(part, "tasks")) tasks(argv[2]);
    else CHECK(0, "no such part");
    if (!g_fail) printf("INSTALL DATA %s OK\n", part);
    return g_fail != 0;
}
