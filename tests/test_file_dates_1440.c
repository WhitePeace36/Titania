/*
 * CreateFile on a name that another program makes or deletes at that moment and on files with attributes, FlushFileBuffers of the standard input
 * (batch FILE-DATES). Started by file_dates.sh: PART FOLDER.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
static const char *D;

static const char *at(const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", D, leaf);
    return r;
}
static void put(const char *p, const char *text)
{
    DWORD n; HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "%s: %lu", p, GLE);
    CloseHandle(f);
}
static const char *text(const char *p)
{
    static char r[64]; DWORD n = 0;
    HANDLE f = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return "(none)";
    ReadFile(f, r, 63, &n, NULL); r[n] = 0;
    CloseHandle(f);
    return r;
}

/* ---- T-C, ST6-2: the host decides who makes the file (name_race.so is the other program) */
static BOOL is_protected(const char *p)
{
    static union { SECURITY_DESCRIPTOR sd; char room[4096]; } b; DWORD n; SECURITY_DESCRIPTOR_CONTROL c = 0;
    CHECK(GetFileSecurityA(p, DACL_SECURITY_INFORMATION, &b, sizeof b, &n) && GetSecurityDescriptorControl(&b, &c, &n), "%s: %lu", p, GLE);
    return (c & SE_DACL_PROTECTED) != 0;
}
static void race(void)
{
    static const struct { const char *name; DWORD how, error; BOOL opened, made; const char *text; } t[] = {
        { "comes_open_always",   OPEN_ALWAYS,   183, TRUE,  FALSE, "other" },
        { "comes_create_always", CREATE_ALWAYS, 183, TRUE,  FALSE, "" },
        { "comes_create_new",    CREATE_NEW,    80,  FALSE, FALSE, "other" },
        { "goes_open_always",    OPEN_ALWAYS,   0,   TRUE,  TRUE,  "" },
        { "goes_create_always",  CREATE_ALWAYS, 0,   TRUE,  TRUE,  "" },
    };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)", 1, &sa.lpSecurityDescriptor, NULL), "%lu", GLE);
    for (size_t i = 0; i < ARRAYSIZE(t); i++) {
        const char *p = at(t[i].name);
        if (t[i].name[0] == 'g') { put(at("old"), "old"); CHECK(MoveFileA(at("old"), p), "%lu", GLE); }
        SetLastError(0xdead);
        HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, &sa, t[i].how, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, NULL);
        DWORD e = GetLastError();
        CHECK((f != INVALID_HANDLE_VALUE) == t[i].opened && e == t[i].error, "%s: %p, error %lu", t[i].name, f, (unsigned long)e);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        CHECK(!strcmp(text(p), t[i].text), "%s has \"%s\"", t[i].name, text(p));
        CHECK(!!(GetFileAttributesA(p) & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) == t[i].made, "%s: %lx", t[i].name, (unsigned long)GetFileAttributesA(p));
        CHECK(is_protected(p) == t[i].made, "%s: whose descriptor?", t[i].name);
    }
    LocalFree(sa.lpSecurityDescriptor);
}

/* ---- DUP-8, DL-8: win26100 run17 p16_sweep208 q1440.attr.CreateFileW.*, x64 and x86 alike; 0: refused with 5, nothing changed */
static void attrs(void)
{
    static const WORD given[8] = { 0x80, 2, 4, 6, 1, 0x20, 0x100, 0x2000 };
    static const struct { DWORD how, error; WORD old, after[8]; } t[] = {
        { CREATE_ALWAYS, 183, 0x80, { 0x20, 0x22, 0x24, 0x26, 0x21, 0x20, 0x120, 0x20 } },
        { CREATE_ALWAYS, 183, 2,    { 0, 0x22, 0, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 4,    { 0, 0, 0x24, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 6,    { 0, 0, 0, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 1,    { 0 } },
        { TRUNCATE_EXISTING, 0, 0x80, { 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20 } },
        { TRUNCATE_EXISTING, 0, 2,    { 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 } },
        { TRUNCATE_EXISTING, 0, 4,    { 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24 } },
        { TRUNCATE_EXISTING, 0, 6,    { 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26 } },
        { TRUNCATE_EXISTING, 0, 1,    { 0 } },
        { OPEN_ALWAYS, 183, 0x80, { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 } },
        { OPEN_ALWAYS, 183, 2,    { 2, 2, 2, 2, 2, 2, 2, 2 } },
        { OPEN_ALWAYS, 183, 4,    { 4, 4, 4, 4, 4, 4, 4, 4 } },
        { OPEN_ALWAYS, 183, 6,    { 6, 6, 6, 6, 6, 6, 6, 6 } },
        { OPEN_ALWAYS, 183, 1,    { 0 } },
    };
    const char *p = at("file");
    for (size_t i = 0; i < ARRAYSIZE(t); i++) for (int g = 0; g < 8; g++) {
        put(p, "12345");
        CHECK(SetFileAttributesA(p, t[i].old), "%lu", GLE);
        SetLastError(0xdead);
        HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, t[i].how, given[g], NULL);
        DWORD e = GetLastError(), after = t[i].after[g];
        CHECK((f != INVALID_HANDLE_VALUE) == (after != 0) && e == (after ? t[i].error : 5), "how %lu old %x given %x: %p, error %lu", (unsigned long)t[i].how, t[i].old, given[g], f, (unsigned long)e);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        e = GetFileAttributesA(p);
        CHECK(e == (after ? after : t[i].old), "how %lu old %x given %x: %lx afterwards", (unsigned long)t[i].how, t[i].old, given[g], (unsigned long)e);
        CHECK(!strcmp(text(p), after && t[i].how != OPEN_ALWAYS ? "" : "12345"), "how %lu old %x given %x: \"%s\"", (unsigned long)t[i].how, t[i].old, given[g], text(p));
        SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
        CHECK(DeleteFileA(p), "%lu", GLE);
    }
    /* fopen is that CreateFile */
    put(p, "12345"); SetFileAttributesA(p, FILE_ATTRIBUTE_HIDDEN);
    errno = 0;
    FILE *c = fopen(p, "w");
    CHECK(!c && errno == EACCES, "%p, errno %d", (void *)c, errno);
    if (c) fclose(c);
    CHECK(!strcmp(text(p), "12345"), "\"%s\"", text(p));
}

/* ---- RK2-3 */
static void flush(void)
{
    SetLastError(0xdead);
    BOOL r = FlushFileBuffers(GetStdHandle(STD_INPUT_HANDLE));
    CHECK(!r && GetLastError() == ERROR_ACCESS_DENIED, "standard input: %d, error %lu", r, GLE);
    CHECK(FlushFileBuffers(GetStdHandle(STD_OUTPUT_HANDLE)), "standard output: %lu", GLE);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "race", race }, { "attrs", attrs }, { "flush", flush } };
    if (argc != 3) return 2;
    D = argv[2];
    for (size_t i = 0; i < ARRAYSIZE(parts); i++) if (!strcmp(argv[1], parts[i].name)) { parts[i].f(); return g_fail != 0; }
    printf("no part %s\n", argv[1]);
    return 2;
}
