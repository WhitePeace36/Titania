/*
 * CreateFile on a name that another program makes or deletes at that moment
 * (batch FILE-DATES). Started by file_dates.sh: PART FOLDER.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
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

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "race", race } };
    if (argc != 3) return 2;
    D = argv[2];
    for (size_t i = 0; i < ARRAYSIZE(parts); i++) if (!strcmp(argv[1], parts[i].name)) { parts[i].f(); return g_fail != 0; }
    printf("no part %s\n", argv[1]);
    return 2;
}
