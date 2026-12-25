/*
 * CRTR-1b sibling regression test: ucrtbase _fullpath, _o__fullpath, _findfirst64/_findnext64,
 * and _o__findfirst64/_o__findnext64 use ucrtbase's own locale (".UTF8") rather than msvcrt's ACP.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d (%s): ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

typedef char *(CDECL *setlocale_t)(int, const char *);
typedef char *(CDECL *fullpath_t)(char *, const char *, size_t);
typedef intptr_t (CDECL *findfirst64_t)(const char *, struct __finddata64_t *);
typedef int (CDECL *findnext64_t)(intptr_t, struct __finddata64_t *);
typedef int (CDECL *findclose_t)(intptr_t);
typedef void (CDECL *free_t)(void *);

int main(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms && uc, "LoadLibrary ms=%p uc=%p", (void *)ms, (void *)uc);
    if (!ms || !uc) return 1;

    setlocale_t ms_setloc = (setlocale_t)(void *)GetProcAddress(ms, "setlocale");
    setlocale_t uc_setloc = (setlocale_t)(void *)GetProcAddress(uc, "setlocale");
    fullpath_t uc_fullpath = (fullpath_t)(void *)GetProcAddress(uc, "_fullpath");
    fullpath_t uc_o_fullpath = (fullpath_t)(void *)GetProcAddress(uc, "_o__fullpath");
    fullpath_t ms_fullpath = (fullpath_t)(void *)GetProcAddress(ms, "_fullpath");
    findfirst64_t uc_ff64 = (findfirst64_t)(void *)GetProcAddress(uc, "_findfirst64");
    findnext64_t uc_fn64 = (findnext64_t)(void *)GetProcAddress(uc, "_findnext64");
    findfirst64_t uc_o_ff64 = (findfirst64_t)(void *)GetProcAddress(uc, "_o__findfirst64");
    findnext64_t uc_o_fn64 = (findnext64_t)(void *)GetProcAddress(uc, "_o__findnext64");
    findclose_t uc_fc = (findclose_t)(void *)GetProcAddress(uc, "_findclose");
    free_t uc_free = (free_t)(void *)GetProcAddress(uc, "free");

    CHECK(ms_setloc && uc_setloc && uc_fullpath && uc_o_fullpath && ms_fullpath && uc_ff64 && uc_fn64 && uc_o_ff64 && uc_o_fn64 && uc_fc && uc_free, "exports");
    if (g_fails) return 1;

    WCHAR orig_cwd[MAX_PATH], tmp[MAX_PATH], dir_w[MAX_PATH], f1_w[MAX_PATH], f2_w[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir_w, MAX_PATH, L"%stt_crtr1b_caf\x00e9_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir_w, NULL);
    /* U+00E9 (e-acute) = UTF-8 0xC3 0xA9, ACP CP1252 = 0xE9 */
    swprintf(f1_w, MAX_PATH, L"%s\\caf\x00e9_1.txt", dir_w);
    swprintf(f2_w, MAX_PATH, L"%s\\caf\x00e9_2.txt", dir_w);
    HANDLE h1 = CreateFileW(f1_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    HANDLE h2 = CreateFileW(f2_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "create files");
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);

    /* Keep msvcrt in default C/ACP locale; set ONLY ucrtbase to UTF-8. */
    CHECK(ms_setloc(2 /* LC_CTYPE */, "C") != NULL, "ms setlocale C");
    CHECK(uc_setloc(2 /* LC_CTYPE */, ".UTF8") != NULL, "uc setlocale .UTF8");

    char dir_u8[MAX_PATH * 2], dir_acp[MAX_PATH * 2], pat_u8[MAX_PATH * 2], f1_u8[MAX_PATH * 2];
    WideCharToMultiByte(CP_UTF8, 0, dir_w, -1, dir_u8, sizeof dir_u8, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dir_w, -1, dir_acp, sizeof dir_acp, NULL, NULL);
    snprintf(f1_u8, sizeof f1_u8, "%s\\caf\xc3\xa9_1.txt", dir_u8);
    snprintf(pat_u8, sizeof pat_u8, "%s\\caf\xc3\xa9_*.txt", dir_u8);

    CHECK(SetCurrentDirectoryW(dir_w), "SetCurrentDirectoryW");
    char out[MAX_PATH * 2] = { 0 };
    CHECK(uc_fullpath(out, "caf\xc3\xa9_1.txt", sizeof out) == out && strcmp(out, f1_u8) == 0,
          "ucrtbase _fullpath got='%s' want='%s'", out, f1_u8);
    char *heap_out = uc_o_fullpath(NULL, "caf\xc3\xa9_1.txt", 0);
    CHECK(heap_out != NULL && strcmp(heap_out, f1_u8) == 0,
          "ucrtbase _o__fullpath got='%s' want='%s'", heap_out ? heap_out : "(null)", f1_u8);
    if (heap_out) uc_free(heap_out);

    /* msvcrt _fullpath must still follow msvcrt's ACP locale (0xE9, not UTF-8 0xC3 0xA9). */
    char f1_acp[MAX_PATH * 2], out_ms[MAX_PATH * 2] = { 0 };
    snprintf(f1_acp, sizeof f1_acp, "%s\\caf\xe9_1.txt", dir_acp);
    CHECK(ms_fullpath(out_ms, "caf\xe9_1.txt", sizeof out_ms) == out_ms && strcmp(out_ms, f1_acp) == 0,
          "msvcrt _fullpath got='%s' want='%s'", out_ms, f1_acp);
    SetCurrentDirectoryW(orig_cwd);

    /* ucrtbase _findfirst64 / _findnext64 and _o_ variants with UTF-8 pattern and returned UTF-8 names */
    struct __finddata64_t fd;
    intptr_t fh = uc_ff64(pat_u8, &fd);
    CHECK(fh != -1, "ucrtbase _findfirst64 failed");
    if (fh != -1) {
        int seen = 0;
        do {
            if (!strcmp(fd.name, "caf\xc3\xa9_1.txt")) seen |= 1;
            if (!strcmp(fd.name, "caf\xc3\xa9_2.txt")) seen |= 2;
        } while (uc_fn64(fh, &fd) == 0);
        uc_fc(fh);
        CHECK(seen == 3, "ucrtbase _findfirst64/_findnext64 seen=%d last='%s'", seen, fd.name);
    }

    fh = uc_o_ff64(pat_u8, &fd);
    CHECK(fh != -1, "ucrtbase _o__findfirst64 failed");
    if (fh != -1) {
        int seen = 0;
        do {
            if (!strcmp(fd.name, "caf\xc3\xa9_1.txt")) seen |= 1;
            if (!strcmp(fd.name, "caf\xc3\xa9_2.txt")) seen |= 2;
        } while (uc_o_fn64(fh, &fd) == 0);
        uc_fc(fh);
        CHECK(seen == 3, "ucrtbase _o__findfirst64/_o__findnext64 seen=%d last='%s'", seen, fd.name);
    }

    DeleteFileW(f1_w);
    DeleteFileW(f2_w);
    RemoveDirectoryW(dir_w);

    if (g_fails) { printf("TEST_CRTR1B_FULLPATH_1440 FAILED (%d)\n", g_fails); return 1; }
    printf("TEST_CRTR1B_FULLPATH_1440 OK\n");
    return 0;
}
