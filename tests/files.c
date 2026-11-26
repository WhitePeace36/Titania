#include <stdio.h>
#include <string.h>
#include <windows.h>
int main(void) {
    char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp); printf("temp=%s\n", tmp);
    CreateDirectoryA("C:\\halcyon_test", NULL);
    HANDLE h = CreateFileA("C:\\halcyon_test\\Data.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("create failed %lu\n", GetLastError()); return 1; }
    DWORD w; WriteFile(h, "hello file\n", 11, &w, NULL); CloseHandle(h);
    h = CreateFileA("c:\\HALCYON_TEST\\data.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); /* case-insensitive */
    if (h == INVALID_HANDLE_VALUE) { printf("open (case-insensitive) failed %lu\n", GetLastError()); return 1; }
    char buf[32] = {0}; DWORD r; ReadFile(h, buf, sizeof buf - 1, &r, NULL);
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz); CloseHandle(h);
    printf("read %lu bytes: %s size=%lld\n", r, buf, sz.QuadPart);
    WIN32_FIND_DATAA fd; HANDLE f = FindFirstFileA("C:\\halcyon_test\\*", &fd); int n = 0;
    if (f != INVALID_HANDLE_VALUE) { do { printf("  found: %s\n", fd.cFileName); n++; } while (FindNextFileA(f, &fd)); FindClose(f); }
    printf("attrs=%lx\n", GetFileAttributesA("C:\\halcyon_test\\data.txt"));
    DeleteFileA("C:\\halcyon_test\\data.txt"); RemoveDirectoryA("C:\\halcyon_test");
    printf("after delete attrs=%lx\n", GetFileAttributesA("C:\\halcyon_test\\data.txt"));
    FILE *fp = fopen("crt_test.txt", "w"); fprintf(fp, "crt %d\n", 5); fclose(fp);
    fp = fopen("crt_test.txt", "r"); char line[32]; fgets(line, sizeof line, fp); fclose(fp); remove("crt_test.txt");
    printf("crt line: %s", line);
    printf("%s\n", strcmp(buf, "hello file\n") == 0 && n >= 1 ? "FILES OK" : "FILES FAIL");
    return 0;
}
