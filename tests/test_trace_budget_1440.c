/*
 * TITANIA_DEBUG: a frequent failure must not hide a rare one, nor an early one a late one (tt_trace_budget,
 * src/process.cpp). run_tests.sh counts the lines.
 *   rare  250 calls of VirtualAlloc that fail with error 487 and 250 of OpenProcess with 87, then one each with 8 and 5
 *   memory  250 calls of VirtualAlloc that fail with 8
 *   thread  the same, then one by another thread
 *   late  250 calls with 487, 10.5 s of sleep, 250 more
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int bad;
static void fails(BOOL failed, DWORD want, const char *what)
{
    DWORD e = GetLastError();
    if ((!failed || e != want) && !bad++) printf("FAIL: %s: failed=%d error %lu, expected %lu\n", what, failed, (unsigned long)e, (unsigned long)want);
}
static void not_reserved(char *at)
{
    for (int i = 0; i < 250; i++) fails(!VirtualAlloc(at, 0x1000, MEM_COMMIT, PAGE_READWRITE), ERROR_INVALID_ADDRESS, "commit without a reservation");
}

static void no_memory(void)
{
    SIZE_T all = sizeof(void *) == 8 ? (SIZE_T)0x7F0000000000 : (SIZE_T)0x7F000000;   /* more than any gap has */
    fails(!VirtualAlloc(NULL, all, MEM_RESERVE, PAGE_READWRITE), ERROR_NOT_ENOUGH_MEMORY, "reserving all of user space");
}

static DWORD WINAPI once(void *unused) { (void)unused; no_memory(); return 0; }

int main(int argc, char **argv)
{
    if (argc > 1 && (!strcmp(argv[1], "memory") || !strcmp(argv[1], "thread"))) {
        for (int i = 0; i < 250; i++) no_memory();
        if (!strcmp(argv[1], "thread")) WaitForSingleObject(CreateThread(NULL, 0, once, NULL, 0, NULL), 20000);
        if (!bad) printf("TRACE_BUDGET OK\n");
        return bad != 0;
    }
    char *at = VirtualAlloc(NULL, 0x100000, MEM_RESERVE, PAGE_NOACCESS);   /* free again: nothing there */
    if (!at || !VirtualFree(at, 0, MEM_RELEASE)) { printf("FAIL: no address\n"); return 1; }
    not_reserved(at);
    if (argc > 1 && !strcmp(argv[1], "late")) {
        Sleep(10500);
        not_reserved(at);
    } else {
        no_memory();
        for (DWORD i = 0; i < 250; i++) fails(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFF0000u - 4 * i), ERROR_INVALID_PARAMETER, "OpenProcess of no process");
        fails(!OpenProcess(PROCESS_ALL_ACCESS, FALSE, 4), ERROR_ACCESS_DENIED, "OpenProcess of System");
    }
    if (bad) return 1;
    printf("TRACE_BUDGET OK\n");
    return 0;
}
