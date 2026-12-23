/* Named completion ports and wait completion packets that several threads create, open and close at the same moment.
 * With OBJ_OPENIF a creator gets the object that another thread created meanwhile (STATUS_OBJECT_NAME_EXISTS), never
 * STATUS_OBJECT_NAME_COLLISION, and never an object whose last handle was closed meanwhile. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define THREADS 8
#define ROUNDS  200    /* all threads create one name at once */
#define CHURN   1500   /* each thread creates, opens and closes one of two names */

typedef LONG NTSTATUS_T;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_T;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_T *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQos; } OA_T;
typedef struct { ULONG_PTR Status, Information; } IOSB_T;
enum { NT_EXISTS = 0x40000000, NT_TIMEOUT = 0x102 };
#define NT_COLLISION ((NTSTATUS_T)0xC0000035)
#define NT_NOT_FOUND ((NTSTATUS_T)0xC0000034)

static NTSTATUS_T (WINAPI *pCreatePort)(HANDLE *, DWORD, OA_T *, ULONG);
static NTSTATUS_T (WINAPI *pOpenPort)(HANDLE *, DWORD, OA_T *);
static NTSTATUS_T (WINAPI *pCreatePacket)(HANDLE *, DWORD, OA_T *);
static NTSTATUS_T (WINAPI *pRemove)(HANDLE, void **, void **, IOSB_T *, LARGE_INTEGER *);

static volatile LONG g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { \
    if (InterlockedIncrement(&g_fail) <= 16) fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
} } while (0)

static int g_packet;   /* packets, not ports */
static const char *kind(void) { return g_packet ? "packet" : "port"; }
static NTSTATUS_T create(const WCHAR *name, ULONG attr, HANDLE *h)
{
    USTR_T u = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2 + 2), (WCHAR *)name };
    OA_T oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */ | attr, NULL, NULL };
    *h = NULL;
    return g_packet ? pCreatePacket(h, MAXIMUM_ALLOWED, &oa) : pCreatePort(h, MAXIMUM_ALLOWED, &oa, 0);
}

/* all threads create the name at once and keep their handle: one of them creates it, the others open it */
static SYNCHRONIZATION_BARRIER g_barrier;
static volatile LONG g_created, g_opened, g_other;
static DWORD WINAPI same_moment(LPVOID param)
{
    WCHAR name[96];
    for (int i = 0; i < ROUNDS; i++) {
        HANDLE h;
        swprintf(name, 96, L"\\BaseNamedObjects\\openif_%lu_%d_%d", (unsigned long)GetCurrentProcessId(), g_packet, i);
        EnterSynchronizationBarrier(&g_barrier, 0);
        NTSTATUS_T st = create(name, 0x80 /* OBJ_OPENIF */, &h);
        InterlockedIncrement(st == 0 ? &g_created : st == NT_EXISTS ? &g_opened : &g_other);
        CHECK((st == 0 || st == NT_EXISTS) && h, "%s, thread %d, round %d: 0x%08lx", kind(), (int)(intptr_t)param, i, (unsigned long)st);
        EnterSynchronizationBarrier(&g_barrier, 0);
        if (h) CloseHandle(h);
    }
    return 0;
}

/* what a handle names stays the object of that name, and a port is not shut down, as long as the handle is open */
static void check_live(HANDLE h, const WCHAR *name, const char *how)
{
    HANDLE h2;
    NTSTATUS_T st = create(name, 0, &h2);
    CHECK(st == NT_COLLISION, "%s %s: the name is free, 0x%08lx", kind(), how, (unsigned long)st);
    if (!st) CloseHandle(h2);
    if (g_packet) return;
    void *key, *apc;
    IOSB_T io;
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    st = pRemove(h, &key, &apc, &io, &zero);
    CHECK(st == NT_TIMEOUT, "port %s: NtRemoveIoCompletion on an empty port, 0x%08lx", how, (unsigned long)st);
}
static DWORD WINAPI churn(LPVOID param)
{
    WCHAR name[96];
    for (int i = 0; i < CHURN; i++) {
        HANDLE h;
        swprintf(name, 96, L"\\BaseNamedObjects\\churn_%lu_%d_%d", (unsigned long)GetCurrentProcessId(), g_packet, i & 1);
        NTSTATUS_T st = create(name, 0x80 /* OBJ_OPENIF */, &h);
        CHECK((st == 0 || st == NT_EXISTS) && h, "churn, %s, thread %d, round %d: 0x%08lx", kind(), (int)(intptr_t)param, i, (unsigned long)st);
        if (h) { check_live(h, name, "created"); CloseHandle(h); }
        if (g_packet) continue;
        USTR_T u = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2 + 2), name };
        OA_T oa = { sizeof oa, NULL, &u, 0x40, NULL, NULL };
        h = NULL;
        st = pOpenPort(&h, MAXIMUM_ALLOWED, &oa);
        CHECK(st == 0 || st == NT_NOT_FOUND, "NtOpenIoCompletion: 0x%08lx", (unsigned long)st);
        if (!st) { check_live(h, name, "opened"); CloseHandle(h); }
    }
    return 0;
}

static void run(LPTHREAD_START_ROUTINE fn)
{
    HANDLE t[THREADS];
    for (int i = 0; i < THREADS; i++) t[i] = CreateThread(NULL, 0, fn, (void *)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(THREADS, t, TRUE, 60000) == WAIT_OBJECT_0, "threads");
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    *(FARPROC *)&pCreatePort = GetProcAddress(nt, "NtCreateIoCompletion");
    *(FARPROC *)&pOpenPort = GetProcAddress(nt, "NtOpenIoCompletion");
    *(FARPROC *)&pCreatePacket = GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    *(FARPROC *)&pRemove = GetProcAddress(nt, "NtRemoveIoCompletion");
    if (!pCreatePort || !pOpenPort || !pCreatePacket || !pRemove) { fprintf(stderr, "FAIL: missing ntdll export\n"); return 1; }
    InitializeSynchronizationBarrier(&g_barrier, THREADS, -1);
    for (g_packet = 0; g_packet < 2; g_packet++) {
        g_created = g_opened = g_other = 0;
        run(same_moment);
        CHECK(g_created == ROUNDS && g_opened == ROUNDS * (THREADS - 1) && !g_other,
              "%s: of %d calls %ld created, %ld opened, %ld failed", kind(), ROUNDS * THREADS, (long)g_created, (long)g_opened, (long)g_other);
        run(churn);
    }
    if (g_fail) { fprintf(stderr, "TEST_NT_OPENIF_RACE_1440 FAILED (%ld errors)\n", (long)g_fail); return 1; }
    printf("TEST_NT_OPENIF_RACE_1440 OK\n");
    return 0;
}
