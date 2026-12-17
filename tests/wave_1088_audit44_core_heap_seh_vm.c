/* Wave 1088: Deep Audit #44 (heap, SEH/unwind, VM) regression tests, i386 RtlUnwind as NT's:
 *   - a target frame that is not on the chain (the walk reaches a frame above it) raises
 *     STATUS_INVALID_UNWIND_TARGET, noncontinuable, before any handler runs (bug: every handler of the stack ran with
 *     EXCEPTION_UNWINDING, the chain was left empty and RtlUnwind returned)
 *   - a handler that returns ExceptionCollidedUnwind (MSVC's _local_unwind record) names the frame the unwind goes on
 *     above: that frame's handler is not called (bug: the disposition was ignored, the frame was unwound again)
 *   - a misaligned frame on the chain raises STATUS_BAD_STACK (bug: STATUS_INVALID_DISPOSITION); the dispatch meets
 *     the same frame, so the exception is unhandled: checked by the child's exit code
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#ifdef __i386__
#define UNWINDING 6   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
static struct { int counted; DWORD code, flags; void *collide_to; int collided; } g;
static void *jb[5];

static EXCEPTION_DISPOSITION __cdecl h_count(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *dc)
{
    (void)fr; (void)ctx; (void)dc;
    if (rec->ExceptionFlags & UNWINDING) g.counted++;
    return ExceptionContinueSearch;
}
static EXCEPTION_DISPOSITION __cdecl h_catch(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *dc)
{
    (void)ctx; (void)dc;
    if (rec->ExceptionFlags & UNWINDING) return ExceptionContinueSearch;
    g.code = rec->ExceptionCode; g.flags = rec->ExceptionFlags;
    RtlUnwind(fr, NULL, rec, NULL);
    ((NT_TIB *)NtCurrentTeb())->ExceptionList = ((EXCEPTION_REGISTRATION_RECORD *)fr)->Next;
    __builtin_longjmp(jb, 1);
}
static EXCEPTION_DISPOSITION __cdecl h_collide(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *dc)
{
    (void)fr; (void)ctx;
    if (!(rec->ExceptionFlags & UNWINDING)) return ExceptionContinueSearch;
    g.collided++;
    *(void **)dc = g.collide_to;
    return ExceptionCollidedUnwind;
}

/* a record below every frame of the chain, never linked */
__attribute__((noinline)) static void unwind_to_unlinked(void)
{
    volatile EXCEPTION_REGISTRATION_RECORD fake;
    fake.Next = (EXCEPTION_REGISTRATION_RECORD *)-1; fake.Handler = (PEXCEPTION_ROUTINE)h_count;
    RtlUnwind((void *)&fake, NULL, NULL, NULL);
}
__attribute__((noinline)) static void test_invalid_target(void)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    EXCEPTION_REGISTRATION_RECORD r[2];   /* r[0] inner (counts unwinds), r[1] outer (catches) */
    memset(&g, 0, sizeof g);
    r[1].Next = tib->ExceptionList; r[1].Handler = (PEXCEPTION_ROUTINE)h_catch;
    r[0].Next = &r[1]; r[0].Handler = (PEXCEPTION_ROUTINE)h_count;
    if (!__builtin_setjmp(jb)) {
        tib->ExceptionList = &r[0];
        unwind_to_unlinked();
        tib->ExceptionList = r[1].Next;
        CHECK(0, "RtlUnwind to a frame not on the chain returned (inner frame unwound %d times)", g.counted);
        return;
    }
    CHECK(tib->ExceptionList == r[1].Next, "chain head %p, want %p", (void *)tib->ExceptionList, (void *)r[1].Next);
    CHECK(g.code == 0xC0000029, "code %#lx, want STATUS_INVALID_UNWIND_TARGET", g.code);
    CHECK(g.flags & EXCEPTION_NONCONTINUABLE, "flags %#lx, want noncontinuable", g.flags);
    CHECK(g.counted == 1, "inner frame unwound %d times, want once (by the catcher's own unwind)", g.counted);
    printf("invalid unwind target: code %#lx flags %#lx inner unwinds %d\n", g.code, g.flags, g.counted);
}
__attribute__((noinline)) static void test_collided(void)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    EXCEPTION_REGISTRATION_RECORD r[3];   /* r[0] collides naming r[1]; r[1] must not run; r[2] the target */
    memset(&g, 0, sizeof g);
    g.collide_to = &r[1];
    r[2].Next = tib->ExceptionList; r[2].Handler = (PEXCEPTION_ROUTINE)h_count;
    r[1].Next = &r[2]; r[1].Handler = (PEXCEPTION_ROUTINE)h_count;
    r[0].Next = &r[1]; r[0].Handler = (PEXCEPTION_ROUTINE)h_collide;
    tib->ExceptionList = &r[0];
    RtlUnwind(&r[2], NULL, NULL, NULL);
    EXCEPTION_REGISTRATION_RECORD *head = tib->ExceptionList;
    tib->ExceptionList = r[2].Next;
    CHECK(g.collided == 1, "colliding handler ran %d times", g.collided);
    CHECK(g.counted == 0, "frame named by the collided unwind was unwound %d times, want 0", g.counted);
    CHECK(head == &r[2], "chain head %p after the unwind, want the target %p", (void *)head, (void *)&r[2]);
    printf("collided unwind: skipped frame unwinds %d, head at target %d\n", g.counted, head == &r[2]);
}
/* child: a misaligned record on top of the chain, below the target (a deeper frame) */
__attribute__((noinline)) static void unwind_from_bad(EXCEPTION_REGISTRATION_RECORD *target)
{
    volatile DWORD buf[8];
    ((NT_TIB *)NtCurrentTeb())->ExceptionList = (EXCEPTION_REGISTRATION_RECORD *)((char *)buf + 1);   /* (only its address is looked at) */
    RtlUnwind(target, NULL, NULL, NULL);
}
__attribute__((noinline)) static void bad_stack_child(void)
{
    EXCEPTION_REGISTRATION_RECORD target;
    target.Next = ((NT_TIB *)NtCurrentTeb())->ExceptionList; target.Handler = (PEXCEPTION_ROUTINE)h_count;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    unwind_from_bad(&target);
    ExitProcess(0);
}
static void test_bad_stack(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" badstack", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    DWORD code = 0xFFFFFFFF;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %lu", GetLastError()); return; }
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CHECK(code == 0xC0000028, "child exit %#lx, want STATUS_BAD_STACK", code);
    printf("misaligned frame: child ended with %#lx\n", code);
}
#endif

int main(int argc, char **argv)
{
#ifdef __i386__
    if (argc > 1 && !strcmp(argv[1], "badstack")) { bad_stack_child(); return 1; }
    test_invalid_target();
    test_collided();
    test_bad_stack();
#else
    (void)argc; (void)argv;
    printf("x64: the i386 RtlUnwind checks do not apply\n");
#endif
    if (g_fail) { printf("WAVE_1088 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1088 OK\n");
    return 0;
}
