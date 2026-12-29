/*
 * Regression test for:
 *   1. P0 i386 SIGSEGV at src/iocp.cpp:3368 (tt_sio_wait_out walking sio_on_head):
 *      - Heap-pooled SioNode + zero-window tt_sio_on wait_q registration + interleaved wait_q_unlink
 *      - Concurrent CancelSynchronousIo / CancelIoEx / CloseHandle / TerminateThread / SetThreadContext stress
 *   2. H32-CIO-04 [P1]: qwave tt_qwave_thread_gone wired into tt_io_thread_exit + pending_active / completing fence
 *   3. wave_980:141 ExtCreateRegion huge unreadable nCount Win11 26100 LastError preservation parity
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

/* ============================================================================
 * 1. P0 sio_on_head / tt_sio_wait_out / CancelSynchronousIo / SetThreadContext / TerminateThread
 * ============================================================================ */
typedef struct {
    void *fn;
    volatile uintptr_t saved_sp;
    uintptr_t a[6];
    uint32_t nargs;
} RawArgs;

/* Tail-jump stub pushing a NOP-preceded return address so tt::call_before(ra) is false:
 * pe_find() returns false while blocked in the syscall, forcing SetThreadContext to take the
 * immediate (!at_pe) unwind path and exercise tt_wait_unwound() / tt_sio_on cleanup. */
static LPTHREAD_START_ROUTINE make_trampoline(void)
{
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
#ifdef _WIN64
    static const BYTE stub64[] = {
        0x48, 0x89, 0x61, 0x08,                         /* mov [rcx+8], rsp */
        0x48, 0x83, 0xEC, 0x48,                         /* sub rsp, 0x48 */
        0x49, 0x89, 0xCA,                               /* mov r10, rcx */
        0x49, 0x8B, 0x42, 0x30, 0x48, 0x89, 0x44, 0x24, 0x20,
        0x49, 0x8B, 0x42, 0x38, 0x48, 0x89, 0x44, 0x24, 0x28,
        0x49, 0x8B, 0x02,                               /* mov rax, [r10] */
        0x49, 0x8B, 0x4A, 0x10,                         /* mov rcx, [r10+16] */
        0x49, 0x8B, 0x52, 0x18,                         /* mov rdx, [r10+24] */
        0x4D, 0x8B, 0x42, 0x20,                         /* mov r8,  [r10+32] */
        0x4D, 0x8B, 0x4A, 0x28,                         /* mov r9,  [r10+40] */
        0x4C, 0x8D, 0x1D, 0x14, 0x00, 0x00, 0x00,       /* lea r11, [rip+20] -> after_nops */
        0x41, 0x53,                                     /* push r11 */
        0xFF, 0xE0,                                     /* jmp rax */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        /* after_nops: */
        0x48, 0x83, 0xC4, 0x48,                         /* add rsp, 0x48 */
        0xC3                                            /* ret */
    };
    memcpy(code, stub64, sizeof stub64);
#else
    static const BYTE stub32[] = {
        0x8B, 0x44, 0x24, 0x04,       /* mov eax, [esp+4] */
        0x89, 0x60, 0x04,             /* mov [eax+4], esp */
        0x8B, 0x48, 0x20,             /* mov ecx, [eax+0x20] (nargs: 4+4+6*4=32) */
        0x85, 0xC9,                   /* test ecx, ecx */
        0x74, 0x07,                   /* jz +7 */
        0x49,                         /* dec ecx */
        0xFF, 0x74, 0x88, 0x08,       /* push dword ptr [eax+ecx*4+8] */
        0xEB, 0xF5,                   /* jmp -11 */
        0x68, 0x00, 0x00, 0x00, 0x00, /* push imm32 (patched -> after_nops) */
        0xFF, 0x20,                   /* jmp dword ptr [eax] */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        /* after_nops: */
        0xC2, 0x04, 0x00              /* ret 4 */
    };
    memcpy(code, stub32, sizeof stub32);
    uint32_t ret32 = (uint32_t)(uintptr_t)(code + sizeof stub32 - 3);
    memcpy(code + 22, &ret32, 4);
#endif
    return (LPTHREAD_START_ROUTINE)(void *)code;
}

static HANDLE g_land_ev;
static HANDLE g_exit_ev;

static void __attribute__((noinline)) clobber_stack(BYTE fill)
{
    volatile BYTE pad[4096];
    for (size_t i = 0; i < sizeof pad; i++) pad[i] = fill;
    (void)pad[0];
}

static void WINAPI land_and_wait(void)
{
    clobber_stack(0xA5);
    SetEvent(g_land_ev);
    WaitForSingleObject(g_exit_ev, 5000);
    ExitThread(0);
}

static int redirect_thread(HANDLE th, const RawArgs *args)
{
    for (int i = 0; i < 1000 && !args->saved_sp; i++) Sleep(1);
    Sleep(15);
    if (!args->saved_sp) return 0;
    ResetEvent(g_land_ev);
    ResetEvent(g_exit_ev);
    if (SuspendThread(th) == (DWORD)-1) return 0;
    CONTEXT __attribute__((aligned(16))) ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &ctx)) { ResumeThread(th); return 0; }
#ifdef _WIN64
    ctx.Rip = (ULONG_PTR)land_and_wait;
    ctx.Rsp = (args->saved_sp & ~(ULONG_PTR)15) - 8;
#else
    ctx.Eip = (ULONG_PTR)land_and_wait;
    ctx.Esp = (args->saved_sp & ~(ULONG_PTR)15) - 4;
#endif
    if (!SetThreadContext(th, &ctx)) { ResumeThread(th); return 0; }
    ResumeThread(th);
    return WaitForSingleObject(g_land_ev, 2000) == WAIT_OBJECT_0;
}

typedef struct {
    HANDLE h;
    HANDLE ready;
} PipeReadArg;

static DWORD WINAPI sync_read_worker(void *p)
{
    PipeReadArg *a = (PipeReadArg *)p;
    char buf[32];
    DWORD got = 0;
    SetEvent(a->ready);
    (void)ReadFile(a->h, buf, sizeof buf, &got, NULL);
    return 0;
}

static void test_sio_on_head_races(void)
{
    LPTHREAD_START_ROUTINE tramp = make_trampoline();
    CHECK(tramp != NULL, "trampoline alloc");
    if (!tramp) return;
    g_land_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_exit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* 1a. SetThreadContext redirect + stack clobber on anonymous pipe ReadFile
     * (file.cpp tt_sio_on has NO custom tt_wait_q_hook; relies on tt_sio_on's own wait_q + SioNode!) */
    void *pReadFile = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadFile");
    for (int iter = 0; iter < 8; iter++) {
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, NULL, 0), "iter %d: CreatePipe", iter);
        if (!pr || !pw) continue;
        char buf[32];
        DWORD got = 0;
        RawArgs args;
        memset(&args, 0, sizeof args);
        args.fn = pReadFile;
        args.a[0] = (uintptr_t)pr;
        args.a[1] = (uintptr_t)buf;
        args.a[2] = sizeof buf;
        args.a[3] = (uintptr_t)&got;
        args.a[4] = 0;
        args.nargs = 5;
        HANDLE th = CreateThread(NULL, 65536, tramp, &args, 0, NULL);
        CHECK(th != NULL, "iter %d: CreateThread", iter);
        if (th) {
            CHECK(redirect_thread(th, &args), "iter %d: redirect anon pipe ReadFile", iter);
            /* CloseHandle triggers tt_sio_wait_out walking sio_on_head BEFORE th exits!
             * If sio_on was NOT auto-unwound or lived on th's clobbered stack, this SIGSEGVs or hangs! */
            CloseHandle(pr);
            CloseHandle(pw);
            SetEvent(g_exit_ev);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "iter %d: worker exit", iter);
            CloseHandle(th);
        } else {
            CloseHandle(pr);
            CloseHandle(pw);
        }
    }

    /* 1b. Concurrent CancelSynchronousIo + CancelIoEx + CloseHandle + TerminateThread race stress */
    for (int iter = 0; iter < 24; iter++) {
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, NULL, 0), "stress %d: CreatePipe", iter);
        if (!pr || !pw) continue;
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        PipeReadArg a = { pr, ready };
        HANDLE th = CreateThread(NULL, 65536, sync_read_worker, &a, 0, NULL);
        if (th) {
            WaitForSingleObject(ready, 1000);
            if ((iter % 3) == 0) {
                /* Race CancelSynchronousIo with CloseHandle */
                Sleep(iter & 3);
                CancelSynchronousIo(th);
            } else if ((iter % 3) == 1) {
                /* Race CancelIoEx(h, NULL) with CloseHandle */
                Sleep(iter & 3);
                CancelIoEx(pr, NULL);
            } else {
                /* Race TerminateThread (sio_on_thread_gone) with CloseHandle (tt_sio_wait_out) */
                Sleep(iter & 3);
                TerminateThread(th, 1);
            }
            CloseHandle(pw);
            CloseHandle(pr);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "stress %d: worker join", iter);
            CloseHandle(th);
        } else {
            CloseHandle(pw);
            CloseHandle(pr);
        }
        CloseHandle(ready);
    }

    /* 1c. Interleaved file_lock LockFileEx (wait_hook pushed before tt_sio_on, popped before ~tt_sio_on) */
    {
        char tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        GetTempFileNameA(tmp, "sio", 0, path);
        HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "lock files");
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            CHECK(LockFile(h1, 0, 0, 16, 0), "LockFile h1");
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            RawArgs args;
            memset(&args, 0, sizeof args);
            args.fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LockFileEx");
            args.a[0] = (uintptr_t)h2;
            args.a[1] = LOCKFILE_EXCLUSIVE_LOCK;
            args.a[2] = 0;
            args.a[3] = 16;
            args.a[4] = 0;
            args.a[5] = (uintptr_t)&ov;
            args.nargs = 6;
            HANDLE th = CreateThread(NULL, 65536, tramp, &args, 0, NULL);
            CHECK(th != NULL, "LockFileEx thread");
            if (th) {
                CHECK(redirect_thread(th, &args), "redirect LockFileEx");
                CancelIoEx(h2, NULL);
                UnlockFile(h1, 0, 0, 16, 0);
                CloseHandle(h2);
                CloseHandle(h1);
                SetEvent(g_exit_ev);
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "LockFileEx worker exit");
                CloseHandle(th);
            } else {
                CloseHandle(h2);
                CloseHandle(h1);
            }
            DeleteFileA(path);
        }
    }

    CloseHandle(g_land_ev);
    CloseHandle(g_exit_ev);
    VirtualFree((void *)tramp, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H32-CIO-04: QWave pending async QOSNotifyFlow cancelled on issuer thread exit
 * ============================================================================ */
typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VER_;
typedef BOOL (WINAPI *pfn_QOSCreateHandle)(QOS_VER_ *, HANDLE *);
typedef BOOL (WINAPI *pfn_QOSCloseHandle)(HANDLE);
typedef BOOL (WINAPI *pfn_QOSAddSocketToFlow)(HANDLE, SOCKET, void *, int, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_QOSRemoveSocketFromFlow)(HANDLE, SOCKET, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_QOSNotifyFlow)(HANDLE, DWORD, int, ULONG *, void *, DWORD, OVERLAPPED *);
typedef BOOL (WINAPI *pfn_QOSCancel)(HANDLE, OVERLAPPED *);

typedef struct {
    pfn_QOSNotifyFlow pNotify;
    HANDLE qh;
    DWORD flow_id;
    OVERLAPPED *ov;
    BOOL ret;
    DWORD err;
    ULONG_PTR pre_exit_internal;
} QwaveWorkerArg;

static DWORD WINAPI qwave_issue_and_exit_th(void *p)
{
    QwaveWorkerArg *a = (QwaveWorkerArg *)p;
    a->ret = a->pNotify(a->qh, a->flow_id, 0 /* QOSNotifyCongested */, NULL, NULL, 0, a->ov);
    a->err = GetLastError();
    a->pre_exit_internal = a->ov->Internal;
    return 0; /* exit thread WITHOUT calling QOSCancel or QOSCloseHandle */
}

static void test_qwave_thread_gone(void)
{
    HMODULE qm = LoadLibraryA("qwave.dll");
    CHECK(qm != NULL, "LoadLibrary qwave.dll");
    if (!qm) return;

    pfn_QOSCreateHandle pCreate = (pfn_QOSCreateHandle)(void *)GetProcAddress(qm, "QOSCreateHandle");
    pfn_QOSCloseHandle pClose = (pfn_QOSCloseHandle)(void *)GetProcAddress(qm, "QOSCloseHandle");
    pfn_QOSAddSocketToFlow pAdd = (pfn_QOSAddSocketToFlow)(void *)GetProcAddress(qm, "QOSAddSocketToFlow");
    pfn_QOSRemoveSocketFromFlow pRem = (pfn_QOSRemoveSocketFromFlow)(void *)GetProcAddress(qm, "QOSRemoveSocketFromFlow");
    pfn_QOSNotifyFlow pNotify = (pfn_QOSNotifyFlow)(void *)GetProcAddress(qm, "QOSNotifyFlow");
    pfn_QOSCancel pCancel = (pfn_QOSCancel)(void *)GetProcAddress(qm, "QOSCancel");
    CHECK(pCreate && pClose && pAdd && pRem && pNotify && pCancel, "qwave exports");
    if (!pCreate || !pClose || !pAdd || !pRem || !pNotify || !pCancel) { FreeLibrary(qm); return; }

    /* 2a. Pending QOSNotifyFlow(QOSNotifyCongested) cancelled on exiting thread before VirtualFree(ov) */
    for (int iter = 0; iter < 16; iter++) {
        QOS_VER_ ver = { 1, 0 };
        HANDLE qh = NULL;
        CHECK(pCreate(&ver, &qh) && qh != NULL, "iter %d: QOSCreateHandle", iter);
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(s != INVALID_SOCKET, "iter %d: socket", iter);
        DWORD fid = 0;
        CHECK(pAdd(qh, s, NULL, 4 /* QOSTrafficTypeVoice */, 2 /* QOS_NON_ADAPTIVE_FLOW */, &fid) && fid != 0,
              "iter %d: QOSAddSocketToFlow", iter);

        OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ov != NULL && ev != NULL, "iter %d: alloc ov/ev", iter);
        if (ov && ev) {
            memset(ov, 0, sizeof *ov);
            ov->hEvent = ev;
            QwaveWorkerArg wa = { pNotify, qh, fid, ov, TRUE, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, qwave_issue_and_exit_th, &wa, 0, NULL);
            CHECK(th != NULL, "iter %d: CreateThread", iter);
            if (th) {
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "iter %d: thread join", iter);
                CloseHandle(th);
                CHECK(!wa.ret && wa.err == ERROR_IO_PENDING, "iter %d: QOSNotifyFlow ret=%d err=%lu", iter, wa.ret, (unsigned long)wa.err);
                CHECK(wa.pre_exit_internal == (ULONG_PTR)0x103u, "iter %d: pre-exit Internal=0x%lx", iter, (unsigned long)wa.pre_exit_internal);
                /* tt_qwave_thread_gone must have completed ov with STATUS_CANCELLED and signaled ev */
                CHECK(ov->Internal == (ULONG_PTR)0xC0000120u, "iter %d: post-exit Internal=0x%lx (want STATUS_CANCELLED)", iter, (unsigned long)ov->Internal);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "iter %d: event signaled on thread exit", iter);
                /* Free the OVERLAPPED page BEFORE QOSCancel / QOSRemoveSocketFromFlow / QOSCloseHandle:
                 * any dangling pending_notify entry would UAF/SIGSEGV on the unmapped page! */
                OVERLAPPED *freed_ov = ov;
                VirtualFree(ov, 0, MEM_RELEASE);
                ov = NULL;
                CHECK(!pCancel(qh, freed_ov) && GetLastError() == ERROR_NOT_FOUND,
                      "iter %d: QOSCancel after thread exit err=%lu", iter, (unsigned long)GetLastError());
                if (iter & 1) {
                    CHECK(pRem(qh, s, fid, 0), "iter %d: QOSRemoveSocketFromFlow", iter);
                }
            }
            if (ov) VirtualFree(ov, 0, MEM_RELEASE);
        }
        if (ev) CloseHandle(ev);
        CHECK(pClose(qh), "iter %d: QOSCloseHandle", iter);
        closesocket(s);
    }

    FreeLibrary(qm);
}

/* ============================================================================
 * 3. ExtCreateRegion huge unreadable nCount Win11 26100 parity
 * ============================================================================ */
static void test_extcreateregion_parity(void)
{
    RGNDATAHEADER hdr = { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 0x02000000u, 0, { 0, 0, 10, 10 } };

    /* LastError == 0 preserved */
    SetLastError(0);
    HRGN r = ExtCreateRegion(NULL, 0xFFFFFFFFu, (const RGNDATA *)&hdr);
    CHECK(r == NULL && GetLastError() == 0, "huge unreadable nCount le=0 -> got r=%p le=%lu", r, (unsigned long)GetLastError());

    /* Non-zero sentinel LastError preserved */
    SetLastError(0x13572468u);
    r = ExtCreateRegion(NULL, 0xFFFFFFFFu, (const RGNDATA *)&hdr);
    CHECK(r == NULL && GetLastError() == 0x13572468u, "huge unreadable nCount sentinel -> got r=%p le=0x%lx", r, (unsigned long)GetLastError());

    /* Header flush against PAGE_NOACCESS guard page: fails cleanly preserving LastError */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc guard");
    if (mem) {
        DWORD oldp = 0;
        VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp);
        RGNDATAHEADER *gh = (RGNDATAHEADER *)(mem + 4096 - sizeof(RGNDATAHEADER));
        gh->dwSize = sizeof(RGNDATAHEADER);
        gh->iType = RDH_RECTANGLES;
        gh->nCount = 1000;
        gh->nRgnSize = 1000 * sizeof(RECT);
        SetLastError(0x24681357u);
        r = ExtCreateRegion(NULL, sizeof(RGNDATAHEADER) + 1000 * sizeof(RECT), (const RGNDATA *)gh);
        CHECK(r == NULL && GetLastError() == 0x24681357u, "guard page unreadable rects -> got r=%p le=0x%lx", r, (unsigned long)GetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* NULL / too-short buffer still sets ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(ExtCreateRegion(NULL, 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "NULL data");
    SetLastError(0);
    CHECK(ExtCreateRegion(NULL, sizeof(RGNDATAHEADER) - 1, (const RGNDATA *)&hdr) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "short size");

    /* Valid 1-rect region still succeeds */
    struct { RGNDATAHEADER h; RECT rc; } valid = {
        { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 1, sizeof(RECT), { 1, 2, 11, 22 } },
        { 1, 2, 11, 22 }
    };
    r = ExtCreateRegion(NULL, sizeof valid, (const RGNDATA *)&valid);
    RECT box = { 0 };
    CHECK(r != NULL && GetRgnBox(r, &box) == SIMPLEREGION && box.left == 1 && box.top == 2 && box.right == 11 && box.bottom == 22, "valid ExtCreateRegion");
    if (r) DeleteObject(r);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("FAIL: WSAStartup\n");
        return 1;
    }
    test_sio_on_head_races();
    test_qwave_thread_gone();
    test_extcreateregion_parity();
    WSACleanup();
    if (g_fail) {
        printf("TEST_P0_IOCP_QWAVE_RGN_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_IOCP_QWAVE_RGN_1440 OK\n");
    return 0;
}
