/*
 * Phase 7.2 Part 1 — Core Runtime Differential Multi-Stage Stateful Sequence Fuzzer
 *
 * 5 live stateful pools:
 *   1. io      : Files, named pipes, share-modes, DELETE_ON_CLOSE, FileDispositionInfo,
 *                MoveFileExW, IOCP, overlapped Read/Write/Connect, CancelIo/CancelIoEx,
 *                DuplicateHandle, close-while-pending, handle-reuse checks.
 *   2. vm_sync : VirtualAlloc/VirtualProtect (PAGE_GUARD/NOACCESS/RW/RO)/VirtualFree,
 *                VEH + deliberate PAGE_GUARD & AV faults + NtContinue, threads
 *                (Create/Suspend/Resume/GetThreadContext/Terminate), Job objects,
 *                events/mutexes/semaphores/timers (WaitForMultipleObjects, SignalObjectAndWait).
 *   3. ws2     : Non-blocking + overlapped loopback TCP/UDP, ConnectEx, AcceptEx,
 *                WSASend/WSARecv/WSASendTo/WSARecvFrom, IOCP, CancelIoEx, shutdown(SD_*),
 *                closesocket while overlapped I/O is in flight.
 *   4. user32  : 2-thread window state machine: CreateWindowExW (top-level/popup/owned/child),
 *                SetParent, ShowWindow, SetFocus, SetCapture/ReleaseCapture, SetWindowPos,
 *                SendMessage/PostMessage/SendNotifyMessage, SetWindowsHookExW/UnhookWindowsHookEx,
 *                DestroyWindow (including destroying parent while child has focus/capture).
 *   5. com     : STA/MTA threads, CoInitializeEx/CoUninitialize, CoMarshalInterThreadInterfaceInStream,
 *                CoGetInterfaceAndReleaseStream, CoCreateFreeThreadedMarshaler, custom aggregated
 *                COM objects, IStream/ILockBytes/IStorage transacted Commit/Revert,
 *                VariantChangeType & SafeArray*.
 */

#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif

#include "seq_fuzz_common.h"

#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>

#ifndef STATUS_PENDING
#define STATUS_PENDING ((DWORD)0x00000103L)
#endif
#ifndef ERROR_DELETE_PENDING
#define ERROR_DELETE_PENDING 303L
#endif
#ifndef ERROR_CANT_WAIT
#define ERROR_CANT_WAIT 554L
#endif

typedef LONG (NTAPI *PFN_NtContinue)(PCONTEXT ContextRecord, BOOLEAN TestAlert);
static PFN_NtContinue g_pNtContinue = NULL;

/* =========================================================================
 * POOL A: Files / Pipes / Share-Modes / DELETE_ON_CLOSE / IOCP / Cancel / Dup
 * ========================================================================= */

#define IO_MAX_PATHS 4
#define IO_MAX_HANDLES 8
#define IO_MAX_OVS 6

enum io_kind {
    IOK_NONE = 0,
    IOK_FILE,
    IOK_PIPE_SRV,
    IOK_PIPE_CLI
};

typedef struct io_ov_slot {
    OVERLAPPED ov;
    HANDLE     ev;
    BYTE       buf[128];
    int        in_flight;
    int        h_slot;
    int        op_type; /* 1=read, 2=write, 3=connect */
    int        iocp_idx; /* -1 if no IOCP */
    uint32_t   gen;
} io_ov_slot;

typedef struct io_handle_slot {
    HANDLE   h;
    int      kind;
    int      path_idx;
    DWORD    access;
    DWORD    share;
    int      overlapped;
    int      del_on_close;
    int      iocp_idx;
    uint32_t gen;
} io_handle_slot;

typedef struct io_pool_state {
    WCHAR          dir[MAX_PATH];
    WCHAR          paths[IO_MAX_PATHS][MAX_PATH];
    WCHAR          pipes[2][128];
    int            file_exists[IO_MAX_PATHS];
    int            file_del_pending[IO_MAX_PATHS];
    io_handle_slot h[IO_MAX_HANDLES];
    HANDLE         iocp[2];
    io_ov_slot     ov[IO_MAX_OVS];
    uint32_t       next_gen;
    int            total_opened;
    int            total_closed;
} io_pool_state;

static int io_count_open_on_path(const io_pool_state *st, int path_idx) {
    int c = 0;
    for (int i = 0; i < IO_MAX_HANDLES; i++) {
        if (st->h[i].kind == IOK_FILE && st->h[i].h != INVALID_HANDLE_VALUE &&
            st->h[i].path_idx == path_idx)
            c++;
    }
    return c;
}

static int io_any_del_on_close_for_path(const io_pool_state *st, int path_idx) {
    for (int i = 0; i < IO_MAX_HANDLES; i++) {
        if (st->h[i].kind == IOK_FILE && st->h[i].h != INVALID_HANDLE_VALUE &&
            st->h[i].path_idx == path_idx && st->h[i].del_on_close)
            return 1;
    }
    return 0;
}

static int io_check_share_compat(const io_pool_state *st, int path_idx,
                                 DWORD req_access, DWORD req_share) {
    for (int i = 0; i < IO_MAX_HANDLES; i++) {
        if (st->h[i].kind != IOK_FILE || st->h[i].h == INVALID_HANDLE_VALUE ||
            st->h[i].path_idx != path_idx)
            continue;
        DWORD ea = st->h[i].access;
        DWORD es = st->h[i].share;
        if ((req_access & GENERIC_READ) && !(es & FILE_SHARE_READ)) return 0;
        if ((req_access & GENERIC_WRITE) && !(es & FILE_SHARE_WRITE)) return 0;
        if ((req_access & DELETE) && !(es & FILE_SHARE_DELETE)) return 0;
        if ((ea & GENERIC_READ) && !(req_share & FILE_SHARE_READ)) return 0;
        if ((ea & GENERIC_WRITE) && !(req_share & FILE_SHARE_WRITE)) return 0;
        if ((ea & DELETE) && !(req_share & FILE_SHARE_DELETE)) return 0;
    }
    return 1;
}

static void io_drain_ov_for_slot(io_pool_state *st, int slot) {
    for (int i = 0; i < IO_MAX_OVS; i++) {
        if (!st->ov[i].in_flight || st->ov[i].h_slot != slot) continue;
        if (st->ov[i].iocp_idx >= 0) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            for (int tries = 0; tries < 8; tries++) {
                BOOL ok = GetQueuedCompletionStatus(st->iocp[st->ov[i].iocp_idx],
                                                    &bytes, &key, &pov, 50);
                if (!ok && !pov) break;
                if (pov) {
                    for (int j = 0; j < IO_MAX_OVS; j++) {
                        if (&st->ov[j].ov == pov) st->ov[j].in_flight = 0;
                    }
                    if (!st->ov[i].in_flight) break;
                }
            }
        }
        if (st->ov[i].in_flight) {
            WaitForSingleObject(st->ov[i].ev, 200);
            st->ov[i].in_flight = 0;
        }
    }
}

static int io_live_handles(const io_pool_state *st) {
    int c = 0;
    for (int i = 0; i < IO_MAX_HANDLES; i++)
        if (st->h[i].h != INVALID_HANDLE_VALUE) c++;
    return c;
}

static int io_live_ovs(const io_pool_state *st) {
    int c = 0;
    for (int i = 0; i < IO_MAX_OVS; i++)
        if (st->ov[i].in_flight) c++;
    return c;
}

static int run_pool_io_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "io";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x10101010ULL);

    io_pool_state st;
    memset(&st, 0, sizeof(st));
    for (int i = 0; i < IO_MAX_HANDLES; i++) {
        st.h[i].h = INVALID_HANDLE_VALUE;
        st.h[i].iocp_idx = -1;
    }
    for (int i = 0; i < IO_MAX_OVS; i++) {
        st.ov[i].ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        st.ov[i].h_slot = -1;
        st.ov[i].iocp_idx = -1;
        SF_CHECK(cfg, P, seed, 0, "init_ev", st.ov[i].ev != NULL, "CreateEventW failed");
    }
    for (int i = 0; i < 2; i++) {
        st.iocp[i] = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        SF_CHECK(cfg, P, seed, 0, "init_iocp", st.iocp[i] != NULL, "CreateIoCompletionPort failed");
    }

    WCHAR tag[32];
    _snwprintf(tag, 32, L"sfio_%llu", (unsigned long long)seed);
    SF_CHECK(cfg, P, seed, 0, "init_dir", sf_make_temp_dir(st.dir, MAX_PATH, tag),
             "sf_make_temp_dir failed");

    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < IO_MAX_PATHS; i++)
        _snwprintf(st.paths[i], MAX_PATH, L"%ls\\f%d.bin", st.dir, i);
    for (int i = 0; i < 2; i++)
        _snwprintf(st.pipes[i], 128, L"\\\\.\\pipe\\sf_core_%lu_%llu_%d",
                   (unsigned long)pid, (unsigned long long)seed, i);

    int ok_seed = 1;
    for (uint32_t step = 0; step < cfg->steps && ok_seed; step++) {
        uint32_t op = sf_rng_range(&rng, 0, 11);

        if (op == 0) {
            /* CreateFileW with random share mode, DELETE_ON_CLOSE, OVERLAPPED */
            sf_set_ctx(cfg, P, seed, step, "CreateFileW");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h != INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "CreateFileW_skip", 0, 0, "slot=%d", slot);
                continue;
            }
            int pidx = (int)sf_rng_range(&rng, 0, IO_MAX_PATHS - 1);
            static const DWORD access_tbl[4] = {
                GENERIC_READ | GENERIC_WRITE,
                GENERIC_READ,
                GENERIC_WRITE | DELETE,
                GENERIC_READ | GENERIC_WRITE | DELETE
            };
            static const DWORD share_tbl[5] = {
                0,
                FILE_SHARE_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_SHARE_DELETE
            };
            DWORD acc = access_tbl[sf_rng_range(&rng, 0, 3)];
            DWORD shr = share_tbl[sf_rng_range(&rng, 0, 4)];
            int ovl = sf_rng_pct(&rng, 50);
            int doc = sf_rng_pct(&rng, 25);
            if (doc) acc |= DELETE;
            DWORD flags = FILE_ATTRIBUTE_NORMAL;
            if (ovl) flags |= FILE_FLAG_OVERLAPPED;
            if (doc) flags |= FILE_FLAG_DELETE_ON_CLOSE;

            int open_cnt = io_count_open_on_path(&st, pidx);
            int share_ok = io_check_share_compat(&st, pidx, acc, shr);
            int del_pend = st.file_del_pending[pidx];

            SetLastError(0);
            HANDLE fh = CreateFileW(st.paths[pidx], acc, shr, NULL, OPEN_ALWAYS, flags, NULL);
            DWORD gle = GetLastError();
            if (fh != INVALID_HANDLE_VALUE) {
                if (open_cnt > 0 && !share_ok) {
                    sf_fail(cfg, P, seed, step, "CreateFileW",
                            "share violation bypassed on path=%d acc=0x%lx shr=0x%lx",
                            pidx, (unsigned long)acc, (unsigned long)shr);
                    CloseHandle(fh);
                    ok_seed = 0;
                    break;
                }
                if (open_cnt > 0 && del_pend) {
                    sf_fail(cfg, P, seed, step, "CreateFileW",
                            "opened delete-pending file path=%d", pidx);
                    CloseHandle(fh);
                    ok_seed = 0;
                    break;
                }
                st.h[slot].h = fh;
                st.h[slot].kind = IOK_FILE;
                st.h[slot].path_idx = pidx;
                st.h[slot].access = acc;
                st.h[slot].share = shr;
                st.h[slot].overlapped = ovl;
                st.h[slot].del_on_close = doc;
                st.h[slot].iocp_idx = -1;
                st.h[slot].gen = ++st.next_gen;
                st.file_exists[pidx] = 1;
                if (doc) st.file_del_pending[pidx] = 1;
                st.total_opened++;
                if (ovl && sf_rng_pct(&rng, 60)) {
                    int ci = (int)sf_rng_range(&rng, 0, 1);
                    HANDLE r = CreateIoCompletionPort(fh, st.iocp[ci],
                                                      (ULONG_PTR)(slot + 1), 0);
                    if (!r) {
                        sf_fail(cfg, P, seed, step, "CreateIoCompletionPort",
                                "bind failed gle=%lu", (unsigned long)GetLastError());
                        ok_seed = 0;
                        break;
                    }
                    st.h[slot].iocp_idx = ci;
                }
                sf_log_step(cfg, P, seed, step, "CreateFileW", 1,
                            (gle == ERROR_ALREADY_EXISTS) ? ERROR_ALREADY_EXISTS : 0,
                            "p=%d,ov=%d,doc=%d,live=%d", pidx, ovl, doc, io_live_handles(&st));
            } else {
                if (open_cnt > 0 && del_pend) {
                    if (gle != ERROR_ACCESS_DENIED && gle != ERROR_DELETE_PENDING &&
                        gle != ERROR_SHARING_VIOLATION) {
                        sf_fail(cfg, P, seed, step, "CreateFileW",
                                "unexpected gle=%lu on delete-pending path=%d",
                                (unsigned long)gle, pidx);
                        ok_seed = 0;
                        break;
                    }
                } else if (open_cnt > 0 && !share_ok) {
                    if (gle != ERROR_SHARING_VIOLATION) {
                        sf_fail(cfg, P, seed, step, "CreateFileW",
                                "expected ERROR_SHARING_VIOLATION(32), got gle=%lu",
                                (unsigned long)gle);
                        ok_seed = 0;
                        break;
                    }
                }
                sf_log_step(cfg, P, seed, step, "CreateFileW", 0, gle,
                            "p=%d,live=%d", pidx, io_live_handles(&st));
            }
        } else if (op == 1) {
            /* CreateNamedPipeW + optional ConnectNamedPipe overlapped */
            sf_set_ctx(cfg, P, seed, step, "CreateNamedPipeW");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h != INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "PipeSrv_skip", 0, 0, "slot=%d", slot);
                continue;
            }
            int pidx = (int)sf_rng_range(&rng, 0, 1);
            DWORD pmode = sf_rng_pct(&rng, 50)
                ? (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT)
                : (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT);
            SetLastError(0);
            HANDLE ph = CreateNamedPipeW(st.pipes[pidx],
                                         PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                         pmode, 4, 512, 512, 0, NULL);
            DWORD gle = GetLastError();
            if (ph != INVALID_HANDLE_VALUE) {
                st.h[slot].h = ph;
                st.h[slot].kind = IOK_PIPE_SRV;
                st.h[slot].path_idx = pidx;
                st.h[slot].overlapped = 1;
                st.h[slot].iocp_idx = -1;
                st.h[slot].gen = ++st.next_gen;
                st.total_opened++;
                if (sf_rng_pct(&rng, 70)) {
                    int ci = (int)sf_rng_range(&rng, 0, 1);
                    if (CreateIoCompletionPort(ph, st.iocp[ci], (ULONG_PTR)(slot + 1), 0))
                        st.h[slot].iocp_idx = ci;
                }
                /* Start overlapped ConnectNamedPipe on a free ov slot */
                int ovs = -1;
                for (int j = 0; j < IO_MAX_OVS; j++)
                    if (!st.ov[j].in_flight) { ovs = j; break; }
                int conn_pend = 0;
                if (ovs >= 0) {
                    memset(&st.ov[ovs].ov, 0, sizeof(OVERLAPPED));
                    ResetEvent(st.ov[ovs].ev);
                    st.ov[ovs].ov.hEvent = st.ov[ovs].ev;
                    BOOL ok = ConnectNamedPipe(ph, &st.ov[ovs].ov);
                    DWORD cgle = GetLastError();
                    if ((!ok && cgle == ERROR_IO_PENDING) ||
                        (ok && st.h[slot].iocp_idx >= 0)) {
                        st.ov[ovs].in_flight = 1;
                        st.ov[ovs].h_slot = slot;
                        st.ov[ovs].op_type = 3;
                        st.ov[ovs].iocp_idx = st.h[slot].iocp_idx;
                        conn_pend = (!ok && cgle == ERROR_IO_PENDING) ? 1 : 0;
                    }
                }
                sf_log_step(cfg, P, seed, step, "CreateNamedPipeW", 1, 0,
                            "pipe=%d,pend=%d,live=%d", pidx, conn_pend, io_live_handles(&st));
            } else {
                sf_log_step(cfg, P, seed, step, "CreateNamedPipeW", 0, gle, "pipe=%d", pidx);
            }
        } else if (op == 2) {
            /* Open pipe client */
            sf_set_ctx(cfg, P, seed, step, "PipeClient");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h != INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "PipeCli_skip", 0, 0, "slot=%d", slot);
                continue;
            }
            int pidx = (int)sf_rng_range(&rng, 0, 1);
            SetLastError(0);
            HANDLE ch = CreateFileW(st.pipes[pidx], GENERIC_READ | GENERIC_WRITE,
                                    0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            DWORD gle = GetLastError();
            if (ch != INVALID_HANDLE_VALUE) {
                st.h[slot].h = ch;
                st.h[slot].kind = IOK_PIPE_CLI;
                st.h[slot].path_idx = pidx;
                st.h[slot].overlapped = 1;
                st.h[slot].iocp_idx = -1;
                st.h[slot].gen = ++st.next_gen;
                st.total_opened++;
                /* Complete any pending ConnectNamedPipe on matching server */
                for (int j = 0; j < IO_MAX_OVS; j++) {
                    if (st.ov[j].in_flight && st.ov[j].op_type == 3 &&
                        st.ov[j].h_slot >= 0 &&
                        st.h[st.ov[j].h_slot].kind == IOK_PIPE_SRV &&
                        st.h[st.ov[j].h_slot].path_idx == pidx) {
                        io_drain_ov_for_slot(&st, st.ov[j].h_slot);
                        break;
                    }
                }
                sf_log_step(cfg, P, seed, step, "PipeClient", 1, 0,
                            "pipe=%d,live=%d", pidx, io_live_handles(&st));
            } else {
                sf_log_step(cfg, P, seed, step, "PipeClient", 0, gle, "pipe=%d", pidx);
            }
        } else if (op == 3 || op == 4) {
            /* ReadFile or WriteFile (sync or overlapped) */
            int is_write = (op == 4);
            const char *opname = is_write ? "WriteFile" : "ReadFile";
            sf_set_ctx(cfg, P, seed, step, opname);
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h == INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, opname, -1, 0, "empty");
                continue;
            }
            if (st.h[slot].overlapped) {
                int ovs = -1;
                for (int j = 0; j < IO_MAX_OVS; j++)
                    if (!st.ov[j].in_flight) { ovs = j; break; }
                if (ovs < 0) {
                    sf_log_step(cfg, P, seed, step, opname, -2, 0, "no_ov");
                    continue;
                }
                memset(&st.ov[ovs].ov, 0, sizeof(OVERLAPPED));
                ResetEvent(st.ov[ovs].ev);
                st.ov[ovs].ov.hEvent = st.ov[ovs].ev;
                st.ov[ovs].ov.Offset = (st.h[slot].kind == IOK_FILE)
                    ? (DWORD)(sf_rng_range(&rng, 0, 3) * 16u) : 0;
                memset(st.ov[ovs].buf, (int)(0x30 + (step & 0x3f)), 32);
                DWORD xfer = 0;
                SetLastError(0);
                BOOL ok = is_write
                    ? WriteFile(st.h[slot].h, st.ov[ovs].buf, 32, &xfer, &st.ov[ovs].ov)
                    : ReadFile(st.h[slot].h, st.ov[ovs].buf, 32, &xfer, &st.ov[ovs].ov);
                DWORD gle = GetLastError();
                if (!ok && gle == ERROR_IO_PENDING) {
                    st.ov[ovs].in_flight = 1;
                    st.ov[ovs].h_slot = slot;
                    st.ov[ovs].op_type = is_write ? 2 : 1;
                    st.ov[ovs].iocp_idx = st.h[slot].iocp_idx;
                    sf_log_step(cfg, P, seed, step, opname, 2, ERROR_IO_PENDING,
                                "kind=%d,pend=%d", st.h[slot].kind, io_live_ovs(&st));
                } else {
                    if (ok && st.h[slot].iocp_idx >= 0) {
                        /* Completion packet IS queued on IOCP until dequeued: keep slot busy! */
                        st.ov[ovs].in_flight = 1;
                        st.ov[ovs].h_slot = slot;
                        st.ov[ovs].op_type = is_write ? 2 : 1;
                        st.ov[ovs].iocp_idx = st.h[slot].iocp_idx;
                    }
                    sf_log_step(cfg, P, seed, step, opname, ok ? 1 : 0, ok ? 0 : gle,
                                "kind=%d,ov=1", st.h[slot].kind);
                }
            } else {
                BYTE buf[32];
                memset(buf, (int)(0x41 + (step & 0x1f)), sizeof(buf));
                DWORD xfer = 0;
                SetLastError(0);
                BOOL ok = is_write
                    ? WriteFile(st.h[slot].h, buf, sizeof(buf), &xfer, NULL)
                    : ReadFile(st.h[slot].h, buf, sizeof(buf), &xfer, NULL);
                DWORD gle = GetLastError();
                sf_log_step(cfg, P, seed, step, opname, ok ? 1 : 0, ok ? 0 : gle,
                            "kind=%d,ov=0", st.h[slot].kind);
            }
        } else if (op == 5) {
            /* CancelIo / CancelIoEx */
            sf_set_ctx(cfg, P, seed, step, "CancelIoEx");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h == INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "CancelIoEx", -1, 0, "empty");
                continue;
            }
            int use_ex = sf_rng_pct(&rng, 70);
            SetLastError(0);
            BOOL ok = use_ex ? CancelIoEx(st.h[slot].h, NULL) : CancelIo(st.h[slot].h);
            DWORD gle = GetLastError();
            if (ok) {
                io_drain_ov_for_slot(&st, slot);
                /* Verify OVERLAPPED::Internal is NOT stuck at STATUS_PENDING after cancel+drain */
                for (int j = 0; j < IO_MAX_OVS; j++) {
                    if (st.ov[j].h_slot == slot && !st.ov[j].in_flight) {
                        if ((DWORD)st.ov[j].ov.Internal == STATUS_PENDING) {
                            sf_fail(cfg, P, seed, step, "CancelIoEx",
                                    "OVERLAPPED::Internal stuck at STATUS_PENDING after cancel");
                            ok_seed = 0;
                            break;
                        }
                    }
                }
            }
            sf_log_step(cfg, P, seed, step, use_ex ? "CancelIoEx" : "CancelIo",
                        ok ? 1 : 0, ok ? 0 : gle, "pend=%d", io_live_ovs(&st));
        } else if (op == 6) {
            /* GetQueuedCompletionStatus poll */
            sf_set_ctx(cfg, P, seed, step, "GQCS");
            int ci = (int)sf_rng_range(&rng, 0, 1);
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            SetLastError(0);
            BOOL ok = GetQueuedCompletionStatus(st.iocp[ci], &bytes, &key, &pov, 0);
            DWORD gle = GetLastError();
            int matched = 0;
            if (pov) {
                for (int j = 0; j < IO_MAX_OVS; j++) {
                    if (&st.ov[j].ov == pov) {
                        st.ov[j].in_flight = 0;
                        matched = 1;
                        if ((DWORD)st.ov[j].ov.Internal == STATUS_PENDING) {
                            sf_fail(cfg, P, seed, step, "GQCS",
                                    "OVERLAPPED::Internal still STATUS_PENDING on completion");
                            ok_seed = 0;
                        }
                        break;
                    }
                }
            }
            /* Note: normalize timeout vs completion only when deterministic */
            sf_log_step(cfg, P, seed, step, "GQCS", matched ? 1 : (ok ? 1 : 0),
                        (pov == NULL && gle == WAIT_TIMEOUT) ? WAIT_TIMEOUT : 0,
                        "ci=%d,pend=%d", ci, io_live_ovs(&st));
        } else if (op == 7) {
            /* DuplicateHandle */
            sf_set_ctx(cfg, P, seed, step, "DuplicateHandle");
            int src = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            int dst = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (src == dst || st.h[src].h == INVALID_HANDLE_VALUE ||
                st.h[dst].h != INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "DuplicateHandle", -1, 0, "skip");
                continue;
            }
            int close_src = sf_rng_pct(&rng, 25);
            DWORD opts = DUPLICATE_SAME_ACCESS | (close_src ? DUPLICATE_CLOSE_SOURCE : 0);
            if (close_src) io_drain_ov_for_slot(&st, src);
            HANDLE dh = INVALID_HANDLE_VALUE;
            SetLastError(0);
            BOOL ok = DuplicateHandle(GetCurrentProcess(), st.h[src].h,
                                      GetCurrentProcess(), &dh, 0, FALSE, opts);
            DWORD gle = GetLastError();
            if (ok) {
                st.h[dst] = st.h[src];
                st.h[dst].h = dh;
                st.h[dst].gen = ++st.next_gen;
                st.total_opened++;
                if (close_src) {
                    st.h[src].h = INVALID_HANDLE_VALUE;
                    st.h[src].kind = IOK_NONE;
                    st.total_closed++;
                }
                sf_log_step(cfg, P, seed, step, "DuplicateHandle", 1, 0,
                            "cs=%d,live=%d", close_src, io_live_handles(&st));
            } else {
                sf_log_step(cfg, P, seed, step, "DuplicateHandle", 0, gle, "cs=%d", close_src);
            }
        } else if (op == 8) {
            /* SetFileInformationByHandle(FileDispositionInfo) */
            sf_set_ctx(cfg, P, seed, step, "SetFileDisp");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h == INVALID_HANDLE_VALUE || st.h[slot].kind != IOK_FILE) {
                sf_log_step(cfg, P, seed, step, "SetFileDisp", -1, 0, "skip");
                continue;
            }
            FILE_DISPOSITION_INFO fdi;
            fdi.DeleteFile = sf_rng_pct(&rng, 70) ? TRUE : FALSE;
            SetLastError(0);
            BOOL ok = SetFileInformationByHandle(st.h[slot].h, FileDispositionInfo,
                                                 &fdi, sizeof(fdi));
            DWORD gle = GetLastError();
            if (ok) {
                int pidx = st.h[slot].path_idx;
                if (fdi.DeleteFile) {
                    st.file_del_pending[pidx] = 1;
                } else if (!io_any_del_on_close_for_path(&st, pidx)) {
                    st.file_del_pending[pidx] = 0;
                }
            }
            sf_log_step(cfg, P, seed, step, "SetFileDisp", ok ? 1 : 0, ok ? 0 : gle,
                        "del=%d", (int)fdi.DeleteFile);
        } else if (op == 9) {
            /* MoveFileExW */
            sf_set_ctx(cfg, P, seed, step, "MoveFileExW");
            int src = (int)sf_rng_range(&rng, 0, IO_MAX_PATHS - 1);
            int dst = (int)sf_rng_range(&rng, 0, IO_MAX_PATHS - 1);
            if (src == dst) {
                sf_log_step(cfg, P, seed, step, "MoveFileExW", -1, 0, "same");
                continue;
            }
            /* Only move when no open handles reference src/dst so shadow path tracking stays exact */
            if (io_count_open_on_path(&st, src) > 0 || io_count_open_on_path(&st, dst) > 0) {
                sf_log_step(cfg, P, seed, step, "MoveFileExW", -2, 0, "busy");
                continue;
            }
            DWORD flags = sf_rng_pct(&rng, 60) ? MOVEFILE_REPLACE_EXISTING : 0;
            SetLastError(0);
            BOOL ok = MoveFileExW(st.paths[src], st.paths[dst], flags);
            DWORD gle = GetLastError();
            if (ok) {
                st.file_exists[src] = 0;
                st.file_del_pending[src] = 0;
                st.file_exists[dst] = 1;
                st.file_del_pending[dst] = 0;
            }
            sf_log_step(cfg, P, seed, step, "MoveFileExW", ok ? 1 : 0, ok ? 0 : gle,
                        "s=%d,d=%d,rep=%d", src, dst, flags ? 1 : 0);
        } else if (op == 10) {
            /* CloseHandle (including close-while-pending!) + DELETE_ON_CLOSE verification */
            sf_set_ctx(cfg, P, seed, step, "CloseHandle");
            int slot = (int)sf_rng_range(&rng, 0, IO_MAX_HANDLES - 1);
            if (st.h[slot].h == INVALID_HANDLE_VALUE) {
                sf_log_step(cfg, P, seed, step, "CloseHandle", -1, 0, "empty");
                continue;
            }
            int kind = st.h[slot].kind;
            int pidx = st.h[slot].path_idx;
            int had_pending = 0;
            for (int j = 0; j < IO_MAX_OVS; j++)
                if (st.ov[j].in_flight && st.ov[j].h_slot == slot) had_pending = 1;

            HANDLE closing = st.h[slot].h;
            st.h[slot].h = INVALID_HANDLE_VALUE;
            st.h[slot].kind = IOK_NONE;
            st.h[slot].del_on_close = 0;
            st.h[slot].iocp_idx = -1;

            SetLastError(0);
            BOOL ok = CloseHandle(closing);
            DWORD gle = GetLastError();
            SF_CHECK(cfg, P, seed, step, "CloseHandle", ok != FALSE,
                     "CloseHandle failed gle=%lu", (unsigned long)gle);
            st.total_closed++;

            /* Drain any overlapped ops that were in flight when closed */
            if (had_pending) io_drain_ov_for_slot(&st, slot);

            /* Verify DELETE_ON_CLOSE / FileDispositionInfo unlink invariant on last handle close */
            if (kind == IOK_FILE) {
                int rem = io_count_open_on_path(&st, pidx);
                if (rem == 0 && st.file_del_pending[pidx]) {
                    DWORD attr = GetFileAttributesW(st.paths[pidx]);
                    if (attr != INVALID_FILE_ATTRIBUTES) {
                        sf_fail(cfg, P, seed, step, "CloseHandle",
                                "file path=%d still exists after last handle close (del_pending=1)",
                                pidx);
                        ok_seed = 0;
                        break;
                    }
                    st.file_exists[pidx] = 0;
                    st.file_del_pending[pidx] = 0;
                }
            }
            sf_log_step(cfg, P, seed, step, "CloseHandle", 1, 0,
                        "kind=%d,had_pend=%d,live=%d", kind, had_pending, io_live_handles(&st));
        } else {
            /* Invalid sentinel handle check (never double-close a real handle) */
            sf_set_ctx(cfg, P, seed, step, "InvalidHandle");
            DWORD avail = 0;
            SetLastError(0);
            BOOL ok = PeekNamedPipe((HANDLE)(ULONG_PTR)0x00DEAD04u, NULL, 0, NULL, &avail, NULL);
            DWORD gle = GetLastError();
            SF_CHECK(cfg, P, seed, step, "InvalidHandle",
                     !ok && gle == ERROR_INVALID_HANDLE,
                     "expected ERROR_INVALID_HANDLE, got ok=%d gle=%lu",
                     (int)ok, (unsigned long)gle);
            sf_log_step(cfg, P, seed, step, "InvalidHandle", 0, gle, "ok");
        }
    }

    /* Clean teardown: cancel & drain all pending I/O, close all handles, remove temp dir */
    for (int i = 0; i < IO_MAX_HANDLES; i++) {
        if (st.h[i].h != INVALID_HANDLE_VALUE) {
            CancelIoEx(st.h[i].h, NULL);
            CloseHandle(st.h[i].h);
            st.h[i].h = INVALID_HANDLE_VALUE;
            io_drain_ov_for_slot(&st, i);
        }
    }
    for (int i = 0; i < 2; i++) {
        if (st.iocp[i]) CloseHandle(st.iocp[i]);
    }
    for (int i = 0; i < IO_MAX_OVS; i++) {
        if (st.ov[i].ev) CloseHandle(st.ov[i].ev);
    }
    sf_rm_tree(st.dir);
    return ok_seed;
}

/* =========================================================================
 * POOL B: VM / SEH-VEH / NtContinue / Threads / Jobs / Sync
 * ========================================================================= */

#define VM_MAX_SLOTS 6
#define SYNC_MAX_OBJS 6
#define THR_MAX_SLOTS 3

typedef struct vm_slot {
    void  *base;
    SIZE_T size;
    DWORD  state;   /* 0=free, MEM_RESERVE, MEM_COMMIT */
    DWORD  protect;
} vm_slot;

/* VEH shared state for deliberate PAGE_GUARD and AV + NtContinue recovery */
static volatile LONG   g_veh_mode = 0;      /* 0=off, 1=guard, 2=av_fix, 3=av_ntcontinue */
static volatile LONG   g_veh_hits = 0;
static volatile void  *g_veh_expected_addr = NULL;
static volatile DWORD  g_veh_last_code = 0;
static volatile LONG   g_ntc_state = 0;     /* 0=idle, 1=armed, 2=recovered */
#if defined(_MSC_VER)
__declspec(align(16)) static CONTEXT g_ntc_ctx;
#else
static CONTEXT         g_ntc_ctx __attribute__((aligned(16)));
#endif

static LONG CALLBACK sf_veh_handler(PEXCEPTION_POINTERS ep) {
    LONG mode = InterlockedCompareExchange(&g_veh_mode, 0, 0);
    if (mode == 0 || !ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    ULONG_PTR faddr = (ep->ExceptionRecord->NumberParameters >= 2)
        ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    ULONG_PTR exp = (ULONG_PTR)g_veh_expected_addr;

    if (mode == 1 && code == STATUS_GUARD_PAGE_VIOLATION &&
        faddr >= exp && faddr < exp + 4096) {
        g_veh_last_code = code;
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 2 && code == STATUS_ACCESS_VIOLATION &&
        faddr >= exp && faddr < exp + 4096) {
        DWORD oldp = 0;
        VirtualProtect((LPVOID)exp, 4096, PAGE_READWRITE, &oldp);
        g_veh_last_code = code;
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (mode == 3 && code == STATUS_ACCESS_VIOLATION &&
        faddr >= exp && faddr < exp + 4096 &&
        InterlockedCompareExchange(&g_ntc_state, 2, 1) == 1 &&
        g_pNtContinue != NULL) {
        g_veh_last_code = code;
        InterlockedIncrement(&g_veh_hits);
        g_ntc_ctx.ContextFlags &= (CONTEXT_FULL | CONTEXT_FLOATING_POINT | CONTEXT_SEGMENTS);
        g_pNtContinue(&g_ntc_ctx, FALSE);
    }
    if (mode == 4 && code == STATUS_ACCESS_VIOLATION &&
        faddr >= exp && faddr < exp + 4096 &&
        g_pNtContinue != NULL) {
        /* Resume faulting instruction directly via NtContinue on copied ContextRecord.
         * Strip CONTEXT_XSTATE/extended bits not backed by a plain CONTEXT on Win11. */
        DWORD oldp = 0;
        VirtualProtect((LPVOID)exp, 4096, PAGE_READWRITE, &oldp);
#if defined(_MSC_VER)
        __declspec(align(16)) CONTEXT copy = *ep->ContextRecord;
#else
        CONTEXT copy __attribute__((aligned(16))) = *ep->ContextRecord;
#endif
        copy.ContextFlags &= (CONTEXT_FULL | CONTEXT_FLOATING_POINT | CONTEXT_SEGMENTS);
        g_veh_last_code = code;
        InterlockedIncrement(&g_veh_hits);
        g_pNtContinue(&copy, FALSE);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#if defined(_M_IX86) || defined(__i386__)
/* On Win11 i386, RtlCaptureContext walks EBP one frame up to its caller's caller. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, optimize("no-omit-frame-pointer")))
#elif defined(_MSC_VER)
__declspec(noinline)
#endif
static void WINAPI sf_capture_ntc_i386(void) {
    RtlCaptureContext(&g_ntc_ctx);
}
#endif

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#elif defined(_MSC_VER)
__declspec(noinline)
#endif
static int sf_trigger_av_ntcontinue(volatile uint32_t *target) {
    g_veh_expected_addr = (volatile void *)target;
    g_veh_last_code = 0;
    InterlockedExchange(&g_veh_hits, 0);
    InterlockedExchange(&g_ntc_state, 1);
    InterlockedExchange(&g_veh_mode, 3);
    memset(&g_ntc_ctx, 0, sizeof(g_ntc_ctx));
    g_ntc_ctx.ContextFlags = CONTEXT_FULL;
#if defined(_M_IX86) || defined(__i386__)
    sf_capture_ntc_i386();
#else
    RtlCaptureContext(&g_ntc_ctx);
#endif
    if (InterlockedCompareExchange(&g_ntc_state, 0, 0) == 1) {
        *target = 0xDEADBEEFu; /* Deliberate AV -> VEH calls NtContinue(&g_ntc_ctx, FALSE) */
    }
    LONG st = InterlockedExchange(&g_ntc_state, 0);
    InterlockedExchange(&g_veh_mode, 0);
    return (st == 2) ? 1 : 0;
}

typedef struct vm_worker_arg {
    HANDLE        ready_ev;
    HANDLE        stop_ev;
    volatile LONG ticks;
    int           spin_only; /* for disposable TerminateThread targets */
} vm_worker_arg;

static DWORD WINAPI vm_worker_proc(LPVOID p) {
    vm_worker_arg *a = (vm_worker_arg *)p;
    SetEvent(a->ready_ev);
    if (a->spin_only) {
        /* Hold NO CRT/heap locks so TerminateThread is 100% safe */
        for (;;) {
            InterlockedIncrement(&a->ticks);
            Sleep(5);
        }
    }
    while (WaitForSingleObject(a->stop_ev, 5) == WAIT_TIMEOUT) {
        InterlockedIncrement(&a->ticks);
    }
    return 0x1234u;
}

static int run_pool_vm_sync_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "vm_sync";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x20202020ULL);

    vm_slot vm[VM_MAX_SLOTS];
    memset(vm, 0, sizeof(vm));

    /* Sync pool: 0=manual ev, 1=auto ev, 2=mutex, 3=sem(max 4), 4=timer, 5=manual ev */
    HANDLE sobj[SYNC_MAX_OBJS];
    sobj[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
    sobj[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    sobj[2] = CreateMutexW(NULL, FALSE, NULL);
    sobj[3] = CreateSemaphoreW(NULL, 1, 4, NULL);
    sobj[4] = CreateWaitableTimerW(NULL, TRUE, NULL);
    sobj[5] = CreateEventW(NULL, TRUE, TRUE, NULL);
    int mutex_owned = 0;

    for (int i = 0; i < SYNC_MAX_OBJS; i++)
        SF_CHECK(cfg, P, seed, 0, "init_sync", sobj[i] != NULL, "sync obj %d create failed", i);

    HANDLE job = CreateJobObjectW(NULL, NULL);
    SF_CHECK(cfg, P, seed, 0, "init_job", job != NULL, "CreateJobObjectW failed");

    HANDLE thr[THR_MAX_SLOTS] = { NULL, NULL, NULL };
    vm_worker_arg targ[THR_MAX_SLOTS];
    memset(targ, 0, sizeof(targ));
    int thr_susp[THR_MAX_SLOTS] = { 0, 0, 0 };

    PVOID veh = AddVectoredExceptionHandler(1, sf_veh_handler);
    SF_CHECK(cfg, P, seed, 0, "init_veh", veh != NULL, "AddVectoredExceptionHandler failed");

    int ok_seed = 1;
    for (uint32_t step = 0; step < cfg->steps && ok_seed; step++) {
        uint32_t op = sf_rng_range(&rng, 0, 11);

        if (op == 0) {
            /* VirtualAlloc (reserve or commit) */
            sf_set_ctx(cfg, P, seed, step, "VirtualAlloc");
            int s = (int)sf_rng_range(&rng, 0, VM_MAX_SLOTS - 1);
            if (vm[s].base != NULL) {
                if (vm[s].state == MEM_RESERVE) {
                    void *p = VirtualAlloc(vm[s].base, vm[s].size, MEM_COMMIT, PAGE_READWRITE);
                    SF_CHECK(cfg, P, seed, step, "VirtualAlloc_commit", p == vm[s].base,
                             "commit failed gle=%lu", (unsigned long)GetLastError());
                    vm[s].state = MEM_COMMIT;
                    vm[s].protect = PAGE_READWRITE;
                    sf_log_step(cfg, P, seed, step, "VirtualAlloc_commit", 1, 0, "s=%d", s);
                } else {
                    sf_log_step(cfg, P, seed, step, "VirtualAlloc_skip", 0, 0, "s=%d", s);
                }
                continue;
            }
            DWORD atype = sf_rng_pct(&rng, 75) ? (MEM_RESERVE | MEM_COMMIT) : MEM_RESERVE;
            SIZE_T sz = (SIZE_T)(sf_rng_range(&rng, 1, 2) * 4096u);
            DWORD prot = (atype & MEM_COMMIT) ? PAGE_READWRITE : PAGE_NOACCESS;
            void *p = VirtualAlloc(NULL, sz, atype, prot);
            SF_CHECK(cfg, P, seed, step, "VirtualAlloc", p != NULL,
                     "VirtualAlloc failed gle=%lu", (unsigned long)GetLastError());
            vm[s].base = p;
            vm[s].size = sz;
            vm[s].state = (atype & MEM_COMMIT) ? MEM_COMMIT : MEM_RESERVE;
            vm[s].protect = prot;
            sf_log_step(cfg, P, seed, step, "VirtualAlloc", 1, 0,
                        "s=%d,comm=%d", s, (vm[s].state == MEM_COMMIT) ? 1 : 0);
        } else if (op == 1) {
            /* VirtualProtect + VirtualQuery parity check */
            sf_set_ctx(cfg, P, seed, step, "VirtualProtect");
            int s = (int)sf_rng_range(&rng, 0, VM_MAX_SLOTS - 1);
            if (!vm[s].base || vm[s].state != MEM_COMMIT) {
                sf_log_step(cfg, P, seed, step, "VirtualProtect", -1, 0, "skip");
                continue;
            }
            static const DWORD prots[5] = {
                PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS,
                PAGE_READWRITE | PAGE_GUARD, PAGE_EXECUTE_READWRITE
            };
            DWORD np = prots[sf_rng_range(&rng, 0, 4)];
            DWORD oldp = 0;
            SetLastError(0);
            BOOL ok = VirtualProtect(vm[s].base, vm[s].size, np, &oldp);
            DWORD gle = GetLastError();
            SF_CHECK(cfg, P, seed, step, "VirtualProtect", ok != FALSE && oldp == vm[s].protect,
                     "VirtualProtect ok=%d oldp=0x%lx exp=0x%lx gle=%lu",
                     (int)ok, (unsigned long)oldp, (unsigned long)vm[s].protect,
                     (unsigned long)gle);
            vm[s].protect = np;
            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T qr = VirtualQuery(vm[s].base, &mbi, sizeof(mbi));
            SF_CHECK(cfg, P, seed, step, "VirtualQuery",
                     qr == sizeof(mbi) && mbi.State == MEM_COMMIT && mbi.Protect == np,
                     "VirtualQuery mismatch state=0x%lx prot=0x%lx exp=0x%lx",
                     (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)np);
            /* Sub-page split protection check when size >= 8192 */
            if (vm[s].size >= 8192 && sf_rng_pct(&rng, 35)) {
                DWORD p0 = PAGE_READONLY, p1 = PAGE_READWRITE, op0 = 0;
                SF_CHECK(cfg, P, seed, step, "VirtualProtect_split",
                         VirtualProtect(vm[s].base, 4096, p0, &op0) != FALSE &&
                         VirtualProtect((BYTE *)vm[s].base + 4096, 4096, p1, &op0) != FALSE,
                         "split VirtualProtect failed");
                MEMORY_BASIC_INFORMATION m0, m1;
                SF_CHECK(cfg, P, seed, step, "VirtualQuery_split",
                         VirtualQuery(vm[s].base, &m0, sizeof(m0)) == sizeof(m0) &&
                         VirtualQuery((BYTE *)vm[s].base + 4096, &m1, sizeof(m1)) == sizeof(m1) &&
                         m0.Protect == p0 && m0.RegionSize == 4096 &&
                         m1.Protect == p1 && m1.RegionSize == 4096,
                         "split VirtualQuery mismatch p0=0x%lx/sz=%lu p1=0x%lx/sz=%lu",
                         (unsigned long)m0.Protect, (unsigned long)m0.RegionSize,
                         (unsigned long)m1.Protect, (unsigned long)m1.RegionSize);
                VirtualProtect(vm[s].base, vm[s].size, np, &op0);
            }
            sf_log_step(cfg, P, seed, step, "VirtualProtect", 1, 0,
                        "s=%d,p=0x%lx", s, (unsigned long)np);
        } else if (op == 2) {
            /* Deliberate PAGE_GUARD one-shot fault via VEH */
            sf_set_ctx(cfg, P, seed, step, "PageGuardFault");
            int s = (int)sf_rng_range(&rng, 0, VM_MAX_SLOTS - 1);
            if (!vm[s].base || vm[s].state != MEM_COMMIT) {
                sf_log_step(cfg, P, seed, step, "PageGuardFault", -1, 0, "skip");
                continue;
            }
            DWORD oldp = 0;
            SF_CHECK(cfg, P, seed, step, "PageGuardFault",
                     VirtualProtect(vm[s].base, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) != FALSE,
                     "set PAGE_GUARD failed");
            vm[s].protect = PAGE_READWRITE | PAGE_GUARD;
            g_veh_expected_addr = vm[s].base;
            g_veh_last_code = 0;
            InterlockedExchange(&g_veh_hits, 0);
            InterlockedExchange(&g_veh_mode, 1);

            volatile uint32_t *ptr = (volatile uint32_t *)vm[s].base;
            *ptr = 0xCAFE0000u + step; /* First touch triggers STATUS_GUARD_PAGE_VIOLATION */
            LONG hits1 = InterlockedCompareExchange(&g_veh_hits, 0, 0);
            uint32_t rd = *ptr;        /* Second touch must NOT fault (one-shot cleared) */
            LONG hits2 = InterlockedCompareExchange(&g_veh_hits, 0, 0);
            InterlockedExchange(&g_veh_mode, 0);

            SF_CHECK(cfg, P, seed, step, "PageGuardFault",
                     hits1 == 1 && hits2 == 1 && rd == 0xCAFE0000u + step &&
                     g_veh_last_code == STATUS_GUARD_PAGE_VIOLATION,
                     "PAGE_GUARD invariant failed hits1=%ld hits2=%ld rd=0x%lx code=0x%lx",
                     (long)hits1, (long)hits2, (unsigned long)rd, (unsigned long)g_veh_last_code);
            /* Restore whole slot to PAGE_READWRITE so shadow protect matches */
            VirtualProtect(vm[s].base, vm[s].size, PAGE_READWRITE, &oldp);
            vm[s].protect = PAGE_READWRITE;
            sf_log_step(cfg, P, seed, step, "PageGuardFault", 1, 0, "s=%d,hits=1", s);
        } else if (op == 3) {
            /* Deliberate AV fault -> either VEH fix+continue OR NtContinue recovery */
            sf_set_ctx(cfg, P, seed, step, "AV_NtContinue");
            int s = (int)sf_rng_range(&rng, 0, VM_MAX_SLOTS - 1);
            if (!vm[s].base || vm[s].state != MEM_COMMIT) {
                sf_log_step(cfg, P, seed, step, "AV_NtContinue", -1, 0, "skip");
                continue;
            }
            DWORD oldp = 0;
            DWORD fault_prot = sf_rng_pct(&rng, 50) ? PAGE_NOACCESS : PAGE_READONLY;
            SF_CHECK(cfg, P, seed, step, "AV_NtContinue",
                     VirtualProtect(vm[s].base, vm[s].size, fault_prot, &oldp) != FALSE,
                     "protect failed");
            vm[s].protect = fault_prot;

            int av_kind = (int)sf_rng_range(&rng, 0, 2);
            if (av_kind == 0 && g_pNtContinue != NULL) {
                int rec = sf_trigger_av_ntcontinue((volatile uint32_t *)vm[s].base);
                SF_CHECK(cfg, P, seed, step, "AV_NtContinue",
                         rec == 1 && g_veh_last_code == STATUS_ACCESS_VIOLATION,
                         "NtContinue recovery failed rec=%d code=0x%lx",
                         rec, (unsigned long)g_veh_last_code);
                sf_log_step(cfg, P, seed, step, "AV_NtContinue", 1, 0,
                            "s=%d,mode=ntc", s);
            } else if (av_kind == 1 && g_pNtContinue != NULL) {
                /* Resume exact faulting instruction via NtContinue(&copy_of_ContextRecord) */
                g_veh_expected_addr = vm[s].base;
                g_veh_last_code = 0;
                InterlockedExchange(&g_veh_hits, 0);
                InterlockedExchange(&g_veh_mode, 4);
                volatile uint32_t *ptr = (volatile uint32_t *)vm[s].base;
                *ptr = 0xFEED0000u + step;
                InterlockedExchange(&g_veh_mode, 0);
                SF_CHECK(cfg, P, seed, step, "AV_NtContinueFaultCtx",
                         InterlockedCompareExchange(&g_veh_hits, 0, 0) == 1 &&
                         *ptr == 0xFEED0000u + step,
                         "NtContinue fault-ctx resume failed");
                VirtualProtect(vm[s].base, vm[s].size, PAGE_READWRITE, &oldp);
                vm[s].protect = PAGE_READWRITE;
                sf_log_step(cfg, P, seed, step, "AV_NtContinueFaultCtx", 1, 0,
                            "s=%d,mode=ntc_fault", s);
            } else {
                g_veh_expected_addr = vm[s].base;
                g_veh_last_code = 0;
                InterlockedExchange(&g_veh_hits, 0);
                InterlockedExchange(&g_veh_mode, 2);
                volatile uint32_t *ptr = (volatile uint32_t *)vm[s].base;
                *ptr = 0xBEEF0000u + step;
                InterlockedExchange(&g_veh_mode, 0);
                SF_CHECK(cfg, P, seed, step, "AV_Fix",
                         InterlockedCompareExchange(&g_veh_hits, 0, 0) == 1 &&
                         *ptr == 0xBEEF0000u + step,
                         "VEH AV fix failed");
                VirtualProtect(vm[s].base, vm[s].size, PAGE_READWRITE, &oldp);
                vm[s].protect = PAGE_READWRITE;
                sf_log_step(cfg, P, seed, step, "AV_Fix", 1, 0, "s=%d,mode=fix", s);
            }
        } else if (op == 4) {
            /* VirtualFree (DECOMMIT or RELEASE) */
            sf_set_ctx(cfg, P, seed, step, "VirtualFree");
            int s = (int)sf_rng_range(&rng, 0, VM_MAX_SLOTS - 1);
            if (!vm[s].base) {
                sf_log_step(cfg, P, seed, step, "VirtualFree", -1, 0, "empty");
                continue;
            }
            if (vm[s].state == MEM_COMMIT && sf_rng_pct(&rng, 40)) {
                BOOL ok = VirtualFree(vm[s].base, vm[s].size, MEM_DECOMMIT);
                SF_CHECK(cfg, P, seed, step, "VirtualFree_decommit", ok != FALSE,
                         "decommit failed gle=%lu", (unsigned long)GetLastError());
                vm[s].state = MEM_RESERVE;
                vm[s].protect = 0;
                sf_log_step(cfg, P, seed, step, "VirtualFree", 1, 0, "s=%d,decommit", s);
            } else {
                BOOL ok = VirtualFree(vm[s].base, 0, MEM_RELEASE);
                SF_CHECK(cfg, P, seed, step, "VirtualFree_release", ok != FALSE,
                         "release failed gle=%lu", (unsigned long)GetLastError());
                vm[s].base = NULL;
                vm[s].size = 0;
                vm[s].state = 0;
                vm[s].protect = 0;
                sf_log_step(cfg, P, seed, step, "VirtualFree", 1, 0, "s=%d,release", s);
            }
        } else if (op == 5) {
            /* CreateThread (running or suspended) */
            sf_set_ctx(cfg, P, seed, step, "CreateThread");
            int t = (int)sf_rng_range(&rng, 0, THR_MAX_SLOTS - 1);
            if (thr[t] != NULL) {
                sf_log_step(cfg, P, seed, step, "CreateThread", -1, 0, "busy");
                continue;
            }
            int susp = sf_rng_pct(&rng, 50);
            int spin_only = (t == THR_MAX_SLOTS - 1);
            targ[t].ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            targ[t].stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
            targ[t].ticks = 0;
            targ[t].spin_only = spin_only;
            thr[t] = CreateThread(NULL, 0, vm_worker_proc, &targ[t],
                                  susp ? CREATE_SUSPENDED : 0, NULL);
            SF_CHECK(cfg, P, seed, step, "CreateThread", thr[t] != NULL,
                     "CreateThread failed gle=%lu", (unsigned long)GetLastError());
            thr_susp[t] = susp ? 1 : 0;
            if (!susp) {
                DWORD wr = WaitForSingleObject(targ[t].ready_ev, 5000);
                SF_CHECK(cfg, P, seed, step, "CreateThread", wr == WAIT_OBJECT_0,
                         "worker ready wait failed wr=%lu", (unsigned long)wr);
            }
            sf_log_step(cfg, P, seed, step, "CreateThread", 1, 0,
                        "t=%d,susp=%d", t, susp);
        } else if (op == 6) {
            /* SuspendThread / ResumeThread / GetThreadContext */
            sf_set_ctx(cfg, P, seed, step, "ThreadSuspCtx");
            int t = (int)sf_rng_range(&rng, 0, THR_MAX_SLOTS - 1);
            if (!thr[t]) {
                sf_log_step(cfg, P, seed, step, "ThreadSuspCtx", -1, 0, "empty");
                continue;
            }
            int sub = (int)sf_rng_range(&rng, 0, 2);
            if (sub == 0 && thr_susp[t] < 3) {
                DWORD prev = SuspendThread(thr[t]);
                SF_CHECK(cfg, P, seed, step, "SuspendThread",
                         prev == (DWORD)thr_susp[t],
                         "SuspendThread prev=%lu exp=%d", (unsigned long)prev, thr_susp[t]);
                thr_susp[t]++;
                sf_log_step(cfg, P, seed, step, "SuspendThread", (int64_t)prev, 0,
                            "t=%d,cnt=%d", t, thr_susp[t]);
            } else if (sub == 1 && thr_susp[t] > 0) {
                DWORD prev = ResumeThread(thr[t]);
                SF_CHECK(cfg, P, seed, step, "ResumeThread",
                         prev == (DWORD)thr_susp[t],
                         "ResumeThread prev=%lu exp=%d", (unsigned long)prev, thr_susp[t]);
                thr_susp[t]--;
                sf_log_step(cfg, P, seed, step, "ResumeThread", (int64_t)prev, 0,
                            "t=%d,cnt=%d", t, thr_susp[t]);
            } else if (thr_susp[t] > 0) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                BOOL ok = GetThreadContext(thr[t], &ctx);
#if defined(_M_X64) || defined(__x86_64__)
                ULONG_PTR ip = ctx.Rip, sp = ctx.Rsp;
#else
                ULONG_PTR ip = ctx.Eip, sp = ctx.Esp;
#endif
                SF_CHECK(cfg, P, seed, step, "GetThreadContext",
                         ok != FALSE && ip != 0 && sp != 0,
                         "GetThreadContext failed ok=%d ip=%p sp=%p gle=%lu",
                         (int)ok, (void *)ip, (void *)sp, (unsigned long)GetLastError());
                sf_log_step(cfg, P, seed, step, "GetThreadContext", 1, 0, "t=%d", t);
            } else {
                sf_log_step(cfg, P, seed, step, "ThreadSuspCtx", 0, 0, "noop");
            }
        } else if (op == 7) {
            /* Clean thread stop OR TerminateThread on disposable lock-free worker */
            sf_set_ctx(cfg, P, seed, step, "StopThread");
            int t = (int)sf_rng_range(&rng, 0, THR_MAX_SLOTS - 1);
            if (!thr[t]) {
                sf_log_step(cfg, P, seed, step, "StopThread", -1, 0, "empty");
                continue;
            }
            while (thr_susp[t] > 0) {
                ResumeThread(thr[t]);
                thr_susp[t]--;
            }
            if (targ[t].spin_only) {
                WaitForSingleObject(targ[t].ready_ev, 5000);
                BOOL ok = TerminateThread(thr[t], 0x55AAu);
                SF_CHECK(cfg, P, seed, step, "TerminateThread", ok != FALSE,
                         "TerminateThread failed gle=%lu", (unsigned long)GetLastError());
                DWORD wr = WaitForSingleObject(thr[t], 5000);
                DWORD ec = 0;
                GetExitCodeThread(thr[t], &ec);
                SF_CHECK(cfg, P, seed, step, "TerminateThread",
                         wr == WAIT_OBJECT_0 && ec == 0x55AAu,
                         "TerminateThread post-check failed wr=%lu ec=0x%lx",
                         (unsigned long)wr, (unsigned long)ec);
                sf_log_step(cfg, P, seed, step, "TerminateThread", 1, 0, "t=%d", t);
            } else {
                SetEvent(targ[t].stop_ev);
                DWORD wr = WaitForSingleObject(thr[t], 5000);
                DWORD ec = 0;
                GetExitCodeThread(thr[t], &ec);
                SF_CHECK(cfg, P, seed, step, "JoinThread",
                         wr == WAIT_OBJECT_0 && ec == 0x1234u,
                         "JoinThread failed wr=%lu ec=0x%lx",
                         (unsigned long)wr, (unsigned long)ec);
                sf_log_step(cfg, P, seed, step, "JoinThread", 1, 0, "t=%d", t);
            }
            CloseHandle(thr[t]); thr[t] = NULL;
            CloseHandle(targ[t].ready_ev); targ[t].ready_ev = NULL;
            CloseHandle(targ[t].stop_ev);  targ[t].stop_ev  = NULL;
        } else if (op == 8) {
            /* Job Object set/query/is-in-job */
            sf_set_ctx(cfg, P, seed, step, "JobObject");
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
            memset(&jeli, 0, sizeof(jeli));
            jeli.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
            jeli.BasicLimitInformation.ActiveProcessLimit = 4 + (step % 8);
            jeli.BasicLimitInformation.PriorityClass = NORMAL_PRIORITY_CLASS;
            BOOL ok1 = SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                               &jeli, sizeof(jeli));
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION qjeli;
            memset(&qjeli, 0, sizeof(qjeli));
            DWORD retlen = 0;
            BOOL ok2 = QueryInformationJobObject(job, JobObjectExtendedLimitInformation,
                                                 &qjeli, sizeof(qjeli), &retlen);
            BOOL injob = FALSE;
            BOOL ok3 = IsProcessInJob(GetCurrentProcess(), job, &injob);
            SF_CHECK(cfg, P, seed, step, "JobObject",
                     ok1 && ok2 && ok3 &&
                     qjeli.BasicLimitInformation.ActiveProcessLimit ==
                         jeli.BasicLimitInformation.ActiveProcessLimit,
                     "JobObject roundtrip failed ok=%d/%d/%d apl=%lu",
                     (int)ok1, (int)ok2, (int)ok3,
                     (unsigned long)qjeli.BasicLimitInformation.ActiveProcessLimit);
            sf_log_step(cfg, P, seed, step, "JobObject", 1, 0,
                        "apl=%lu,in=%d",
                        (unsigned long)qjeli.BasicLimitInformation.ActiveProcessLimit,
                        (int)injob);
        } else if (op == 9) {
            /* Mutate sync objects (Event/Mutex/Semaphore/Timer) */
            sf_set_ctx(cfg, P, seed, step, "SyncMutate");
            int idx = (int)sf_rng_range(&rng, 0, 4);
            if (idx == 0 || idx == 1) {
                int set = sf_rng_pct(&rng, 60);
                BOOL ok = set ? SetEvent(sobj[idx]) : ResetEvent(sobj[idx]);
                SF_CHECK(cfg, P, seed, step, "EventOp", ok != FALSE, "EventOp failed");
                sf_log_step(cfg, P, seed, step, set ? "SetEvent" : "ResetEvent", 1, 0,
                            "i=%d", idx);
            } else if (idx == 2) {
                if (mutex_owned) {
                    BOOL ok = ReleaseMutex(sobj[2]);
                    SF_CHECK(cfg, P, seed, step, "ReleaseMutex", ok != FALSE,
                             "ReleaseMutex failed gle=%lu", (unsigned long)GetLastError());
                    mutex_owned--;
                    sf_log_step(cfg, P, seed, step, "ReleaseMutex", 1, 0, "own=%d", mutex_owned);
                } else {
                    DWORD wr = WaitForSingleObject(sobj[2], 0);
                    SF_CHECK(cfg, P, seed, step, "AcquireMutex", wr == WAIT_OBJECT_0,
                             "AcquireMutex failed wr=%lu", (unsigned long)wr);
                    mutex_owned++;
                    sf_log_step(cfg, P, seed, step, "AcquireMutex", 1, 0, "own=%d", mutex_owned);
                }
            } else if (idx == 3) {
                LONG prev = -1;
                SetLastError(0);
                BOOL ok = ReleaseSemaphore(sobj[3], 1, &prev);
                DWORD gle = GetLastError();
                if (!ok) {
                    SF_CHECK(cfg, P, seed, step, "ReleaseSemaphore",
                             gle == ERROR_TOO_MANY_POSTS,
                             "expected ERROR_TOO_MANY_POSTS, got gle=%lu", (unsigned long)gle);
                }
                sf_log_step(cfg, P, seed, step, "ReleaseSemaphore", ok ? 1 : 0,
                            ok ? 0 : gle, "prev=%ld", ok ? (long)prev : -1L);
            } else {
                LARGE_INTEGER due;
                due.QuadPart = -10000LL; /* 1ms relative */
                BOOL ok = SetWaitableTimer(sobj[4], &due, 0, NULL, NULL, FALSE);
                SF_CHECK(cfg, P, seed, step, "SetWaitableTimer", ok != FALSE,
                         "SetWaitableTimer failed gle=%lu", (unsigned long)GetLastError());
                BOOL cok = CancelWaitableTimer(sobj[4]);
                SF_CHECK(cfg, P, seed, step, "CancelWaitableTimer", cok != FALSE,
                         "CancelWaitableTimer failed");
                sf_log_step(cfg, P, seed, step, "TimerSetCancel", 1, 0, "ok");
            }
        } else if (op == 10) {
            /* WaitForMultipleObjects (waitAll FALSE & TRUE) */
            sf_set_ctx(cfg, P, seed, step, "WFMO");
            HANDLE arr[3] = { sobj[0], sobj[1], sobj[5] };
            BOOL wait_all = sf_rng_pct(&rng, 40) ? TRUE : FALSE;
            SetLastError(0);
            DWORD wr = WaitForMultipleObjects(3, arr, wait_all, 0);
            DWORD gle = GetLastError();
            SF_CHECK(cfg, P, seed, step, "WFMO",
                     wr == WAIT_TIMEOUT || (wr - WAIT_OBJECT_0) < 3u,
                     "WFMO unexpected wr=0x%lx gle=%lu", (unsigned long)wr, (unsigned long)gle);
            sf_log_step(cfg, P, seed, step, "WFMO", (int64_t)wr, 0, "all=%d", (int)wait_all);
        } else {
            /* SignalObjectAndWait */
            sf_set_ctx(cfg, P, seed, step, "SignalObjectAndWait");
            int mode = (int)sf_rng_range(&rng, 0, 1);
            if (mode == 0) {
                /* Signal sobj[1] (auto-reset event) and wait on sobj[5] (signaled manual event) */
                SetLastError(0);
                DWORD wr = SignalObjectAndWait(sobj[1], sobj[5], 0, FALSE);
                SF_CHECK(cfg, P, seed, step, "SignalObjectAndWait", wr == WAIT_OBJECT_0,
                         "SOW ev->ev failed wr=0x%lx gle=%lu",
                         (unsigned long)wr, (unsigned long)GetLastError());
                sf_log_step(cfg, P, seed, step, "SignalObjectAndWait", (int64_t)wr, 0, "m=0");
            } else if (mutex_owned > 0) {
                /* Release mutex via SignalObjectAndWait and wait on sobj[5] */
                SetLastError(0);
                DWORD wr = SignalObjectAndWait(sobj[2], sobj[5], 0, FALSE);
                SF_CHECK(cfg, P, seed, step, "SignalObjectAndWait", wr == WAIT_OBJECT_0,
                         "SOW mtx->ev failed wr=0x%lx gle=%lu",
                         (unsigned long)wr, (unsigned long)GetLastError());
                mutex_owned--;
                sf_log_step(cfg, P, seed, step, "SignalObjectAndWait", (int64_t)wr, 0,
                            "m=1,own=%d", mutex_owned);
            } else {
                /* Signal non-owned mutex must fail with ERROR_NOT_OWNER */
                SetLastError(0);
                DWORD wr = SignalObjectAndWait(sobj[2], sobj[5], 0, FALSE);
                DWORD gle = GetLastError();
                SF_CHECK(cfg, P, seed, step, "SignalObjectAndWait",
                         wr == WAIT_FAILED && gle == ERROR_NOT_OWNER,
                         "SOW unowned mutex expected WAIT_FAILED/ERROR_NOT_OWNER, got wr=0x%lx gle=%lu",
                         (unsigned long)wr, (unsigned long)gle);
                sf_log_step(cfg, P, seed, step, "SignalObjectAndWait", -1, gle, "m=unowned");
            }
        }
    }

    /* Clean teardown */
    InterlockedExchange(&g_veh_mode, 0);
    RemoveVectoredExceptionHandler(veh);
    for (int t = 0; t < THR_MAX_SLOTS; t++) {
        if (!thr[t]) continue;
        while (thr_susp[t] > 0) { ResumeThread(thr[t]); thr_susp[t]--; }
        if (targ[t].spin_only) {
            WaitForSingleObject(targ[t].ready_ev, 2000);
            TerminateThread(thr[t], 0);
        } else {
            SetEvent(targ[t].stop_ev);
        }
        WaitForSingleObject(thr[t], 5000);
        CloseHandle(thr[t]);
        if (targ[t].ready_ev) CloseHandle(targ[t].ready_ev);
        if (targ[t].stop_ev)  CloseHandle(targ[t].stop_ev);
    }
    while (mutex_owned > 0) { ReleaseMutex(sobj[2]); mutex_owned--; }
    for (int i = 0; i < SYNC_MAX_OBJS; i++) CloseHandle(sobj[i]);
    CloseHandle(job);
    for (int s = 0; s < VM_MAX_SLOTS; s++)
        if (vm[s].base) VirtualFree(vm[s].base, 0, MEM_RELEASE);
    return ok_seed;
}

/* =========================================================================
 * POOL C: ws2_32 Loopback Stateful Pool (ConnectEx/AcceptEx/IOCP/Cancel/Close)
 * ========================================================================= */

#define WS_MAX_CONNS 4

typedef struct ws_conn_pair {
    SOCKET        cli;
    SOCKET        srv;
    int           connected;
    WSAOVERLAPPED ov_acc;
    WSAOVERLAPPED ov_conn;
    WSAOVERLAPPED ov_recv;
    WSAOVERLAPPED ov_send;
    int           acc_pend;
    int           conn_pend;
    int           recv_pend;
    int           send_pend;
    BYTE          acc_buf[256];
    BYTE          recv_buf[128];
    BYTE          send_buf[128];
} ws_conn_pair;

static void ws_drain_iocp(HANDLE iocp, ws_conn_pair *pairs, int n, DWORD wait_ms) {
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED pov = NULL;
    for (int iter = 0; iter < 16; iter++) {
        BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov,
                                            iter == 0 ? wait_ms : 10);
        if (!ok && !pov) break;
        if (!pov) continue;
        for (int i = 0; i < n; i++) {
            if (pov == &pairs[i].ov_acc)  pairs[i].acc_pend  = 0;
            if (pov == &pairs[i].ov_conn) pairs[i].conn_pend = 0;
            if (pov == &pairs[i].ov_recv) pairs[i].recv_pend = 0;
            if (pov == &pairs[i].ov_send) pairs[i].send_pend = 0;
        }
    }
}

static int run_pool_ws2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "ws2";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x30303030ULL);

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    SF_CHECK(cfg, P, seed, 0, "ws_iocp", iocp != NULL, "IOCP create failed");

    SOCKET listener = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                 NULL, 0, WSA_FLAG_OVERLAPPED);
    SF_CHECK(cfg, P, seed, 0, "ws_listen_sock", listener != INVALID_SOCKET,
             "WSASocketW listener failed wsa=%d", WSAGetLastError());

    LPFN_CONNECTEX pConnectEx = NULL;
    LPFN_ACCEPTEX  pAcceptEx  = NULL;
    GUID g_conn = WSAID_CONNECTEX;
    GUID g_acc  = WSAID_ACCEPTEX;
    DWORD cb = 0;
    WSAIoctl(listener, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_conn, sizeof(g_conn),
             &pConnectEx, sizeof(pConnectEx), &cb, NULL, NULL);
    WSAIoctl(listener, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_acc, sizeof(g_acc),
             &pAcceptEx, sizeof(pAcceptEx), &cb, NULL, NULL);
    SF_CHECK(cfg, P, seed, 0, "ws_ext", pConnectEx != NULL && pAcceptEx != NULL,
             "ConnectEx/AcceptEx lookup failed");

    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    laddr.sin_port = 0;
    SF_CHECK(cfg, P, seed, 0, "ws_bind",
             bind(listener, (struct sockaddr *)&laddr, sizeof(laddr)) == 0 &&
             listen(listener, 16) == 0,
             "bind/listen failed wsa=%d", WSAGetLastError());
    int lalen = (int)sizeof(laddr);
    getsockname(listener, (struct sockaddr *)&laddr, &lalen);
    SF_CHECK(cfg, P, seed, 0, "ws_bind_iocp",
             CreateIoCompletionPort((HANDLE)listener, iocp, 100, 0) != NULL,
             "bind listener to IOCP failed");

    /* UDP loopback pair */
    SOCKET udp[2] = { INVALID_SOCKET, INVALID_SOCKET };
    struct sockaddr_in uaddr[2];
    for (int i = 0; i < 2; i++) {
        udp[i] = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        SF_CHECK(cfg, P, seed, 0, "udp_sock", udp[i] != INVALID_SOCKET, "udp create failed");
        memset(&uaddr[i], 0, sizeof(uaddr[i]));
        uaddr[i].sin_family = AF_INET;
        uaddr[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        uaddr[i].sin_port = 0;
        SF_CHECK(cfg, P, seed, 0, "udp_bind",
                 bind(udp[i], (struct sockaddr *)&uaddr[i], sizeof(uaddr[i])) == 0,
                 "udp bind failed");
        int ulen = (int)sizeof(uaddr[i]);
        getsockname(udp[i], (struct sockaddr *)&uaddr[i], &ulen);
        u_long nb = 1;
        ioctlsocket(udp[i], FIONBIO, &nb);
    }

    ws_conn_pair pairs[WS_MAX_CONNS];
    memset(pairs, 0, sizeof(pairs));
    for (int i = 0; i < WS_MAX_CONNS; i++) {
        pairs[i].cli = INVALID_SOCKET;
        pairs[i].srv = INVALID_SOCKET;
    }

    int ok_seed = 1;
    for (uint32_t step = 0; step < cfg->steps && ok_seed; step++) {
        uint32_t op = sf_rng_range(&rng, 0, 7);
        int p = (int)sf_rng_range(&rng, 0, WS_MAX_CONNS - 1);

        if (op == 0) {
            /* AcceptEx + ConnectEx loopback handshake over IOCP */
            sf_set_ctx(cfg, P, seed, step, "AcceptConnectEx");
            if (pairs[p].cli != INVALID_SOCKET || pairs[p].srv != INVALID_SOCKET) {
                sf_log_step(cfg, P, seed, step, "AcceptConnectEx", -1, 0, "busy");
                continue;
            }
            SOCKET srv = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                    NULL, 0, WSA_FLAG_OVERLAPPED);
            SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                    NULL, 0, WSA_FLAG_OVERLAPPED);
            SF_CHECK(cfg, P, seed, step, "AcceptConnectEx",
                     srv != INVALID_SOCKET && cli != INVALID_SOCKET, "socket alloc failed");
            u_long nb = 1;
            ioctlsocket(srv, FIONBIO, &nb);
            ioctlsocket(cli, FIONBIO, &nb);
            CreateIoCompletionPort((HANDLE)srv, iocp, (ULONG_PTR)(200 + p), 0);
            CreateIoCompletionPort((HANDLE)cli, iocp, (ULONG_PTR)(300 + p), 0);

            struct sockaddr_in caddr;
            memset(&caddr, 0, sizeof(caddr));
            caddr.sin_family = AF_INET;
            caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            caddr.sin_port = 0;
            SF_CHECK(cfg, P, seed, step, "ConnectEx_bind",
                     bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0,
                     "client bind failed wsa=%d", WSAGetLastError());

            memset(&pairs[p].ov_acc, 0, sizeof(WSAOVERLAPPED));
            memset(&pairs[p].ov_conn, 0, sizeof(WSAOVERLAPPED));
            DWORD rx = 0;
            BOOL aok = pAcceptEx(listener, srv, pairs[p].acc_buf, 0,
                                 sizeof(struct sockaddr_in) + 16,
                                 sizeof(struct sockaddr_in) + 16,
                                 &rx, &pairs[p].ov_acc);
            int awsa = aok ? 0 : WSAGetLastError();
            SF_CHECK(cfg, P, seed, step, "AcceptEx",
                     aok || awsa == WSA_IO_PENDING,
                     "AcceptEx failed wsa=%d", awsa);
            pairs[p].acc_pend = 1;

            BOOL cok = pConnectEx(cli, (struct sockaddr *)&laddr, sizeof(laddr),
                                  NULL, 0, NULL, &pairs[p].ov_conn);
            int cwsa = cok ? 0 : WSAGetLastError();
            SF_CHECK(cfg, P, seed, step, "ConnectEx",
                     cok || cwsa == WSA_IO_PENDING,
                     "ConnectEx failed wsa=%d", cwsa);
            pairs[p].conn_pend = 1;
            pairs[p].cli = cli;
            pairs[p].srv = srv;

            /* Wait deterministically for both AcceptEx & ConnectEx IOCP completions */
            for (int tries = 0; tries < 20 && (pairs[p].acc_pend || pairs[p].conn_pend); tries++)
                ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
            SF_CHECK(cfg, P, seed, step, "AcceptConnectEx",
                     !pairs[p].acc_pend && !pairs[p].conn_pend,
                     "AcceptEx/ConnectEx did not complete (acc=%d conn=%d)",
                     pairs[p].acc_pend, pairs[p].conn_pend);

            setsockopt(srv, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                       (const char *)&listener, sizeof(listener));
            setsockopt(cli, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
            pairs[p].connected = 1;
            sf_log_step(cfg, P, seed, step, "AcceptConnectEx", 1, 0, "p=%d", p);
        } else if (op == 1) {
            /* Overlapped WSARecv + WSASend round-trip with payload verification */
            sf_set_ctx(cfg, P, seed, step, "WSASendRecv");
            if (!pairs[p].connected || pairs[p].recv_pend || pairs[p].send_pend) {
                sf_log_step(cfg, P, seed, step, "WSASendRecv", -1, 0, "skip");
                continue;
            }
            int dir = sf_rng_pct(&rng, 50);
            SOCKET sender = dir ? pairs[p].cli : pairs[p].srv;
            SOCKET recver = dir ? pairs[p].srv : pairs[p].cli;

            memset(&pairs[p].ov_recv, 0, sizeof(WSAOVERLAPPED));
            memset(pairs[p].recv_buf, 0, sizeof(pairs[p].recv_buf));
            WSABUF rbuf = { 32, (CHAR *)pairs[p].recv_buf };
            DWORD flags = 0, rgot = 0;
            int rrc = WSARecv(recver, &rbuf, 1, &rgot, &flags, &pairs[p].ov_recv, NULL);
            int rwsa = (rrc == 0) ? 0 : WSAGetLastError();
            if (rrc == SOCKET_ERROR && rwsa != WSA_IO_PENDING) {
                sf_log_step(cfg, P, seed, step, "WSASendRecv", 0, (DWORD)rwsa, "p=%d,rxerr", p);
                continue;
            }
            pairs[p].recv_pend = 1;

            BYTE pat = (BYTE)(0x50 + (step & 0x2f));
            memset(pairs[p].send_buf, pat, 32);
            memset(&pairs[p].ov_send, 0, sizeof(WSAOVERLAPPED));
            WSABUF sbuf = { 32, (CHAR *)pairs[p].send_buf };
            DWORD ssent = 0;
            int src = WSASend(sender, &sbuf, 1, &ssent, 0, &pairs[p].ov_send, NULL);
            int swsa = (src == 0) ? 0 : WSAGetLastError();
            if (src == 0 || swsa == WSA_IO_PENDING) {
                pairs[p].send_pend = 1;
                for (int t = 0; t < 20 && (pairs[p].recv_pend || pairs[p].send_pend); t++)
                    ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
                if (!pairs[p].recv_pend && !pairs[p].send_pend) {
                    DWORD xfer = 0, ofl = 0;
                    BOOL grok = WSAGetOverlappedResult(recver, &pairs[p].ov_recv, &xfer, FALSE, &ofl);
                    if (grok && xfer == 32) {
                        SF_CHECK(cfg, P, seed, step, "WSASendRecv",
                                 pairs[p].recv_buf[0] == pat && pairs[p].recv_buf[31] == pat,
                                 "payload corruption exp=0x%02x got=0x%02x/0x%02x",
                                 (unsigned)pat, (unsigned)pairs[p].recv_buf[0],
                                 (unsigned)pairs[p].recv_buf[31]);
                    }
                    sf_log_step(cfg, P, seed, step, "WSASendRecv", 1, 0,
                                "p=%d,xfer=%lu", p, (unsigned long)xfer);
                } else {
                    CancelIoEx((HANDLE)recver, &pairs[p].ov_recv);
                    CancelIoEx((HANDLE)sender, &pairs[p].ov_send);
                    ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
                    pairs[p].recv_pend = 0;
                    pairs[p].send_pend = 0;
                    sf_log_step(cfg, P, seed, step, "WSASendRecv", 0, WSA_OPERATION_ABORTED, "p=%d", p);
                }
            } else {
                CancelIoEx((HANDLE)recver, &pairs[p].ov_recv);
                ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
                pairs[p].recv_pend = 0;
                sf_log_step(cfg, P, seed, step, "WSASendRecv", 0, (DWORD)swsa, "p=%d,txerr", p);
            }
        } else if (op == 2) {
            /* Post pending WSARecv then CancelIoEx */
            sf_set_ctx(cfg, P, seed, step, "WSARecvCancel");
            if (!pairs[p].connected || pairs[p].recv_pend) {
                sf_log_step(cfg, P, seed, step, "WSARecvCancel", -1, 0, "skip");
                continue;
            }
            memset(&pairs[p].ov_recv, 0, sizeof(WSAOVERLAPPED));
            WSABUF rbuf = { 64, (CHAR *)pairs[p].recv_buf };
            DWORD flags = 0, rgot = 0;
            int rrc = WSARecv(pairs[p].srv, &rbuf, 1, &rgot, &flags, &pairs[p].ov_recv, NULL);
            int rwsa = (rrc == 0) ? 0 : WSAGetLastError();
            if (rrc == SOCKET_ERROR && rwsa == WSA_IO_PENDING) {
                pairs[p].recv_pend = 1;
                BOOL cok = CancelIoEx((HANDLE)pairs[p].srv, &pairs[p].ov_recv);
                for (int t = 0; t < 20 && pairs[p].recv_pend; t++)
                    ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
                SF_CHECK(cfg, P, seed, step, "WSARecvCancel",
                         !pairs[p].recv_pend,
                         "cancelled WSARecv never drained on IOCP (cok=%d)", (int)cok);
                SF_CHECK(cfg, P, seed, step, "WSARecvCancel",
                         (DWORD)pairs[p].ov_recv.Internal != STATUS_PENDING,
                         "WSARecv OVERLAPPED::Internal stuck at STATUS_PENDING");
                sf_log_step(cfg, P, seed, step, "WSARecvCancel", 1, 0, "p=%d", p);
            } else {
                if (rrc == 0) ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 50);
                sf_log_step(cfg, P, seed, step, "WSARecvCancel", 0, (DWORD)rwsa, "p=%d", p);
            }
        } else if (op == 3) {
            /* Post pending WSARecv then shutdown(SD_SEND) on peer -> must complete EOF (0 bytes) */
            sf_set_ctx(cfg, P, seed, step, "ShutdownEOF");
            if (!pairs[p].connected || pairs[p].recv_pend) {
                sf_log_step(cfg, P, seed, step, "ShutdownEOF", -1, 0, "skip");
                continue;
            }
            memset(&pairs[p].ov_recv, 0, sizeof(WSAOVERLAPPED));
            WSABUF rbuf = { 64, (CHAR *)pairs[p].recv_buf };
            DWORD flags = 0, rgot = 0;
            int rrc = WSARecv(pairs[p].srv, &rbuf, 1, &rgot, &flags, &pairs[p].ov_recv, NULL);
            int rwsa = (rrc == 0) ? 0 : WSAGetLastError();
            if (rrc == SOCKET_ERROR && rwsa == WSA_IO_PENDING) {
                pairs[p].recv_pend = 1;
                int sdr = shutdown(pairs[p].cli, SD_SEND);
                for (int t = 0; t < 20 && pairs[p].recv_pend; t++)
                    ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 100);
                SF_CHECK(cfg, P, seed, step, "ShutdownEOF",
                         sdr == 0 && !pairs[p].recv_pend,
                         "shutdown(SD_SEND) did not wake peer WSARecv (sdr=%d pend=%d)",
                         sdr, pairs[p].recv_pend);
                pairs[p].connected = 0;
                sf_log_step(cfg, P, seed, step, "ShutdownEOF", 1, 0, "p=%d", p);
            } else {
                if (rrc == 0) ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 50);
                sf_log_step(cfg, P, seed, step, "ShutdownEOF", 0, (DWORD)rwsa, "p=%d", p);
            }
        } else if (op == 4) {
            /* Post pending WSARecv then closesocket() WHILE in flight! */
            sf_set_ctx(cfg, P, seed, step, "CloseWhilePending");
            if (pairs[p].srv == INVALID_SOCKET) {
                sf_log_step(cfg, P, seed, step, "CloseWhilePending", -1, 0, "empty");
                continue;
            }
            if (pairs[p].connected && !pairs[p].recv_pend) {
                memset(&pairs[p].ov_recv, 0, sizeof(WSAOVERLAPPED));
                WSABUF rbuf = { 64, (CHAR *)pairs[p].recv_buf };
                DWORD flags = 0, rgot = 0;
                int rrc = WSARecv(pairs[p].srv, &rbuf, 1, &rgot, &flags, &pairs[p].ov_recv, NULL);
                if (rrc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING)
                    pairs[p].recv_pend = 1;
            }
            if (sf_rng_pct(&rng, 50)) shutdown(pairs[p].srv, SD_BOTH);
            closesocket(pairs[p].srv);
            pairs[p].srv = INVALID_SOCKET;
            if (pairs[p].cli != INVALID_SOCKET) {
                closesocket(pairs[p].cli);
                pairs[p].cli = INVALID_SOCKET;
            }
            pairs[p].connected = 0;
            for (int t = 0; t < 10 && pairs[p].recv_pend; t++)
                ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 50);
            pairs[p].recv_pend = 0;
            pairs[p].send_pend = 0;
            sf_log_step(cfg, P, seed, step, "CloseWhilePending", 1, 0, "p=%d", p);
        } else if (op == 5) {
            /* UDP loopback WSASendTo / WSARecvFrom */
            sf_set_ctx(cfg, P, seed, step, "UDPRoundTrip");
            BYTE sdata[24], rdata[24];
            BYTE tag = (BYTE)(0xA0 + (step & 0x1f));
            memset(sdata, tag, sizeof(sdata));
            memset(rdata, 0, sizeof(rdata));
            WSABUF sb = { sizeof(sdata), (CHAR *)sdata };
            DWORD sent = 0;
            int src = WSASendTo(udp[0], &sb, 1, &sent, 0,
                                (struct sockaddr *)&uaddr[1], sizeof(uaddr[1]), NULL, NULL);
            SF_CHECK(cfg, P, seed, step, "UDPSendTo", src == 0 && sent == sizeof(sdata),
                     "WSASendTo failed rc=%d wsa=%d", src, WSAGetLastError());

            WSABUF rb = { sizeof(rdata), (CHAR *)rdata };
            DWORD got = 0, flags = 0;
            struct sockaddr_in from;
            int flen = (int)sizeof(from);
            int rrc = SOCKET_ERROR;
            for (int tries = 0; tries < 20; tries++) {
                flen = (int)sizeof(from);
                rrc = WSARecvFrom(udp[1], &rb, 1, &got, &flags,
                                  (struct sockaddr *)&from, &flen, NULL, NULL);
                if (rrc == 0) break;
                if (WSAGetLastError() != WSAEWOULDBLOCK) break;
                Sleep(1);
            }
            SF_CHECK(cfg, P, seed, step, "UDPRecvFrom",
                     rrc == 0 && got == sizeof(rdata) &&
                     rdata[0] == tag && rdata[23] == tag,
                     "UDP recv failed rc=%d got=%lu wsa=%d",
                     rrc, (unsigned long)got, WSAGetLastError());
            sf_log_step(cfg, P, seed, step, "UDPRoundTrip", 1, 0, "n=24");
        } else if (op == 6) {
            /* Pending AcceptEx cancelled by closesocket(acceptSock) */
            sf_set_ctx(cfg, P, seed, step, "AcceptExCancel");
            SOCKET tmp = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                    NULL, 0, WSA_FLAG_OVERLAPPED);
            SF_CHECK(cfg, P, seed, step, "AcceptExCancel", tmp != INVALID_SOCKET, "sock failed");
            WSAOVERLAPPED aov;
            memset(&aov, 0, sizeof(aov));
            BYTE abuf[128];
            DWORD rx = 0;
            BOOL aok = pAcceptEx(listener, tmp, abuf, 0,
                                 sizeof(struct sockaddr_in) + 16,
                                 sizeof(struct sockaddr_in) + 16, &rx, &aov);
            int awsa = aok ? 0 : WSAGetLastError();
            if (!aok && awsa == WSA_IO_PENDING) {
                CancelIoEx((HANDLE)listener, &aov);
                DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
                int got_it = 0;
                for (int t = 0; t < 20; t++) {
                    BOOL gok = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 50);
                    if (pov == &aov) { got_it = 1; break; }
                    if (!gok && !pov) break;
                }
                SF_CHECK(cfg, P, seed, step, "AcceptExCancel", got_it == 1,
                         "cancelled AcceptEx never posted completion to IOCP");
            }
            closesocket(tmp);
            sf_log_step(cfg, P, seed, step, "AcceptExCancel", 1, 0, "ok");
        } else {
            /* Sockopt / FIONREAD query */
            sf_set_ctx(cfg, P, seed, step, "SockOpts");
            if (pairs[p].cli == INVALID_SOCKET) {
                sf_log_step(cfg, P, seed, step, "SockOpts", -1, 0, "empty");
                continue;
            }
            int nodelay = (step & 1) ? 1 : 0;
            int rc1 = setsockopt(pairs[p].cli, IPPROTO_TCP, TCP_NODELAY,
                                 (const char *)&nodelay, sizeof(nodelay));
            int out_nd = 0, olen = (int)sizeof(out_nd);
            int rc2 = getsockopt(pairs[p].cli, IPPROTO_TCP, TCP_NODELAY,
                                 (char *)&out_nd, &olen);
            /* Win11 returns 1-byte BOOLEAN (*olen == 1) for TCP_NODELAY */
            int got_nd = (olen == 1) ? (*(unsigned char *)&out_nd != 0) : (out_nd != 0);
            u_long avail = 0;
            int rc3 = ioctlsocket(pairs[p].cli, FIONREAD, &avail);
            SF_CHECK(cfg, P, seed, step, "SockOpts",
                     rc1 == 0 && rc2 == 0 && rc3 == 0 &&
                     (olen == 1 || olen == 4) && got_nd == (nodelay != 0),
                     "sockopt failed rc=%d/%d/%d olen=%d nd=%d/%d",
                     rc1, rc2, rc3, olen, nodelay, out_nd);
            sf_log_step(cfg, P, seed, step, "SockOpts", 1, 0, "nd=%d", nodelay);
        }
    }

    /* Clean teardown */
    for (int i = 0; i < WS_MAX_CONNS; i++) {
        if (pairs[i].srv != INVALID_SOCKET) {
            CancelIoEx((HANDLE)pairs[i].srv, NULL);
            closesocket(pairs[i].srv);
        }
        if (pairs[i].cli != INVALID_SOCKET) {
            CancelIoEx((HANDLE)pairs[i].cli, NULL);
            closesocket(pairs[i].cli);
        }
    }
    CancelIoEx((HANDLE)listener, NULL);
    closesocket(listener);
    ws_drain_iocp(iocp, pairs, WS_MAX_CONNS, 50);
    for (int i = 0; i < 2; i++)
        if (udp[i] != INVALID_SOCKET) closesocket(udp[i]);
    CloseHandle(iocp);
    return ok_seed;
}

/* =========================================================================
 * POOL D: user32 / win32u 2-Thread Window State Machine
 * ========================================================================= */

#define U32_MAX_WINS 8
#define WM_SF_PING      (WM_APP + 1)
#define WM_SF_CREATE    (WM_APP + 2)
#define WM_SF_DESTROY   (WM_APP + 3)

static const WCHAR kSfWndClass[] = L"TitaniaSeqFuzzWnd1440";
static volatile LONG g_u32_msg_count = 0;
static volatile LONG g_u32_hook_count = 0;
static HHOOK g_u32_hook_cwp = NULL;
static HHOOK g_u32_hook_cbt = NULL;

typedef struct u32_create_req {
    DWORD style;
    HWND  parent;
    HWND  out_hwnd;
} u32_create_req;

static LRESULT CALLBACK sf_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    InterlockedIncrement(&g_u32_msg_count);
    switch (msg) {
    case WM_SF_PING: {
        /* Reentrantly inspect focus/capture/parent */
        HWND f = GetFocus();
        HWND c = GetCapture();
        HWND p = GetParent(hwnd);
        return (LRESULT)((f == hwnd ? 1 : 0) | (c == hwnd ? 2 : 0) | (p ? 4 : 0));
    }
    case WM_SF_CREATE: {
        u32_create_req *req = (u32_create_req *)lp;
        if (req) {
            req->out_hwnd = CreateWindowExW(0, kSfWndClass, L"w", req->style,
                                            10, 10, 80, 60, req->parent, NULL,
                                            GetModuleHandleW(NULL), NULL);
        }
        return 1;
    }
    case WM_SF_DESTROY: {
        HWND target = (HWND)wp;
        if (target && IsWindow(target)) DestroyWindow(target);
        return 1;
    }
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

static LRESULT CALLBACK sf_cwp_hook(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0) InterlockedIncrement(&g_u32_hook_count);
    return CallNextHookEx(g_u32_hook_cwp, code, wp, lp);
}

static LRESULT CALLBACK sf_cbt_hook(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0) InterlockedIncrement(&g_u32_hook_count);
    return CallNextHookEx(g_u32_hook_cbt, code, wp, lp);
}

typedef struct u32_worker_ctx {
    HANDLE ready_ev;
    HWND   ctrl_hwnd;
    DWORD  tid;
} u32_worker_ctx;

static DWORD WINAPI u32_worker_proc(LPVOID arg) {
    u32_worker_ctx *wc = (u32_worker_ctx *)arg;
    wc->tid = GetCurrentThreadId();
    wc->ctrl_hwnd = CreateWindowExW(0, kSfWndClass, L"ctrl", WS_POPUP,
                                    0, 0, 16, 16, NULL, NULL,
                                    GetModuleHandleW(NULL), NULL);
    SetEvent(wc->ready_ev);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (wc->ctrl_hwnd && IsWindow(wc->ctrl_hwnd))
        DestroyWindow(wc->ctrl_hwnd);
    return 0;
}

static void u32_pump_main(void) {
    MSG msg;
    for (int i = 0; i < 32 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static int u32_count_live(HWND *wins, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) {
        if (wins[i] && !IsWindow(wins[i])) wins[i] = NULL;
        if (wins[i]) c++;
    }
    return c;
}

static int run_pool_user32_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "user32";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x40404040ULL);

    static int class_reg = 0;
    if (!class_reg) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = sf_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = kSfWndClass;
        ATOM a = RegisterClassExW(&wc);
        SF_CHECK(cfg, P, seed, 0, "RegisterClass", a != 0,
                 "RegisterClassExW failed gle=%lu", (unsigned long)GetLastError());
        class_reg = 1;
    }

    u32_worker_ctx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wthr = CreateThread(NULL, 0, u32_worker_proc, &wctx, 0, NULL);
    SF_CHECK(cfg, P, seed, 0, "u32_worker", wthr != NULL, "worker thread failed");
    SF_CHECK(cfg, P, seed, 0, "u32_worker_ready",
             WaitForSingleObject(wctx.ready_ev, 5000) == WAIT_OBJECT_0 &&
             wctx.ctrl_hwnd != NULL,
             "worker UI thread failed to create control hwnd");

    HWND wins[U32_MAX_WINS];
    int  owner_thr[U32_MAX_WINS]; /* 0=main, 1=worker */
    memset(wins, 0, sizeof(wins));
    memset(owner_thr, 0, sizeof(owner_thr));
    DWORD main_tid = GetCurrentThreadId();
    g_u32_hook_cwp = NULL;
    g_u32_hook_cbt = NULL;

    int ok_seed = 1;
    for (uint32_t step = 0; step < cfg->steps && ok_seed; step++) {
        u32_pump_main();
        for (int i = 0; i < U32_MAX_WINS; i++)
            if (wins[i] && !IsWindow(wins[i])) wins[i] = NULL;

        uint32_t op = sf_rng_range(&rng, 0, 9);
        int s = (int)sf_rng_range(&rng, 0, U32_MAX_WINS - 1);

        if (op == 0) {
            /* CreateWindowExW (top-level / popup / owned / child on main or worker thread) */
            sf_set_ctx(cfg, P, seed, step, "CreateWindowExW");
            if (wins[s]) {
                sf_log_step(cfg, P, seed, step, "CreateWindowExW", -1, 0, "busy");
                continue;
            }
            int kind = (int)sf_rng_range(&rng, 0, 3); /* 0=overlapped, 1=popup, 2=child, 3=owned */
            int on_worker = sf_rng_pct(&rng, 30);
            HWND parent = NULL;
            DWORD style = WS_OVERLAPPEDWINDOW;
            if (kind == 1) {
                style = WS_POPUP | WS_VISIBLE;
            } else if (kind == 2) {
                /* Pick an existing same-thread parent if available */
                for (int k = 0; k < U32_MAX_WINS; k++) {
                    int idx = (s + 1 + k) % U32_MAX_WINS;
                    if (wins[idx] && owner_thr[idx] == on_worker) {
                        parent = wins[idx];
                        break;
                    }
                }
                if (parent) style = WS_CHILD | WS_VISIBLE;
                else        style = WS_POPUP | WS_VISIBLE;
            } else if (kind == 3) {
                for (int k = 0; k < U32_MAX_WINS; k++) {
                    int idx = (s + 1 + k) % U32_MAX_WINS;
                    if (wins[idx] && owner_thr[idx] == on_worker &&
                        !(GetWindowLongW(wins[idx], GWL_STYLE) & WS_CHILD)) {
                        parent = wins[idx];
                        break;
                    }
                }
                style = WS_POPUP | WS_VISIBLE;
            }

            HWND hw = NULL;
            if (on_worker) {
                u32_create_req req = { style, parent, NULL };
                SendMessageW(wctx.ctrl_hwnd, WM_SF_CREATE, 0, (LPARAM)&req);
                hw = req.out_hwnd;
            } else {
                hw = CreateWindowExW(0, kSfWndClass, L"m", style,
                                     20 + s * 4, 20 + s * 4, 100, 80,
                                     parent, NULL, GetModuleHandleW(NULL), NULL);
            }
            SF_CHECK(cfg, P, seed, step, "CreateWindowExW", hw != NULL && IsWindow(hw),
                     "CreateWindowExW failed kind=%d thr=%d gle=%lu",
                     kind, on_worker, (unsigned long)GetLastError());
            wins[s] = hw;
            owner_thr[s] = on_worker;
            sf_log_step(cfg, P, seed, step, "CreateWindowExW", 1, 0,
                        "k=%d,w=%d,live=%d", kind, on_worker, u32_count_live(wins, U32_MAX_WINS));
        } else if (op == 1) {
            /* SetParent (reparent child or promote to top-level, verify no cycle) */
            sf_set_ctx(cfg, P, seed, step, "SetParent");
            int p = (int)sf_rng_range(&rng, 0, U32_MAX_WINS - 1);
            if (!wins[s] || owner_thr[s] != 0) {
                sf_log_step(cfg, P, seed, step, "SetParent", -1, 0, "skip");
                continue;
            }
            HWND new_parent = (p == s || !wins[p] || owner_thr[p] != 0) ? NULL : wins[p];
            /* Guard against parent-chain and top-level owner-chain cycles (Win11 rejects both) */
            int is_cycle = 0;
            if (new_parent && IsChild(wins[s], new_parent)) {
                is_cycle = 1;
            } else if (new_parent && !(GetWindowLongW(new_parent, GWL_STYLE) & WS_CHILD)) {
                HWND anc = new_parent;
                for (int d = 0; anc && d < 64; d++) {
                    if (anc == wins[s]) { is_cycle = 1; break; }
                    anc = GetWindow(anc, GW_OWNER);
                }
            }
            if (is_cycle) {
                HWND r = SetParent(wins[s], new_parent);
                SF_CHECK(cfg, P, seed, step, "SetParent_cycle", r == NULL,
                         "SetParent accepted ancestor/owner cycle!");
                sf_log_step(cfg, P, seed, step, "SetParent_cycle", 0, 0, "rejected");
            } else {
                LONG st_val = GetWindowLongW(wins[s], GWL_STYLE);
                if (new_parent)
                    SetWindowLongW(wins[s], GWL_STYLE, (st_val & ~WS_POPUP) | WS_CHILD);
                else
                    SetWindowLongW(wins[s], GWL_STYLE, (st_val & ~WS_CHILD) | WS_POPUP);
                SetParent(wins[s], new_parent);
                HWND actual_p = GetParent(wins[s]);
                if (new_parent) {
                    SF_CHECK(cfg, P, seed, step, "SetParent", actual_p == new_parent,
                             "GetParent mismatch after SetParent");
                }
                sf_log_step(cfg, P, seed, step, "SetParent", 1, 0,
                            "has_p=%d", new_parent ? 1 : 0);
            }
        } else if (op == 2) {
            /* ShowWindow */
            sf_set_ctx(cfg, P, seed, step, "ShowWindow");
            if (!wins[s]) {
                sf_log_step(cfg, P, seed, step, "ShowWindow", -1, 0, "empty");
                continue;
            }
            static const int cmds[4] = { SW_SHOW, SW_HIDE, SW_SHOWNOACTIVATE, SW_RESTORE };
            int cmd = cmds[sf_rng_range(&rng, 0, 3)];
            ShowWindow(wins[s], cmd);
            sf_log_step(cfg, P, seed, step, "ShowWindow", 1, 0, "cmd=%d", cmd);
        } else if (op == 3) {
            /* SetFocus / GetFocus on main-thread window */
            sf_set_ctx(cfg, P, seed, step, "SetFocus");
            if (!wins[s] || owner_thr[s] != 0) {
                sf_log_step(cfg, P, seed, step, "SetFocus", -1, 0, "skip");
                continue;
            }
            ShowWindow(wins[s], SW_SHOW);
            SetFocus(wins[s]);
            HWND f = GetFocus();
            SF_CHECK(cfg, P, seed, step, "SetFocus", f == NULL || IsWindow(f),
                     "GetFocus returned destroyed/invalid HWND!");
            sf_log_step(cfg, P, seed, step, "SetFocus", (f == wins[s]) ? 1 : 0, 0, "s=%d", s);
        } else if (op == 4) {
            /* SetCapture / ReleaseCapture */
            sf_set_ctx(cfg, P, seed, step, "Capture");
            if (sf_rng_pct(&rng, 35) || !wins[s] || owner_thr[s] != 0) {
                ReleaseCapture();
                SF_CHECK(cfg, P, seed, step, "ReleaseCapture", GetCapture() == NULL,
                         "GetCapture() non-NULL after ReleaseCapture()");
                sf_log_step(cfg, P, seed, step, "ReleaseCapture", 1, 0, "ok");
            } else {
                SetCapture(wins[s]);
                HWND c = GetCapture();
                SF_CHECK(cfg, P, seed, step, "SetCapture", c == wins[s],
                         "GetCapture() mismatch after SetCapture()");
                sf_log_step(cfg, P, seed, step, "SetCapture", 1, 0, "s=%d", s);
            }
        } else if (op == 5) {
            /* SetWindowPos */
            sf_set_ctx(cfg, P, seed, step, "SetWindowPos");
            if (!wins[s]) {
                sf_log_step(cfg, P, seed, step, "SetWindowPos", -1, 0, "empty");
                continue;
            }
            HWND ins = sf_rng_pct(&rng, 50) ? HWND_TOP : HWND_BOTTOM;
            int w = 40 + (int)(step % 60);
            int h = 30 + (int)(step % 50);
            BOOL ok = SetWindowPos(wins[s], ins, 10 + s * 5, 10 + s * 5, w, h,
                                   SWP_NOACTIVATE);
            SF_CHECK(cfg, P, seed, step, "SetWindowPos", ok != FALSE,
                     "SetWindowPos failed gle=%lu", (unsigned long)GetLastError());
            sf_log_step(cfg, P, seed, step, "SetWindowPos", 1, 0, "w=%d,h=%d", w, h);
        } else if (op == 6) {
            /* SendMessageW / PostMessageW / SendNotifyMessageW (same & cross-thread) */
            sf_set_ctx(cfg, P, seed, step, "SendPostMsg");
            if (!wins[s]) {
                sf_log_step(cfg, P, seed, step, "SendPostMsg", -1, 0, "empty");
                continue;
            }
            int m = (int)sf_rng_range(&rng, 0, 2);
            if (m == 0) {
                LRESULT r = SendMessageW(wins[s], WM_SF_PING, step, 0);
                sf_log_step(cfg, P, seed, step, "SendMessageW", (int64_t)(r >= 0), 0,
                            "ct=%d", owner_thr[s]);
            } else if (m == 1) {
                BOOL ok = PostMessageW(wins[s], WM_SF_PING, step, 0);
                SF_CHECK(cfg, P, seed, step, "PostMessageW", ok != FALSE, "PostMessageW failed");
                sf_log_step(cfg, P, seed, step, "PostMessageW", 1, 0, "ct=%d", owner_thr[s]);
            } else {
                BOOL ok = SendNotifyMessageW(wins[s], WM_SF_PING, step, 0);
                SF_CHECK(cfg, P, seed, step, "SendNotifyMessageW", ok != FALSE,
                         "SendNotifyMessageW failed");
                sf_log_step(cfg, P, seed, step, "SendNotifyMessageW", 1, 0,
                            "ct=%d", owner_thr[s]);
            }
        } else if (op == 7) {
            /* SetWindowsHookExW / UnhookWindowsHookEx (WH_CALLWNDPROC, WH_CBT) */
            sf_set_ctx(cfg, P, seed, step, "Hooks");
            int which = (int)sf_rng_range(&rng, 0, 1);
            HHOOK *hp = which ? &g_u32_hook_cbt : &g_u32_hook_cwp;
            if (*hp == NULL) {
                *hp = SetWindowsHookExW(which ? WH_CBT : WH_CALLWNDPROC,
                                        which ? sf_cbt_hook : sf_cwp_hook,
                                        NULL, main_tid);
                SF_CHECK(cfg, P, seed, step, "SetWindowsHookExW", *hp != NULL,
                         "SetWindowsHookExW failed gle=%lu", (unsigned long)GetLastError());
                sf_log_step(cfg, P, seed, step, "SetHook", 1, 0, "w=%d", which);
            } else {
                BOOL ok = UnhookWindowsHookEx(*hp);
                *hp = NULL;
                SF_CHECK(cfg, P, seed, step, "UnhookWindowsHookEx", ok != FALSE,
                         "UnhookWindowsHookEx failed gle=%lu", (unsigned long)GetLastError());
                sf_log_step(cfg, P, seed, step, "Unhook", 1, 0, "w=%d", which);
            }
        } else if (op == 8) {
            /* DestroyWindow (explicitly testing parent destroy while child holds focus/capture!) */
            sf_set_ctx(cfg, P, seed, step, "DestroyWindow");
            if (!wins[s]) {
                sf_log_step(cfg, P, seed, step, "DestroyWindow", -1, 0, "empty");
                continue;
            }
            /* If this main-thread window has a live child in pool, give child focus+capture first! */
            HWND child_found = NULL;
            if (owner_thr[s] == 0) {
                for (int k = 0; k < U32_MAX_WINS; k++) {
                    if (k != s && wins[k] && IsChild(wins[s], wins[k])) {
                        child_found = wins[k];
                        SetFocus(child_found);
                        SetCapture(child_found);
                        break;
                    }
                }
            }
            HWND doomed = wins[s];
            if (owner_thr[s] == 0) {
                BOOL ok = DestroyWindow(doomed);
                SF_CHECK(cfg, P, seed, step, "DestroyWindow", ok != FALSE,
                         "DestroyWindow failed gle=%lu", (unsigned long)GetLastError());
            } else {
                SendMessageW(wctx.ctrl_hwnd, WM_SF_DESTROY, (WPARAM)doomed, 0);
            }
            SF_CHECK(cfg, P, seed, step, "DestroyWindow", !IsWindow(doomed),
                     "destroyed HWND still reports IsWindow=TRUE");
            if (child_found) {
                SF_CHECK(cfg, P, seed, step, "DestroyParentChild",
                         !IsWindow(child_found) &&
                         GetFocus() != child_found && GetFocus() != doomed &&
                         GetCapture() != child_found && GetCapture() != doomed,
                         "child still alive or holds focus/capture after parent DestroyWindow!");
            }
            wins[s] = NULL;
            sf_log_step(cfg, P, seed, step, "DestroyWindow", 1, 0,
                        "had_child=%d,live=%d", child_found ? 1 : 0,
                        u32_count_live(wins, U32_MAX_WINS));
        } else {
            /* Exercise EnableWindow(FALSE/TRUE) + Menu attach/destroy + cross-thread pump check */
            sf_set_ctx(cfg, P, seed, step, "PumpCheck");
            if (wins[s] && owner_thr[s] == 0 && sf_rng_pct(&rng, 40)) {
                EnableWindow(wins[s], FALSE);
                EnableWindow(wins[s], TRUE);
            }
            if (wins[s] && owner_thr[s] == 0 && !(GetWindowLongW(wins[s], GWL_STYLE) & WS_CHILD) &&
                sf_rng_pct(&rng, 30)) {
                HMENU hm = CreateMenu();
                if (hm) {
                    AppendMenuW(hm, MF_STRING, 1001, L"Item");
                    HMENU oldm = GetMenu(wins[s]);
                    SetMenu(wins[s], hm);
                    if (oldm) DestroyMenu(oldm);
                }
            }
            u32_pump_main();
            SendMessageW(wctx.ctrl_hwnd, WM_SF_PING, 0, 0);
            HWND f = GetFocus();
            HWND c = GetCapture();
            SF_CHECK(cfg, P, seed, step, "PumpCheck",
                     (f == NULL || IsWindow(f)) && (c == NULL || IsWindow(c)),
                     "dangling focus or capture HWND!");
            sf_log_step(cfg, P, seed, step, "PumpCheck", 1, 0,
                        "live=%d", u32_count_live(wins, U32_MAX_WINS));
        }
    }

    /* Teardown */
    if (g_u32_hook_cwp) { UnhookWindowsHookEx(g_u32_hook_cwp); g_u32_hook_cwp = NULL; }
    if (g_u32_hook_cbt) { UnhookWindowsHookEx(g_u32_hook_cbt); g_u32_hook_cbt = NULL; }
    ReleaseCapture();
    for (int i = 0; i < U32_MAX_WINS; i++) {
        if (wins[i] && IsWindow(wins[i])) {
            if (owner_thr[i] == 0) DestroyWindow(wins[i]);
            else SendMessageW(wctx.ctrl_hwnd, WM_SF_DESTROY, (WPARAM)wins[i], 0);
        }
        wins[i] = NULL;
    }
    u32_pump_main();
    PostThreadMessageW(wctx.tid, WM_QUIT, 0, 0);
    WaitForSingleObject(wthr, 5000);
    CloseHandle(wthr);
    CloseHandle(wctx.ready_ev);
    return ok_seed;
}

/* =========================================================================
 * POOL E: combase / ole32 / oleaut32 STA/MTA Reentrancy, Aggregation,
 *         IStream / ILockBytes / IStorage Transactions, VARIANT / SAFEARRAY
 * ========================================================================= */

/* Custom IIDs for our aggregable COM objects */
static const GUID IID_ISfPing =
    { 0x7f101440, 0x2026, 0x4111, { 0x9a, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 } };
static const GUID IID_ISfOuter =
    { 0x7f101441, 0x2026, 0x4111, { 0x9a, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x61 } };

/* ---- Custom Inner Aggregable COM Object (implements non-delegating IUnknown + ISfPing) ---- */
typedef struct ISfPingVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *This);
    ULONG   (STDMETHODCALLTYPE *Release)(void *This);
    HRESULT (STDMETHODCALLTYPE *Ping)(void *This, LONG in_val, LONG *out_val);
} ISfPingVtbl;

typedef struct sf_inner_obj {
    const IUnknownVtbl *nd_vtbl;   /* non-delegating IUnknown */
    const ISfPingVtbl  *ping_vtbl; /* delegating ISfPing */
    IUnknown           *outer;     /* controlling unknown */
    volatile LONG       ref;
    LONG                magic;
} sf_inner_obj;

static HRESULT STDMETHODCALLTYPE inner_nd_qi(IUnknown *This, REFIID riid, void **ppv) {
    sf_inner_obj *self = (sf_inner_obj *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = &self->nd_vtbl;
        InterlockedIncrement(&self->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_ISfPing)) {
        *ppv = &self->ping_vtbl;
        IUnknown_AddRef(self->outer);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE inner_nd_addref(IUnknown *This) {
    sf_inner_obj *self = (sf_inner_obj *)This;
    return (ULONG)InterlockedIncrement(&self->ref);
}
static ULONG STDMETHODCALLTYPE inner_nd_release(IUnknown *This) {
    sf_inner_obj *self = (sf_inner_obj *)This;
    LONG r = InterlockedDecrement(&self->ref);
    if (r == 0) HeapFree(GetProcessHeap(), 0, self);
    return (ULONG)r;
}
static const IUnknownVtbl g_inner_nd_vtbl = {
    inner_nd_qi, inner_nd_addref, inner_nd_release
};

static sf_inner_obj *inner_from_ping(void *p) {
    return (sf_inner_obj *)((BYTE *)p - offsetof(sf_inner_obj, ping_vtbl));
}
static HRESULT STDMETHODCALLTYPE inner_ping_qi(void *This, REFIID riid, void **ppv) {
    sf_inner_obj *self = inner_from_ping(This);
    return IUnknown_QueryInterface(self->outer, riid, ppv);
}
static ULONG STDMETHODCALLTYPE inner_ping_addref(void *This) {
    sf_inner_obj *self = inner_from_ping(This);
    return IUnknown_AddRef(self->outer);
}
static ULONG STDMETHODCALLTYPE inner_ping_release(void *This) {
    sf_inner_obj *self = inner_from_ping(This);
    return IUnknown_Release(self->outer);
}
static HRESULT STDMETHODCALLTYPE inner_ping_call(void *This, LONG in_val, LONG *out_val) {
    sf_inner_obj *self = inner_from_ping(This);
    if (!out_val) return E_POINTER;
    *out_val = in_val + self->magic;
    return S_OK;
}
static const ISfPingVtbl g_inner_ping_vtbl = {
    inner_ping_qi, inner_ping_addref, inner_ping_release, inner_ping_call
};

/* ---- Custom Outer COM Object aggregating Inner + optional FreeThreadedMarshaler ---- */
typedef struct sf_outer_obj {
    const IUnknownVtbl *vtbl;
    volatile LONG       ref;
    IUnknown           *inner_nd;
    IUnknown           *ftm;
    LONG                tag;
} sf_outer_obj;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *This, REFIID riid, void **ppv) {
    sf_outer_obj *self = (sf_outer_obj *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISfOuter)) {
        *ppv = self;
        InterlockedIncrement(&self->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_ISfPing) && self->inner_nd) {
        return IUnknown_QueryInterface(self->inner_nd, riid, ppv);
    }
    if (IsEqualIID(riid, &IID_IMarshal) && self->ftm) {
        return IUnknown_QueryInterface(self->ftm, riid, ppv);
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *This) {
    sf_outer_obj *self = (sf_outer_obj *)This;
    return (ULONG)InterlockedIncrement(&self->ref);
}
static ULONG STDMETHODCALLTYPE outer_release(IUnknown *This) {
    sf_outer_obj *self = (sf_outer_obj *)This;
    LONG r = InterlockedDecrement(&self->ref);
    if (r == 0) {
        /* Guard against reentrant destruction during inner/ftm release */
        InterlockedIncrement(&self->ref);
        if (self->ftm)      IUnknown_Release(self->ftm);
        if (self->inner_nd) IUnknown_Release(self->inner_nd);
        HeapFree(GetProcessHeap(), 0, self);
    }
    return (ULONG)r;
}
static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_addref, outer_release };

static IUnknown *sf_create_aggregated_obj(LONG magic, int with_ftm) {
    sf_outer_obj *o = (sf_outer_obj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*o));
    if (!o) return NULL;
    o->vtbl = &g_outer_vtbl;
    o->ref = 1;
    o->tag = magic;

    sf_inner_obj *in = (sf_inner_obj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*in));
    if (!in) { HeapFree(GetProcessHeap(), 0, o); return NULL; }
    in->nd_vtbl = &g_inner_nd_vtbl;
    in->ping_vtbl = &g_inner_ping_vtbl;
    in->outer = (IUnknown *)o;
    in->ref = 1;
    in->magic = magic;
    o->inner_nd = (IUnknown *)in;

    if (with_ftm) {
        HRESULT hr = CoCreateFreeThreadedMarshaler((IUnknown *)o, &o->ftm);
        if (FAILED(hr)) {
            IUnknown_Release((IUnknown *)o);
            return NULL;
        }
    }
    return (IUnknown *)o;
}

/* ---- MTA worker that unmarshals streams & exercises standard/FTM marshaling ---- */
typedef struct com_mta_req {
    HANDLE   go_ev;
    HANDLE   done_ev;
    int      stop;
    int      is_ftm;
    IStream *marshal_stm;
    IUnknown *orig_ptr;
    HRESULT  out_hr;
    int      direct_ptr_match;
    LONG     out_stream_bytes;
} com_mta_req;

static DWORD WINAPI com_mta_worker(LPVOID arg) {
    com_mta_req *req = (com_mta_req *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) return 1;
    /* Verify COINIT_APARTMENTTHREADED conflict on MTA thread returns RPC_E_CHANGED_MODE */
    HRESULT hr_bad = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (hr_bad != RPC_E_CHANGED_MODE) {
        CoUninitialize();
        return 2;
    }

    for (;;) {
        WaitForSingleObject(req->go_ev, INFINITE);
        ResetEvent(req->go_ev);
        if (req->stop) break;

        req->out_hr = E_FAIL;
        req->direct_ptr_match = 0;
        req->out_stream_bytes = 0;

        if (req->is_ftm) {
            IUnknown *unk = NULL;
            req->out_hr = CoGetInterfaceAndReleaseStream(req->marshal_stm, &IID_IUnknown,
                                                         (void **)&unk);
            req->marshal_stm = NULL;
            if (SUCCEEDED(req->out_hr) && unk) {
                req->direct_ptr_match = (unk == req->orig_ptr) ? 1 : 0;
                /* Query aggregated inner ISfPing across apartment boundary */
                void *pp = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_ISfPing, &pp)) && pp) {
                    const ISfPingVtbl *vt = *(const ISfPingVtbl **)pp;
                    LONG val = 0;
                    vt->Ping(pp, 100, &val);
                    req->out_stream_bytes = val;
                    vt->Release(pp);
                }
                IUnknown_Release(unk);
            }
        } else {
            /* Unmarshal standard IStream across STA -> MTA and read from it */
            IStream *stm = NULL;
            req->out_hr = CoGetInterfaceAndReleaseStream(req->marshal_stm, &IID_IStream,
                                                         (void **)&stm);
            req->marshal_stm = NULL;
            if (SUCCEEDED(req->out_hr) && stm) {
                STATSTG ss;
                memset(&ss, 0, sizeof(ss));
                if (SUCCEEDED(IStream_Stat(stm, &ss, STATFLAG_NONAME))) {
                    req->out_stream_bytes = (LONG)ss.cbSize.QuadPart;
                }
                IStream_Release(stm);
            }
        }
        SetEvent(req->done_ev);
    }

    CoUninitialize();
    return 0;
}

static int run_pool_com_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "com";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0x50505050ULL);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    SF_CHECK(cfg, P, seed, 0, "CoInit", SUCCEEDED(hr), "CoInitializeEx(STA) hr=0x%08lx",
             (unsigned long)hr);
    /* Verify mismatched COINIT_MULTITHREADED fails with RPC_E_CHANGED_MODE */
    HRESULT hr_mis = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SF_CHECK(cfg, P, seed, 0, "CoInit_mode", hr_mis == RPC_E_CHANGED_MODE,
             "expected RPC_E_CHANGED_MODE, got 0x%08lx", (unsigned long)hr_mis);

    /* Start MTA worker */
    com_mta_req mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.go_ev   = CreateEventW(NULL, TRUE, FALSE, NULL);
    mreq.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE mthr  = CreateThread(NULL, 0, com_mta_worker, &mreq, 0, NULL);
    SF_CHECK(cfg, P, seed, 0, "mta_thr", mthr != NULL, "MTA worker create failed");

    /* Transacted IStorage on ILockBytes */
    ILockBytes *lb = NULL;
    IStorage   *stg = NULL;
    hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    SF_CHECK(cfg, P, seed, 0, "ILockBytes", SUCCEEDED(hr) && lb != NULL,
             "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
    hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE |
                                      STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg);
    SF_CHECK(cfg, P, seed, 0, "IStorage", SUCCEEDED(hr) && stg != NULL,
             "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);

    IStream *stms[3] = { NULL, NULL, NULL };
    VARIANT  vars[4];
    for (int i = 0; i < 4; i++) VariantInit(&vars[i]);
    SAFEARRAY *sas[2] = { NULL, NULL };
    int nested_coinit = 0;
    DWORD committed_val = 0;
    int   has_committed = 0;

    int ok_seed = 1;
    for (uint32_t step = 0; step < cfg->steps && ok_seed; step++) {
        uint32_t op = sf_rng_range(&rng, 0, 8);

        if (op == 0) {
            /* Nested CoInitializeEx / CoUninitialize balance check */
            sf_set_ctx(cfg, P, seed, step, "NestedCoInit");
            if (nested_coinit < 3 && sf_rng_pct(&rng, 55)) {
                HRESULT h = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
                SF_CHECK(cfg, P, seed, step, "NestedCoInit", h == S_FALSE,
                         "nested STA CoInitializeEx expected S_FALSE, got 0x%08lx",
                         (unsigned long)h);
                nested_coinit++;
                sf_log_step(cfg, P, seed, step, "NestedCoInit", 1, 0, "d=%d", nested_coinit);
            } else if (nested_coinit > 0) {
                CoUninitialize();
                nested_coinit--;
                sf_log_step(cfg, P, seed, step, "NestedCoUninit", 1, 0, "d=%d", nested_coinit);
            } else {
                sf_log_step(cfg, P, seed, step, "NestedCoInit", 0, 0, "d=0");
            }
        } else if (op == 1) {
            /* Custom Aggregated COM object identity & cross-QI invariant */
            sf_set_ctx(cfg, P, seed, step, "ComAggregate");
            int with_ftm = sf_rng_pct(&rng, 50);
            LONG magic = 17 + (LONG)(step % 50);
            IUnknown *outer = sf_create_aggregated_obj(magic, with_ftm);
            SF_CHECK(cfg, P, seed, step, "ComAggregate", outer != NULL,
                     "sf_create_aggregated_obj failed");

            void *ping = NULL;
            HRESULT h1 = IUnknown_QueryInterface(outer, &IID_ISfPing, &ping);
            SF_CHECK(cfg, P, seed, step, "ComAggregate_QI", SUCCEEDED(h1) && ping != NULL,
                     "QI(ISfPing) failed hr=0x%08lx", (unsigned long)h1);
            const ISfPingVtbl *vt = *(const ISfPingVtbl **)ping;
            LONG res = 0;
            vt->Ping(ping, 40, &res);
            SF_CHECK(cfg, P, seed, step, "ComAggregate_Ping", res == 40 + magic,
                     "Ping mismatch got=%ld exp=%ld", (long)res, (long)(40 + magic));

            /* COM identity rule: QI(IUnknown) from inner MUST equal outer IUnknown! */
            IUnknown *u_from_inner = NULL;
            HRESULT h2 = vt->QueryInterface(ping, &IID_IUnknown, (void **)&u_from_inner);
            SF_CHECK(cfg, P, seed, step, "ComAggregate_Identity",
                     SUCCEEDED(h2) && u_from_inner == outer,
                     "COM aggregation identity broken!");
            IUnknown_Release(u_from_inner);

            /* QI(ISfOuter) from inner delegates back to outer */
            IUnknown *o_from_inner = NULL;
            HRESULT h3 = vt->QueryInterface(ping, &IID_ISfOuter, (void **)&o_from_inner);
            SF_CHECK(cfg, P, seed, step, "ComAggregate_BackQI",
                     SUCCEEDED(h3) && o_from_inner == outer,
                     "COM aggregation back-QI failed");
            IUnknown_Release(o_from_inner);
            vt->Release(ping);
            IUnknown_Release(outer);
            sf_log_step(cfg, P, seed, step, "ComAggregate", 1, 0, "ftm=%d", with_ftm);
        } else if (op == 2) {
            /* FTM cross-apartment marshal STA -> MTA (must return exact direct pointer!) */
            sf_set_ctx(cfg, P, seed, step, "MarshalFTM");
            LONG magic = 23 + (LONG)(step % 30);
            IUnknown *obj = sf_create_aggregated_obj(magic, 1);
            SF_CHECK(cfg, P, seed, step, "MarshalFTM", obj != NULL, "FTM obj create failed");
            IStream *mstm = NULL;
            HRESULT h = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, obj, &mstm);
            SF_CHECK(cfg, P, seed, step, "MarshalFTM", SUCCEEDED(h) && mstm != NULL,
                     "CoMarshalInterThreadInterfaceInStream(FTM) hr=0x%08lx", (unsigned long)h);

            ResetEvent(mreq.done_ev);
            mreq.is_ftm = 1;
            mreq.marshal_stm = mstm;
            mreq.orig_ptr = obj;
            SetEvent(mreq.go_ev);
            DWORD wr = WaitForSingleObject(mreq.done_ev, 5000);
            SF_CHECK(cfg, P, seed, step, "MarshalFTM",
                     wr == WAIT_OBJECT_0 && SUCCEEDED(mreq.out_hr) &&
                     mreq.direct_ptr_match == 1 && mreq.out_stream_bytes == 100 + magic,
                     "FTM unmarshal failed wr=%lu hr=0x%08lx direct=%d ping=%ld",
                     (unsigned long)wr, (unsigned long)mreq.out_hr,
                     mreq.direct_ptr_match, (long)mreq.out_stream_bytes);
            IUnknown_Release(obj);
            sf_log_step(cfg, P, seed, step, "MarshalFTM", 1, 0, "direct=1");
        } else if (op == 3) {
            /* Standard STA -> MTA cross-apartment IStream marshaling with STA message pump! */
            sf_set_ctx(cfg, P, seed, step, "MarshalSTA");
            IStream *s = NULL;
            HRESULT h = CreateStreamOnHGlobal(NULL, TRUE, &s);
            SF_CHECK(cfg, P, seed, step, "MarshalSTA", SUCCEEDED(h) && s != NULL,
                     "CreateStreamOnHGlobal failed");
            BYTE data[20];
            memset(data, (int)(0x60 + (step & 0x1f)), sizeof(data));
            ULONG wr_bytes = 0;
            IStream_Write(s, data, sizeof(data), &wr_bytes);

            IStream *mstm = NULL;
            h = CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)s, &mstm);
            SF_CHECK(cfg, P, seed, step, "MarshalSTA", SUCCEEDED(h) && mstm != NULL,
                     "CoMarshalInterThreadInterfaceInStream(IStream) hr=0x%08lx", (unsigned long)h);

            ResetEvent(mreq.done_ev);
            mreq.is_ftm = 0;
            mreq.marshal_stm = mstm;
            mreq.orig_ptr = (IUnknown *)s;
            SetEvent(mreq.go_ev);
            /* Pump STA messages while MTA invokes IStream::Stat on the proxy! */
            DWORD wr = WAIT_TIMEOUT;
            for (int tries = 0; tries < 200; tries++) {
                wr = MsgWaitForMultipleObjects(1, &mreq.done_ev, FALSE, 25, QS_ALLINPUT);
                if (wr == WAIT_OBJECT_0) break;
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            SF_CHECK(cfg, P, seed, step, "MarshalSTA",
                     wr == WAIT_OBJECT_0 && SUCCEEDED(mreq.out_hr) &&
                     mreq.out_stream_bytes == (LONG)sizeof(data),
                     "STA->MTA IStream marshal failed wr=%lu hr=0x%08lx bytes=%ld",
                     (unsigned long)wr, (unsigned long)mreq.out_hr,
                     (long)mreq.out_stream_bytes);
            IStream_Release(s);
            sf_log_step(cfg, P, seed, step, "MarshalSTA", 1, 0, "sz=20");
        } else if (op == 4) {
            /* IStream pool: Create / Write / Seek / Read / Clone / Release */
            sf_set_ctx(cfg, P, seed, step, "IStream");
            int idx = (int)sf_rng_range(&rng, 0, 2);
            if (!stms[idx]) {
                HRESULT h = CreateStreamOnHGlobal(NULL, TRUE, &stms[idx]);
                SF_CHECK(cfg, P, seed, step, "IStream_create", SUCCEEDED(h) && stms[idx],
                         "CreateStreamOnHGlobal failed");
                sf_log_step(cfg, P, seed, step, "IStream_create", 1, 0, "i=%d", idx);
            } else if (sf_rng_pct(&rng, 30)) {
                IStream_Release(stms[idx]);
                stms[idx] = NULL;
                sf_log_step(cfg, P, seed, step, "IStream_release", 1, 0, "i=%d", idx);
            } else {
                BYTE wbuf[16], rbuf[16];
                BYTE pat = (BYTE)(0x21 + (step & 0x3f));
                memset(wbuf, pat, sizeof(wbuf));
                LARGE_INTEGER z = {{ 0, 0 }};
                IStream_Seek(stms[idx], z, STREAM_SEEK_SET, NULL);
                ULONG nw = 0, nr = 0;
                HRESULT hw = IStream_Write(stms[idx], wbuf, sizeof(wbuf), &nw);
                IStream *cl = NULL;
                HRESULT hc = IStream_Clone(stms[idx], &cl);
                SF_CHECK(cfg, P, seed, step, "IStream_rw",
                         SUCCEEDED(hw) && nw == sizeof(wbuf) && SUCCEEDED(hc) && cl != NULL,
                         "IStream Write/Clone failed hw=0x%08lx hc=0x%08lx",
                         (unsigned long)hw, (unsigned long)hc);
                IStream_Seek(cl, z, STREAM_SEEK_SET, NULL);
                HRESULT hr2 = IStream_Read(cl, rbuf, sizeof(rbuf), &nr);
                IStream_Release(cl);
                SF_CHECK(cfg, P, seed, step, "IStream_read",
                         SUCCEEDED(hr2) && nr == sizeof(rbuf) &&
                         memcmp(wbuf, rbuf, sizeof(rbuf)) == 0,
                         "IStream Clone/Read mismatch");
                sf_log_step(cfg, P, seed, step, "IStream_rw", 1, 0, "i=%d", idx);
            }
        } else if (op == 5) {
            /* Transacted IStorage Commit / Revert semantics + nested sub-storage */
            sf_set_ctx(cfg, P, seed, step, "IStorageTx");
            int do_commit = sf_rng_pct(&rng, 50);
            DWORD new_val = 0x10000u + step;
            IStream *es = NULL;
            HRESULT h = IStorage_CreateStream(stg, L"txdata",
                                              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                              0, 0, &es);
            SF_CHECK(cfg, P, seed, step, "IStorage_CreateStream", SUCCEEDED(h) && es != NULL,
                     "CreateStream hr=0x%08lx", (unsigned long)h);
            ULONG nw = 0;
            IStream_Write(es, &new_val, sizeof(new_val), &nw);
            IStream_Release(es);

            if (sf_rng_pct(&rng, 30)) {
                IStorage *sub = NULL;
                HRESULT hs = IStorage_CreateStorage(stg, L"subtmp",
                                                    STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                                    0, 0, &sub);
                SF_CHECK(cfg, P, seed, step, "IStorage_Sub", SUCCEEDED(hs) && sub != NULL,
                         "CreateStorage hr=0x%08lx", (unsigned long)hs);
                IStorage_Release(sub);
                HRESULT hrn = IStorage_RenameElement(stg, L"subtmp", L"subren");
                SF_CHECK(cfg, P, seed, step, "IStorage_Rename", SUCCEEDED(hrn),
                         "RenameElement hr=0x%08lx", (unsigned long)hrn);
                HRESULT hde = IStorage_DestroyElement(stg, L"subren");
                SF_CHECK(cfg, P, seed, step, "IStorage_Destroy", SUCCEEDED(hde),
                         "DestroyElement hr=0x%08lx", (unsigned long)hde);
            }

            if (do_commit) {
                h = IStorage_Commit(stg, STGC_DEFAULT);
                SF_CHECK(cfg, P, seed, step, "IStorage_Commit", SUCCEEDED(h),
                         "Commit hr=0x%08lx", (unsigned long)h);
                committed_val = new_val;
                has_committed = 1;
            } else {
                h = IStorage_Revert(stg);
                SF_CHECK(cfg, P, seed, step, "IStorage_Revert", SUCCEEDED(h),
                         "Revert hr=0x%08lx", (unsigned long)h);
            }

            /* Verify post-Commit / post-Revert state */
            IStream *os = NULL;
            HRESULT ho = IStorage_OpenStream(stg, L"txdata", NULL,
                                             STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &os);
            if (has_committed) {
                DWORD got_val = 0; ULONG nr = 0;
                SF_CHECK(cfg, P, seed, step, "IStorage_Verify",
                         SUCCEEDED(ho) && os != NULL,
                         "committed stream missing after %s hr=0x%08lx",
                         do_commit ? "Commit" : "Revert", (unsigned long)ho);
                IStream_Read(os, &got_val, sizeof(got_val), &nr);
                IStream_Release(os);
                SF_CHECK(cfg, P, seed, step, "IStorage_VerifyVal",
                         nr == sizeof(got_val) && got_val == committed_val,
                         "IStorage %s mismatch got=0x%lx exp=0x%lx",
                         do_commit ? "Commit" : "Revert",
                         (unsigned long)got_val, (unsigned long)committed_val);
            } else {
                if (SUCCEEDED(ho) && os) {
                    IStream_Release(os);
                    sf_fail(cfg, P, seed, step, "IStorage_Revert",
                            "uncommitted stream survived Revert!");
                    ok_seed = 0;
                    break;
                }
            }
            sf_log_step(cfg, P, seed, step, do_commit ? "StgCommit" : "StgRevert",
                        1, 0, "has=%d", has_committed);
        } else if (op == 6) {
            /* VariantChangeType conversions */
            sf_set_ctx(cfg, P, seed, step, "VariantChangeType");
            int s = (int)sf_rng_range(&rng, 0, 3);
            int d = (int)sf_rng_range(&rng, 0, 3);
            VariantClear(&vars[s]);
            int init_k = (int)sf_rng_range(&rng, 0, 4);
            if (init_k == 0) {
                V_VT(&vars[s]) = VT_I4;
                V_I4(&vars[s]) = (LONG)(step * 7) - 50;
            } else if (init_k == 1) {
                V_VT(&vars[s]) = VT_R8;
                V_R8(&vars[s]) = (double)((int)(step % 25) - 10) + 0.5;
            } else if (init_k == 2) {
                V_VT(&vars[s]) = VT_BSTR;
                WCHAR num[32];
                _snwprintf(num, 32, L"%d", (int)(step * 3 - 20));
                V_BSTR(&vars[s]) = SysAllocString(num);
            } else if (init_k == 3) {
                V_VT(&vars[s]) = VT_BOOL;
                V_BOOL(&vars[s]) = (step & 1) ? VARIANT_TRUE : VARIANT_FALSE;
            } else {
                V_VT(&vars[s]) = VT_I8;
                V_I8(&vars[s]) = (LONGLONG)step * 1000LL;
            }
            static const VARTYPE targets[7] = {
                VT_I2, VT_I4, VT_I8, VT_R8, VT_BOOL, VT_BSTR, VT_UI4
            };
            VARTYPE dst_vt = targets[sf_rng_range(&rng, 0, 6)];
            HRESULT hc = VariantChangeType(&vars[d], &vars[s], 0, dst_vt);
            if (SUCCEEDED(hc)) {
                SF_CHECK(cfg, P, seed, step, "VariantChangeType",
                         V_VT(&vars[d]) == dst_vt,
                         "VariantChangeType returned S_OK with wrong VT=%u exp=%u",
                         (unsigned)V_VT(&vars[d]), (unsigned)dst_vt);
            }
            sf_log_step(cfg, P, seed, step, "VariantChangeType",
                        SUCCEEDED(hc) ? 1 : 0, (DWORD)hc,
                        "src=%d,dst=%u", init_k, (unsigned)dst_vt);
        } else if (op == 7) {
            /* SafeArray create / put / get / redim / copy / boundary check */
            sf_set_ctx(cfg, P, seed, step, "SafeArray");
            int idx = (int)sf_rng_range(&rng, 0, 1);
            if (!sas[idx]) {
                SAFEARRAYBOUND b;
                b.lLbound = 1;
                b.cElements = 4 + (step % 5);
                sas[idx] = SafeArrayCreate(idx == 0 ? VT_I4 : VT_BSTR, 1, &b);
                SF_CHECK(cfg, P, seed, step, "SafeArrayCreate", sas[idx] != NULL,
                         "SafeArrayCreate failed");
                sf_log_step(cfg, P, seed, step, "SafeArrayCreate", 1, 0,
                            "i=%d,n=%lu", idx, (unsigned long)b.cElements);
            } else if (sf_rng_pct(&rng, 25)) {
                HRESULT hd = SafeArrayDestroy(sas[idx]);
                SF_CHECK(cfg, P, seed, step, "SafeArrayDestroy", SUCCEEDED(hd),
                         "SafeArrayDestroy hr=0x%08lx", (unsigned long)hd);
                sas[idx] = NULL;
                sf_log_step(cfg, P, seed, step, "SafeArrayDestroy", 1, 0, "i=%d", idx);
            } else {
                LONG lbnd = 0, ubnd = 0;
                SafeArrayGetLBound(sas[idx], 1, &lbnd);
                SafeArrayGetUBound(sas[idx], 1, &ubnd);
                LONG pos = lbnd + (LONG)(step % (uint32_t)(ubnd - lbnd + 1));
                if (idx == 0) {
                    LONG val = (LONG)(0x3000 + step), got = 0;
                    HRESULT hp = SafeArrayPutElement(sas[idx], &pos, &val);
                    HRESULT hg = SafeArrayGetElement(sas[idx], &pos, &got);
                    SF_CHECK(cfg, P, seed, step, "SafeArray_I4",
                             SUCCEEDED(hp) && SUCCEEDED(hg) && got == val,
                             "SafeArray I4 roundtrip failed hp=0x%08lx hg=0x%08lx got=%ld exp=%ld",
                             (unsigned long)hp, (unsigned long)hg, (long)got, (long)val);
                    /* Boundary index check must return DISP_E_BADINDEX */
                    LONG bad_pos = ubnd + 5;
                    HRESULT hb = SafeArrayGetElement(sas[idx], &bad_pos, &got);
                    SF_CHECK(cfg, P, seed, step, "SafeArray_OOB",
                             hb == DISP_E_BADINDEX,
                             "SafeArray OOB expected DISP_E_BADINDEX, got 0x%08lx",
                             (unsigned long)hb);
                } else {
                    BSTR bs = SysAllocString(L"sf_elem");
                    BSTR got = NULL;
                    HRESULT hp = SafeArrayPutElement(sas[idx], &pos, bs);
                    HRESULT hg = SafeArrayGetElement(sas[idx], &pos, &got);
                    SF_CHECK(cfg, P, seed, step, "SafeArray_BSTR",
                             SUCCEEDED(hp) && SUCCEEDED(hg) && got != NULL &&
                             wcscmp(got, L"sf_elem") == 0,
                             "SafeArray BSTR roundtrip failed");
                    SysFreeString(bs);
                    if (got) SysFreeString(got);
                }
                /* Redim or Copy */
                if (sf_rng_pct(&rng, 40)) {
                    SAFEARRAY *cp = NULL;
                    HRESULT hcp = SafeArrayCopy(sas[idx], &cp);
                    SF_CHECK(cfg, P, seed, step, "SafeArrayCopy",
                             SUCCEEDED(hcp) && cp != NULL, "SafeArrayCopy failed");
                    SafeArrayDestroy(cp);
                } else {
                    SAFEARRAYBOUND nb = { 3 + (step % 6), lbnd };
                    HRESULT hr2 = SafeArrayRedim(sas[idx], &nb);
                    SF_CHECK(cfg, P, seed, step, "SafeArrayRedim", SUCCEEDED(hr2),
                             "SafeArrayRedim hr=0x%08lx", (unsigned long)hr2);
                }
                sf_log_step(cfg, P, seed, step, "SafeArrayOp", 1, 0, "i=%d", idx);
            }
        } else {
            /* VariantCopy + SafeArrayLock/Unlock check */
            sf_set_ctx(cfg, P, seed, step, "VarCopyLock");
            VARIANT tmp;
            VariantInit(&tmp);
            HRESULT hc = VariantCopy(&tmp, &vars[step & 3]);
            SF_CHECK(cfg, P, seed, step, "VariantCopy", SUCCEEDED(hc),
                     "VariantCopy hr=0x%08lx", (unsigned long)hc);
            VariantClear(&tmp);
            if (sas[0]) {
                SF_CHECK(cfg, P, seed, step, "SafeArrayLock",
                         SUCCEEDED(SafeArrayLock(sas[0])) &&
                         SUCCEEDED(SafeArrayUnlock(sas[0])),
                         "SafeArrayLock/Unlock failed");
            }
            sf_log_step(cfg, P, seed, step, "VarCopyLock", 1, 0, "ok");
        }
    }

    /* Clean teardown */
    mreq.stop = 1;
    SetEvent(mreq.go_ev);
    WaitForSingleObject(mthr, 5000);
    CloseHandle(mthr);
    CloseHandle(mreq.go_ev);
    CloseHandle(mreq.done_ev);

    for (int i = 0; i < 3; i++) if (stms[i]) IStream_Release(stms[i]);
    for (int i = 0; i < 4; i++) VariantClear(&vars[i]);
    for (int i = 0; i < 2; i++) if (sas[i]) SafeArrayDestroy(sas[i]);
    IStorage_Release(stg);
    ILockBytes_Release(lb);
    while (nested_coinit > 0) { CoUninitialize(); nested_coinit--; }
    CoUninitialize();
    return ok_seed;
}

/* =========================================================================
 * Main Driver
 * ========================================================================= */

typedef int (*sf_pool_fn)(sf_config_t *cfg, uint64_t seed);

typedef struct sf_pool_desc {
    const char *name;
    sf_pool_fn  fn;
} sf_pool_desc;

static const sf_pool_desc kPools[] = {
    { "io",      run_pool_io_seed      },
    { "vm_sync", run_pool_vm_sync_seed },
    { "ws2",     run_pool_ws2_seed     },
    { "user32",  run_pool_user32_seed  },
    { "com",     run_pool_com_seed     },
};

int main(int argc, char **argv) {
    sf_config_t cfg;
    if (sf_parse_args(&cfg, argc, argv) != 0)
        return 0;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll)
        g_pNtContinue = (PFN_NtContinue)(void *)GetProcAddress(ntdll, "NtContinue");

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "FAIL: WSAStartup failed\n");
        return 1;
    }

    HANDLE wd = sf_watchdog_start(&cfg);

    size_t npools = sizeof(kPools) / sizeof(kPools[0]);
    for (size_t pi = 0; pi < npools; pi++) {
        if (!sf_pool_enabled(&cfg, kPools[pi].name)) continue;
        for (uint32_t si = 0; si < cfg.num_seeds; si++) {
            uint64_t seed = cfg.seed_start + si;
            cfg.total_seeds++;
            int ok = kPools[pi].fn(&cfg, seed);
            if (!ok) {
                fprintf(stderr, "SEED FAILED: pool=%s seed=%llu (repro: --pool %s --seed %llu --steps %u)\n",
                        kPools[pi].name, (unsigned long long)seed,
                        kPools[pi].name, (unsigned long long)seed, (unsigned)cfg.steps);
                break;
            }
        }
    }

    sf_watchdog_stop(wd);
    WSACleanup();

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P7F1_SEQ_FUZZ_CORE_1440 FAILED (%u failures, %llu seeds, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_seeds,
                (unsigned long long)cfg.total_steps);
        return 1;
    }

    printf("TEST_P7F1_SEQ_FUZZ_CORE_1440 OK (%llu seeds, %llu steps)\n",
           (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
    return 0;
}
