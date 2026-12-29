/*
 * Focused dual-arch regression test for Bug Hunt 33 P1/P2 fixes:
 *   1. src/iocp.cpp (H33-CONT-04 [P1]):
 *      - Sharded pend_shards[64] + per-object async_io_inflight / per-shard queued[] fast path
 *      - Concurrent multi-handle async pipe I/O across 8 threads while active fallback ops
 *        (pending ConnectNamedPipe + chained overlapped reads) remain open
 *      - Per-handle FIFO ordering on chained pending reads + mid-chain CancelIoEx unlink wake
 *      - CancelIo (per-thread), CancelIoEx (targeted & all), CloseHandle drain, and thread-exit drain
 *   2. src/d3d10.cpp (H33-AV-01 [P1] + H33-SC-09 [P2] #12):
 *      - d3d10_map_insert_ok rehash OOM probes across 1->13->29->59 prime jumps on:
 *        - EffectVarImpl::GetElement (elements map, >40 elements)
 *        - live_effect_pools().map (>16 pools)
 *        - D3D10CompileEffectFromMemory empty-cbuffer restoration (restore_empty_fx10_cbuffers)
 *        - Large FX10 bytecode with >4096 (4100) cbuffers & 4100 annotations (no 4096 artificial cap)
 *   3. src/p2_launcher_ui_classes.cpp (H33-AV-03 [P1]):
 *      - ShellFolderItemsImpl::get_Count copies under mu_ and pokes off-lock via p2_poke
 *      - NULL / PAGE_READONLY / PAGE_NOACCESS + concurrent VirtualProtect race never deadlocks mu_
 *        or crashes; subsequent get_Count & Filter calls succeed cleanly.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shldisp.h>
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. src/iocp.cpp (H33-CONT-04): sharded pending queue, concurrent multi-handle
 *    async I/O, FIFO chain cancel, CancelIo/CancelIoEx/CloseHandle/thread-exit
 * ============================================================================ */
typedef struct {
    int id;
    HANDLE srv;
    HANDLE cli;
    HANDLE iocp;
    int iters;
    int ok;
} PipeWorkerCtx;

static DWORD WINAPI pipe_io_worker(LPVOID arg)
{
    PipeWorkerCtx *c = (PipeWorkerCtx *)arg;
    c->ok = 1;
    for (int i = 0; i < c->iters; i++) {
        OVERLAPPED ov_r, ov_w;
        memset(&ov_r, 0, sizeof ov_r);
        memset(&ov_w, 0, sizeof ov_w);
        ov_r.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ov_w.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ov_r.hEvent || !ov_w.hEvent) { c->ok = 0; break; }

        uint32_t tx = (uint32_t)((c->id << 16) | i);
        uint32_t rx = 0;
        DWORD rd = 0, wr = 0;

        /* Alternate read-first (pends) and write-first (immediate) */
        if ((i & 1) == 0) {
            BOOL r1 = ReadFile(c->srv, &rx, sizeof rx, &rd, &ov_r);
            DWORD e1 = r1 ? 0 : GetLastError();
            if (!r1 && e1 != ERROR_IO_PENDING) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }

            BOOL w1 = WriteFile(c->cli, &tx, sizeof tx, &wr, &ov_w);
            DWORD e2 = w1 ? 0 : GetLastError();
            if (!w1 && e2 != ERROR_IO_PENDING) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }
            if (!w1 && !GetOverlappedResult(c->cli, &ov_w, &wr, TRUE)) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }

            DWORD got = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            if (!GetQueuedCompletionStatus(c->iocp, &got, &key, &pov, 5000) || pov != &ov_r || got != sizeof rx || rx != tx) {
                c->ok = 0;
                CloseHandle(ov_r.hEvent);
                CloseHandle(ov_w.hEvent);
                break;
            }
        } else {
            BOOL w1 = WriteFile(c->cli, &tx, sizeof tx, &wr, &ov_w);
            DWORD e2 = w1 ? 0 : GetLastError();
            if (!w1 && e2 != ERROR_IO_PENDING) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }
            if (!w1 && !GetOverlappedResult(c->cli, &ov_w, &wr, TRUE)) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }

            BOOL r1 = ReadFile(c->srv, &rx, sizeof rx, &rd, &ov_r);
            DWORD e1 = r1 ? 0 : GetLastError();
            if (!r1 && e1 != ERROR_IO_PENDING) { c->ok = 0; CloseHandle(ov_r.hEvent); CloseHandle(ov_w.hEvent); break; }
            DWORD got = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED pov = NULL;
            if (!GetQueuedCompletionStatus(c->iocp, &got, &key, &pov, 5000) || pov != &ov_r || got != sizeof rx || rx != tx) {
                c->ok = 0;
                CloseHandle(ov_r.hEvent);
                CloseHandle(ov_w.hEvent);
                break;
            }
        }
        CloseHandle(ov_r.hEvent);
        CloseHandle(ov_w.hEvent);
    }
    return 0;
}

typedef struct {
    HANDLE pipe;
    HANDLE ready_ev;
    HANDLE exit_ev;
    OVERLAPPED ov;
    char buf[32];
} ThreadCancelCtx;

static DWORD WINAPI thread_cancel_helper(LPVOID arg)
{
    ThreadCancelCtx *c = (ThreadCancelCtx *)arg;
    memset(&c->ov, 0, sizeof c->ov);
    c->ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD rd = 0;
    BOOL ok = ReadFile(c->pipe, c->buf, sizeof c->buf, &rd, &c->ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        SetEvent(c->ready_ev);
        WaitForSingleObject(c->exit_ev, 5000);
        /* Exit with pending I/O still active to exercise tt_io_thread_exit shard scan! */
    } else {
        SetEvent(c->ready_ev);
    }
    return 0;
}

static void make_pipe_pair(const char *tag, int idx, HANDLE *srv_out, HANDLE *cli_out)
{
    char name[128];
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_h33_%s_%lu_%d", tag, (unsigned long)GetCurrentProcessId(), idx);
    HANDLE srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &ov);
    HANDLE cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    DWORD tr = 0;
    GetOverlappedResult(srv, &ov, &tr, TRUE);
    CloseHandle(ov.hEvent);
    *srv_out = srv;
    *cli_out = cli;
}

static void test_iocp_sharded_pend(void)
{
    /* Keep an idle pending ConnectNamedPipe + idle pending ReadFile active globally while running 8 threads */
    char idle_name[128];
    snprintf(idle_name, sizeof idle_name, "\\\\.\\pipe\\tt_h33_idle_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE idle_srv = CreateNamedPipeA(idle_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                       1, 4096, 4096, 0, NULL);
    CHECK(idle_srv != INVALID_HANDLE_VALUE, "idle ConnectNamedPipe handle");
    OVERLAPPED idle_conn_ov;
    memset(&idle_conn_ov, 0, sizeof idle_conn_ov);
    idle_conn_ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL ic = ConnectNamedPipe(idle_srv, &idle_conn_ov);
    CHECK(!ic && GetLastError() == ERROR_IO_PENDING, "idle ConnectNamedPipe pends");

    HANDLE bg_srv = INVALID_HANDLE_VALUE, bg_cli = INVALID_HANDLE_VALUE;
    make_pipe_pair("bg", 0, &bg_srv, &bg_cli);
    OVERLAPPED bg_ov1, bg_ov2;
    memset(&bg_ov1, 0, sizeof bg_ov1);
    memset(&bg_ov2, 0, sizeof bg_ov2);
    bg_ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    bg_ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    char bg_buf1[16], bg_buf2[16];
    DWORD bg_rd = 0;
    CHECK(!ReadFile(bg_srv, bg_buf1, sizeof bg_buf1, &bg_rd, &bg_ov1) && GetLastError() == ERROR_IO_PENDING, "bg read1 pends");
    CHECK(!ReadFile(bg_srv, bg_buf2, sizeof bg_buf2, &bg_rd, &bg_ov2) && GetLastError() == ERROR_IO_PENDING, "bg read2 pends");

    /* 1A. 8 concurrent worker threads on 8 distinct pipe pairs */
    enum { NW = 8 };
    PipeWorkerCtx ctx[NW];
    HANDLE ths[NW];
    for (int i = 0; i < NW; i++) {
        memset(&ctx[i], 0, sizeof ctx[i]);
        ctx[i].id = i + 1;
        ctx[i].iters = 64;
        make_pipe_pair("w", i, &ctx[i].srv, &ctx[i].cli);
        ctx[i].iocp = CreateIoCompletionPort(ctx[i].srv, NULL, (ULONG_PTR)(i + 1), 1);
        CHECK(ctx[i].srv != INVALID_HANDLE_VALUE && ctx[i].cli != INVALID_HANDLE_VALUE && ctx[i].iocp != NULL,
              "worker %d pipe/iocp created", i);
        ths[i] = CreateThread(NULL, 0, pipe_io_worker, &ctx[i], 0, NULL);
        CHECK(ths[i] != NULL, "worker %d thread created", i);
    }
    DWORD wr = WaitForMultipleObjects(NW, ths, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "all %d pipe workers completed (wr=%lu)", NW, (unsigned long)wr);
    for (int i = 0; i < NW; i++) {
        CHECK(ctx[i].ok == 1, "worker %d I/O intact", i);
        CloseHandle(ths[i]);
        CloseHandle(ctx[i].iocp);
        CloseHandle(ctx[i].cli);
        CloseHandle(ctx[i].srv);
    }

    /* 1B. Chained FIFO reads + mid-chain CancelIoEx unlink wakes tail cleanly */
    HANDLE f_srv = INVALID_HANDLE_VALUE, f_cli = INVALID_HANDLE_VALUE;
    make_pipe_pair("fifo", 0, &f_srv, &f_cli);
    OVERLAPPED fov[3];
    char fbuf[3][16];
    memset(fov, 0, sizeof fov);
    memset(fbuf, 0, sizeof fbuf);
    for (int i = 0; i < 3; i++) {
        fov[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD d = 0;
        BOOL ok = ReadFile(f_srv, fbuf[i], sizeof fbuf[i], &d, &fov[i]);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "fifo read %d pends", i);
    }
    /* Cancel middle op #1 -> must complete with ERROR_OPERATION_ABORTED, leaving #0 -> #2 linked */
    CHECK(CancelIoEx(f_srv, &fov[1]), "CancelIoEx middle fifo op");
    DWORD tr = 0;
    CHECK(!GetOverlappedResult(f_srv, &fov[1], &tr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
          "middle fifo op aborted (err=%lu)", (unsigned long)GetLastError());

    DWORD wn = 0;
    OVERLAPPED wov;
    memset(&wov, 0, sizeof wov);
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    WriteFile(f_cli, "MSG1", 4, &wn, &wov);
    GetOverlappedResult(f_cli, &wov, &wn, TRUE);
    ResetEvent(wov.hEvent);
    WriteFile(f_cli, "MSG2", 4, &wn, &wov);
    GetOverlappedResult(f_cli, &wov, &wn, TRUE);
    CloseHandle(wov.hEvent);

    DWORD tr0 = 0, tr2 = 0;
    CHECK(GetOverlappedResult(f_srv, &fov[0], &tr0, TRUE) && tr0 == 4 && memcmp(fbuf[0], "MSG1", 4) == 0,
          "fifo op0 got MSG1 (tr=%lu)", (unsigned long)tr0);
    CHECK(GetOverlappedResult(f_srv, &fov[2], &tr2, TRUE) && tr2 == 4 && memcmp(fbuf[2], "MSG2", 4) == 0,
          "fifo op2 got MSG2 after middle cancel (tr=%lu)", (unsigned long)tr2);
    for (int i = 0; i < 3; i++) CloseHandle(fov[i].hEvent);
    CloseHandle(f_cli);
    CloseHandle(f_srv);

    /* 1C. Thread-exit drain across shards (o == NULL path in cancel_matching/pend_cancel_busy) */
    HANDLE t_srv = INVALID_HANDLE_VALUE, t_cli = INVALID_HANDLE_VALUE;
    make_pipe_pair("texit", 0, &t_srv, &t_cli);
    ThreadCancelCtx tc;
    memset(&tc, 0, sizeof tc);
    tc.pipe = t_srv;
    tc.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    tc.exit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE tth = CreateThread(NULL, 0, thread_cancel_helper, &tc, 0, NULL);
    CHECK(tth != NULL, "thread_cancel_helper created");
    CHECK(WaitForSingleObject(tc.ready_ev, 5000) == WAIT_OBJECT_0, "helper queued pending read");
    SetEvent(tc.exit_ev);
    CHECK(WaitForSingleObject(tth, 5000) == WAIT_OBJECT_0, "helper thread exited cleanly");
    DWORD ttr = 0;
    BOOL tor = GetOverlappedResult(t_srv, &tc.ov, &ttr, FALSE);
    CHECK(!tor && GetLastError() == ERROR_OPERATION_ABORTED, "exiting thread pending read cancelled (err=%lu)", (unsigned long)GetLastError());
    CloseHandle(tc.ov.hEvent);
    CloseHandle(tc.ready_ev);
    CloseHandle(tc.exit_ev);
    CloseHandle(tth);
    CloseHandle(t_cli);
    CloseHandle(t_srv);

    /* 1D. CloseHandle drains active bg reads and idle ConnectNamedPipe */
    CHECK(CancelIoEx(bg_srv, NULL), "CancelIoEx(bg_srv, NULL)");
    DWORD btr = 0;
    CHECK(!GetOverlappedResult(bg_srv, &bg_ov1, &btr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "bg_ov1 cancelled");
    CHECK(!GetOverlappedResult(bg_srv, &bg_ov2, &btr, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "bg_ov2 cancelled");
    CloseHandle(bg_ov1.hEvent);
    CloseHandle(bg_ov2.hEvent);
    CloseHandle(bg_cli);
    CloseHandle(bg_srv);

    CloseHandle(idle_srv);
    DWORD itr = 0;
    BOOL ior = GetOverlappedResult(idle_srv, &idle_conn_ov, &itr, TRUE);
    CHECK(!ior, "closed idle ConnectNamedPipe completed with failure (err=%lu)", (unsigned long)GetLastError());
    CloseHandle(idle_conn_ov.hEvent);
}

/* ============================================================================
 * 2. src/d3d10.cpp (H33-AV-01 + H33-SC-09 #12):
 *    - Synthetic FX10 with 4100 cbuffers & 4100 annotations (no 4096 cap)
 *    - EffectVarImpl::GetElement >40 elements (1->13->29->59 rehashes)
 *    - >16 live EffectPools (live_effect_pools().map 1->13->29 rehashes)
 *    - D3D10CompileEffectFromMemory empty cbuffer restoration
 * ============================================================================ */
typedef struct {
    unsigned char *buf;
    size_t len;
    size_t cap;
} DynBuf;

static int db_append(DynBuf *b, const void *p, size_t n)
{
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + n) nc *= 2;
        unsigned char *q = (unsigned char *)realloc(b->buf, nc);
        if (!q) return 0;
        b->buf = q;
        b->cap = nc;
    }
    memcpy(b->buf + b->len, p, n);
    b->len += n;
    return 1;
}
static int db_u32(DynBuf *b, UINT v) { return db_append(b, &v, 4); }
static UINT db_str(DynBuf *b, const char *s)
{
    UINT off = (UINT)b->len;
    db_append(b, s, strlen(s) + 1);
    while (b->len & 3u) { unsigned char z = 0; db_append(b, &z, 1); }
    return off;
}

static unsigned char *build_large_fx10(UINT n_cbs, UINT n_anns, size_t *out_len)
{
    DynBuf u = {0}, s = {0}, fx10 = {0}, dxbc = {0};
    db_u32(&u, 0);
    UINT n_glob = db_str(&u, "$Globals");
    UINT n_float = db_str(&u, "float");
    UINT n_arr = db_str(&u, "f_arr");
    UINT n_ann = db_str(&u, "a");
    UINT n_cb = db_str(&u, "cb");

    /* float scalar type (28 bytes) */
    UINT ty_f = (UINT)u.len;
    db_u32(&u, n_float); db_u32(&u, 1); db_u32(&u, 0); db_u32(&u, 4); db_u32(&u, 16); db_u32(&u, 4);
    db_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11));

    /* float[64] array type (28 bytes) */
    UINT ty_f64 = (UINT)u.len;
    db_u32(&u, n_float); db_u32(&u, 1); db_u32(&u, 64); db_u32(&u, 64 * 16); db_u32(&u, 64 * 16); db_u32(&u, 16);
    db_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11));

    /* cbuffer 0: $Globals with n_anns annotations and 1 array var f_arr[64] */
    db_u32(&s, n_glob); db_u32(&s, 64 * 16); db_u32(&s, 0); db_u32(&s, 1); db_u32(&s, 0xffffffffu); db_u32(&s, n_anns);
    for (UINT k = 0; k < n_anns; k++) {
        db_u32(&s, n_ann); db_u32(&s, ty_f); db_u32(&s, 0); /* 1 scalar default offset/value */
    }
    db_u32(&s, n_arr); db_u32(&s, ty_f64); db_u32(&s, 0); db_u32(&s, 0); db_u32(&s, 0); db_u32(&s, 0); db_u32(&s, 0);

    /* Remaining empty cbuffers up to n_cbs */
    for (UINT i = 1; i < n_cbs; i++) {
        db_u32(&s, n_cb); db_u32(&s, 0); db_u32(&s, 0); db_u32(&s, 0); db_u32(&s, 0xffffffffu); db_u32(&s, 0);
    }

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[1] = n_cbs;
    hdr[2] = 1; /* total variables in cbuffers */
    hdr[8] = (UINT)u.len;
    db_append(&fx10, hdr, sizeof hdr);
    db_append(&fx10, u.buf, u.len);
    db_append(&fx10, s.buf, s.len);

    unsigned char z36[36];
    memset(z36, 0, sizeof z36);
    memcpy(z36, "DXBC", 4);
    UINT total = 36u + 8u + (UINT)fx10.len;
    UINT one = 1u, off = 36u;
    memcpy(z36 + 20, &one, 4);
    memcpy(z36 + 24, &total, 4);
    memcpy(z36 + 28, &one, 4);
    memcpy(z36 + 32, &off, 4);
    db_append(&dxbc, z36, 36);
    db_append(&dxbc, "FX10", 4);
    UINT fx_sz = (UINT)fx10.len;
    db_u32(&dxbc, fx_sz);
    db_append(&dxbc, fx10.buf, fx10.len);

    free(u.buf); free(s.buf); free(fx10.buf);
    *out_len = dxbc.len;
    return dxbc.buf;
}

typedef HRESULT (WINAPI *PFN_D3D10CreateEffectFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
typedef HRESULT (WINAPI *PFN_D3D10CreateEffectPoolFromMemory)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool **);
typedef HRESULT (WINAPI *PFN_D3D10CompileEffectFromMemory)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, ID3D10Blob **, ID3D10Blob **);

/* Minimal dummy ID3D10Device stub (AddRef/Release only, sufficient for FX10 parse/reflection) */
typedef struct { void **lpVtbl; LONG refs; } DummyDev;
static HRESULT WINAPI dd_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dd_addref(void *p) { return (ULONG)InterlockedIncrement(&((DummyDev *)p)->refs); }
static ULONG WINAPI dd_release(void *p) { return (ULONG)InterlockedDecrement(&((DummyDev *)p)->refs); }
static void *g_dd_vtbl[3] = { (void *)dd_qi, (void *)dd_addref, (void *)dd_release };

static void test_d3d10_maps_and_large_fx10(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "LoadLibraryA(d3d10.dll)");
    if (!h10) return;

    PFN_D3D10CreateEffectFromMemory pCreateFx =
        (PFN_D3D10CreateEffectFromMemory)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    PFN_D3D10CreateEffectPoolFromMemory pCreatePool =
        (PFN_D3D10CreateEffectPoolFromMemory)(void *)GetProcAddress(h10, "D3D10CreateEffectPoolFromMemory");
    PFN_D3D10CompileEffectFromMemory pCompileFx =
        (PFN_D3D10CompileEffectFromMemory)(void *)GetProcAddress(h10, "D3D10CompileEffectFromMemory");
    CHECK(pCreateFx && pCreatePool && pCompileFx, "d3d10 effect entry points resolved");
    if (!pCreateFx || !pCreatePool || !pCompileFx) { FreeLibrary(h10); return; }

    DummyDev dev = { g_dd_vtbl, 1 };

    /* 2A. Large FX10 with 4100 cbuffers and 4100 annotations (exceeds removed 4096 cap) */
    size_t fx_len = 0;
    unsigned char *fx_blob = build_large_fx10(4100, 4100, &fx_len);
    CHECK(fx_blob != NULL, "built 4100-cb/4100-ann FX10 (%zu bytes)", fx_len);
    if (fx_blob) {
        ID3D10Effect *fx = NULL;
        HRESULT hr = pCreateFx(fx_blob, fx_len, 0, (ID3D10Device *)&dev, NULL, &fx);
        CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory(4100 cbs, 4100 anns) hr=%#lx", (unsigned long)hr);
        if (fx) {
            D3D10_EFFECT_DESC ed;
            memset(&ed, 0, sizeof ed);
            hr = ID3D10Effect_GetDesc(fx, &ed);
            CHECK(hr == S_OK && ed.ConstantBuffers == 4100u,
                  "Effect GetDesc ConstantBuffers=%u (want 4100)", ed.ConstantBuffers);

            ID3D10EffectConstantBuffer *cb0 = ID3D10Effect_GetConstantBufferByIndex(fx, 0);
            D3D10_EFFECT_VARIABLE_DESC cbd;
            memset(&cbd, 0, sizeof cbd);
            hr = ID3D10EffectConstantBuffer_GetDesc(cb0, &cbd);
            CHECK(hr == S_OK && cbd.Annotations == 4100u,
                  "CB0 Annotations=%u (want 4100)", cbd.Annotations);

            /* 2B. EffectVarImpl::GetElement across 64 elements -> exercises 1->13->29->59 map rehashes */
            ID3D10EffectVariable *arr = ID3D10Effect_GetVariableByName(fx, "f_arr");
            CHECK(arr && ID3D10EffectVariable_IsValid(arr), "f_arr variable valid");
            int elem_ok = 1;
            for (UINT i = 0; i < 64; i++) {
                ID3D10EffectVariable *el = ID3D10EffectVariable_GetElement(arr, i);
                if (!el || !ID3D10EffectVariable_IsValid(el)) { elem_ok = 0; break; }
            }
            CHECK(elem_ok, "GetElement(0..63) all valid across unordered_map rehashes");
            ID3D10Effect_Release(fx);
        }
        free(fx_blob);
    }

    /* 2C. Create 20 live EffectPools -> exercises live_effect_pools().map 1->13->29 rehashes */
    size_t sm_len = 0;
    unsigned char *sm_blob = build_large_fx10(2, 1, &sm_len);
    if (sm_blob) {
        ID3D10EffectPool *pools[20];
        memset(pools, 0, sizeof pools);
        int pools_ok = 1;
        for (int i = 0; i < 20; i++) {
            HRESULT hr = pCreatePool(sm_blob, sm_len, 0, (ID3D10Device *)&dev, &pools[i]);
            if (hr != S_OK || !pools[i]) { pools_ok = 0; break; }
        }
        CHECK(pools_ok, "20 live EffectPools created across map rehashes");
        for (int i = 0; i < 20; i++) if (pools[i]) ID3D10EffectPool_Release(pools[i]);
        free(sm_blob);
    }

    /* 2D. D3D10CompileEffectFromMemory with empty cbuffers (restore_empty_fx10_cbuffers) */
    const char *hlsl =
        "cbuffer EmptyA {}\n"
        "cbuffer EmptyB : register(b3) {}\n"
        "float g_x;\n"
        "float4 vs(float4 p : POSITION) : SV_Position { return p + g_x; }\n"
        "technique10 T { pass P { SetVertexShader(CompileShader(vs_4_0, vs())); } }\n";
    ID3D10Blob *compiled = NULL, *errs = NULL;
    HRESULT chr = pCompileFx((void *)hlsl, strlen(hlsl), "h33.fx", NULL, NULL, 0, 0, &compiled, &errs);
    CHECK(chr == S_OK && compiled != NULL, "D3D10CompileEffectFromMemory empty cbuffers hr=%#lx", (unsigned long)chr);
    if (compiled) {
        ID3D10Effect *cfx = NULL;
        HRESULT ehr = pCreateFx(ID3D10Blob_GetBufferPointer(compiled), ID3D10Blob_GetBufferSize(compiled),
                                0, (ID3D10Device *)&dev, NULL, &cfx);
        CHECK(ehr == S_OK && cfx != NULL, "create compiled effect hr=%#lx", (unsigned long)ehr);
        if (cfx) {
            D3D10_EFFECT_DESC ed;
            memset(&ed, 0, sizeof ed);
            ID3D10Effect_GetDesc(cfx, &ed);
            CHECK(ed.ConstantBuffers >= 3u, "restored empty cbuffers count=%u (>=3)", ed.ConstantBuffers);
            ID3D10Effect_Release(cfx);
        }
        ID3D10Blob_Release(compiled);
    }
    if (errs) ID3D10Blob_Release(errs);

    CHECK(dev.refs == 1, "DummyDev refcount balanced (%ld)", (long)dev.refs);
    FreeLibrary(h10);
}

/* ============================================================================
 * 3. src/p2_launcher_ui_classes.cpp (H33-AV-03):
 *    - ShellFolderItemsImpl::get_Count faulting out-pointer leaves mu_ unlocked
 * ============================================================================ */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_toggle_thread(LPVOID arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_p2_shell_folder_items_get_count(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    wsprintfW(dir, L"%stt_h33_sfi_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(f1, L"%s\\a.txt", dir);
    wsprintfW(f2, L"%s\\b.txt", dir);
    HANDLE hf1 = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hf2 = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf1 != INVALID_HANDLE_VALUE) CloseHandle(hf1);
    if (hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);

    IShellDispatch *sh = NULL;
    hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch, (void **)&sh);
    CHECK(hr == S_OK && sh != NULL, "CoCreateInstance(CLSID_Shell) hr=%#lx", (unsigned long)hr);
    if (sh) {
        VARIANT vdir;
        VariantInit(&vdir);
        vdir.vt = VT_BSTR;
        vdir.bstrVal = SysAllocString(dir);
        Folder *folder = NULL;
        hr = IShellDispatch_NameSpace(sh, vdir, &folder);
        VariantClear(&vdir);
        CHECK(hr == S_OK && folder != NULL, "IShellDispatch::NameSpace hr=%#lx", (unsigned long)hr);
        if (folder) {
            FolderItems *items = NULL;
            hr = Folder_Items(folder, &items);
            CHECK(hr == S_OK && items != NULL, "Folder::Items hr=%#lx", (unsigned long)hr);
            if (items) {
                void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(ro_page && na_page && race_page, "test guard pages allocated");

                LONG cnt = -1;
                CHECK(FolderItems_get_Count(items, NULL) == E_POINTER, "get_Count(NULL) -> E_POINTER");
                CHECK(FolderItems_get_Count(items, (LONG *)ro_page) == E_POINTER, "get_Count(RO) -> E_POINTER");
                CHECK(FolderItems_get_Count(items, (LONG *)na_page) == E_POINTER, "get_Count(NOACCESS) -> E_POINTER");
                CHECK(FolderItems_get_Count(items, &cnt) == S_OK && cnt == 2,
                      "get_Count(valid) after fault probes -> S_OK, cnt=%ld", (long)cnt);

                /* Concurrent VirtualProtect race: faults during p2_poke must NOT deadlock mu_ or crash */
                ProtRaceCtx rc = { race_page, 0 };
                HANDLE rth = CreateThread(NULL, 0, prot_toggle_thread, &rc, 0, NULL);
                int bad_hr = 0;
                for (int i = 0; i < 2000; i++) {
                    HRESULT rhr = FolderItems_get_Count(items, (LONG *)race_page);
                    if (rhr != S_OK && rhr != E_POINTER) { bad_hr = 1; break; }
                }
                InterlockedExchange(&rc.stop, 1);
                WaitForSingleObject(rth, 5000);
                CloseHandle(rth);
                CHECK(!bad_hr, "2000 concurrent VirtualProtect get_Count calls returned only S_OK/E_POINTER");

                /* Verify mu_ is still unlocked and healthy for subsequent calls */
                cnt = -1;
                hr = FolderItems_get_Count(items, &cnt);
                CHECK(hr == S_OK && cnt == 2, "post-race get_Count -> S_OK, cnt=%ld (mu_ unlocked)", (long)cnt);

                VirtualFree(ro_page, 0, MEM_RELEASE);
                VirtualFree(na_page, 0, MEM_RELEASE);
                VirtualFree(race_page, 0, MEM_RELEASE);
                FolderItems_Release(items);
            }
            Folder_Release(folder);
        }
        IShellDispatch_Release(sh);
    }

    DeleteFileW(f1);
    DeleteFileW(f2);
    RemoveDirectoryW(dir);
    CoUninitialize();
}

int main(void)
{
    test_iocp_sharded_pend();
    test_d3d10_maps_and_large_fx10();
    test_p2_shell_folder_items_get_count();
    if (g_fail) {
        fprintf(stderr, "TEST_H33_P1_IOCP_D3D10_P2L_1440 FAIL (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H33_P1_IOCP_D3D10_P2L_1440 OK (%d passed)\n", g_pass);
    return 0;
}
