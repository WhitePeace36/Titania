/* Wave 988 regression test: Deep Audit #11 Part 2 (Pipe / FileLock / OpenGL / D3DKMT P0/P1 Hardening) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <GL/glext.h>
#include <GL/wglext.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;

#define ST_SUCCESS           ((NTSTATUS)0x00000000)
#define ST_PENDING           ((NTSTATUS)0x00000103)
#define ST_ACCESS_VIOLATION  ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE    ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_CANCELLED         ((NTSTATUS)0xC0000120)

typedef NTSTATUS (WINAPI *pNtOpenFile_t)(HANDLE *, DWORD, OA *, IOSB *, DWORD, DWORD);
typedef NTSTATUS (WINAPI *pNtFsControlFile_t)(HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, IOSB *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtLockFile_t)(HANDLE, HANDLE, void *, void *, IOSB *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtCancelIoFileEx_t)(HANDLE, IOSB *, IOSB *);

static pNtOpenFile_t pNtOpenFile;
static pNtFsControlFile_t pNtFsControlFile;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtLockFile_t pNtLockFile;
static pNtCancelIoFileEx_t pNtCancelIoFileEx;

/* ---- 1. FSCTL_PIPE_WAIT 32-bit integer overflow ---- */
static void test_fsctl_pipe_wait_overflow(void)
{
    WCHAR path[] = L"\\Device\\NamedPipe\\";
    USTR u = { (USHORT)(sizeof(path) - sizeof(WCHAR)), (USHORT)sizeof(path), path };
    OA oa = { sizeof(oa), NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB iosb = {0};
    HANDLE dir = NULL;
    NTSTATUS st = pNtOpenFile(&dir, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
    CHECK(st == ST_SUCCESS && dir != NULL);
    if (st != ST_SUCCESS || !dir) return;

    BYTE buf[20];
    memset(buf, 0, sizeof buf);
    *(ULONG *)(buf + 8) = 0xFFFFFFF0u; /* 16 + nl wraps to 0 on 32-bit ULONG */
    st = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018u /* FSCTL_PIPE_WAIT */, buf, 16, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER);

    *(ULONG *)(buf + 8) = 0xFFFFFFFEu;
    st = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018u, buf, 16, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER);

    *(ULONG *)(buf + 8) = 3u; /* odd byte length */
    st = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018u, buf, 18, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER);

    *(ULONG *)(buf + 8) = 4u; /* exceeds inl - 14 */
    st = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018u, buf, 16, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER);

    st = pNtFsControlFile(dir, NULL, NULL, NULL, &iosb, 0x110018u, buf, 12, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER);

    CloseHandle(dir);
}

/* ---- 2, 3, 4. Pipe unmapped overlapped buffer, message truncation & FilePipeLocalInformation race ---- */
struct pipe_race_ctx {
    HANDLE client;
    volatile LONG stop;
    volatile LONG bad_avail;
};

static DWORD WINAPI pipe_localinfo_thread(void *arg)
{
    struct pipe_race_ctx *ctx = (struct pipe_race_ctx *)arg;
    ULONG info[10];
    IOSB iosb;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        memset(info, 0, sizeof info);
        NTSTATUS st = pNtQueryInformationFile(ctx->client, &iosb, info, sizeof info, 24 /* FilePipeLocalInformation */);
        if (st == ST_SUCCESS && info[5] > 0x01000000u) {
            InterlockedIncrement(&ctx->bad_avail);
            break;
        }
    }
    return 0;
}

static void test_pipe_msg_unmap_and_race(void)
{
    char pname[96];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\titania_w988_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  2, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE);
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL));

    /* Bug 3: overlapped message read into buffer unmapped before server writes (hits tt_poke_copy on reaper thread) */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL);
    if (page) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL ok = ReadFile(cli, page, 16, &got, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
        CHECK(VirtualFree(page, 0, MEM_RELEASE));

        char msg[64];
        memset(msg, 'A', sizeof msg);
        DWORD wr = 0;
        OVERLAPPED wov;
        memset(&wov, 0, sizeof wov);
        wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!WriteFile(srv, msg, sizeof msg, &wr, &wov)) {
            if (GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(srv, &wov, &wr, TRUE);
        }
        CloseHandle(wov.hEvent);

        CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
        DWORD rbytes = 0;
        BOOL ro = GetOverlappedResult(cli, &ov, &rbytes, FALSE);
        CHECK(!ro && (NTSTATUS)ov.Internal == ST_ACCESS_VIOLATION);
        CloseHandle(ov.hEvent);

        /* Preserved dequeued message must still be readable intact after tt_poke_copy fault */
        char saved[64];
        memset(saved, 0, sizeof saved);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        rbytes = 0;
        ro = ReadFile(cli, saved, sizeof saved, &rbytes, &ov);
        if (!ro && GetLastError() == ERROR_IO_PENDING) ro = GetOverlappedResult(cli, &ov, &rbytes, TRUE);
        CHECK(ro && rbytes == sizeof saved && saved[0] == 'A' && saved[63] == 'A');
        CloseHandle(ov.hEvent);
    }

    /* Bug 2 + Bug 4: rapid small-buffer message reads (creating/clearing p->left) + concurrent FilePipeLocalInformation */
    struct pipe_race_ctx rctx = { cli, 0, 0 };
    HANDLE qth = CreateThread(NULL, 0, pipe_localinfo_thread, &rctx, 0, NULL);
    CHECK(qth != NULL);

    HANDLE rev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int iter = 0; iter < 150; iter++) {
        char out[64];
        memset(out, (char)('a' + (iter % 26)), sizeof out);
        OVERLAPPED wov = {0};
        wov.hEvent = wev;
        DWORD wr = 0;
        if (!WriteFile(srv, out, 48, &wr, &wov)) {
            if (GetLastError() == ERROR_IO_PENDING) CHECK(GetOverlappedResult(srv, &wov, &wr, TRUE));
            else CHECK(0);
        }
        /* Read 48-byte message in 12-byte chunks -> populates and drains p->left */
        int total = 0;
        while (total < 48) {
            char in[12];
            OVERLAPPED rov = {0};
            rov.hEvent = rev;
            DWORD rd = 0;
            BOOL ok = ReadFile(cli, in, sizeof in, &rd, &rov);
            if (!ok) {
                DWORD e = GetLastError();
                if (e == ERROR_IO_PENDING || e == ERROR_MORE_DATA) {
                    ok = GetOverlappedResult(cli, &rov, &rd, TRUE);
                    if (!ok) e = GetLastError();
                }
                if (!ok) CHECK(e == ERROR_MORE_DATA);
            }
            CHECK(rd == 12);
            if (rd == 0) break;
            for (DWORD j = 0; j < rd; j++) CHECK(in[j] == out[0]);
            total += (int)rd;
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    if (qth) { WaitForSingleObject(qth, 3000); CloseHandle(qth); }
    CHECK(rctx.bad_avail == 0);

    /* Bug 2: server closes while client issues a message read -> clean EOF (no negative-range crash) */
    CloseHandle(srv);
    {
        char in[16];
        OVERLAPPED rov = {0};
        rov.hEvent = rev;
        DWORD rd = 0;
        BOOL ok = ReadFile(cli, in, sizeof in, &rd, &rov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(cli, &rov, &rd, TRUE);
        CHECK(!ok && (GetLastError() == ERROR_BROKEN_PIPE || GetLastError() == ERROR_PIPE_NOT_CONNECTED));
    }
    CloseHandle(rev);
    CloseHandle(wev);
    CloseHandle(cli);
}

/* ---- 5. NtLockFile: pinned event, tt_poke IOSB, synchronized CancelIoEx/CloseHandle ---- */
static void test_ntlockfile_cancel_close(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0);
    snprintf(path, sizeof path, "%stitania_w988_lock_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE);
    if (h1 == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    char data[128] = {0};
    CHECK(WriteFile(h1, data, sizeof data, &wr, NULL));
    CHECK(LockFile(h1, 0, 0, 64, 0));

    /* 5A: unmapped IO_STATUS_BLOCK + closed/reused HANDLE ev + CancelIoEx */
    HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE);
    if (h2 != INVALID_HANDLE_VALUE) {
        void *io_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev1_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev1, GetCurrentProcess(), &ev1_dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        LARGE_INTEGER off = {{0, 0}}, len = {{64, 0}};
        NTSTATUS st = pNtLockFile(h2, ev1, NULL, NULL, (IOSB *)io_page, &off, &len, 0, FALSE, TRUE);
        CHECK(st == ST_PENDING);

        /* Close ev1 and immediately create ev2 to provoke handle-value recycling; unmap io_page */
        CloseHandle(ev1);
        HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(VirtualFree(io_page, 0, MEM_RELEASE));

        IOSB ciosb = {0};
        st = pNtCancelIoFileEx(h2, (IOSB *)io_page, &ciosb);
        CHECK(st == ST_SUCCESS);
        /* Pinned ev1 object must be signaled by completion, recycled ev2 must NOT be signaled */
        CHECK(WaitForSingleObject(ev1_dup, 0) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(ev2, 0) == WAIT_TIMEOUT);

        CloseHandle(ev1_dup);
        CloseHandle(ev2);
        CloseHandle(h2);
    }

    /* 5B: stress CancelIoEx and CloseHandle synchronization (iosb must be finalized BEFORE return) */
    for (int i = 0; i < 60; i++) {
        HANDLE hov = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hov != INVALID_HANDLE_VALUE);
        if (hov == INVALID_HANDLE_VALUE) break;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        IOSB iosb;
        iosb.Status = (NTSTATUS)0x12345678;
        iosb.Information = 0xDEAD;
        LARGE_INTEGER off = {{0, 0}}, len = {{64, 0}};
        NTSTATUS st = pNtLockFile(hov, ev, NULL, NULL, &iosb, &off, &len, 0, FALSE, TRUE);
        CHECK(st == ST_PENDING);
        if (i & 1) {
            CHECK(CancelIoEx(hov, (LPOVERLAPPED)&iosb));
            /* Because tt_flocks_cancel waits for in-flight completion, iosb & ev are already completed! */
            CHECK(iosb.Status == ST_CANCELLED);
            CHECK(iosb.Information == 0);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
            CloseHandle(hov);
        } else {
            CloseHandle(hov);
            /* Last CloseHandle ends the request & waits for lock_waiter before returning: STATUS_RANGE_NOT_LOCKED, as Windows 11 26100 says to
             * this very line (own-tests/classified.tsv, x64 and x86; run6 sweep120 lastclose.LockFileEx.event), not STATUS_CANCELLED */
            CHECK(iosb.Status == (NTSTATUS)0xC000007E);
            CHECK(iosb.Information == 0);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        }
        CloseHandle(ev);
    }

    UnlockFile(h1, 0, 0, 64, 0);
    CloseHandle(h1);
    DeleteFileA(path);
}

/* ---- 6 & 7. OpenGL wglGetPixelFormatAttribfvARB bounds/NULL & glDebugMessageCallback delete stress ---- */
static volatile LONG g_gl_dbg_hits;
static void APIENTRY w988_gl_dbg(GLenum src, GLenum type, GLuint id, GLenum sev, GLsizei len, const GLchar *msg, const void *user)
{
    (void)src; (void)type; (void)sev; (void)len; (void)msg;
    if (id == 98801 && user == (const void *)(uintptr_t)0x988u)
        InterlockedIncrement(&g_gl_dbg_hits);
}

static void test_opengl_hardening(void)
{
    WNDCLASSA wc = {0};
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "TitaniaW988GL";
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "TitaniaW988GL", "w988", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    if (!w) return;
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int fmt = ChoosePixelFormat(dc, &pfd);
    CHECK(fmt > 0);
    CHECK(SetPixelFormat(dc, fmt, &pfd));
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc != NULL);
    if (!rc) { ReleaseDC(w, dc); DestroyWindow(w); return; }
    CHECK(wglMakeCurrent(dc, rc));

    PFNWGLGETPIXELFORMATATTRIBFVARBPROC pAttribfv =
        (PFNWGLGETPIXELFORMATATTRIBFVARBPROC)wglGetProcAddress("wglGetPixelFormatAttribfvARB");
    PFNWGLGETPIXELFORMATATTRIBIVARBPROC pAttribiv =
        (PFNWGLGETPIXELFORMATATTRIBIVARBPROC)wglGetProcAddress("wglGetPixelFormatAttribivARB");
    PFNWGLCREATECONTEXTATTRIBSARBPROC pCreateAttribs =
        (PFNWGLCREATECONTEXTATTRIBSARBPROC)wglGetProcAddress("wglCreateContextAttribsARB");
    PFNGLDEBUGMESSAGECALLBACKPROC pDbgCb =
        (PFNGLDEBUGMESSAGECALLBACKPROC)wglGetProcAddress("glDebugMessageCallback");
    PFNGLDEBUGMESSAGEINSERTPROC pDbgInsert =
        (PFNGLDEBUGMESSAGEINSERTPROC)wglGetProcAddress("glDebugMessageInsert");

    CHECK(pAttribfv != NULL && pAttribiv != NULL);
    if (pAttribfv && pAttribiv) {
        int attrs[2] = { WGL_NUMBER_PIXEL_FORMATS_ARB, WGL_COLOR_BITS_ARB };
        int iv[2] = { 0, 0 };
        float fv[2] = { 0.0f, 0.0f };

        /* Bug 7: NULL vals, NULL attrs, and huge n (previously NULL deref or 4GB OOM terminate) */
        SetLastError(0);
        CHECK(!pAttribfv(dc, 1, 0, 1, attrs, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pAttribfv(dc, 1, 0, 1, NULL, fv) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pAttribfv(dc, 1, 0, 0x40000000u, attrs, fv) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pAttribfv(dc, 1, 0, 0xFFFFFFFFu, attrs, fv) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pAttribiv(dc, 1, 0, 0x40000000u, attrs, iv) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Valid call still matches iv */
        CHECK(pAttribiv(dc, 1, 0, 2, attrs, iv));
        CHECK(pAttribfv(dc, 1, 0, 2, attrs, fv));
        CHECK(iv[0] > 0 && fv[0] == (float)iv[0] && fv[1] == (float)iv[1]);
    }

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);

    /* Bug 6: register glDebugMessageCallback and delete context repeatedly (while current & detached) */
    for (int i = 0; i < 24; i++) {
        int ca[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
            WGL_CONTEXT_MINOR_VERSION_ARB, 2,
            WGL_CONTEXT_FLAGS_ARB, WGL_CONTEXT_DEBUG_BIT_ARB,
            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB,
            0
        };
        HGLRC drc = pCreateAttribs ? pCreateAttribs(dc, NULL, ca) : NULL;
        if (!drc) drc = wglCreateContext(dc);
        CHECK(drc != NULL);
        if (!drc) break;
        CHECK(wglMakeCurrent(dc, drc));
        if (pDbgCb) {
            glEnable(GL_DEBUG_OUTPUT);
            pDbgCb(w988_gl_dbg, (const void *)(uintptr_t)0x988u);
            if (pDbgInsert)
                pDbgInsert(GL_DEBUG_SOURCE_APPLICATION, GL_DEBUG_TYPE_OTHER, 98801, GL_DEBUG_SEVERITY_NOTIFICATION, -1, "w988");
            glFinish();
        }
        if (i & 1) wglMakeCurrent(NULL, NULL);
        CHECK(wglDeleteContext(drc));
    }

    ReleaseDC(w, dc);
    DestroyWindow(w);
}

/* ---- 8. D3DKMTWaitForSynchronizationObjectFromCpu concurrent destroy wakeup ---- */
typedef NTSTATUS (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID;
typedef struct { UINT hAdapter; KMT_LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2;
typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAITSYNC_CPU;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNALSYNC_CPU;

struct kmt_wait_args {
    kmt_fn wait_fn;
    UINT hDevice;
    UINT hSync;
    UINT64 target;
    volatile LONG started;
    NTSTATUS result;
};

static DWORD WINAPI kmt_wait_thread(void *arg)
{
    struct kmt_wait_args *a = (struct kmt_wait_args *)arg;
    UINT hs[1] = { a->hSync };
    UINT64 vals[1] = { a->target };
    KMT_WAITSYNC_CPU w = {0};
    w.hDevice = a->hDevice;
    w.ObjectCount = 1;
    w.ObjectHandleArray = hs;
    w.FenceValueArray = vals;
    w.hAsyncEvent = NULL;
    w.Flags = 0;
    InterlockedExchange(&a->started, 1);
    a->result = a->wait_fn(&w);
    return 0;
}

static void test_d3dkmt_wait_destroy(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL);
    if (!gdi) return;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCloseAd = (kmt_fn)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateSync2 = (kmt_fn)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pWaitCpu = (kmt_fn)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    kmt_fn pSignalCpu = (kmt_fn)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    CHECK(pEnum && pCreateDev && pDestroyDev && pCloseAd && pCreateSync2 && pDestroySync && pWaitCpu && pSignalCpu);
    if (!pEnum || !pCreateDev || !pDestroyDev || !pCreateSync2 || !pDestroySync || !pWaitCpu || !pSignalCpu) return;

    KMT_ENUMADAPTERS ea = {0};
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters > 0);
    if (ea.NumAdapters == 0) return;
    UINT hAdapter = ea.Adapters[0].hAdapter;

    /* Case 8A: concurrent D3DKMTDestroySynchronizationObject wakes blocked CPU waiter */
    {
        KMT_CREATEDEVICE cd = {0};
        cd.hAdapter = hAdapter;
        CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);

        KMT_CREATESYNC2 cs = {0};
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0);

        struct kmt_wait_args wa = { pWaitCpu, cd.hDevice, cs.hSyncObject, 10, 0, (NTSTATUS)0x12345678 };
        HANDLE th = CreateThread(NULL, 0, kmt_wait_thread, &wa, 0, NULL);
        CHECK(th != NULL);
        while (!InterlockedCompareExchange(&wa.started, 0, 0)) Sleep(1);
        Sleep(30);

        KMT_DESTROYSYNC ds = { cs.hSyncObject };
        CHECK(pDestroySync(&ds) == ST_SUCCESS);

        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        CHECK(wa.result == ST_INVALID_HANDLE);
        CloseHandle(th);

        KMT_DESTROYDEVICE dd = { cd.hDevice };
        CHECK(pDestroyDev(&dd) == ST_SUCCESS);
    }

    /* Case 8B: concurrent D3DKMTDestroyDevice wakes blocked CPU waiter */
    {
        KMT_CREATEDEVICE cd = {0};
        cd.hAdapter = hAdapter;
        CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);

        KMT_CREATESYNC2 cs = {0};
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0);

        struct kmt_wait_args wa = { pWaitCpu, cd.hDevice, cs.hSyncObject, 10, 0, (NTSTATUS)0x12345678 };
        HANDLE th = CreateThread(NULL, 0, kmt_wait_thread, &wa, 0, NULL);
        CHECK(th != NULL);
        while (!InterlockedCompareExchange(&wa.started, 0, 0)) Sleep(1);
        Sleep(30);

        KMT_DESTROYDEVICE dd = { cd.hDevice };
        CHECK(pDestroyDev(&dd) == ST_SUCCESS);

        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        CHECK(wa.result == ST_INVALID_HANDLE);
        CloseHandle(th);
    }

    /* Case 8C: normal signal still wakes blocked CPU waiter with STATUS_SUCCESS */
    {
        KMT_CREATEDEVICE cd = {0};
        cd.hAdapter = hAdapter;
        CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);

        KMT_CREATESYNC2 cs = {0};
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5;
        cs.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0);

        struct kmt_wait_args wa = { pWaitCpu, cd.hDevice, cs.hSyncObject, 5, 0, (NTSTATUS)0x12345678 };
        HANDLE th = CreateThread(NULL, 0, kmt_wait_thread, &wa, 0, NULL);
        CHECK(th != NULL);
        while (!InterlockedCompareExchange(&wa.started, 0, 0)) Sleep(1);
        Sleep(20);

        UINT hs[1] = { cs.hSyncObject };
        UINT64 vals[1] = { 5 };
        KMT_SIGNALSYNC_CPU sig = { cd.hDevice, 1, hs, vals, 0 };
        CHECK(pSignalCpu(&sig) == ST_SUCCESS);

        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
        CHECK(wa.result == ST_SUCCESS);
        CloseHandle(th);

        KMT_DESTROYDEVICE dd = { cd.hDevice };
        CHECK(pDestroyDev(&dd) == ST_SUCCESS);
    }

    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER ca = { ea.Adapters[i].hAdapter };
        pCloseAd(&ca);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtOpenFile = (pNtOpenFile_t)GetProcAddress(nt, "NtOpenFile");
    pNtFsControlFile = (pNtFsControlFile_t)GetProcAddress(nt, "NtFsControlFile");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)GetProcAddress(nt, "NtQueryInformationFile");
    pNtLockFile = (pNtLockFile_t)GetProcAddress(nt, "NtLockFile");
    pNtCancelIoFileEx = (pNtCancelIoFileEx_t)GetProcAddress(nt, "NtCancelIoFileEx");
    CHECK(pNtOpenFile && pNtFsControlFile && pNtQueryInformationFile && pNtLockFile && pNtCancelIoFileEx);

    test_fsctl_pipe_wait_overflow();
    test_pipe_msg_unmap_and_race();
    test_ntlockfile_cancel_close();
    test_opengl_hardening();
    test_d3dkmt_wait_destroy();

    if (fails) {
        printf("WAVE_988 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_988 OK\n");
    return 0;
}
