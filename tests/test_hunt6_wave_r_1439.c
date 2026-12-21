/*
 * Wave R (1439) regression tests:
 *  1. Winsock recv / WSARecv / overlapped WSARecv into untouched PE .bss COW pages (PAGE_WRITECOPY)
 *     + negative check that PAGE_READONLY still fails with WSAEFAULT.
 *  2. getsockopt *len single-snapshot TOCTOU hardening (concurrent *len flipper near PAGE_NOACCESS).
 *  3. esent.dll JetBackupInstanceW / JetRestoreInstanceW symlink & non-dir hardening.
 *  4. Named pipe Dekker wake on overlapped ConnectNamedPipe + alertable sync pipe APC wakeup.
 *  5. ole32 CoGetMarshalSizeMax & mfreadwrite MFCreateSourceReaderFromMediaSource fault-safe vtable probes.
 *  6. VirtualAlloc(MEM_WRITE_WATCH) + GetWriteWatch / ResetWriteWatch smoke test.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- 1. Winsock COW .bss EFAULT fix ---- */

/* Untouched static .bss buffers mapped as MEM_IMAGE PAGE_WRITECOPY (PROT_READ until faulted). */
static unsigned char g_bss_recv[32768];
static unsigned char g_bss_wsarecv[16384];
static unsigned char g_bss_ovrecv[16384];

static int make_tcp_pair(SOCKET *srv, SOCKET *cli)
{
    *srv = INVALID_SOCKET;
    *cli = INVALID_SOCKET;
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(l, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(l, 4) != 0) {
        closesocket(l);
        return 0;
    }
    int sl = sizeof sa;
    if (getsockname(l, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(l);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) {
        closesocket(l);
        return 0;
    }
    if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) {
        closesocket(c);
        closesocket(l);
        return 0;
    }
    SOCKET s = accept(l, NULL, NULL);
    closesocket(l);
    if (s == INVALID_SOCKET) {
        closesocket(c);
        return 0;
    }
    *srv = s;
    *cli = c;
    return 1;
}

static int send_all_bytes(SOCKET s, const unsigned char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, (const char *)(buf + off), len - off, 0);
        if (n <= 0) return 0;
        off += n;
    }
    return 1;
}

static void test_ws2_cow_bss_recv(void)
{
    SOCKET s, c;
    CHECK(make_tcp_pair(&s, &c), "make_tcp_pair for COW .bss recv");
    if (s == INVALID_SOCKET) return;

    unsigned char pat[16384];
    for (int i = 0; i < (int)sizeof pat; i++)
        pat[i] = (unsigned char)((i * 131 + 17) & 0xFF);

    /* Confirm page 1 of g_bss_recv is in MEM_IMAGE before touching it */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T q = VirtualQuery(g_bss_recv + 4096, &mbi, sizeof mbi);
    CHECK(q >= sizeof mbi && mbi.Type == MEM_IMAGE, "g_bss_recv+4096 is MEM_IMAGE (type=%#lx)", (unsigned long)mbi.Type);

    /* Touch only byte 0 (leaving pages 1..7 untouched PAGE_WRITECOPY, matching tests/schannel.c) */
    g_bss_recv[0] = 0;
    CHECK(send_all_bytes(s, pat, (int)sizeof pat), "send 16KiB for recv()");
    int got = 0;
    while (got < (int)sizeof pat) {
        int r = recv(c, (char *)(g_bss_recv + got), (int)sizeof g_bss_recv - got, 0);
        if (r <= 0) {
            CHECK(0, "recv into COW .bss failed at off=%d r=%d wsa=%d", got, r, WSAGetLastError());
            break;
        }
        got += r;
    }
    CHECK(got == (int)sizeof pat && memcmp(g_bss_recv, pat, sizeof pat) == 0,
          "recv() 16KiB into untouched COW .bss exact match (got=%d)", got);

    /* Sync WSARecv directly into completely untouched g_bss_wsarecv */
    CHECK(send_all_bytes(s, pat, (int)sizeof pat), "send 16KiB for WSARecv()");
    got = 0;
    while (got < (int)sizeof pat) {
        WSABUF wb = { (ULONG)(sizeof g_bss_wsarecv - (size_t)got), (char *)(g_bss_wsarecv + got) };
        DWORD recvd = 0, flags = 0;
        int rc = WSARecv(c, &wb, 1, &recvd, &flags, NULL, NULL);
        if (rc != 0 || recvd == 0) {
            CHECK(0, "WSARecv into COW .bss failed at off=%d rc=%d wsa=%d", got, rc, WSAGetLastError());
            break;
        }
        got += (int)recvd;
    }
    CHECK(got == (int)sizeof pat && memcmp(g_bss_wsarecv, pat, sizeof pat) == 0,
          "WSARecv() 16KiB into untouched COW .bss exact match (got=%d)", got);

    /* Overlapped WSARecv into completely untouched g_bss_ovrecv */
    CHECK(send_all_bytes(s, pat, (int)sizeof pat), "send 16KiB for overlapped WSARecv()");
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    got = 0;
    while (got < (int)sizeof pat) {
        ResetEvent(ev);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        WSABUF wb = { (ULONG)(sizeof g_bss_ovrecv - (size_t)got), (char *)(g_bss_ovrecv + got) };
        DWORD recvd = 0, flags = 0;
        int rc = WSARecv(c, &wb, 1, &recvd, &flags, &ov, NULL);
        if (rc == SOCKET_ERROR) {
            int e = WSAGetLastError();
            if (e != WSA_IO_PENDING) {
                CHECK(0, "overlapped WSARecv into COW .bss failed off=%d wsa=%d", got, e);
                break;
            }
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "overlapped WSARecv event");
            CHECK(WSAGetOverlappedResult(c, &ov, &recvd, FALSE, &flags), "WSAGetOverlappedResult");
        }
        if (recvd == 0) break;
        got += (int)recvd;
    }
    CloseHandle(ev);
    CHECK(got == (int)sizeof pat && memcmp(g_bss_ovrecv, pat, sizeof pat) == 0,
          "overlapped WSARecv() 16KiB into untouched COW .bss exact match (got=%d)", got);

    /* Negative check: PAGE_READONLY must still fail with WSAEFAULT */
    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc for PAGE_READONLY test");
    if (ro) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect(PAGE_READONLY)");
        unsigned char one = 0x5A;
        CHECK(send_all_bytes(s, &one, 1), "send 1 byte for PAGE_READONLY check");
        int r = recv(c, ro, 1, 0);
        int e = WSAGetLastError();
        CHECK(r == SOCKET_ERROR && e == WSAEFAULT, "recv into PAGE_READONLY -> WSAEFAULT (r=%d e=%d)", r, e);
        /* Drain the 1 byte into a valid buffer */
        char drain = 0;
        int dr = recv(c, &drain, 1, 0);
        CHECK(dr == 1 && (unsigned char)drain == 0x5A, "drained byte after PAGE_READONLY EFAULT (dr=%d)", dr);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    closesocket(c);
    closesocket(s);
}

/* ---- 2. getsockopt *len TOCTOU snapshot ---- */

struct len_flip_ctx {
    volatile LONG stop;
    volatile int *plen;
};

static DWORD WINAPI len_flip_thread(LPVOID p)
{
    struct len_flip_ctx *c = (struct len_flip_ctx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->plen = 2;
        *c->plen = 0x1000000;
    }
    return 0;
}

static void test_getsockopt_len_toctou(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "socket for getsockopt TOCTOU");
    if (s == INVALID_SOCKET) return;

    /* Allocate 2 pages: page 0 RW, page 1 NOACCESS. Place 2-byte buffer at end of page 0. */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages for getsockopt guard");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "guard page NOACCESS");
        char *buf2 = pages + 4094;
        buf2[0] = 0x77; buf2[1] = 0x77;
        int len = 2;
        int rc = getsockopt(s, SOL_SOCKET, SO_SNDBUF, buf2, &len);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && buf2[0] == 0 && buf2[1] == 0,
              "short SO_SNDBUF zeroes 2 bytes and returns WSAEFAULT");

        /* Normal 4-byte query */
        int val = 0;
        len = sizeof val;
        rc = getsockopt(s, SOL_SOCKET, SO_SNDBUF, (char *)&val, &len);
        CHECK(rc == 0 && len == 4 && val > 0, "valid SO_SNDBUF succeeds (val=%d)", val);

        /* Concurrent *len flipper between 2 and 0x1000000 against buf2 adjacent to PAGE_NOACCESS */
        volatile int shared_len = 2;
        struct len_flip_ctx ctx = { 0, &shared_len };
        HANDLE th = CreateThread(NULL, 0, len_flip_thread, &ctx, 0, NULL);
        for (int i = 0; i < 2000; i++) {
            shared_len = 2;
            (void)getsockopt(s, SOL_SOCKET, SO_SNDBUF, buf2, (int *)&shared_len);
            shared_len = 2;
            (void)getsockopt(s, SOL_SOCKET, SO_LINGER, buf2, (int *)&shared_len);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(1, "getsockopt *len concurrent TOCTOU stress completed without crash");
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    closesocket(s);
}

/* ---- 3. esent.dll JetBackup / JetRestore non-dir & symlink hardening ---- */

static void test_esent_dir_hardening(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibrary(esent.dll)");
    if (!h) return;

    typedef LONG (WINAPI *JetCreateInstanceW_t)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *JetInit_t)(ULONG_PTR *);
    typedef LONG (WINAPI *JetBeginSessionW_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *JetCreateDatabaseW_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *JetCloseDatabase_t)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *JetBackupInstanceW_t)(ULONG_PTR, const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *JetRestoreInstanceW_t)(ULONG_PTR, const WCHAR *, const WCHAR *, void *);
    typedef LONG (WINAPI *JetEndSession_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *JetTerm_t)(ULONG_PTR);

    JetCreateInstanceW_t pCreateInst = (JetCreateInstanceW_t)GetProcAddress(h, "JetCreateInstanceW");
    JetInit_t pInit = (JetInit_t)GetProcAddress(h, "JetInit");
    JetBeginSessionW_t pBegin = (JetBeginSessionW_t)GetProcAddress(h, "JetBeginSessionW");
    JetCreateDatabaseW_t pCreateDb = (JetCreateDatabaseW_t)GetProcAddress(h, "JetCreateDatabaseW");
    JetCloseDatabase_t pCloseDb = (JetCloseDatabase_t)GetProcAddress(h, "JetCloseDatabase");
    JetBackupInstanceW_t pBackup = (JetBackupInstanceW_t)GetProcAddress(h, "JetBackupInstanceW");
    JetRestoreInstanceW_t pRestore = (JetRestoreInstanceW_t)GetProcAddress(h, "JetRestoreInstanceW");
    JetEndSession_t pEnd = (JetEndSession_t)GetProcAddress(h, "JetEndSession");
    JetTerm_t pTerm = (JetTerm_t)GetProcAddress(h, "JetTerm");
    CHECK(pCreateInst && pInit && pBegin && pCreateDb && pCloseDb && pBackup && pRestore && pEnd && pTerm,
          "esent exports present");
    if (!pCreateInst || !pInit || !pBegin || !pCreateDb || !pCloseDb || !pBackup || !pRestore || !pEnd || !pTerm) {
        FreeLibrary(h);
        return;
    }

    WCHAR tmp[MAX_PATH], base[MAX_PATH], dbpath[MAX_PATH], regfile[MAX_PATH], bkdir[MAX_PATH], restdir[MAX_PATH], symdir[MAX_PATH], symtrail[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(base, L"%s\\tt_ese_r_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    wsprintfW(dbpath, L"%s\\test.edb", base);
    wsprintfW(regfile, L"%s\\notadir.txt", base);
    wsprintfW(bkdir, L"%s\\bk", base);
    wsprintfW(restdir, L"%s\\rest", base);
    wsprintfW(symdir, L"%s\\symbk", base);
    wsprintfW(symtrail, L"%s\\symbk\\", base);

    HANDLE hf = CreateFileW(regfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create regular file notadir.txt");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "KEEP", 4, &wr, NULL);
        CloseHandle(hf);
    }

    ULONG_PTR inst = 0, ses = 0;
    ULONG dbid = 0;
    CHECK(pCreateInst(&inst, L"WaveRInst") == 0, "JetCreateInstanceW");
    CHECK(pInit(&inst) == 0, "JetInit");
    CHECK(pBegin(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(pCreateDb(ses, dbpath, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(pCloseDb(ses, dbid, 0) == 0, "JetCloseDatabase");

    /* Regular file target must be rejected with JET_errNoBackupDirectory (-503) */
    LONG err = pBackup(inst, regfile, 0, NULL);
    CHECK(err == -503, "JetBackupInstanceW onto regular file -> -503 (got %ld)", (long)err);

    /* Real directory backup succeeds */
    err = pBackup(inst, bkdir, 0, NULL);
    CHECK(err == 0, "JetBackupInstanceW onto real dir -> 0 (got %ld)", (long)err);

    /* Symlink target (both bare and trailing backslash) must be rejected with -503 */
    typedef BOOLEAN (WINAPI *CreateSymbolicLinkW_t)(LPCWSTR, LPCWSTR, DWORD);
    CreateSymbolicLinkW_t pSym = (CreateSymbolicLinkW_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkW");
    if (pSym && pSym(symdir, bkdir, 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */)) {
        err = pBackup(inst, symdir, 0, NULL);
        CHECK(err == -503, "JetBackupInstanceW onto dir symlink -> -503 (got %ld)", (long)err);
        err = pBackup(inst, symtrail, 0, NULL);
        CHECK(err == -503, "JetBackupInstanceW onto dir symlink with trailing slash -> -503 (got %ld)", (long)err);
        err = pRestore(inst, symdir, restdir, NULL);
        CHECK(err == -503, "JetRestoreInstanceW from dir symlink -> -503 (got %ld)", (long)err);
        err = pRestore(inst, bkdir, symdir, NULL);
        CHECK(err == -503, "JetRestoreInstanceW to dir symlink -> -503 (got %ld)", (long)err);
        RemoveDirectoryW(symdir);
    }

    /* Restore onto regular file must fail with -503 */
    err = pRestore(inst, bkdir, regfile, NULL);
    CHECK(err == -503, "JetRestoreInstanceW onto regular file -> -503 (got %ld)", (long)err);

    /* Restore onto real directory succeeds */
    err = pRestore(inst, bkdir, restdir, NULL);
    CHECK(err == 0, "JetRestoreInstanceW onto real dir -> 0 (got %ld)", (long)err);

    /* Cleanup */
    pEnd(ses, 0);
    pTerm(inst);
    WCHAR delp[MAX_PATH];
    wsprintfW(delp, L"%s\\test.edb", bkdir); DeleteFileW(delp);
    wsprintfW(delp, L"%s\\test.edb", restdir); DeleteFileW(delp);
    RemoveDirectoryW(bkdir);
    RemoveDirectoryW(restdir);
    DeleteFileW(regfile);
    DeleteFileW(dbpath);
    RemoveDirectoryW(base);
    FreeLibrary(h);
}

/* ---- 4. Named pipe Dekker wake on p->accepts & alertable sync APC ---- */

struct pipe_client_arg {
    char name[128];
};

static DWORD WINAPI pipe_client_thread(LPVOID p)
{
    struct pipe_client_arg *a = (struct pipe_client_arg *)p;
    HANDLE c = CreateFileA(a->name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (c == INVALID_HANDLE_VALUE) return 1;
    DWORD wr = 0;
    const char msg[] = "PING";
    WriteFile(c, msg, 4, &wr, NULL);
    char rep[4] = { 0 };
    DWORD rd = 0;
    ReadFile(c, rep, 4, &rd, NULL);
    CloseHandle(c);
    return (wr == 4 && rd == 4 && memcmp(rep, "PONG", 4) == 0) ? 0 : 2;
}

static volatile LONG g_apc_ran = 0;
static void CALLBACK dummy_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
}

struct apc_kick_arg {
    HANDLE target_thread;
};

static DWORD WINAPI apc_kicker_thread(LPVOID p)
{
    struct apc_kick_arg *a = (struct apc_kick_arg *)p;
    Sleep(20);
    QueueUserAPC(dummy_apc, a->target_thread, 0);
    return 0;
}

static void test_pipe_dekker_and_apc(void)
{
    char pname[128];
    sprintf(pname, "\\\\.\\pipe\\tt_wave_r_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA overlapped");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct pipe_client_arg carg;
    strcpy(carg.name, pname);

    int ok_iters = 0;
    for (int i = 0; i < 64; i++) {
        ResetEvent(ev);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        BOOL r = ConnectNamedPipe(srv, &ov);
        DWORD e = GetLastError();
        if (!r && e != ERROR_IO_PENDING && e != ERROR_PIPE_CONNECTED) break;

        HANDLE ct = CreateThread(NULL, 0, pipe_client_thread, &carg, 0, NULL);
        if (!r && e == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) break;
        }
        /* Immediately read/write on server end (exercises wait_accepts / Dekker wake) */
        char buf[4] = { 0 };
        DWORD n = 0;
        ResetEvent(ev);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        if (!ReadFile(srv, buf, 4, &n, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(srv, &ov, &n, FALSE)) break;
        }
        if (n != 4 || memcmp(buf, "PING", 4) != 0) break;
        ResetEvent(ev);
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        if (!WriteFile(srv, "PONG", 4, &n, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(srv, &ov, &n, FALSE)) break;
        }
        DWORD code = 99;
        WaitForSingleObject(ct, 5000);
        GetExitCodeThread(ct, &code);
        CloseHandle(ct);
        DisconnectNamedPipe(srv);
        if (code != 0) break;
        ok_iters++;
    }
    CHECK(ok_iters == 64, "pipe overlapped accept + immediate IO Dekker wake (64/64, got %d)", ok_iters);
    CloseHandle(ev);
    CloseHandle(srv);

    /* Alertable wait / APC wakeup on synchronous pipe */
    char apname[128];
    sprintf(apname, "\\\\.\\pipe\\tt_wave_r_apc_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE asrv = CreateNamedPipeA(apname, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 4096, 0, NULL);
    CHECK(asrv != INVALID_HANDLE_VALUE, "CreateNamedPipeA sync for APC test");
    if (asrv != INVALID_HANDLE_VALUE) {
        HANDLE acli = CreateFileA(apname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(acli != INVALID_HANDLE_VALUE, "client connect for APC test");
        if (acli != INVALID_HANDLE_VALUE) {
            HANDLE dup_self = NULL;
            DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &dup_self,
                            THREAD_ALL_ACCESS, FALSE, 0);
            g_apc_ran = 0;
            struct apc_kick_arg ka = { dup_self };
            HANDLE kt = CreateThread(NULL, 0, apc_kicker_thread, &ka, 0, NULL);
            DWORD wr = SleepEx(2000, TRUE);
            WaitForSingleObject(kt, 5000);
            CloseHandle(kt);
            CloseHandle(dup_self);
            CHECK(wr == WAIT_IO_COMPLETION && g_apc_ran == 1, "APC delivered cleanly (wr=%lu ran=%ld)",
                  (unsigned long)wr, (long)g_apc_ran);
            CloseHandle(acli);
        }
        CloseHandle(asrv);
    }
}

/* ---- 5. marshal.cpp & mfreader.cpp fault-safe vtable probes ---- */

struct HostileMarshalUnk {
    IUnknownVtbl *lpVtbl;
    void *bad_marshal_ptr;
};

static HRESULT WINAPI hostile_qi(IUnknown *iface, REFIID riid, void **out)
{
    struct HostileMarshalUnk *self = (struct HostileMarshalUnk *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = iface;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMarshal)) {
        *out = self->bad_marshal_ptr;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI hostile_addref(IUnknown *iface) { (void)iface; return 2; }
static ULONG WINAPI hostile_release(IUnknown *iface) { (void)iface; return 1; }

static IUnknownVtbl g_hostile_vtbl = { hostile_qi, hostile_addref, hostile_release };

static void test_com_vtable_probes(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: %#lx", (unsigned long)hr);

    /* Unmapped/NOACCESS page for hostile vtable targets */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* Case A: QI(IID_IMarshal) returns unmapped PAGE_NOACCESS pointer */
    struct HostileMarshalUnk u1 = { &g_hostile_vtbl, noacc };
    ULONG sz = 1234;
    hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, (IUnknown *)&u1, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG && sz == 0, "CoGetMarshalSizeMax(QI->NOACCESS) -> E_INVALIDARG (hr=%#lx sz=%lu)",
          (unsigned long)hr, (unsigned long)sz);

    /* Case B: QI(IID_IMarshal) returns readable object whose vtable pointer points to PAGE_NOACCESS */
    void *fake_iface_bad_vtbl[4] = { noacc, NULL, NULL, NULL };
    struct HostileMarshalUnk u2 = { &g_hostile_vtbl, fake_iface_bad_vtbl };
    sz = 1234;
    hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, (IUnknown *)&u2, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG && sz == 0, "CoGetMarshalSizeMax(QI->bad vtbl) -> E_INVALIDARG (hr=%#lx sz=%lu)",
          (unsigned long)hr, (unsigned long)sz);

    /* Case C: MFCreateSourceReaderFromMediaSource with bad/NOACCESS vtable pointer */
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfrw != NULL, "LoadLibrary(mfreadwrite.dll)");
    if (mfrw) {
        typedef HRESULT (WINAPI *MFCreateSR_t)(IUnknown *, void *, void **);
        MFCreateSR_t pCreateSR = (MFCreateSR_t)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
        CHECK(pCreateSR != NULL, "GetProcAddress(MFCreateSourceReaderFromMediaSource)");
        if (pCreateSR) {
            void *reader = (void *)(uintptr_t)0xdeadbeef;
            hr = pCreateSR((IUnknown *)noacc, NULL, &reader);
            CHECK(hr == E_INVALIDARG && reader == NULL,
                  "MFCreateSourceReaderFromMediaSource(NOACCESS) -> E_INVALIDARG (hr=%#lx)", (unsigned long)hr);
            reader = (void *)(uintptr_t)0xdeadbeef;
            hr = pCreateSR((IUnknown *)fake_iface_bad_vtbl, NULL, &reader);
            CHECK(hr == E_INVALIDARG && reader == NULL,
                  "MFCreateSourceReaderFromMediaSource(bad vtbl) -> E_INVALIDARG (hr=%#lx)", (unsigned long)hr);
        }
        FreeLibrary(mfrw);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    CoUninitialize();
}

/* ---- 6. WriteWatch smoke test ---- */

static void test_writewatch_smoke(void)
{
    char *p = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!p) {
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "MEM_WRITE_WATCH failed only if unsupported (gle=%lu)",
              (unsigned long)GetLastError());
        return;
    }
    p[4096] = 0x42;
    void *addrs[4] = { 0 };
    ULONG_PTR count = 4;
    DWORD gran = 0;
    UINT r = GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, 8192, addrs, &count, &gran);
    CHECK(r == 0 && count == 1 && addrs[0] == (void *)(p + 4096) && gran == 4096,
          "GetWriteWatch(RESET) reported page 1 (r=%u count=%lu)", r, (unsigned long)count);
    count = 4;
    r = GetWriteWatch(0, p, 8192, addrs, &count, &gran);
    CHECK(r == 0 && count == 0, "GetWriteWatch after RESET is empty (r=%u count=%lu)", r, (unsigned long)count);
    VirtualFree(p, 0, MEM_RELEASE);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    test_ws2_cow_bss_recv();
    test_getsockopt_len_toctou();
    test_esent_dir_hardening();
    test_pipe_dekker_and_apc();
    test_com_vtable_probes();
    test_writewatch_smoke();
    WSACleanup();

    if (g_fails) {
        printf("TEST_HUNT6_WAVE_R_1439 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_HUNT6_WAVE_R_1439 OK (%d checks)\n", g_checks);
    return 0;
}
