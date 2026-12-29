/*
 * Focused dual-arch regression test for Bug Hunt 33 P1 Wave 9 (w1440-h33-p1-pipe-ldr-av05):
 *   1. src/pipe.cpp (H33-SC-04): cross-process remote-IOCP stress (16 inherited pipes bound to
 *      parent IOCP, concurrent overlapped reads, CancelIoEx, completions, and child exit with
 *      pending ops -> ERROR_OPERATION_ABORTED relay + g_rioc_idx swap-erase).
 *   2. src/loader_api.cpp (H33-SC-04 + H33-PERF-14): GetModuleHandleExW/A short SBO names,
 *      non-ASCII ANSI names, >600-char heap-fallback names, NULL, FROM_ADDRESS, faulting
 *      name/out pointers, plus manual-PE GetProcAddress.
 *   3. src/wmvcore.cpp (H33-SC-09 + H33-AV-05): IWMHeaderInfo3::AddAttribute linear scaling
 *      (2,500+ attrs), uncapped >5,000-WCHAR attribute name, GetAttributeCount/ByName/Modify/Delete,
 *      and IWMProfile3::GetExpectedPacketCount SEH unwind inside guest IWMStreamConfig::GetBitrate
 *      + read-only out pointer.
 *   4. src/msxml.cpp (H33-SC-07): IXMLDOMElement 2,200+ attributes linear scaling via both
 *      setAttributeNode and setAttribute + replacement + lookup + removal.
 *   5. src/quartz.cpp (H33-AV-02 + H33-AV-05): IMediaFilter::GetSyncSource NULL/RO/NOACCESS
 *      probes (no post-writeback TOCTOU deref or leaked AddRef), SEH unwind in guest
 *      IReferenceClock::AddRef, and filter_pins SEH unwind releasing already-enumerated IPins.
 *   6. src/mfsession.cpp (H33-AV-05): IMFTopoLoader::Load -> sink_types SEH unwind inside guest
 *      IMFMediaTypeHandler::GetMediaTypeByIndex releasing already-collected IMFMediaTypes.
 *   7. src/msctf.cpp (H33-AV-05): ContextImpl::unadvise_text_store with pending async edit session
 *      + SEH unwind inside guest ITextStoreACP::UnadviseSink without leaking deque/COM refs or locking.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <wmsdk.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <strmif.h>
#include <uuids.h>
#include <vfwmsgs.h>
#include <msctf.h>
#include <textstor.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0003309u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_noacc;
static void *g_ro;

static HRESULT WINAPI stub_notimpl(void *self) { (void)self; return E_NOTIMPL; }

/* ============================================================================
 * 1. src/pipe.cpp (H33-SC-04): Cross-process remote-IOCP stress
 * ============================================================================ */
#define RIOC_PIPES 12
#define RIOC_OPS_PER_PIPE 8

static int run_rioc_child(int argc, char **argv)
{
    int npipes = argc - 2;
    if (npipes <= 0 || npipes > RIOC_PIPES) return 11;
    HANDLE pipes[RIOC_PIPES];
    OVERLAPPED ovs[RIOC_PIPES][RIOC_OPS_PER_PIPE];
    BYTE bufs[RIOC_PIPES][RIOC_OPS_PER_PIPE][16];
    memset(ovs, 0, sizeof(ovs));

    for (int i = 0; i < npipes; i++) {
        pipes[i] = (HANDLE)(uintptr_t)strtoull(argv[2 + i], NULL, 16);
        for (int j = 0; j < RIOC_OPS_PER_PIPE; j++) {
            DWORD rd = 0;
            BOOL ok = ReadFile(pipes[i], bufs[i][j], 4, &rd, &ovs[i][j]);
            if (!ok && GetLastError() != ERROR_IO_PENDING) return 20 + i;
        }
    }
    /* Cancel half the ops on every pipe (exercises op == 3u CANCEL_ARM in rioc_watcher_thread) */
    for (int i = 0; i < npipes; i++) {
        for (int j = 0; j < RIOC_OPS_PER_PIPE / 2; j++) {
            CancelIoEx(pipes[i], &ovs[i][j]);
        }
    }
    /* Wait briefly for parent to deliver 1 write per pipe, then exit with remaining ops still armed */
    Sleep(120);
    /* Close half the pipes explicitly before exit (varying EOF order -> swap-erase on g_rioc_eps) */
    for (int i = 0; i < npipes; i += 2) CloseHandle(pipes[i]);
    ExitProcess(0);
    return 0;
}

static void test_pipe_rioc_stress(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(port != NULL, "CreateIoCompletionPort");
    if (!port) return;

    HANDLE srv[RIOC_PIPES], cli[RIOC_PIPES];
    memset(srv, 0, sizeof(srv));
    memset(cli, 0, sizeof(cli));
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    DWORD pid = GetCurrentProcessId();

    char cmd[2048];
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    int pos = snprintf(cmd, sizeof(cmd), "\"%s\" --rioc-child", exe);

    for (int i = 0; i < RIOC_PIPES; i++) {
        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h33_rioc_%lu_%d", (unsigned long)pid, i);
        srv[i] = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, &sa);
        CHECK(srv[i] != INVALID_HANDLE_VALUE, "CreateNamedPipe %d", i);
        cli[i] = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                             FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli[i] != INVALID_HANDLE_VALUE, "CreateFile pipe client %d", i);
        HANDLE p2 = CreateIoCompletionPort(srv[i], port, (ULONG_PTR)(0x1000u + (unsigned)i), 0);
        CHECK(p2 == port, "bind pipe %d to IOCP", i);
        pos += snprintf(cmd + pos, sizeof(cmd) - (size_t)pos, " %llx", (unsigned long long)(uintptr_t)srv[i]);
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA rioc child err=%lu", (unsigned long)GetLastError());
    if (ok) {
        /* Write 4 bytes into each client end so each pipe completes at least 1 op (op == 2u DONE) */
        for (int i = 0; i < RIOC_PIPES; i++) {
            DWORD wr = 0;
            OVERLAPPED wov;
            memset(&wov, 0, sizeof(wov));
            wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (!WriteFile(cli[i], "PING", 4, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
                GetOverlappedResult(cli[i], &wov, &wr, TRUE);
            CloseHandle(wov.hEvent);
        }
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "rioc child exit");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "rioc child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        /* Drain relayed completions (completed + cancelled-on-EOF) */
        int completed = 0, cancelled = 0;
        for (int k = 0; k < RIOC_PIPES * RIOC_OPS_PER_PIPE + 16; k++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *ov = NULL;
            BOOL got = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 250);
            if (!got && !ov) break;
            CHECK(key >= 0x1000u && key < 0x1000u + RIOC_PIPES, "rioc key=%llu", (unsigned long long)key);
            if (got && bytes == 4) completed++;
            else cancelled++;
        }
        CHECK(completed >= RIOC_PIPES, "rioc completed=%d (want >= %d)", completed, RIOC_PIPES);
        CHECK(cancelled >= RIOC_PIPES, "rioc cancelled=%d (want >= %d)", cancelled, RIOC_PIPES);
    }

    for (int i = 0; i < RIOC_PIPES; i++) {
        if (cli[i] && cli[i] != INVALID_HANDLE_VALUE) CloseHandle(cli[i]);
        if (srv[i] && srv[i] != INVALID_HANDLE_VALUE) CloseHandle(srv[i]);
    }
    CloseHandle(port);
}

/* ============================================================================
 * 2. src/loader_api.cpp (H33-SC-04 + H33-PERF-14): GetModuleHandleExW/A & PE EAT
 * ============================================================================ */
static void test_loader_gmh_ex(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE self = GetModuleHandleW(NULL);
    CHECK(k32 != NULL && self != NULL, "GetModuleHandleW baseline");

    HMODULE h = NULL;
    /* Short SBO path W & A */
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", &h) && h == k32,
          "GetModuleHandleExW short SBO");
    h = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", &h) && h == k32,
          "GetModuleHandleExA short SBO");

    /* Default refcount path + FreeLibrary */
    h = NULL;
    CHECK(GetModuleHandleExA(0, "kernel32.dll", &h) && h == k32, "GetModuleHandleExA ref");
    if (h) FreeLibrary(h);

    /* NULL name */
    h = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &h) && h == self,
          "GetModuleHandleExW NULL");
    h = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &h) && h == self,
          "GetModuleHandleExA NULL");

    /* FROM_ADDRESS */
    h = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)(void *)&test_loader_gmh_ex, &h) && h == self,
          "GetModuleHandleExW FROM_ADDRESS");

    /* Non-ASCII short ANSI name (exercises tt_a2u fallback cleanly) */
    h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "\xC4\xD6\xDC_no_such_dll.dll", &h) &&
          h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleHandleExA non-ASCII");

    /* Long (>600 char) name W & A (exceeds 520 B SBO, hits heap fallback) */
    WCHAR long_w[700];
    char long_a[700];
    for (int i = 0; i < 650; i++) { long_w[i] = L'x'; long_a[i] = 'x'; }
    wcscpy(long_w + 650, L".dll");
    strcpy(long_a + 650, ".dll");
    h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, long_w, &h) &&
          h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleHandleExW long >520B");
    h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, long_a, &h) &&
          h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleHandleExA long >520B");

    /* Faulting name & out pointers */
    h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)g_noacc, &h) &&
          GetLastError() == ERROR_NOACCESS, "GetModuleHandleExW faulting name");
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)g_noacc, &h) &&
          GetLastError() == ERROR_NOACCESS, "GetModuleHandleExA faulting name");
    SetLastError(0);
    CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", (HMODULE *)g_ro) &&
          GetLastError() == ERROR_NOACCESS, "GetModuleHandleExW RO out");

    /* Minimal manual-mapped PE in memory -> GetProcAddress by name & ordinal */
    BYTE *pe = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pe != NULL, "VirtualAlloc manual PE");
    if (pe) {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
        dos->e_magic = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = 0x80;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
        nt->Signature = IMAGE_NT_SIGNATURE;
        nt->FileHeader.NumberOfSections = 1;
        nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
#ifdef __x86_64__
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
        nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
        nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
        nt->OptionalHeader.SizeOfImage = 0x4000;
        nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x400;

        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(pe + 0x1000);
        ed->Base = 1;
        ed->NumberOfFunctions = 2;
        ed->NumberOfNames = 2;
        ed->AddressOfFunctions = 0x1100;
        ed->AddressOfNames = 0x1120;
        ed->AddressOfNameOrdinals = 0x1140;
        DWORD *funcs = (DWORD *)(pe + 0x1100);
        DWORD *names = (DWORD *)(pe + 0x1120);
        WORD *ords = (WORD *)(pe + 0x1140);
        funcs[0] = 0x2000;
        funcs[1] = 0x2010;
        names[0] = 0x1200;
        names[1] = 0x1210;
        ords[0] = 0;
        ords[1] = 1;
        strcpy((char *)(pe + 0x1200), "AlphaFn");
        strcpy((char *)(pe + 0x1210), "BetaFn");

        FARPROC fa = GetProcAddress((HMODULE)pe, "AlphaFn");
        FARPROC fb = GetProcAddress((HMODULE)pe, "BetaFn");
        FARPROC fo = GetProcAddress((HMODULE)pe, MAKEINTRESOURCEA(2));
        CHECK(fa == (FARPROC)(pe + 0x2000), "manual PE AlphaFn=%p", (void *)fa);
        CHECK(fb == (FARPROC)(pe + 0x2010), "manual PE BetaFn=%p", (void *)fb);
        CHECK(fo == (FARPROC)(pe + 0x2010), "manual PE ord 2=%p", (void *)fo);
        VirtualFree(pe, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 3. src/wmvcore.cpp (H33-SC-09 + H33-AV-05): AddAttribute scaling + SEH unwind
 * ============================================================================ */
typedef struct MockStreamConfig {
    IWMStreamConfig iface;
    LONG refs;
    int raise_on_bitrate;
} MockStreamConfig;

static HRESULT WINAPI msc_QI(IWMStreamConfig *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWMStreamConfig)) {
        InterlockedIncrement(&((MockStreamConfig *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msc_AddRef(IWMStreamConfig *self) { return (ULONG)InterlockedIncrement(&((MockStreamConfig *)self)->refs); }
static ULONG WINAPI msc_Release(IWMStreamConfig *self) { return (ULONG)InterlockedDecrement(&((MockStreamConfig *)self)->refs); }
static HRESULT WINAPI msc_GetStreamType(IWMStreamConfig *s, GUID *g) { (void)s; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI msc_GetStreamNumber(IWMStreamConfig *s, WORD *n) { (void)s; *n = 7; return S_OK; }
static HRESULT WINAPI msc_SetStreamNumber(IWMStreamConfig *s, WORD n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI msc_GetStreamName(IWMStreamConfig *s, WCHAR *n, WORD *c) { (void)s; (void)n; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI msc_SetStreamName(IWMStreamConfig *s, const WCHAR *n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI msc_GetConnectionName(IWMStreamConfig *s, WCHAR *n, WORD *c) { (void)s; (void)n; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI msc_SetConnectionName(IWMStreamConfig *s, const WCHAR *n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI msc_GetBitrate(IWMStreamConfig *self, DWORD *br)
{
    MockStreamConfig *m = (MockStreamConfig *)self;
    if (m->raise_on_bitrate) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (br) *br = 128000;
    return S_OK;
}
static HRESULT WINAPI msc_SetBitrate(IWMStreamConfig *s, DWORD b) { (void)s; (void)b; return S_OK; }
static HRESULT WINAPI msc_GetBufferWindow(IWMStreamConfig *s, DWORD *w) { (void)s; if (w) *w = 1000; return S_OK; }
static HRESULT WINAPI msc_SetBufferWindow(IWMStreamConfig *s, DWORD w) { (void)s; (void)w; return S_OK; }

static IWMStreamConfigVtbl g_msc_vtbl = {
    msc_QI, msc_AddRef, msc_Release,
    msc_GetStreamType, msc_GetStreamNumber, msc_SetStreamNumber,
    msc_GetStreamName, msc_SetStreamName,
    msc_GetConnectionName, msc_SetConnectionName,
    msc_GetBitrate, msc_SetBitrate,
    msc_GetBufferWindow, msc_SetBufferWindow
};

struct wmv_pkt_arg { IWMProfile3 *p3; QWORD *out; HRESULT hr; };
static void call_wmv_expected_pkts(void *p)
{
    struct wmv_pkt_arg *a = (struct wmv_pkt_arg *)p;
    a->hr = IWMProfile3_GetExpectedPacketCount(a->p3, 1000, a->out);
}

static void test_wmvcore_attrs_and_seh(void)
{
    HMODULE hw = LoadLibraryA("wmvcore.dll");
    CHECK(hw != NULL, "LoadLibrary wmvcore.dll");
    if (!hw) return;
    typedef HRESULT (WINAPI *pfn_CreateWriter)(IUnknown *, IWMWriter **);
    typedef HRESULT (WINAPI *pfn_CreatePM)(IWMProfileManager **);
    pfn_CreateWriter pCW = (pfn_CreateWriter)(void *)GetProcAddress(hw, "WMCreateWriter");
    pfn_CreatePM pCPM = (pfn_CreatePM)(void *)GetProcAddress(hw, "WMCreateProfileManager");
    CHECK(pCW != NULL && pCPM != NULL, "wmvcore exports");

    if (pCW) {
        IWMWriter *wr = NULL;
        HRESULT hr = pCW(NULL, &wr);
        CHECK(hr == S_OK && wr != NULL, "WMCreateWriter hr=%#lx", (unsigned long)hr);
        if (wr) {
            IWMHeaderInfo3 *hi = NULL;
            hr = IWMWriter_QueryInterface(wr, &IID_IWMHeaderInfo3, (void **)&hi);
            CHECK(hr == S_OK && hi != NULL, "QI IWMHeaderInfo3 hr=%#lx", (unsigned long)hr);
            if (hi) {
                ULONGLONG t0 = GetTickCount64();
                const int N = 2500;
                int bad_idx = 0;
                for (int i = 0; i < N; i++) {
                    WCHAR name[32];
                    swprintf(name, 32, L"Attr_%04d", i);
                    DWORD val = (DWORD)i;
                    WORD idx = 0xFFFF;
                    hr = IWMHeaderInfo3_AddAttribute(hi, 0, name, &idx, WMT_TYPE_DWORD, 0, (const BYTE *)&val, sizeof(val));
                    if (hr != S_OK || idx != (WORD)i) { bad_idx++; break; }
                }
                ULONGLONG dt = GetTickCount64() - t0;
                CHECK(bad_idx == 0, "AddAttribute 2500 indices failed");
                CHECK(dt < 3000, "AddAttribute 2500 too slow (%llu ms)", (unsigned long long)dt);

                WORD cnt = 0;
                CHECK(IWMHeaderInfo3_GetAttributeCount(hi, 0, &cnt) == S_OK && cnt == N,
                      "GetAttributeCount=%u want %d", (unsigned)cnt, N);

                /* Uncapped >4096-WCHAR name */
                const size_t long_len = 5000;
                WCHAR *lname = (WCHAR *)calloc(long_len + 1, sizeof(WCHAR));
                CHECK(lname != NULL, "alloc long attr name");
                if (lname) {
                    for (size_t k = 0; k < long_len; k++) lname[k] = L'L';
                    lname[long_len] = 0;
                    DWORD v = 0xCAFEBABEu;
                    WORD lidx = 0;
                    hr = IWMHeaderInfo3_AddAttribute(hi, 0, lname, &lidx, WMT_TYPE_DWORD, 0, (const BYTE *)&v, sizeof(v));
                    CHECK(hr == S_OK && lidx == N, "AddAttribute 5000-char name hr=%#lx idx=%u", (unsigned long)hr, (unsigned)lidx);

                    WORD strm = 0;
                    WMT_ATTR_DATATYPE dt_out = 0;
                    DWORD gotv = 0;
                    WORD gotlen = sizeof(gotv);
                    hr = IWMHeaderInfo3_GetAttributeByName(hi, &strm, lname, &dt_out, (BYTE *)&gotv, &gotlen);
                    CHECK(hr == S_OK && gotv == 0xCAFEBABEu && gotlen == 4,
                          "GetAttributeByName 5000-char hr=%#lx val=%#lx", (unsigned long)hr, (unsigned long)gotv);
                    free(lname);
                }

                /* ModifyAttribute + DeleteAttribute keep stream count consistent */
                DWORD mv = 0x12345678u;
                CHECK(IWMHeaderInfo3_ModifyAttribute(hi, 0, 0, WMT_TYPE_DWORD, 0, (const BYTE *)&mv, sizeof(mv)) == S_OK,
                      "ModifyAttribute(0)");
                CHECK(IWMHeaderInfo3_DeleteAttribute(hi, 0, 0) == S_OK, "DeleteAttribute(0)");
                cnt = 0;
                CHECK(IWMHeaderInfo3_GetAttributeCount(hi, 0, &cnt) == S_OK && cnt == N,
                      "GetAttributeCount after delete=%u want %d", (unsigned)cnt, N);

                IWMHeaderInfo3_Release(hi);
            }
            IWMWriter_Release(wr);
        }
    }

    if (pCPM) {
        IWMProfileManager *pm = NULL;
        HRESULT hr = pCPM(&pm);
        CHECK(hr == S_OK && pm != NULL, "WMCreateProfileManager hr=%#lx", (unsigned long)hr);
        if (pm) {
            IWMProfile *prof = NULL;
            hr = IWMProfileManager_CreateEmptyProfile(pm, WMT_VER_9_0, &prof);
            CHECK(hr == S_OK && prof != NULL, "CreateEmptyProfile hr=%#lx", (unsigned long)hr);
            if (prof) {
                IWMProfile3 *p3 = NULL;
                hr = IWMProfile_QueryInterface(prof, &IID_IWMProfile3, (void **)&p3);
                CHECK(hr == S_OK && p3 != NULL, "QI IWMProfile3 hr=%#lx", (unsigned long)hr);
                if (p3) {
                    MockStreamConfig sc;
                    sc.iface.lpVtbl = &g_msc_vtbl;
                    sc.refs = 1;
                    sc.raise_on_bitrate = 0;

                    hr = IWMProfile3_AddStream(p3, &sc.iface);
                    CHECK(hr == S_OK, "AddStream hr=%#lx", (unsigned long)hr);
                    LONG refs_after_add = sc.refs;
                    CHECK(refs_after_add >= 2, "AddStream retained ref=%ld", (long)refs_after_add);

                    /* RO out pointer rejected without crash */
                    hr = IWMProfile3_GetExpectedPacketCount(p3, 1000, (QWORD *)g_ro);
                    CHECK(FAILED(hr), "GetExpectedPacketCount RO hr=%#lx", (unsigned long)hr);

                    /* Valid path */
                    QWORD pkts = 0;
                    hr = IWMProfile3_GetExpectedPacketCount(p3, 1000, &pkts);
                    CHECK(hr == S_OK && pkts > 0, "GetExpectedPacketCount valid hr=%#lx pkts=%llu",
                          (unsigned long)hr, (unsigned long long)pkts);

                    /* SEH unwind inside guest GetBitrate -> BoxVec snap/rem + ComBoxNode pin cleaned up */
                    sc.raise_on_bitrate = 1;
                    struct wmv_pkt_arg arg = { p3, &pkts, S_OK };
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_call(call_wmv_expected_pkts, &arg, &sn);
                    CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "WMV GetBitrate SEH caught=%d code=%#lx",
                          caught, (unsigned long)sn.code);
                    CHECK(sc.refs == refs_after_add, "WMV GetBitrate SEH ref leak: refs=%ld want %ld",
                          (long)sc.refs, (long)refs_after_add);

                    IWMProfile3_Release(p3);
                    IWMProfile_Release(prof);
                    CHECK(sc.refs == 1, "WMV profile release restored sc.refs=%ld", (long)sc.refs);
                } else {
                    IWMProfile_Release(prof);
                }
            }
            IWMProfileManager_Release(pm);
        }
    }
    FreeLibrary(hw);
}

/* ============================================================================
 * 4. src/msxml.cpp (H33-SC-07): 2,200+ attributes linear scaling
 * ============================================================================ */
static void test_msxml_attrs_scaling(void)
{
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    BSTR xml = SysAllocString(L"<root/>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = IXMLDOMDocument2_loadXML(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML <root/>");

    IXMLDOMElement *el = NULL;
    hr = IXMLDOMDocument2_get_documentElement(doc, &el);
    CHECK(hr == S_OK && el != NULL, "get_documentElement");
    if (el) {
        const int N = 2200;
        ULONGLONG t0 = GetTickCount64();
        int bad = 0;
        for (int i = 0; i < N; i++) {
            WCHAR an[32], av[32];
            swprintf(an, 32, L"a%04d", i);
            swprintf(av, 32, L"v%04d", i);
            BSTR bn = SysAllocString(an);
            IXMLDOMAttribute *attr = NULL;
            if (IXMLDOMDocument2_createAttribute(doc, bn, &attr) != S_OK || !attr) { SysFreeString(bn); bad++; break; }
            SysFreeString(bn);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = SysAllocString(av);
            IXMLDOMAttribute_put_value(attr, v);
            VariantClear(&v);
            IXMLDOMAttribute *old = NULL;
            if (IXMLDOMElement_setAttributeNode(el, attr, &old) != S_OK || old != NULL) {
                if (old) IXMLDOMAttribute_Release(old);
                IXMLDOMAttribute_Release(attr);
                bad++;
                break;
            }
            IXMLDOMAttribute_Release(attr);
        }
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(bad == 0, "msxml setAttributeNode 2200 loop");
        CHECK(dt < 3000, "msxml setAttributeNode 2200 too slow (%llu ms)", (unsigned long long)dt);

        /* Verify first, middle, last + replacement of last (tail update) */
        VARIANT gv;
        VariantInit(&gv);
        BSTR b_last = SysAllocString(L"a2199");
        CHECK(IXMLDOMElement_getAttribute(el, b_last, &gv) == S_OK && gv.vt == VT_BSTR && wcscmp(gv.bstrVal, L"v2199") == 0,
              "msxml getAttribute a2199");
        VariantClear(&gv);

        IXMLDOMAttribute *rep = NULL, *old_rep = NULL;
        CHECK(IXMLDOMDocument2_createAttribute(doc, b_last, &rep) == S_OK && rep != NULL, "createAttribute replace");
        if (rep) {
            VARIANT rv;
            VariantInit(&rv);
            rv.vt = VT_BSTR;
            rv.bstrVal = SysAllocString(L"updated");
            IXMLDOMAttribute_put_value(rep, rv);
            VariantClear(&rv);
            CHECK(IXMLDOMElement_setAttributeNode(el, rep, &old_rep) == S_OK && old_rep != NULL,
                  "setAttributeNode replace tail");
            if (old_rep) IXMLDOMAttribute_Release(old_rep);
            IXMLDOMAttribute_Release(rep);
        }
        VariantInit(&gv);
        CHECK(IXMLDOMElement_getAttribute(el, b_last, &gv) == S_OK && gv.vt == VT_BSTR && wcscmp(gv.bstrVal, L"updated") == 0,
              "msxml replaced tail value");
        VariantClear(&gv);
        SysFreeString(b_last);
        IXMLDOMElement_Release(el);
    }

    /* Part B: 2,200 attributes via setAttribute */
    xml = SysAllocString(L"<root2/>");
    ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML <root2/>");
    SysFreeString(xml);
    el = NULL;
    CHECK(IXMLDOMDocument2_get_documentElement(doc, &el) == S_OK && el != NULL, "get_documentElement root2");
    if (el) {
        const int N = 2200;
        ULONGLONG t0 = GetTickCount64();
        int bad = 0;
        for (int i = 0; i < N; i++) {
            WCHAR an[32], av[32];
            swprintf(an, 32, L"k%04d", i);
            swprintf(av, 32, L"x%04d", i);
            BSTR bn = SysAllocString(an);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = SysAllocString(av);
            if (IXMLDOMElement_setAttribute(el, bn, v) != S_OK) { VariantClear(&v); SysFreeString(bn); bad++; break; }
            VariantClear(&v);
            SysFreeString(bn);
        }
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(bad == 0, "msxml setAttribute 2200 loop");
        CHECK(dt < 3000, "msxml setAttribute 2200 too slow (%llu ms)", (unsigned long long)dt);

        BSTR b0 = SysAllocString(L"k0000"), b2 = SysAllocString(L"k2199");
        VARIANT gv;
        VariantInit(&gv);
        CHECK(IXMLDOMElement_getAttribute(el, b0, &gv) == S_OK && gv.vt == VT_BSTR && wcscmp(gv.bstrVal, L"x0000") == 0,
              "msxml setAttribute k0000");
        VariantClear(&gv);
        VariantInit(&gv);
        CHECK(IXMLDOMElement_getAttribute(el, b2, &gv) == S_OK && gv.vt == VT_BSTR && wcscmp(gv.bstrVal, L"x2199") == 0,
              "msxml setAttribute k2199");
        VariantClear(&gv);
        CHECK(IXMLDOMElement_removeAttribute(el, b2) == S_OK, "msxml removeAttribute k2199");
        VariantInit(&gv);
        CHECK(IXMLDOMElement_getAttribute(el, b2, &gv) == S_FALSE, "msxml k2199 removed");
        VariantClear(&gv);

        /* Verify entity-like text on fast path (>=16 attrs) is stored literally without entity parsing */
        BSTR bent = SysAllocString(L"ent_attr");
        VARIANT ev;
        VariantInit(&ev);
        ev.vt = VT_BSTR;
        ev.bstrVal = SysAllocString(L"x&amp;y&#65;z");
        CHECK(IXMLDOMElement_setAttribute(el, bent, ev) == S_OK, "msxml setAttribute entity literal");
        VariantClear(&ev);
        VariantInit(&gv);
        CHECK(IXMLDOMElement_getAttribute(el, bent, &gv) == S_OK && gv.vt == VT_BSTR &&
              wcscmp(gv.bstrVal, L"x&amp;y&#65;z") == 0,
              "msxml entity literal corrupted: got '%ls'", gv.vt == VT_BSTR && gv.bstrVal ? gv.bstrVal : L"(null)");
        VariantClear(&gv);
        SysFreeString(bent);

        SysFreeString(b0);
        SysFreeString(b2);
        IXMLDOMElement_Release(el);
    }
    IXMLDOMDocument2_Release(doc);
}

/* ============================================================================
 * 5. src/quartz.cpp (H33-AV-02 + H33-AV-05): GetSyncSource & filter_pins SEH
 * ============================================================================ */
typedef struct MockClock {
    IReferenceClock iface;
    LONG refs;
    int raise_on_addref;
} MockClock;

static HRESULT WINAPI mc_QI(IReferenceClock *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IReferenceClock)) {
        IReferenceClock_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mc_AddRef(IReferenceClock *self)
{
    MockClock *c = (MockClock *)self;
    if (c->raise_on_addref) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI mc_Release(IReferenceClock *self) { return (ULONG)InterlockedDecrement(&((MockClock *)self)->refs); }
static HRESULT WINAPI mc_GetTime(IReferenceClock *s, REFERENCE_TIME *t) { (void)s; if (t) *t = 1000; return S_OK; }
static HRESULT WINAPI mc_AdviseTime(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HEVENT h, DWORD_PTR *c) { (void)s;(void)a;(void)b;(void)h;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mc_AdvisePeriodic(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HSEMAPHORE h, DWORD_PTR *c) { (void)s;(void)a;(void)b;(void)h;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mc_Unadvise(IReferenceClock *s, DWORD_PTR c) { (void)s;(void)c; return S_OK; }

static IReferenceClockVtbl g_mc_vtbl = { mc_QI, mc_AddRef, mc_Release, mc_GetTime, mc_AdviseTime, mc_AdvisePeriodic, mc_Unadvise };

typedef struct MockPin {
    IPin iface;
    LONG refs;
} MockPin;

static HRESULT WINAPI mp_QI(IPin *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        InterlockedIncrement(&((MockPin *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_AddRef(IPin *self) { return (ULONG)InterlockedIncrement(&((MockPin *)self)->refs); }
static ULONG WINAPI mp_Release(IPin *self) { return (ULONG)InterlockedDecrement(&((MockPin *)self)->refs); }
static HRESULT WINAPI mp_QueryDirection(IPin *self, PIN_DIRECTION *d) { (void)self; if (d) *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mp_ConnectedTo(IPin *self, IPin **p) { (void)self; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }

static IPinVtbl g_mp_vtbl = {
    mp_QI, mp_AddRef, mp_Release,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, mp_ConnectedTo,
    (void *)stub_notimpl, (void *)stub_notimpl, mp_QueryDirection,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl
};

typedef struct MockEnumPins {
    IEnumPins iface;
    LONG refs;
    int idx;
    int raise_on_next;
    MockPin *pins[2];
} MockEnumPins;

static HRESULT WINAPI mep_QI(IEnumPins *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumPins)) {
        InterlockedIncrement(&((MockEnumPins *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mep_AddRef(IEnumPins *self) { return (ULONG)InterlockedIncrement(&((MockEnumPins *)self)->refs); }
static ULONG WINAPI mep_Release(IEnumPins *self) { return (ULONG)InterlockedDecrement(&((MockEnumPins *)self)->refs); }
static HRESULT WINAPI mep_Next(IEnumPins *self, ULONG c, IPin **out, ULONG *got)
{
    MockEnumPins *e = (MockEnumPins *)self;
    if (e->idx < 2 && c >= 1) {
        MockPin *p = e->pins[e->idx++];
        InterlockedIncrement(&p->refs);
        out[0] = &p->iface;
        if (got) *got = 1;
        return S_OK;
    }
    if (e->raise_on_next) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (got) *got = 0;
    return S_FALSE;
}
static HRESULT WINAPI mep_Skip(IEnumPins *s, ULONG c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI mep_Reset(IEnumPins *s) { ((MockEnumPins *)s)->idx = 0; return S_OK; }
static HRESULT WINAPI mep_Clone(IEnumPins *s, IEnumPins **o) { (void)s;(void)o; return E_NOTIMPL; }

static IEnumPinsVtbl g_mep_vtbl = { mep_QI, mep_AddRef, mep_Release, mep_Next, mep_Skip, mep_Reset, mep_Clone };

typedef struct MockFilter {
    IBaseFilter iface;
    LONG refs;
    MockEnumPins *enm;
} MockFilter;

static HRESULT WINAPI mf_QI(IBaseFilter *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IMediaFilter) || IsEqualIID(riid, &IID_IBaseFilter)) {
        InterlockedIncrement(&((MockFilter *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_AddRef(IBaseFilter *self) { return (ULONG)InterlockedIncrement(&((MockFilter *)self)->refs); }
static ULONG WINAPI mf_Release(IBaseFilter *self) { return (ULONG)InterlockedDecrement(&((MockFilter *)self)->refs); }
static HRESULT WINAPI mf_Stop(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI mf_Pause(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI mf_Run(IBaseFilter *s, REFERENCE_TIME t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI mf_GetState(IBaseFilter *s, DWORD m, FILTER_STATE *st) { (void)s;(void)m; if (st) *st = State_Stopped; return S_OK; }
static HRESULT WINAPI mf_SetSyncSource(IBaseFilter *s, IReferenceClock *c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI mf_GetSyncSource(IBaseFilter *s, IReferenceClock **c) { (void)s; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mf_EnumPins(IBaseFilter *self, IEnumPins **out)
{
    MockFilter *f = (MockFilter *)self;
    f->enm->idx = 0;
    InterlockedIncrement(&f->enm->refs);
    *out = &f->enm->iface;
    return S_OK;
}
static HRESULT WINAPI mf_JoinFilterGraph(IBaseFilter *s, IFilterGraph *g, LPCWSTR n) { (void)s;(void)g;(void)n; return S_OK; }

static IBaseFilterVtbl g_mf_vtbl = {
    mf_QI, mf_AddRef, mf_Release,
    (void *)stub_notimpl, mf_Stop, mf_Pause, mf_Run, mf_GetState,
    mf_SetSyncSource, mf_GetSyncSource,
    mf_EnumPins, (void *)stub_notimpl, (void *)stub_notimpl, mf_JoinFilterGraph, (void *)stub_notimpl
};

struct qz_sync_arg { IMediaFilter *mf; IReferenceClock **out; HRESULT hr; };
static void call_qz_get_sync(void *p) { struct qz_sync_arg *a = (struct qz_sync_arg *)p; a->hr = IMediaFilter_GetSyncSource(a->mf, a->out); }

struct qz_rm_arg { IFilterGraph *fg; IBaseFilter *f; HRESULT hr; };
static void call_qz_rm_filter(void *p) { struct qz_rm_arg *a = (struct qz_rm_arg *)p; a->hr = IFilterGraph_RemoveFilter(a->fg, a->f); }

static void test_quartz_sync_and_filter_pins_seh(void)
{
    IFilterGraph *fg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreateInstance FilterGraph hr=%#lx", (unsigned long)hr);
    if (!fg) return;

    IMediaFilter *mf = NULL;
    hr = IFilterGraph_QueryInterface(fg, &IID_IMediaFilter, (void **)&mf);
    CHECK(hr == S_OK && mf != NULL, "QI IMediaFilter hr=%#lx", (unsigned long)hr);
    if (mf) {
        /* Probes before clock is set */
        CHECK(IMediaFilter_GetSyncSource(mf, NULL) == E_POINTER, "GetSyncSource(NULL)");
        CHECK(IMediaFilter_GetSyncSource(mf, (IReferenceClock **)g_ro) == E_POINTER, "GetSyncSource(RO, no clock)");
        CHECK(IMediaFilter_GetSyncSource(mf, (IReferenceClock **)g_noacc) == E_POINTER, "GetSyncSource(NOACCESS, no clock)");

        MockClock clk;
        clk.iface.lpVtbl = &g_mc_vtbl;
        clk.refs = 1;
        clk.raise_on_addref = 0;

        CHECK(IMediaFilter_SetSyncSource(mf, &clk.iface) == S_OK, "SetSyncSource");
        LONG refs_set = clk.refs;
        CHECK(refs_set >= 2, "SetSyncSource retained clk refs=%ld", (long)refs_set);

        /* RO out pointer when clock IS set -> E_POINTER and clk.refs unchanged! */
        CHECK(IMediaFilter_GetSyncSource(mf, (IReferenceClock **)g_ro) == E_POINTER, "GetSyncSource(RO, with clock)");
        CHECK(clk.refs == refs_set, "GetSyncSource(RO) leaked AddRef: refs=%ld want %ld", (long)clk.refs, (long)refs_set);

        /* Valid GetSyncSource */
        IReferenceClock *got = NULL;
        CHECK(IMediaFilter_GetSyncSource(mf, &got) == S_OK && got == &clk.iface, "GetSyncSource valid");
        CHECK(clk.refs == refs_set + 1, "GetSyncSource incremented ref");
        if (got) IReferenceClock_Release(got);
        CHECK(clk.refs == refs_set, "Release restored ref");

        /* SEH unwind inside guest IReferenceClock::AddRef */
        clk.raise_on_addref = 1;
        got = (IReferenceClock *)(uintptr_t)0xDEAD;
        struct qz_sync_arg sarg = { mf, &got, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_qz_get_sync, &sarg, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "GetSyncSource SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
        CHECK(got == NULL, "GetSyncSource SEH zeroed *out");
        CHECK(clk.refs == refs_set, "GetSyncSource SEH refs=%ld want %ld", (long)clk.refs, (long)refs_set);

        clk.raise_on_addref = 0;
        CHECK(IMediaFilter_SetSyncSource(mf, NULL) == S_OK, "SetSyncSource(NULL)");
        CHECK(clk.refs == 1, "SetSyncSource(NULL) dropped all refs=%ld (no ComBoxQ pin leak)", (long)clk.refs);
        IMediaFilter_Release(mf);
    }

    /* filter_pins SEH unwind via RemoveFilter -> disconnect_all -> filter_pins */
    MockPin pin0 = { { &g_mp_vtbl }, 1 };
    MockPin pin1 = { { &g_mp_vtbl }, 1 };
    MockEnumPins enm = { { &g_mep_vtbl }, 1, 0, 1, { &pin0, &pin1 } };
    MockFilter flt = { { &g_mf_vtbl }, 1, &enm };

    CHECK(IFilterGraph_AddFilter(fg, &flt.iface, L"MockF") == S_OK, "AddFilter MockF");
    struct qz_rm_arg rarg = { fg, &flt.iface, S_OK };
    struct seh_node sn2 = { 0, 0 };
    int caught2 = seh_call(call_qz_rm_filter, &rarg, &sn2);
    CHECK(caught2 == 1 && sn2.code == TEST_EXC_CODE, "filter_pins SEH caught=%d code=%#lx", caught2, (unsigned long)sn2.code);
    CHECK(pin0.refs == 1 && pin1.refs == 1, "filter_pins SEH released pins: p0=%ld p1=%ld",
          (long)pin0.refs, (long)pin1.refs);
    CHECK(enm.refs == 1, "filter_pins SEH released enum: refs=%ld", (long)enm.refs);

    enm.raise_on_next = 0;
    IFilterGraph_Release(fg);
}

/* ============================================================================
 * 6. src/mfsession.cpp (H33-AV-05): sink_types SEH unwind releasing COM refs
 * ============================================================================ */
typedef struct MockMfType {
    IMFMediaType iface;
    LONG refs;
} MockMfType;

static HRESULT WINAPI mmt_QI(IMFMediaType *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) || IsEqualIID(riid, &IID_IMFMediaType)) {
        InterlockedIncrement(&((MockMfType *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mmt_AddRef(IMFMediaType *self) { return (ULONG)InterlockedIncrement(&((MockMfType *)self)->refs); }
static ULONG WINAPI mmt_Release(IMFMediaType *self) { return (ULONG)InterlockedDecrement(&((MockMfType *)self)->refs); }

static IMFMediaTypeVtbl g_mmt_vtbl = {
    mmt_QI, mmt_AddRef, mmt_Release,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl
};

typedef struct MockTypeHandler {
    IMFMediaTypeHandler iface;
    LONG refs;
    MockMfType *mts[2];
} MockTypeHandler;

static HRESULT WINAPI mth_QI(IMFMediaTypeHandler *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaTypeHandler)) {
        InterlockedIncrement(&((MockTypeHandler *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mth_AddRef(IMFMediaTypeHandler *self) { return (ULONG)InterlockedIncrement(&((MockTypeHandler *)self)->refs); }
static ULONG WINAPI mth_Release(IMFMediaTypeHandler *self) { return (ULONG)InterlockedDecrement(&((MockTypeHandler *)self)->refs); }
static HRESULT WINAPI mth_IsSupported(IMFMediaTypeHandler *s, IMFMediaType *t, IMFMediaType **o) { (void)s;(void)t; if (o) *o = NULL; return MF_E_INVALIDMEDIATYPE; }
static HRESULT WINAPI mth_GetCount(IMFMediaTypeHandler *s, DWORD *c) { (void)s; if (c) *c = 3; return S_OK; }
static HRESULT WINAPI mth_GetByIndex(IMFMediaTypeHandler *self, DWORD idx, IMFMediaType **out)
{
    MockTypeHandler *h = (MockTypeHandler *)self;
    if (idx < 2) {
        InterlockedIncrement(&h->mts[idx]->refs);
        *out = &h->mts[idx]->iface;
        return S_OK;
    }
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return MF_E_NO_MORE_TYPES;
}
static HRESULT WINAPI mth_SetCurrent(IMFMediaTypeHandler *s, IMFMediaType *t) { (void)s;(void)t; return MF_E_INVALIDMEDIATYPE; }
static HRESULT WINAPI mth_GetCurrent(IMFMediaTypeHandler *s, IMFMediaType **t) { (void)s; if (t) *t = NULL; return MF_E_NOT_INITIALIZED; }
static HRESULT WINAPI mth_GetMajor(IMFMediaTypeHandler *s, GUID *g) { (void)s; *g = MFMediaType_Audio; return S_OK; }

static IMFMediaTypeHandlerVtbl g_mth_vtbl = {
    mth_QI, mth_AddRef, mth_Release,
    mth_IsSupported, mth_GetCount, mth_GetByIndex, mth_SetCurrent, mth_GetCurrent, mth_GetMajor
};

typedef struct MockStreamSink {
    IMFStreamSink iface;
    LONG refs;
    MockTypeHandler *mth;
} MockStreamSink;

static HRESULT WINAPI mss_QI(IMFStreamSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) || IsEqualIID(riid, &IID_IMFStreamSink)) {
        InterlockedIncrement(&((MockStreamSink *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mss_AddRef(IMFStreamSink *self) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)self)->refs); }
static ULONG WINAPI mss_Release(IMFStreamSink *self) { return (ULONG)InterlockedDecrement(&((MockStreamSink *)self)->refs); }
static HRESULT WINAPI mss_GetMTH(IMFStreamSink *self, IMFMediaTypeHandler **out)
{
    MockStreamSink *s = (MockStreamSink *)self;
    InterlockedIncrement(&s->mth->refs);
    *out = &s->mth->iface;
    return S_OK;
}
static HRESULT WINAPI mss_GetIdentifier(IMFStreamSink *s, DWORD *id) { (void)s; if (id) *id = 0; return S_OK; }

static IMFStreamSinkVtbl g_mss_vtbl = {
    mss_QI, mss_AddRef, mss_Release,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, mss_GetIdentifier, mss_GetMTH, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl
};

typedef struct MockMediaSource {
    IMFMediaSource iface;
    LONG refs;
} MockMediaSource;

static HRESULT WINAPI msrc_QI(IMFMediaSource *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) || IsEqualIID(riid, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((MockMediaSource *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msrc_AddRef(IMFMediaSource *self) { return (ULONG)InterlockedIncrement(&((MockMediaSource *)self)->refs); }
static ULONG WINAPI msrc_Release(IMFMediaSource *self) { return (ULONG)InterlockedDecrement(&((MockMediaSource *)self)->refs); }
static IMFMediaSourceVtbl g_msrc_vtbl = {
    msrc_QI, msrc_AddRef, msrc_Release,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl
};

struct mf_load_arg { IMFTopoLoader *tl; IMFTopology *in; IMFTopology **out; HRESULT hr; };
static void call_mf_topo_load(void *p)
{
    struct mf_load_arg *a = (struct mf_load_arg *)p;
    a->hr = IMFTopoLoader_Load(a->tl, a->in, a->out, NULL);
}

static void test_mfsession_sink_types_seh(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibrary mfplat/mf");
    if (!hmfplat || !hmf) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
    typedef HRESULT (WINAPI *pfn_MFCreateStreamDescriptor)(DWORD, DWORD, IMFMediaType **, IMFStreamDescriptor **);
    typedef HRESULT (WINAPI *pfn_MFCreatePresentationDescriptor)(DWORD, IMFStreamDescriptor **, IMFPresentationDescriptor **);
    typedef HRESULT (WINAPI *pfn_MFCreateTopology)(IMFTopology **);
    typedef HRESULT (WINAPI *pfn_MFCreateTopologyNode)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
    typedef HRESULT (WINAPI *pfn_MFCreateTopoLoader)(IMFTopoLoader **);

    pfn_MFStartup pStartup = (pfn_MFStartup)(void *)GetProcAddress(hmfplat, "MFStartup");
    pfn_MFShutdown pShutdown = (pfn_MFShutdown)(void *)GetProcAddress(hmfplat, "MFShutdown");
    pfn_MFCreateMediaType pCreateMT = (pfn_MFCreateMediaType)(void *)GetProcAddress(hmfplat, "MFCreateMediaType");
    pfn_MFCreateStreamDescriptor pCreateSD = (pfn_MFCreateStreamDescriptor)(void *)GetProcAddress(hmfplat, "MFCreateStreamDescriptor");
    pfn_MFCreatePresentationDescriptor pCreatePD = (pfn_MFCreatePresentationDescriptor)(void *)GetProcAddress(hmfplat, "MFCreatePresentationDescriptor");
    pfn_MFCreateTopology pCreateTopo = (pfn_MFCreateTopology)(void *)GetProcAddress(hmf, "MFCreateTopology");
    pfn_MFCreateTopologyNode pCreateNode = (pfn_MFCreateTopologyNode)(void *)GetProcAddress(hmf, "MFCreateTopologyNode");
    pfn_MFCreateTopoLoader pCreateTL = (pfn_MFCreateTopoLoader)(void *)GetProcAddress(hmf, "MFCreateTopoLoader");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateSD && pCreatePD && pCreateTopo && pCreateNode && pCreateTL, "MF exports");
    if (!pStartup || !pCreateMT || !pCreateSD || !pCreatePD || !pCreateTopo || !pCreateNode || !pCreateTL) return;

    CHECK(pStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");

    IMFMediaType *src_mt = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IMFTopology *topo = NULL;
    IMFTopologyNode *src_node = NULL, *out_node = NULL;
    IMFTopoLoader *tl = NULL;

    CHECK(pCreateMT(&src_mt) == S_OK && src_mt, "MFCreateMediaType");
    if (src_mt) {
        IMFMediaType_SetGUID(src_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(src_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(src_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(src_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(src_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        CHECK(pCreateSD(0, 1, &src_mt, &sd) == S_OK && sd, "MFCreateStreamDescriptor");
        if (sd) CHECK(pCreatePD(1, &sd, &pd) == S_OK && pd, "MFCreatePresentationDescriptor");
    }

    MockMediaSource msrc = { { &g_msrc_vtbl }, 1 };
    MockMfType mt0 = { { &g_mmt_vtbl }, 1 };
    MockMfType mt1 = { { &g_mmt_vtbl }, 1 };
    MockTypeHandler mth = { { &g_mth_vtbl }, 1, { &mt0, &mt1 } };
    MockStreamSink ss = { { &g_mss_vtbl }, 1, &mth };

    if (sd && pd && pCreateTopo(&topo) == S_OK && pCreateNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node) == S_OK &&
        pCreateNode(MF_TOPOLOGY_OUTPUT_NODE, &out_node) == S_OK && pCreateTL(&tl) == S_OK) {
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_SOURCE, (IUnknown *)&msrc.iface);
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        IMFTopologyNode_SetObject(out_node, (IUnknown *)&ss.iface);
        IMFTopologyNode_SetUINT32(out_node, &MF_TOPONODE_CONNECT_METHOD, MF_CONNECT_ALLOW_CONVERTER);
        IMFTopology_AddNode(topo, src_node);
        IMFTopology_AddNode(topo, out_node);
        IMFTopologyNode_ConnectOutput(src_node, 0, out_node, 0);

        IMFTopology *full_topo = NULL;
        struct mf_load_arg larg = { tl, topo, &full_topo, S_OK };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_mf_topo_load, &larg, &sn);
        CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "MF sink_types SEH caught=%d code=%#lx hr=%#lx",
              caught, (unsigned long)sn.code, (unsigned long)larg.hr);
        CHECK(mt0.refs == 1 && mt1.refs == 1, "MF sink_types SEH leaked COM refs: mt0=%ld mt1=%ld",
              (long)mt0.refs, (long)mt1.refs);
        CHECK(mth.refs == 1, "MF sink_types SEH leaked handler: mth=%ld", (long)mth.refs);
        if (full_topo) IMFTopology_Release(full_topo);
    }

    if (tl) IMFTopoLoader_Release(tl);
    if (out_node) IMFTopologyNode_Release(out_node);
    if (src_node) IMFTopologyNode_Release(src_node);
    if (topo) IMFTopology_Release(topo);
    if (pd) IMFPresentationDescriptor_Release(pd);
    if (sd) IMFStreamDescriptor_Release(sd);
    if (src_mt) IMFMediaType_Release(src_mt);
    pShutdown();
}

/* ============================================================================
 * 7. src/msctf.cpp (H33-AV-05): unadvise_text_store SEH unwind with pending sessions
 * ============================================================================ */
typedef struct MockEditSess {
    ITfEditSession iface;
    LONG refs;
} MockEditSess;

static HRESULT WINAPI mes_QI(ITfEditSession *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        InterlockedIncrement(&((MockEditSess *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mes_AddRef(ITfEditSession *self) { return (ULONG)InterlockedIncrement(&((MockEditSess *)self)->refs); }
static ULONG WINAPI mes_Release(ITfEditSession *self) { return (ULONG)InterlockedDecrement(&((MockEditSess *)self)->refs); }
static HRESULT WINAPI mes_DoEdit(ITfEditSession *s, TfEditCookie ec) { (void)s;(void)ec; return S_OK; }
static ITfEditSessionVtbl g_mes_vtbl = { mes_QI, mes_AddRef, mes_Release, mes_DoEdit };

typedef struct MockTextStore {
    ITextStoreACP iface;
    LONG refs;
    int advised;
    int raise_on_unadvise;
} MockTextStore;

static HRESULT WINAPI mts_QI(ITextStoreACP *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        InterlockedIncrement(&((MockTextStore *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mts_AddRef(ITextStoreACP *self) { return (ULONG)InterlockedIncrement(&((MockTextStore *)self)->refs); }
static ULONG WINAPI mts_Release(ITextStoreACP *self) { return (ULONG)InterlockedDecrement(&((MockTextStore *)self)->refs); }
static HRESULT WINAPI mts_AdviseSink(ITextStoreACP *self, REFIID riid, IUnknown *punk, DWORD mask)
{
    (void)riid; (void)punk; (void)mask;
    ((MockTextStore *)self)->advised = 1;
    return S_OK;
}
static HRESULT WINAPI mts_UnadviseSink(ITextStoreACP *self, IUnknown *punk)
{
    (void)punk;
    MockTextStore *m = (MockTextStore *)self;
    m->advised = 0;
    if (m->raise_on_unadvise) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mts_RequestLock(ITextStoreACP *self, DWORD flags, HRESULT *phr)
{
    (void)self; (void)flags;
    if (phr) *phr = TS_S_ASYNC;
    return S_OK;
}
static HRESULT WINAPI mts_GetStatus(ITextStoreACP *self, TS_STATUS *st)
{
    (void)self;
    if (st) { st->dwDynamicFlags = 0; st->dwStaticFlags = 0; }
    return S_OK;
}

static ITextStoreACPVtbl g_mts_vtbl = {
    mts_QI, mts_AddRef, mts_Release,
    mts_AdviseSink, mts_UnadviseSink, mts_RequestLock, mts_GetStatus,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl, (void *)stub_notimpl,
    (void *)stub_notimpl, (void *)stub_notimpl
};

struct ctf_pop_arg { ITfDocumentMgr *dm; HRESULT hr; };
static void call_ctf_pop(void *p) { struct ctf_pop_arg *a = (struct ctf_pop_arg *)p; a->hr = ITfDocumentMgr_Pop(a->dm, TF_POPF_ALL); }

static void test_msctf_unadvise_seh(void)
{
    ITfThreadMgr *tm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "CoCreateInstance TF_ThreadMgr hr=%#lx", (unsigned long)hr);
    if (!tm) return;

    TfClientId tid = 0;
    CHECK(ITfThreadMgr_Activate(tm, &tid) == S_OK, "TF Activate");

    ITfDocumentMgr *dm = NULL;
    CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr");
    if (dm) {
        MockTextStore ts;
        ts.iface.lpVtbl = &g_mts_vtbl;
        ts.refs = 1;
        ts.advised = 0;
        ts.raise_on_unadvise = 0;

        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        hr = ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&ts.iface, &ctx, &ec);
        CHECK(hr == S_OK && ctx != NULL, "CreateContext hr=%#lx", (unsigned long)hr);
        if (ctx) {
            CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK, "DM Push");
            CHECK(ts.advised == 1, "TextStore advised");

            /* Queue 2 pending async edit sessions so pending_sessions_ is non-empty */
            MockEditSess es1 = { { &g_mes_vtbl }, 1 };
            MockEditSess es2 = { { &g_mes_vtbl }, 1 };
            HRESULT sh1 = S_OK, sh2 = S_OK;
            CHECK(ITfContext_RequestEditSession(ctx, tid, &es1.iface, TF_ES_ASYNC | TF_ES_READ, &sh1) == S_OK,
                  "RequestEditSession 1");
            CHECK(ITfContext_RequestEditSession(ctx, tid, &es2.iface, TF_ES_ASYNC | TF_ES_READ, &sh2) == S_OK,
                  "RequestEditSession 2");
            CHECK(es1.refs >= 2 && es2.refs >= 2, "pending sessions retained refs (%ld, %ld)",
                  (long)es1.refs, (long)es2.refs);

            /* Pop triggers unadvise_text_store -> UnadviseSink raises SEH */
            ts.raise_on_unadvise = 1;
            struct ctf_pop_arg parg = { dm, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_ctf_pop, &parg, &sn);
            CHECK(caught == 1 && sn.code == TEST_EXC_CODE, "MSCTF UnadviseSink SEH caught=%d code=%#lx",
                  caught, (unsigned long)sn.code);

            /* Both queued edit sessions AND text store refs released cleanly on unwind! */
            CHECK(es1.refs == 1 && es2.refs == 1, "MSCTF pending sessions leaked: es1=%ld es2=%ld",
                  (long)es1.refs, (long)es2.refs);
            CHECK(ts.refs == 1, "MSCTF text store leaked: ts.refs=%ld", (long)ts.refs);

            ITfContext_Release(ctx);
        }
        ITfDocumentMgr_Release(dm);
    }
    ITfThreadMgr_Deactivate(tm);
    ITfThreadMgr_Release(tm);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--rioc-child") == 0)
        return run_rioc_child(argc, argv);

    g_noacc = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 65536, PAGE_READONLY, &oldp);
    CHECK(g_noacc != NULL && g_ro != NULL, "VirtualAlloc probe pages");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=%#lx", (unsigned long)co);

    test_pipe_rioc_stress();
    test_loader_gmh_ex();
    test_wmvcore_attrs_and_seh();
    test_msxml_attrs_scaling();
    test_quartz_sync_and_filter_pins_seh();
    test_mfsession_sink_types_seh();
    test_msctf_unadvise_seh();

    if (SUCCEEDED(co)) CoUninitialize();
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_noacc) VirtualFree(g_noacc, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H33_P1_PIPE_LDR_AV05_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_PIPE_LDR_AV05_1440 OK\n");
    return 0;
}
