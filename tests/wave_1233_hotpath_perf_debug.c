/* Wave 1233: Hot-path syscalls, user32 CreateWindow leak, and TITANIA_DEBUG log budget caps.
 *
 * Dual-arch regression test verifying:
 *  1. User APC delivery (500 rapid QueueUserAPC + SleepEx calls) + exception raised INSIDE an APC
 *     unwinding cleanly out through SleepEx into an enclosing frame-based SEH handler (x64 lazy
 *     tag-3 dstack unwind via tt_host_ctx_caller; i386 FS:[0] SEH) AND via VEH.
 *  2. #DE classification via page-clamped safe read: INT_MIN / -1 -> STATUS_INTEGER_OVERFLOW vs
 *     x / 0 -> STATUS_INTEGER_DIVIDE_BY_ZERO, including an IDIV at the very end of a mapped RX
 *     page adjacent to a PAGE_NOACCESS page.
 *  3. tt_vm_file_is_mapped O(1) view tracker: MapViewOfFile (+ CloseHandle(hMap) so only the view
 *     remains) blocks SetEndOfFile shrink & CreateFile(TRUNCATE_EXISTING) with ERROR_USER_MAPPED_FILE,
 *     does not block an unmapped sibling file, and succeeds immediately after UnmapViewOfFile.
 *     Also checks open CreateFileMapping handle without view -> ERROR_USER_MAPPED_FILE -> CloseHandle -> OK.
 *  4. dcomp_copy_in zero-syscall probe: IDCompositionDevice::QueryInterface and CreateMatrixTransform
 *     + SetMatrix succeed on valid pointers and cleanly fail (E_POINTER / E_INVALIDARG, no crash)
 *     on unmapped / PAGE_NOACCESS pointers.
 *  5. Under TITANIA_DEBUG=2 (--debug-check): bounded stderr across high-volume VirtualProtect
 *     (RW <-> RX exec), CreateWindow + ShowWindow (also fixes tt_w2u malloc leak),
 *     BCryptOpenAlgorithmProvider, and unregistered COM CoCreateInstance loops.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. User APC delivery + exception thrown inside APC ---- */
static volatile LONG g_apc_count = 0;
static void CALLBACK count_apc(ULONG_PTR arg)
{
    InterlockedAdd(&g_apc_count, (LONG)arg);
}

static void CALLBACK throw_apc(ULONG_PTR arg)
{
    RaiseException((DWORD)arg, 0, 0, NULL);
}

static volatile LONG g_veh_apc_caught = 0;
static LONG CALLBACK apc_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001234u) {
        InterlockedIncrement(&g_veh_apc_caught);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#ifdef _WIN64
void w1233_apc_try_frame(void);
void w1233_apc_invoke(void)
{
    QueueUserAPC(throw_apc, GetCurrentThread(), 0xE0001233u);
    SleepEx(0, TRUE);
}
static CONTEXT g_apc_resume;
static volatile int g_apc_seh_caught = 0;
static volatile int g_apc_seh_unwound = 0;
EXCEPTION_DISPOSITION w1233_apc_seh_h(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if (rec->ExceptionCode != 0xE0001233u) return ExceptionContinueSearch;
    if (!(rec->ExceptionFlags & EXCEPTION_UNWINDING)) {
        g_apc_seh_caught++;
        RtlUnwindEx(frame, (void *)dc->ControlPc, rec, NULL, dc->ContextRecord, dc->HistoryTable);
    } else if (rec->ExceptionFlags & 0x20 /* EXCEPTION_TARGET_UNWIND */) {
        g_apc_seh_unwound++;
        RtlRestoreContext(&g_apc_resume, NULL);
    }
    return ExceptionContinueSearch;
}
__asm__(".text\n"
    ".globl w1233_apc_try_frame\n.def w1233_apc_try_frame; .scl 2; .type 32; .endef\n.seh_proc w1233_apc_try_frame\n"
    "w1233_apc_try_frame:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "\t.seh_handler w1233_apc_seh_h, @except, @unwind\n"
    "\tcall w1233_apc_invoke\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
#else
static volatile int g_apc_seh_caught = 0;
struct seh32_reg { struct seh32_reg *next; void *handler; };
static EXCEPTION_DISPOSITION __cdecl w1233_apc_seh32(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)frame; (void)ctx; (void)disp;
    if (rec->ExceptionCode == 0xE0001233u && !(rec->ExceptionFlags & 0x6)) {
        g_apc_seh_caught++;
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}
#endif

static void test_apc_and_seh(void)
{
    g_apc_count = 0;
    for (int i = 0; i < 500; i++) {
        CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 1) != 0, "QueueUserAPC %d failed", i);
        DWORD r = SleepEx(0, TRUE);
        CHECK(r == WAIT_IO_COMPLETION, "SleepEx %d returned %lu", i, r);
    }
    CHECK(g_apc_count == 500, "APC count %ld != 500", g_apc_count);

    /* Exception inside APC caught by VEH */
    g_veh_apc_caught = 0;
    PVOID vh = AddVectoredExceptionHandler(1, apc_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
    CHECK(QueueUserAPC(throw_apc, GetCurrentThread(), 0xE0001234u) != 0, "QueueUserAPC(throw_apc veh) failed");
    SleepEx(0, TRUE);
    RemoveVectoredExceptionHandler(vh);
    CHECK(g_veh_apc_caught == 1, "VEH did not catch exception inside APC (%ld)", g_veh_apc_caught);

    /* Exception inside APC unwinding out of SleepEx into enclosing frame handler */
    g_apc_seh_caught = 0;
#ifdef _WIN64
    g_apc_seh_unwound = 0;
    volatile int resumed = 0;
    RtlCaptureContext(&g_apc_resume);
    if (!resumed) {
        resumed = 1;
        w1233_apc_try_frame();
    }
    CHECK(g_apc_seh_caught == 1 && g_apc_seh_unwound == 1,
          "x64 APC SEH unwind mismatch: caught=%d unwound=%d", g_apc_seh_caught, g_apc_seh_unwound);
#else
    struct seh32_reg reg;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(reg.next));
    reg.handler = (void *)w1233_apc_seh32;
    __asm__ volatile("movl %0, %%fs:0" :: "r"(&reg) : "memory");
    QueueUserAPC(throw_apc, GetCurrentThread(), 0xE0001233u);
    SleepEx(0, TRUE);
    __asm__ volatile("movl %0, %%fs:0" :: "r"(reg.next) : "memory");
    CHECK(g_apc_seh_caught == 1, "i386 APC SEH did not catch (%d)", g_apc_seh_caught);
#endif
}

/* ---- 2. #DE classification (INT_MIN / -1 vs x / 0, plus page-boundary IDIV) ---- */
static BYTE *g_de_exec = NULL;
static volatile DWORD g_de_code = 0;
static volatile int g_de_hits = 0;
static LONG CALLBACK de_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != STATUS_INTEGER_OVERFLOW && code != STATUS_INTEGER_DIVIDE_BY_ZERO)
        return EXCEPTION_CONTINUE_SEARCH;
    g_de_code = code;
    g_de_hits++;
#ifdef _WIN64
    ep->ContextRecord->Rip += 2; /* skip 2-byte `idiv ecx` (F7 F9) */
#else
    ep->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_de_classification(void)
{
    /* Reserve 2 pages: page 0 = RX, page 1 = PAGE_NOACCESS.
     * Place `mov eax, [arg1]; cdq; idiv ecx; ret` in middle AND right at the page boundary
     * (`idiv ecx` = F7 F9 at page0 + 4094..4095, touching the PAGE_NOACCESS boundary!). */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 8192 failed");
    if (!mem) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");

    /* Normal mid-page stub: `mov eax, edx; cdq; idiv ecx; ret` (on x64: arg1=rcx(div), arg2=rdx(num);
     * on i386: __fastcall puts arg1 in ecx(div), arg2 in edx(num)!) */
    static const BYTE stub[] = { 0x89, 0xD0, 0x99, 0xF7, 0xF9, 0xC3 };
    memcpy(mem + 64, stub, sizeof stub);

    /* Page-boundary stub: `mov eax, edx; cdq; jmp +0` ... place `idiv ecx` at 4094..4095!
     * Wait: after `idiv ecx` VEH skips 2 bytes to 4096 (unmapped!), so instead put `idiv ecx; ret`
     * at 4093..4095 (only 3 bytes readable before unmapped page 1 — < 15 bytes, forcing the 2-call
     * page-clamped read in de_is_overflow / de_is_overflow32!). */
    memcpy(mem + 4096 - sizeof stub, stub, sizeof stub);
    CHECK(VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &oldp), "VirtualProtect PAGE_EXECUTE_READ failed");

    typedef int (__fastcall *div_fn)(int divisor, int dividend);
    div_fn fn_mid = (div_fn)(void *)(mem + 64);
    div_fn fn_edge = (div_fn)(void *)(mem + 4096 - sizeof stub);

    PVOID vh = AddVectoredExceptionHandler(1, de_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler(de_veh) failed");

    g_de_code = 0; g_de_hits = 0;
    fn_mid(-1, (int)0x80000000u);
    CHECK(g_de_hits == 1 && g_de_code == (DWORD)STATUS_INTEGER_OVERFLOW,
          "mid INT_MIN/-1: hits=%d code=0x%lx", g_de_hits, g_de_code);

    g_de_code = 0; g_de_hits = 0;
    fn_mid(0, 42);
    CHECK(g_de_hits == 1 && g_de_code == (DWORD)STATUS_INTEGER_DIVIDE_BY_ZERO,
          "mid 42/0: hits=%d code=0x%lx", g_de_hits, g_de_code);

    g_de_code = 0; g_de_hits = 0;
    fn_edge(-1, (int)0x80000000u);
    CHECK(g_de_hits == 1 && g_de_code == (DWORD)STATUS_INTEGER_OVERFLOW,
          "page-edge INT_MIN/-1: hits=%d code=0x%lx", g_de_hits, g_de_code);

    g_de_code = 0; g_de_hits = 0;
    fn_edge(0, 42);
    CHECK(g_de_hits == 1 && g_de_code == (DWORD)STATUS_INTEGER_DIVIDE_BY_ZERO,
          "page-edge 42/0: hits=%d code=0x%lx", g_de_hits, g_de_code);

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- 3. MapViewOfFile -> SetEndOfFile / CreateFile(TRUNCATE_EXISTING) ERROR_USER_MAPPED_FILE ---- */
static void test_vm_file_mapped(void)
{
    char tmpdir[MAX_PATH], path1[MAX_PATH], path2[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0, "GetTempPathA failed");
    snprintf(path1, sizeof path1, "%sw1233_map1_%lu.bin", tmpdir, GetCurrentProcessId());
    snprintf(path2, sizeof path2, "%sw1233_map2_%lu.bin", tmpdir, GetCurrentProcessId());

    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE f1 = CreateFileA(path1, GENERIC_READ | GENERIC_WRITE, share, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE f2 = CreateFileA(path2, GENERIC_READ | GENERIC_WRITE, share, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f1 != INVALID_HANDLE_VALUE && f2 != INVALID_HANDLE_VALUE, "CreateFileA temp files failed");
    if (f1 == INVALID_HANDLE_VALUE || f2 == INVALID_HANDLE_VALUE) return;

    BYTE buf[4096];
    memset(buf, 0x5A, sizeof buf);
    DWORD wr = 0;
    CHECK(WriteFile(f1, buf, sizeof buf, &wr, NULL) && wr == sizeof buf, "WriteFile f1 failed");
    CHECK(WriteFile(f2, buf, sizeof buf, &wr, NULL) && wr == sizeof buf, "WriteFile f2 failed");

    /* Map view, then close the section handle so ONLY the mapped view pins the file. */
    HANDLE hm = CreateFileMappingA(f1, NULL, PAGE_READWRITE, 0, 0, NULL);
    CHECK(hm != NULL, "CreateFileMappingA failed");
    void *view = MapViewOfFile(hm, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    CHECK(view != NULL, "MapViewOfFile failed");
    CloseHandle(hm);

    /* Shrink via SetEndOfFile must fail with ERROR_USER_MAPPED_FILE (1224). */
    CHECK(SetFilePointer(f1, 16, NULL, FILE_BEGIN) == 16, "SetFilePointer f1 failed");
    SetLastError(0);
    BOOL ok = SetEndOfFile(f1);
    CHECK(!ok && GetLastError() == ERROR_USER_MAPPED_FILE,
          "SetEndOfFile while mapped: ok=%d gle=%lu (expected 1224)", ok, GetLastError());

    /* Truncate via CreateFile(TRUNCATE_EXISTING) must fail with ERROR_USER_MAPPED_FILE (1224). */
    SetLastError(0);
    HANDLE ft = CreateFileA(path1, GENERIC_WRITE, share, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ft == INVALID_HANDLE_VALUE && GetLastError() == ERROR_USER_MAPPED_FILE,
          "CreateFile(TRUNCATE_EXISTING) while mapped: h=%p gle=%lu (expected 1224)", ft, GetLastError());
    if (ft != INVALID_HANDLE_VALUE) CloseHandle(ft);

    /* Unmapped sibling file f2 MUST still shrink cleanly while f1 is mapped. */
    CHECK(SetFilePointer(f2, 16, NULL, FILE_BEGIN) == 16, "SetFilePointer f2 failed");
    CHECK(SetEndOfFile(f2), "SetEndOfFile on unmapped sibling f2 failed");

    /* Unmap view: SetEndOfFile and TRUNCATE_EXISTING on f1 must immediately succeed! */
    CHECK(UnmapViewOfFile(view), "UnmapViewOfFile failed");
    CHECK(SetFilePointer(f1, 16, NULL, FILE_BEGIN) == 16, "SetFilePointer f1 post-unmap failed");
    CHECK(SetEndOfFile(f1), "SetEndOfFile post-unmap failed");

    HANDLE ft2 = CreateFileA(path1, GENERIC_WRITE, share, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ft2 != INVALID_HANDLE_VALUE, "CreateFile(TRUNCATE_EXISTING) post-unmap failed");
    if (ft2 != INVALID_HANDLE_VALUE) CloseHandle(ft2);

    /* Also check open section handle without a mapped view. */
    CHECK(SetFilePointer(f1, 0, NULL, FILE_BEGIN) == 0, "SetFilePointer f1 rewind failed");
    CHECK(WriteFile(f1, buf, sizeof buf, &wr, NULL) && wr == sizeof buf, "WriteFile f1 refill failed");
    HANDLE hm2 = CreateFileMappingA(f1, NULL, PAGE_READWRITE, 0, 0, NULL);
    CHECK(hm2 != NULL, "CreateFileMappingA #2 failed");
    CHECK(SetFilePointer(f1, 32, NULL, FILE_BEGIN) == 32, "SetFilePointer f1 #2 failed");
    SetLastError(0);
    ok = SetEndOfFile(f1);
    CHECK(!ok && GetLastError() == ERROR_USER_MAPPED_FILE,
          "SetEndOfFile with open section handle: ok=%d gle=%lu", ok, GetLastError());
    CloseHandle(hm2);
    CHECK(SetEndOfFile(f1), "SetEndOfFile after CloseHandle(hm2) failed");

    CloseHandle(f1);
    CloseHandle(f2);
    DeleteFileA(path1);
    DeleteFileA(path2);
}

/* ---- 4. dcomp_copy_in safe valid & invalid pointer probe ---- */
static const GUID IID_IDCompositionDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_IUnknown_            = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT32;

static void test_dcomp_probe(void)
{
    HMODULE hd = LoadLibraryA("dcomp.dll");
    CHECK(hd != NULL, "LoadLibraryA(dcomp.dll) failed");
    if (!hd) return;
    typedef HRESULT (WINAPI *pfn_create)(void *, const GUID *, void **);
    pfn_create fn = (pfn_create)(void *)GetProcAddress(hd, "DCompositionCreateDevice");
    CHECK(fn != NULL, "GetProcAddress(DCompositionCreateDevice) failed");
    if (!fn) { FreeLibrary(hd); return; }

    void *dev = NULL;
    HRESULT hr = fn(NULL, &IID_IDCompositionDevice_, &dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice failed hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !dev) { FreeLibrary(hd); return; }

    void **vt = *(void ***)dev;
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *create_mat_t)(void *, void **);

    /* Valid QueryInterface */
    void *unk = NULL;
    hr = ((qi_t)vt[0])(dev, &IID_IUnknown_, &unk);
    CHECK(hr == S_OK && unk != NULL, "dcomp QI(IUnknown) failed hr=0x%lx", (unsigned long)hr);
    if (unk) ((rel_t)(*(void ***)unk)[2])(unk);

    /* Invalid unmapped & PAGE_NOACCESS pointer to QueryInterface -> E_POINTER, no crash */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    unk = (void *)(uintptr_t)0x1234;
    hr = ((qi_t)vt[0])(dev, (const GUID *)(uintptr_t)0x10000, &unk);
    CHECK(hr == E_POINTER && unk == NULL, "dcomp QI(0x10000) hr=0x%lx unk=%p", (unsigned long)hr, unk);
    if (noacc) {
        unk = (void *)(uintptr_t)0x1234;
        hr = ((qi_t)vt[0])(dev, (const GUID *)noacc, &unk);
        CHECK(hr == E_POINTER && unk == NULL, "dcomp QI(noacc) hr=0x%lx unk=%p", (unsigned long)hr, unk);
    }

    /* IDCompositionDevice::CreateMatrixTransform is vtable slot 16 -> SetMatrix is slot 3 on IDCompositionMatrixTransform */
    void *xform = NULL;
    hr = ((create_mat_t)vt[16])(dev, &xform);
    CHECK(hr == S_OK && xform != NULL, "dcomp CreateMatrixTransform hr=0x%lx", (unsigned long)hr);
    if (xform) {
        void **xvt = *(void ***)xform;
        typedef HRESULT (WINAPI *setmat_t)(void *, const D2D_MAT32 *);
        D2D_MAT32 id = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
        CHECK(((setmat_t)xvt[3])(xform, &id) == S_OK, "SetMatrix(valid) failed");
        if (noacc)
            CHECK(((setmat_t)xvt[3])(xform, (const D2D_MAT32 *)noacc) == E_INVALIDARG, "SetMatrix(noacc) failed");
        ((rel_t)xvt[2])(xform);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    ((rel_t)vt[2])(dev);
    FreeLibrary(hd);
}

/* ---- 5. TITANIA_DEBUG=2 bounded stderr flood test ---- */
static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nl) n++;
    return n;
}

static DWORD run_child_capture(const char *arg, char *buf, size_t cap, size_t *total_out)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0xFFFFFFFFu;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError  = wr;
    si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return 0xFFFFFFFFu; }

    size_t pos = 0, total = 0;
    char tmp[4096];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof tmp, &got, NULL) && got > 0) {
        total += got;
        if (pos + 1 < cap) {
            size_t take = cap - 1 - pos;
            if (got < take) take = got;
            memcpy(buf + pos, tmp, take);
            pos += take;
        }
    }
    buf[pos] = '\0';
    if (total_out) *total_out = total;

    WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    return ec;
}

static int run_debug_flood_child(void)
{
    /* (a) 350x VirtualProtect RW <-> RX transitions (exercises trace_vp_exec & VirtualProtect caps) */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pg) return 2;
    DWORD oldp = 0;
    for (int i = 0; i < 350; i++) {
        if (!VirtualProtect(pg, 4096, PAGE_EXECUTE_READ, &oldp)) return 3;
        if (!VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp)) return 4;
    }
    VirtualFree(pg, 0, MEM_RELEASE);

    /* (b) 260x CreateWindowExA + ShowWindow + DestroyWindow (exercises CreateWindow leak fix & caps) */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1233BudgetCls";
    RegisterClassA(&wc);
    for (int i = 0; i < 260; i++) {
        HWND w = CreateWindowExA(0, "W1233BudgetCls", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
        if (!w) return 5;
        ShowWindow(w, SW_HIDE);
        DestroyWindow(w);
    }

    /* (c) 260x BCryptOpenAlgorithmProvider + BCryptCloseAlgorithmProvider */
    for (int i = 0; i < 260; i++) {
        BCRYPT_ALG_HANDLE alg = NULL;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return 6;
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* (d) 260x CoCreateInstance with unregistered CLSID */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    static const GUID fake_clsid = { 0x12339999, 0x4321, 0x4123, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    for (int i = 0; i < 260; i++) {
        void *p = NULL;
        (void)CoCreateInstance(&fake_clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown_, &p);
    }
    CoUninitialize();

    printf("WAVE_1233 FLOOD OK\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--debug-flood") == 0)
        return run_debug_flood_child();

    if (argc >= 2 && strcmp(argv[1], "--debug-check") == 0) {
        static char logbuf[524288];
        size_t total = 0;
        DWORD ec = run_child_capture("--debug-flood", logbuf, sizeof logbuf, &total);
        CHECK(ec == 0, "--debug-flood exited %lu", ec);
        CHECK(strstr(logbuf, "WAVE_1233 FLOOD OK") != NULL, "--debug-flood missing OK marker");

        int vp_exec = count_substr(logbuf, "(exec granted)");
        int cw_cnt  = count_substr(logbuf, "CreateWindow 0x");
        int sw_cnt  = count_substr(logbuf, "ShowWindow(0x");
        int bc_cnt  = count_substr(logbuf, "BCryptOpenAlgorithmProvider(");
        CHECK(vp_exec >= 1 && vp_exec <= 200, "vp_exec lines=%d (expected 1..200)", vp_exec);
        CHECK(cw_cnt >= 1 && cw_cnt <= 200, "CreateWindow lines=%d (expected 1..200)", cw_cnt);
        CHECK(sw_cnt >= 1 && sw_cnt <= 200, "ShowWindow lines=%d (expected 1..200)", sw_cnt);
        CHECK(bc_cnt >= 1 && bc_cnt <= 200, "BCryptOpenAlgorithmProvider lines=%d (expected 1..200)", bc_cnt);
        CHECK(strstr(logbuf, "VirtualProtect(exec): further lines are not logged") != NULL, "missing VirtualProtect(exec) budget cap line");
        CHECK(strstr(logbuf, "CreateWindow: further lines are not logged") != NULL, "missing CreateWindow budget cap line");
        CHECK(strstr(logbuf, "ShowWindow: further lines are not logged") != NULL, "missing ShowWindow budget cap line");
        CHECK(strstr(logbuf, "BCryptOpenAlgorithmProvider: further lines are not logged") != NULL, "missing BCryptOpenAlgorithmProvider budget cap line");
        CHECK(strstr(logbuf, "COM unregistered class: further lines are not logged") != NULL, "missing COM unregistered class budget cap line");
        CHECK(total < 524288u, "TITANIA_DEBUG=2 flood stderr too large: %zu bytes", total);

        if (g_fail) {
            printf("WAVE_1233 DEBUG FAILED (%d failures)\n", g_fail);
            return 1;
        }
        printf("WAVE_1233 DEBUG OK\n");
        return 0;
    }

    test_apc_and_seh();
    test_de_classification();
    test_vm_file_mapped();
    test_dcomp_probe();

    if (g_fail) {
        printf("WAVE_1233 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1233 OK\n");
    return 0;
}
