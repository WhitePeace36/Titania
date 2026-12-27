/* Regression tests for Sweep-121 Wave 2 (Win11 26100 parity):
 *   S121-OPEN-11: src/ntdll.cpp       - NtQueryInformationFile(FilePipeLocalInformation) on anonymous pipes
 *   S121-OPEN-12: src/iocp.cpp        - GetQueuedCompletionStatusEx & NtRemoveIoCompletionEx >64 batching & ulCount==0
 *   S121-OPEN-27: src/shell_fileop.cpp- GetDlgItemInt trailing-char prefix return
 *   S121-OPEN-31: src/mfplat.cpp      - PropVariantTo* banker's rounding & 0x hex string parsing
 *   S121-OPEN-32: src/shlwapi_path.cpp- PathAddExtension{A,W} empty "" vs NULL
 *   S121-OPEN-36: src/actctx.cpp      - DeactivateActCtx untagged cookie -> STATUS_INVALID_PARAMETER (0xC000000D)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <propidl.h>
#include <oleauto.h>
#include <excpt.h>
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s | ", __LINE__, #c); printf(__VA_ARGS__); printf(" (gle=%lu)\n", GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    ULONG NamedPipeType;
    ULONG NamedPipeConfiguration;
    ULONG MaximumInstances;
    ULONG CurrentInstances;
    ULONG InboundQuota;
    ULONG ReadDataAvailable;
    ULONG OutboundQuota;
    ULONG WriteQuotaAvailable;
    ULONG NamedPipeState;
    ULONG NamedPipeEnd;
} FILE_PIPE_LOCAL_INFO_;
typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    IOSB_ IoStatusBlock;
} FIOCI_;

typedef NTSTATUS_ (WINAPI *NtQueryInformationFile_t)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *NtRemoveIoCompletionEx_t)(HANDLE, FIOCI_ *, ULONG, ULONG *, const LARGE_INTEGER *, BOOLEAN);
typedef HRESULT (WINAPI *PropVariantToInt32_t)(const PROPVARIANT *, LONG *);
typedef HRESULT (WINAPI *PropVariantToInt64_t)(const PROPVARIANT *, LONGLONG *);
typedef HRESULT (WINAPI *PropVariantToUInt64_t)(const PROPVARIANT *, ULONGLONG *);
typedef HRESULT (WINAPI *PropVariantToBoolean_t)(const PROPVARIANT *, BOOL *);

/* Portable SEH helper matching tests/followups_589.c */
static DWORD seen_code, seen_flags;
static void seen_exc(const EXCEPTION_RECORD *rec)
{
    seen_code = rec->ExceptionCode;
    seen_flags = rec->ExceptionFlags;
}
#ifdef __x86_64__
__attribute__((used)) long CALLBACK s121_filter(EXCEPTION_POINTERS *e) { seen_exc(e->ExceptionRecord); return EXCEPTION_EXECUTE_HANDLER; }
int s121_guarded(void (*fn)(void));
__asm__(".text\n.globl s121_guarded\n.def s121_guarded; .scl 2; .type 32; .endef\n.seh_proc s121_guarded\ns121_guarded:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "s121_gs_begin:\n\tcall *%rcx\n\tnop\ns121_gs_end:\n\txorl %eax, %eax\n\taddq $40, %rsp\n\tret\n"
    "s121_gs_except:\n\tmovl $1, %eax\n\taddq $40, %rsp\n\tret\n"
    "\t.seh_handler __C_specific_handler, @except, @unwind\n\t.seh_handlerdata\n\t.long 1\n\t.rva s121_gs_begin, s121_gs_end, s121_filter, s121_gs_except\n\t.text\n\t.seh_endproc\n");
#else
struct s121_frame { void *next; void *handler; void *jb[5]; };
static EXCEPTION_DISPOSITION __cdecl s121_on_exc(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;
    seen_exc(rec);
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(((struct s121_frame *)fr)->jb, 1);
}
static __attribute__((noinline)) int s121_guarded(void (*fn)(void))
{
    struct s121_frame f;
    f.handler = (void *)s121_on_exc;
    if (__builtin_setjmp(f.jb)) { __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next)); return 1; }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    fn();
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
    return 0;
}
#endif

static void test_open11_anon_pipe_local_info(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NtQueryInformationFile_t pQIF = (NtQueryInformationFile_t)GetProcAddress(ntdll, "NtQueryInformationFile");
    CHECK(pQIF != NULL, "NtQueryInformationFile resolved");
    if (!pQIF) return;

    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 4096), "CreatePipe 4096");
    DWORD nw = 0;
    CHECK(WriteFile(pw, "abcde", 5, &nw, NULL) && nw == 5, "WriteFile 5 bytes");

    IOSB_ io = { { 0 }, 0 };
    FILE_PIPE_LOCAL_INFO_ lr, lw;
    memset(&lr, 0xCC, sizeof lr);
    NTSTATUS_ st = pQIF(pr, &io, &lr, sizeof lr, 24);
    CHECK(st == 0 && io.Information == 40, "read end cls24 st=%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
    CHECK(lr.NamedPipeType == 0 && lr.NamedPipeConfiguration == 0, "read end type/cfg=%lu/%lu", (unsigned long)lr.NamedPipeType, (unsigned long)lr.NamedPipeConfiguration);
    CHECK(lr.MaximumInstances == 1 && lr.CurrentInstances == 1, "read end inst=%lu/%lu", (unsigned long)lr.MaximumInstances, (unsigned long)lr.CurrentInstances);
    CHECK(lr.InboundQuota == 4096 && lr.OutboundQuota == 4096, "read end quotas=%lu/%lu", (unsigned long)lr.InboundQuota, (unsigned long)lr.OutboundQuota);
    CHECK(lr.ReadDataAvailable == 5 && lr.WriteQuotaAvailable == 4096, "read end avail=%lu/%lu", (unsigned long)lr.ReadDataAvailable, (unsigned long)lr.WriteQuotaAvailable);
    CHECK(lr.NamedPipeState == 3 && lr.NamedPipeEnd == 1, "read end state/end=%lu/%lu", (unsigned long)lr.NamedPipeState, (unsigned long)lr.NamedPipeEnd);

    memset(&lw, 0xCC, sizeof lw);
    st = pQIF(pw, &io, &lw, sizeof lw, 24);
    CHECK(st == 0 && io.Information == 40, "write end cls24 st=%08lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
    CHECK(lw.MaximumInstances == 1 && lw.CurrentInstances == 1, "write end inst=%lu/%lu", (unsigned long)lw.MaximumInstances, (unsigned long)lw.CurrentInstances);
    CHECK(lw.InboundQuota == 4096 && lw.OutboundQuota == 4096, "write end quotas=%lu/%lu", (unsigned long)lw.InboundQuota, (unsigned long)lw.OutboundQuota);
    CHECK(lw.ReadDataAvailable == 0 && lw.WriteQuotaAvailable == 4091, "write end avail=%lu/%lu", (unsigned long)lw.ReadDataAvailable, (unsigned long)lw.WriteQuotaAvailable);
    CHECK(lw.NamedPipeState == 3 && lw.NamedPipeEnd == 0, "write end state/end=%lu/%lu", (unsigned long)lw.NamedPipeState, (unsigned long)lw.NamedPipeEnd);

    /* Read 2 bytes -> ReadDataAvailable drops to 3, WriteQuotaAvailable rises to 4093 */
    char tmp[8];
    DWORD nr = 0;
    CHECK(ReadFile(pr, tmp, 2, &nr, NULL) && nr == 2, "ReadFile 2 bytes");
    CHECK(pQIF(pr, &io, &lr, sizeof lr, 24) == 0 && lr.ReadDataAvailable == 3, "read end after 2B read: rda=%lu", (unsigned long)lr.ReadDataAvailable);
    CHECK(pQIF(pw, &io, &lw, sizeof lw, 24) == 0 && lw.WriteQuotaAvailable == 4093, "write end after 2B read: wqa=%lu", (unsigned long)lw.WriteQuotaAvailable);

    /* FileNameInformation on anonymous pipe stays empty (length 0) */
    struct { ULONG Len; WCHAR Name[64]; } fni;
    memset(&fni, 0xAA, sizeof fni);
    st = pQIF(pr, &io, &fni, sizeof fni, 9);
    CHECK(st == 0 && fni.Len == 0, "anon FileNameInformation st=%08lx len=%lu", (unsigned long)st, (unsigned long)fni.Len);

    /* Close write end -> read end reports CLOSING (4) with remaining 3 bytes still readable */
    CloseHandle(pw);
    CHECK(pQIF(pr, &io, &lr, sizeof lr, 24) == 0 && lr.NamedPipeState == 4 && lr.ReadDataAvailable == 3,
          "read end after write close: state=%lu rda=%lu", (unsigned long)lr.NamedPipeState, (unsigned long)lr.ReadDataAvailable);
    CloseHandle(pr);

    /* Custom quota 8192 + close read end -> write end reports CLOSING (4) */
    CHECK(CreatePipe(&pr, &pw, NULL, 8192), "CreatePipe 8192");
    CloseHandle(pr);
    CHECK(pQIF(pw, &io, &lw, sizeof lw, 24) == 0 && lw.NamedPipeState == 4 && lw.NamedPipeEnd == 0 && lw.InboundQuota == 8192 && lw.OutboundQuota == 8192,
          "write end 8192 after read close: state=%lu end=%lu iq=%lu oq=%lu",
          (unsigned long)lw.NamedPipeState, (unsigned long)lw.NamedPipeEnd, (unsigned long)lw.InboundQuota, (unsigned long)lw.OutboundQuota);
    CloseHandle(pw);
}

static void test_open12_iocp_batch_and_zero(void)
{
    HANDLE cp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(cp != NULL, "CreateIoCompletionPort");
    if (!cp) return;

    OVERLAPPED_ENTRY ent[160];
    ULONG rem = 99;
    SetLastError(0);
    BOOL r = GetQueuedCompletionStatusEx(cp, ent, 0, &rem, 0, FALSE);
    CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER && rem == 99,
          "ulCount==0: r=%d gle=%lu rem=%lu", r, GetLastError(), (unsigned long)rem);

    rem = 77;
    SetLastError(0);
    r = GetQueuedCompletionStatusEx(cp, NULL, 4, &rem, 0, FALSE);
    CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER && rem == 77,
          "entries==NULL: r=%d gle=%lu rem=%lu", r, GetLastError(), (unsigned long)rem);

    /* Post 70 packets -> single GQCSEx(128) must dequeue all 70 */
    for (DWORD i = 0; i < 70; i++)
        CHECK(PostQueuedCompletionStatus(cp, i, (ULONG_PTR)(0x1000 + i), NULL), "post %lu", (unsigned long)i);
    rem = 0;
    r = GetQueuedCompletionStatusEx(cp, ent, 128, &rem, 0, FALSE);
    CHECK(r && rem == 70, "batch70: r=%d rem=%lu", r, (unsigned long)rem);
    if (r && rem == 70) {
        CHECK(ent[0].lpCompletionKey == 0x1000 && ent[0].dwNumberOfBytesTransferred == 0, "ent[0] mismatch");
        CHECK(ent[69].lpCompletionKey == 0x1045 && ent[69].dwNumberOfBytesTransferred == 69, "ent[69] mismatch");
    }

    /* Post 150 packets -> single GQCSEx(160) must dequeue all 150 */
    for (DWORD i = 0; i < 150; i++)
        CHECK(PostQueuedCompletionStatus(cp, i + 1, (ULONG_PTR)(0x2000 + i), NULL), "post150 %lu", (unsigned long)i);
    rem = 0;
    r = GetQueuedCompletionStatusEx(cp, ent, 160, &rem, 0, FALSE);
    CHECK(r && rem == 150, "batch150: r=%d rem=%lu", r, (unsigned long)rem);
    if (r && rem == 150) {
        CHECK(ent[0].lpCompletionKey == 0x2000 && ent[149].lpCompletionKey == 0x2000 + 149 && ent[149].dwNumberOfBytesTransferred == 150,
              "ent150 bounds mismatch");
    }

    /* Sibling NtRemoveIoCompletionEx: 75 packets in a single call */
    NtRemoveIoCompletionEx_t pRmEx = (NtRemoveIoCompletionEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtRemoveIoCompletionEx");
    CHECK(pRmEx != NULL, "NtRemoveIoCompletionEx resolved");
    if (pRmEx) {
        for (DWORD i = 0; i < 75; i++)
            CHECK(PostQueuedCompletionStatus(cp, i, (ULONG_PTR)(0x3000 + i), NULL), "post75 %lu", (unsigned long)i);
        FIOCI_ fi[128];
        ULONG written = 0;
        LARGE_INTEGER zto;
        zto.QuadPart = 0;
        NTSTATUS_ st = pRmEx(cp, fi, 128, &written, &zto, FALSE);
        CHECK(st == 0 && written == 75, "NtRemoveIoCompletionEx 75: st=%08lx written=%lu", (unsigned long)st, (unsigned long)written);
        if (st == 0 && written == 75) {
            CHECK(fi[0].CompletionKey == 0x3000 && fi[74].CompletionKey == 0x3000 + 74 && fi[74].IoStatusBlock.Information == 74,
                  "fioci[0/74] mismatch");
        }
    }
    CloseHandle(cp);
}

static void test_open27_getdlgitemint(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S121DlgIntParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD, 0, 0, 80, 20, parent, (HMENU)(UINT_PTR)100, wc.hInstance, NULL);
    CHECK(parent && edit, "create parent/edit");
    if (!parent || !edit) return;

    BOOL ok;
    UINT v;
    SetDlgItemTextW(parent, 100, L"  42");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == TRUE && v == 42, "leading spaces: ok=%d v=%u", ok, v);

    SetDlgItemTextW(parent, 100, L" 42 ");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == FALSE && v == 42, "trailing space: ok=%d v=%u", ok, v);

    SetDlgItemTextW(parent, 100, L"42abc");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == FALSE && v == 42, "trailing junk: ok=%d v=%u", ok, v);

    SetDlgItemTextW(parent, 100, L"-42xyz");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == FALSE && (int)v == -42, "negative trailing junk: ok=%d v=%d", ok, (int)v);

    SetDlgItemTextW(parent, 100, L"+42");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == FALSE && v == 0, "+42 signed: ok=%d v=%u", ok, v);
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, FALSE);
    CHECK(ok == FALSE && v == 0, "+42 unsigned: ok=%d v=%u", ok, v);

    SetDlgItemTextW(parent, 100, L"-42");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, FALSE);
    CHECK(ok == FALSE && v == 0, "-42 unsigned: ok=%d v=%u", ok, v);

    SetDlgItemTextW(parent, 100, L"2147483648abc");
    ok = -1; v = GetDlgItemInt(parent, 100, &ok, TRUE);
    CHECK(ok == FALSE && v == 0, "signed overflow with trailing junk: ok=%d v=%u", ok, v);

    DestroyWindow(parent);
}

static void test_open31_propvariant(void)
{
    HMODULE hps = LoadLibraryW(L"propsys.dll");
    CHECK(hps != NULL, "LoadLibrary propsys");
    if (!hps) return;
    PropVariantToInt32_t pI32 = (PropVariantToInt32_t)GetProcAddress(hps, "PropVariantToInt32");
    PropVariantToInt64_t pI64 = (PropVariantToInt64_t)GetProcAddress(hps, "PropVariantToInt64");
    PropVariantToUInt64_t pU64 = (PropVariantToUInt64_t)GetProcAddress(hps, "PropVariantToUInt64");
    PropVariantToBoolean_t pBool = (PropVariantToBoolean_t)GetProcAddress(hps, "PropVariantToBoolean");
    CHECK(pI32 && pI64 && pU64 && pBool, "propsys exports resolved");
    if (!pI32 || !pI64 || !pU64 || !pBool) return;

    /* Banker's rounding (round-half-to-even), independent of rounding mode */
    static const struct { double in; LONG want; } cases[] = {
        { 2.5, 2 }, { 3.5, 4 }, { -2.5, -2 }, { -3.5, -4 }, { 0.5, 0 }, { -0.5, 0 },
        { 2.51, 3 }, { -2.51, -3 }, { 2.49, 2 }, { -2.49, -2 }
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_R8;
        pv.dblVal = cases[i].in;
        LONG out = 999;
        HRESULT hr = pI32(&pv, &out);
        CHECK(hr == S_OK && out == cases[i].want, "VT_R8(%g) hr=%08lx out=%ld want=%ld",
              cases[i].in, (unsigned long)hr, (long)out, (long)cases[i].want);
    }

    /* Verify banker's rounding holds even when thread FP rounding mode is FE_TOWARDZERO */
    unsigned int old_fp = _controlfp(0, 0);
    _controlfp(_RC_CHOP, _MCW_RC);
    {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_R8;
        pv.dblVal = 3.5;
        LONG out = 0;
        HRESULT hr = pI32(&pv, &out);
        CHECK(hr == S_OK && out == 4, "VT_R8(3.5) under _RC_CHOP: hr=%08lx out=%ld", (unsigned long)hr, (long)out);
        pv.dblVal = 2.5;
        hr = pI32(&pv, &out);
        CHECK(hr == S_OK && out == 2, "VT_R8(2.5) under _RC_CHOP: hr=%08lx out=%ld", (unsigned long)hr, (long)out);
    }
    _controlfp(old_fp, _MCW_RC);

    /* VT_R4 banker's rounding */
    {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_R4;
        pv.fltVal = 2.5f;
        LONG out = 99;
        CHECK(pI32(&pv, &out) == S_OK && out == 2, "VT_R4(2.5f) out=%ld", (long)out);
    }

    /* Hex string parsing (0x / 0X, signed, unsigned 64-bit, non-octal 010, bad strings) */
    {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        pv.vt = VT_LPWSTR;
        LONG v32 = 0;
        LONGLONG v64 = 0;
        ULONGLONG u64 = 0;

        pv.pwszVal = L"0x10";
        CHECK(pI32(&pv, &v32) == S_OK && v32 == 16, "0x10 -> %ld", (long)v32);
        pv.pwszVal = L"0X1a";
        CHECK(pI32(&pv, &v32) == S_OK && v32 == 26, "0X1a -> %ld", (long)v32);
        pv.pwszVal = L"-0x10";
        CHECK(pI32(&pv, &v32) == S_OK && v32 == -16, "-0x10 -> %ld", (long)v32);
        pv.pwszVal = L"+0x20";
        CHECK(pI32(&pv, &v32) == S_OK && v32 == 32, "+0x20 -> %ld", (long)v32);
        pv.pwszVal = L"010";
        CHECK(pI32(&pv, &v32) == S_OK && v32 == 10, "010 must be decimal 10, got %ld", (long)v32);

        pv.pwszVal = L"0xFFFFFFFFFFFFFFFF";
        CHECK(pU64(&pv, &u64) == S_OK && u64 == 0xFFFFFFFFFFFFFFFFULL, "u64 max hex=%llx", (unsigned long long)u64);
        CHECK(pI64(&pv, &v64) == (HRESULT)0x80070216, "i64 overflow hex");

        pv.pwszVal = L" 42 ";
        CHECK(pI32(&pv, &v32) == (HRESULT)0x80028CA0, "trailing space rejected");
        pv.pwszVal = L"0x";
        CHECK(pI32(&pv, &v32) == (HRESULT)0x80028CA0, "bare 0x rejected");
        pv.pwszVal = L"0x10g";
        CHECK(pI32(&pv, &v32) == (HRESULT)0x80028CA0, "bad hex char rejected");
    }

    /* Preserve Win11 matching VT_EMPTY and VT_BOOL(1) */
    {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        LONG v32 = 99;
        CHECK(pI32(&pv, &v32) == S_OK && v32 == 0, "VT_EMPTY -> S_OK/0");
        pv.vt = VT_BOOL;
        pv.boolVal = 1;
        BOOL b = TRUE;
        CHECK(pBool(&pv, &b) == S_OK && b == FALSE, "VT_BOOL(1) -> S_OK/FALSE");
        pv.boolVal = VARIANT_TRUE;
        CHECK(pBool(&pv, &b) == S_OK && b == TRUE, "VT_BOOL(-1) -> S_OK/TRUE");
    }
}

static void test_open32_path_add_extension(void)
{
    WCHAR w[MAX_PATH];
    char a[MAX_PATH];

    wcscpy(w, L"C:\\foo");
    CHECK(PathAddExtensionW(w, NULL) && wcscmp(w, L"C:\\foo.exe") == 0, "PathAddExtensionW NULL -> %ls", w);
    wcscpy(w, L"C:\\foo");
    CHECK(PathAddExtensionW(w, L"") && wcscmp(w, L"C:\\foo") == 0, "PathAddExtensionW empty -> %ls", w);
    wcscpy(w, L"C:\\foo.txt");
    CHECK(!PathAddExtensionW(w, L"") && wcscmp(w, L"C:\\foo.txt") == 0, "PathAddExtensionW existing ext -> %ls", w);

    strcpy(a, "C:\\foo");
    CHECK(PathAddExtensionA(a, NULL) && strcmp(a, "C:\\foo.exe") == 0, "PathAddExtensionA NULL -> %s", a);
    strcpy(a, "C:\\foo");
    CHECK(PathAddExtensionA(a, "") && strcmp(a, "C:\\foo") == 0, "PathAddExtensionA empty -> %s", a);
}

static ULONG_PTR g_deact_cookie;
static DWORD g_deact_flags;
static void do_deact(void) { DeactivateActCtx(g_deact_flags, g_deact_cookie); }

static void test_open36_actctx_cookie_tag(void)
{
    WCHAR tmp[MAX_PATH], mp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    GetTempFileNameW(tmp, L"s21", 0, mp);
    static const char xml[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"/>";
    HANDLE f = CreateFileW(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD nw = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, xml, sizeof xml - 1, &nw, NULL), "write manifest");
    CloseHandle(f);

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = mp;
    HANDLE h = CreateActCtxW(&ac);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtxW");
    if (h != INVALID_HANDLE_VALUE) {
        ULONG_PTR c1 = 0, c2 = 0;
        CHECK(ActivateActCtx(h, &c1) && ActivateActCtx(h, &c2), "ActivateActCtx x2");
        const int shift = (int)(sizeof(ULONG_PTR) * 8 - 4);
        CHECK((c1 >> shift) == 1 && (c2 >> shift) == 1, "cookies carry NORMAL type nibble: c1=%p c2=%p", (void *)c1, (void *)c2);

        /* Untagged unknown cookies -> STATUS_INVALID_PARAMETER (0xC000000D) */
        g_deact_flags = 0;
        g_deact_cookie = (ULONG_PTR)0x123456;
        seen_code = seen_flags = 0;
        CHECK(s121_guarded(do_deact) && seen_code == 0xC000000D && (seen_flags & EXCEPTION_NONCONTINUABLE),
              "0x123456 exc=%08lx fl=%lx", (unsigned long)seen_code, (unsigned long)seen_flags);

        g_deact_cookie = ((ULONG_PTR)2 << shift) | 1;
        seen_code = seen_flags = 0;
        CHECK(s121_guarded(do_deact) && seen_code == 0xC000000D,
              "wrong tag nibble exc=%08lx", (unsigned long)seen_code);

        /* Out-of-order without FORCE -> non-continuable STATUS_SXS_EARLY_DEACTIVATION (0xC015000F) */
        g_deact_flags = 0;
        g_deact_cookie = c1;
        seen_code = seen_flags = 0;
        CHECK(s121_guarded(do_deact) && seen_code == 0xC015000F && (seen_flags & EXCEPTION_NONCONTINUABLE),
              "early no-force exc=%08lx fl=%lx", (unsigned long)seen_code, (unsigned long)seen_flags);

        /* Out-of-order with FORCE -> continuable 0xC015000F */
        g_deact_flags = DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION;
        g_deact_cookie = c1;
        seen_code = seen_flags = 0;
        CHECK(s121_guarded(do_deact) && seen_code == 0xC015000F && !(seen_flags & EXCEPTION_NONCONTINUABLE),
              "early force exc=%08lx fl=%lx", (unsigned long)seen_code, (unsigned long)seen_flags);

        /* Deactivate c2 leaving c1 active (act_depth == 1), then re-deactivate stale tagged c2 -> 0xC0150010 */
        CHECK(DeactivateActCtx(0, c2), "clean deactivate c2");

        g_deact_flags = 0;
        g_deact_cookie = c2;
        seen_code = seen_flags = 0;
        CHECK(s121_guarded(do_deact) && seen_code == 0xC0150010 && (seen_flags & EXCEPTION_NONCONTINUABLE),
              "stale tagged cookie non-empty stack exc=%08lx fl=%lx", (unsigned long)seen_code, (unsigned long)seen_flags);

        /* Cleanly deactivate c1 (stack now empty: act_depth == 0); Win11 26100 S126-WO-03 empty-stack
         * DeactivateActCtx with valid-format cookie returns TRUE, keeps LastError, raises no exception. */
        CHECK(DeactivateActCtx(0, c1), "clean deactivate c1");
        SetLastError(0x13572468u);
        g_deact_flags = 0;
        g_deact_cookie = c1;
        seen_code = seen_flags = 0;
        CHECK(!s121_guarded(do_deact) && seen_code == 0 && GetLastError() == 0x13572468u,
              "empty-stack tagged cookie exc=%08lx gle=%#lx", (unsigned long)seen_code, (unsigned long)GetLastError());

        CHECK(DeactivateActCtx(0, 0), "cookie 0 is no-op");
        ReleaseActCtx(h);
    }
    DeleteFileW(mp);
}

int main(void)
{
    test_open11_anon_pipe_local_info();
    test_open12_iocp_batch_and_zero();
    test_open27_getdlgitemint();
    test_open31_propvariant();
    test_open32_path_add_extension();
    test_open36_actctx_cookie_tag();
    if (fails) {
        printf("TEST_S121_NT_IOCP_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_S121_NT_IOCP_1440 OK\n");
    return 0;
}
