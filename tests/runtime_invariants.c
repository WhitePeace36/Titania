/* Whole-runtime parity invariants (wave 840): the cross-cutting Windows contracts whose violations broke games, checked
 * across the runtime rather than one call site at a time:
 *   1. every loaded module but the EXE (a sweep of builtins: system32 images, WMI's wbem ones, those imaged on first
 *      load, stub and resource files) has a PEB FullDllName that NtCreateFile opens, an MZ/PE image of this machine
 *      (Black Desert's XignCode, E019100B);
 *   2. the parent (NtQueryInformationProcess and Toolhelp agree) is 0 or a process NtOpenProcess opens with
 *      PROCESS_QUERY_LIMITED_INFORMATION and that has a Win32 image name, in a top-level process and in a child
 *      (THE FINALS, ARC Raiders);
 *   3. x64: KiUserExceptionDispatcher/KiUserApcDispatcher have .pdata in ntdll with UWOP_PUSH_MACHFRAME; both arches:
 *      OutputDebugStringA/W raise DBG_PRINTEXCEPTION_C/_WIDE_C with the exact parameters, an unreadable string nothing
 *      (Black Ops 4);
 *   4. volume and device paths: NtCreateFile and NtOpenFile agree, the Windows status where known, never
 *      STATUS_FILE_IS_A_DIRECTORY for a device name without a trailing '\';
 *   5. TerminateProcess(h1) racing DuplicateHandle(h2, ..., DUPLICATE_CLOSE_SOURCE) over CreateProcess, OpenProcess and
 *      duplicated handles: a failure is ERROR_ACCESS_DENIED with RtlGetLastNtStatus() STATUS_PROCESS_IS_TERMINATING and
 *      h2 already signalled; ERROR_NOACCESS is STATUS_ACCESS_VIOLATION, a live process without the right
 *      STATUS_ACCESS_DENIED (Battle.net's CEF);
 *   6. mode "logbudget" (run under TITANIA_DEBUG=2): a child's 400 failing OpenProcess calls log at most 200 lines
 *      (Black Desert: tens of MB of log). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winsvc.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define ST_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define ST_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BA)
#define ST_NOT_A_DIRECTORY ((NTSTATUS)0xC0000103)
#define ST_PROCESS_IS_TERMINATING ((NTSTATUS)0xC000010A)
#define OPT_SYNC 0x20   /* FILE_SYNCHRONOUS_IO_NONALERT */
#define OPT_DIR 0x01    /* FILE_DIRECTORY_FILE */
#define OPT_NONDIR 0x40 /* FILE_NON_DIRECTORY_FILE */

static NTSTATUS (NTAPI *pNtCreateFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG,
                                       ULONG, ULONG, ULONG, void *, ULONG);
static NTSTATUS (NTAPI *pNtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
static NTSTATUS (NTAPI *pNtOpenProcess)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, CLIENT_ID *);
static NTSTATUS (NTAPI *pNtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
static NTSTATUS (NTAPI *pNtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
static NTSTATUS (NTAPI *pNtClose)(HANDLE);
static NTSTATUS (NTAPI *pRtlGetLastNtStatus)(void);

static NTSTATUS nt_open(const WCHAR *path, USHORT bytes, ACCESS_MASK acc, ULONG opts, BOOL create, HANDLE *h)
{
    UNICODE_STRING us = { bytes, bytes, (WCHAR *)path };
    OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = OBJ_CASE_INSENSITIVE };
    IO_STATUS_BLOCK io;
    ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    *h = NULL;
    return create ? pNtCreateFile(h, acc, &oa, &io, NULL, 0, share, FILE_OPEN, opts, NULL, 0) : pNtOpenFile(h, acc, &oa, &io, share, opts);
}

/* ---- 1: loaded modules' backing files ---- */
static const char *const sweep[] = {
    /* system32 images (src/builtin_programs.cpp image_dlls) */
    "kernelbase.dll", "advapi32.dll", "user32.dll", "gdi32.dll", "ole32.dll", "oleaut32.dll", "combase.dll", "shell32.dll",
    "shlwapi.dll", "ws2_32.dll", "iphlpapi.dll", "winhttp.dll", "wininet.dll", "wintrust.dll", "crypt32.dll", "bcrypt.dll",
    "ncrypt.dll", "secur32.dll", "msxml3.dll", "msxml6.dll", "xmllite.dll", "dbghelp.dll", "d3dcompiler_47.dll", "dsound.dll",
    "winmm.dll", "mmdevapi.dll", "xaudio2_9.dll", "xinput1_4.dll", "dinput8.dll", "hid.dll", "setupapi.dll", "version.dll",
    "psapi.dll", "dwrite.dll", "d2d1.dll", "windowscodecs.dll", "mfplat.dll", "rpcrt4.dll", "uxtheme.dll", "dwmapi.dll",
    "imm32.dll", "comctl32.dll", "winspool.drv",
    /* system32\wbem (SysWOW64\wbem) */
    "wbemprox.dll", "wbemdisp.dll", "wmiutils.dll",
    /* imaged when first loaded (tt_builtin_image_ensure) */
    "xinput1_1.dll", "xinput1_2.dll", "xinput1_3.dll", "winevulkan.dll",
    /* stub and resource files */
    "taskschd.dll", "tzres.dll",
};
/* only where installed: an AMD GPU (as on Windows), the .NET Framework (TITANIA_VCREDIST=0: never installed) */
#ifdef _WIN64
static const char *const optional[] = { "atiadlxx.dll", "mscoree.dll" };
#else
static const char *const optional[] = { "atiadlxy.dll", "mscoree.dll" };
#endif

static void check_backing_file(const UNICODE_STRING *name)
{
    WCHAR nt[MAX_PATH + 8] = L"\\??\\";
    USHORT n = name->Length / sizeof(WCHAR);
    if (!name->Buffer || n < 4 || n > MAX_PATH) { CHECK(0, "a FullDllName of %u characters", n); return; }
    memcpy(nt + 4, name->Buffer, n * sizeof(WCHAR));
    nt[4 + n] = 0;
    CHECK(nt[5] == L':' && nt[6] == L'\\', "%ls: a DOS path", nt + 4);
    HANDLE h;
    NTSTATUS st = nt_open(nt, (USHORT)((4 + n) * sizeof(WCHAR)), GENERIC_READ | SYNCHRONIZE, OPT_NONDIR | OPT_SYNC, TRUE, &h);
    CHECK(!st, "%ls: NtCreateFile %#lx", nt + 4, (unsigned long)st);
    if (st) return;
    BYTE b[0x400];
    DWORD got = 0;
    LONG lfa = 0;
    WORD mach = 0;
    BOOL rd = ReadFile(h, b, sizeof b, &got, NULL);
    pNtClose(h);
    if (rd && got == sizeof b) memcpy(&lfa, b + 0x3C, 4);
    BOOL pe = rd && got == sizeof b && b[0] == 'M' && b[1] == 'Z' && lfa >= 0x40 && lfa <= (LONG)sizeof b - 24 && !memcmp(b + lfa, "PE\0\0", 4);
    if (pe) memcpy(&mach, b + lfa + 4, 2);
#ifdef _WIN64
    CHECK(pe && mach == IMAGE_FILE_MACHINE_AMD64, "%ls: not an x64 PE image (read %d/%lu, machine %#x)", nt + 4, rd, got, mach);
#else
    CHECK(pe && mach == IMAGE_FILE_MACHINE_I386, "%ls: not an i386 PE image (read %d/%lu, machine %#x)", nt + 4, rd, got, mach);
#endif
}

static void test_backing_files(void)
{
    for (size_t i = 0; i < sizeof sweep / sizeof *sweep; i++) CHECK(LoadLibraryA(sweep[i]) != NULL, "LoadLibrary %s: %lu", sweep[i], GetLastError());
    for (size_t i = 0; i < sizeof optional / sizeof *optional; i++)
        if (!LoadLibraryA(optional[i])) CHECK(GetLastError() == ERROR_MOD_NOT_FOUND, "LoadLibrary %s: %lu", optional[i], GetLastError());
    PEB_LDR_DATA *ldr = NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    LIST_ENTRY *head = &ldr->InMemoryOrderModuleList;
    void *exe = GetModuleHandleW(NULL);
    int mods = 0;
    for (LIST_ENTRY *e = head->Flink; e != head && mods < 4096; e = e->Flink) {
        LDR_DATA_TABLE_ENTRY *m = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (m->DllBase == exe) continue;
        check_backing_file(&m->FullDllName);
        mods++;
    }
    CHECK(mods >= (int)(sizeof sweep / sizeof *sweep), "%d modules in the loader's list", mods);
    printf("backing files: %d modules\n", mods);
}

/* ---- 1b: kernel modules & SCM service/driver on-disk stubs + OWN_PROCESS PID consistency ---- */
typedef struct {
    void *Section, *MappedBase, *ImageBase;
    ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
    char FullPathName[256];
} RTL_PROC_MOD_INFO;
typedef struct {
    ULONG NumberOfModules;
    RTL_PROC_MOD_INFO Modules[1];
} RTL_PROC_MODS;

static void resolve_service_binary(const WCHAR *bp, WCHAR *out, size_t cap)
{
    WCHAR raw[MAX_PATH] = { 0 }, norm[MAX_PATH] = { 0 };
    while (*bp == L' ' || *bp == L'\t') bp++;
    size_t n = 0;
    if (*bp == L'"') {
        bp++;
        while (*bp && *bp != L'"' && n + 1 < MAX_PATH) raw[n++] = *bp++;
    } else {
        while (*bp && *bp != L' ' && *bp != L'\t' && n + 1 < MAX_PATH) raw[n++] = *bp++;
    }
    raw[n] = 0;
    const WCHAR *p = raw;
    if (!_wcsnicmp(p, L"\\??\\", 4)) p += 4;
    if (!_wcsnicmp(p, L"\\SystemRoot\\", 12))
        _snwprintf(norm, MAX_PATH, L"C:\\Windows\\%ls", p + 12);
    else if (!_wcsnicmp(p, L"System32\\", 9))
        _snwprintf(norm, MAX_PATH, L"C:\\Windows\\%ls", p);
    else
        _snwprintf(norm, MAX_PATH, L"%ls", p);
#ifndef _WIN64
    if (!_wcsnicmp(norm, L"C:\\Windows\\System32\\", 20))
        _snwprintf(out, cap, L"C:\\Windows\\Sysnative\\%ls", norm + 20);
    else
#endif
        _snwprintf(out, cap, L"%ls", norm);
}

static void test_scm_and_kmod_stubs(void)
{
    ULONG kmod_count = 0;
    ULONG need = 0;
    NTSTATUS st = pNtQuerySystemInformation(11 /* SystemModuleInformation */, NULL, 0, &need);
    CHECK(st == (NTSTATUS)0xC0000004 && need > 0, "QSI(11) size query st=%#lx need=%lu", (unsigned long)st, need);
    if (need > 0) {
        RTL_PROC_MODS *mods = (RTL_PROC_MODS *)calloc(1, need);
        ULONG ret = 0;
        CHECK(mods && pNtQuerySystemInformation(11, mods, need, &ret) == 0, "QSI(11) full query failed");
        if (mods) {
            kmod_count = mods->NumberOfModules;
            CHECK(kmod_count > 0, "QSI(11) returned 0 kernel modules");
            for (ULONG i = 0; i < kmod_count; i++) {
                const char *fp = mods->Modules[i].FullPathName;
                CHECK(!_strnicmp(fp, "\\SystemRoot\\", 12), "QSI(11) unexpected path '%s'", fp);
                if (!_strnicmp(fp, "\\SystemRoot\\", 12)) {
                    const char *rel = fp + 12;
                    WCHAR wpath[MAX_PATH] = { 0 };
#ifndef _WIN64
                    if (!_strnicmp(rel, "system32\\", 9))
                        _snwprintf(wpath, MAX_PATH, L"C:\\Windows\\Sysnative\\%hs", rel + 9);
                    else
#endif
                        _snwprintf(wpath, MAX_PATH, L"C:\\Windows\\%hs", rel);
                    DWORD a = GetFileAttributesW(wpath);
                    CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
                          "QSI(11) module '%s' missing on disk (%ls) err=%lu", fp, wpath, GetLastError());
                }
            }
            free(mods);
        }
    }

    DWORD svc_count = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW failed err=%lu", GetLastError());
    if (scm) {
        DWORD bytes = 0, resume = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL,
                              NULL, 0, &bytes, &svc_count, &resume, NULL);
        CHECK(bytes > 0, "EnumServicesStatusExW(WIN32|DRIVER) bytes=0 err=%lu", GetLastError());
        if (bytes > 0) {
            BYTE *buf = (BYTE *)calloc(1, bytes);
            CHECK(buf && EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL,
                                               buf, bytes, &bytes, &svc_count, &resume, NULL),
                  "EnumServicesStatusExW(WIN32|DRIVER) failed err=%lu", GetLastError());
            if (buf) {
                ENUM_SERVICE_STATUS_PROCESSW *svcs = (ENUM_SERVICE_STATUS_PROCESSW *)buf;
                CHECK(svc_count > 0, "EnumServicesStatusExW returned 0 services");
                for (DWORD i = 0; i < svc_count; i++) {
                    SC_HANDLE s = OpenServiceW(scm, svcs[i].lpServiceName, SERVICE_QUERY_CONFIG);
                    CHECK(s != NULL, "OpenServiceW(%ls) failed err=%lu", svcs[i].lpServiceName, GetLastError());
                    WCHAR wpath[MAX_PATH] = { 0 };
                    if (s) {
                        BYTE cbuf[4096];
                        DWORD cneed = 0;
                        BOOL ok = QueryServiceConfigW(s, (QUERY_SERVICE_CONFIGW *)cbuf, sizeof cbuf, &cneed);
                        CHECK(ok, "QueryServiceConfigW(%ls) failed err=%lu", svcs[i].lpServiceName, GetLastError());
                        if (ok) {
                            const WCHAR *bp = ((QUERY_SERVICE_CONFIGW *)cbuf)->lpBinaryPathName;
                            resolve_service_binary(bp ? bp : L"", wpath, MAX_PATH);
                            DWORD a = GetFileAttributesW(wpath);
                            CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY),
                                  "SCM %ls binary '%ls' missing on disk (%ls) err=%lu",
                                  svcs[i].lpServiceName, bp ? bp : L"", wpath, GetLastError());
                        }
                        CloseServiceHandle(s);
                    }
                    DWORD state = svcs[i].ServiceStatusProcess.dwCurrentState;
                    DWORD stype = svcs[i].ServiceStatusProcess.dwServiceType;
                    DWORD pid = svcs[i].ServiceStatusProcess.dwProcessId;
                    if (state == SERVICE_RUNNING && (stype & SERVICE_WIN32) == SERVICE_WIN32_OWN_PROCESS) {
                        CHECK(pid != 0, "OWN_PROCESS service %ls is SERVICE_RUNNING with pid 0", svcs[i].lpServiceName);
                        if (pid != 0) {
                            for (DWORD j = 0; j < svc_count; j++) {
                                if (j == i) continue;
                                CHECK(!(svcs[j].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING &&
                                        svcs[j].ServiceStatusProcess.dwProcessId == pid),
                                      "OWN_PROCESS service %ls shares pid %lu with %ls",
                                      svcs[i].lpServiceName, pid, svcs[j].lpServiceName);
                            }
                            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                            CHECK(hp != NULL, "OWN_PROCESS service %ls pid %lu OpenProcess failed err=%lu",
                                  svcs[i].lpServiceName, pid, GetLastError());
                            if (hp) {
                                WCHAR img[MAX_PATH] = { 0 };
                                DWORD ilen = MAX_PATH;
                                BOOL qok = QueryFullProcessImageNameW(hp, 0, img, &ilen);
                                CloseHandle(hp);
                                CHECK(qok && ilen > 0, "OWN_PROCESS service %ls pid %lu QueryFullProcessImageNameW failed",
                                      svcs[i].lpServiceName, pid);
                                if (qok && wpath[0]) {
                                    const WCHAR *pbase = wcsrchr(img, L'\\'); pbase = pbase ? pbase + 1 : img;
                                    const WCHAR *cbase = wcsrchr(wpath, L'\\'); cbase = cbase ? cbase + 1 : wpath;
                                    CHECK(!_wcsicmp(pbase, cbase),
                                          "OWN_PROCESS service %ls pid %lu image '%ls' != config '%ls'",
                                          svcs[i].lpServiceName, pid, pbase, cbase);
                                }
                            }
                        }
                    }
                }
                free(buf);
            }
        }
        CloseServiceHandle(scm);
    }
    printf("scm & kmod stubs: %lu kmods, %lu services\n", (unsigned long)kmod_count, (unsigned long)svc_count);
}

/* ---- 2: the parent ---- */
struct pbi { NTSTATUS ExitStatus; void *Peb; ULONG_PTR Affinity; LONG BasePriority; ULONG_PTR Pid, ParentPid; };

/* the parent pid both ways agree, and it is 0 or a process that opens and has a Win32 image name */
static BOOL parent_ok(DWORD *parent)
{
    struct pbi b = { 0 };
    DWORD nt = (DWORD)-1, th = (DWORD)-1;
    if (!pNtQueryInformationProcess(GetCurrentProcess(), 0 /* ProcessBasicInformation */, &b, sizeof b, NULL)) nt = (DWORD)b.ParentPid;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = { sizeof pe };
    for (BOOL ok = s != INVALID_HANDLE_VALUE && Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe))
        if (pe.th32ProcessID == GetCurrentProcessId()) th = pe.th32ParentProcessID;
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    *parent = nt;
    int f = fails;
    CHECK(nt == th && nt != (DWORD)-1, "parent %lu (NtQueryInformationProcess) vs %lu (Toolhelp)", nt, th);
    if (nt && nt != (DWORD)-1) {
        CLIENT_ID cid = { (HANDLE)(ULONG_PTR)nt, NULL };
        OBJECT_ATTRIBUTES oa = { .Length = sizeof oa };
        HANDLE h = NULL;
        NTSTATUS st = pNtOpenProcess(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
        CHECK(!st, "parent %lu: NtOpenProcess %#lx", nt, (unsigned long)st);
        if (!st) {
            union { UNICODE_STRING us; BYTE b[sizeof(UNICODE_STRING) + MAX_PATH * 4]; } u;
            ULONG len = 0;
            st = pNtQueryInformationProcess(h, 43 /* ProcessImageFileNameWin32 */, &u, sizeof u, &len);
            CHECK(!st && u.us.Length >= 3 * sizeof(WCHAR) && u.us.Buffer[1] == L':', "parent %lu: ProcessImageFileNameWin32 %#lx", nt, (unsigned long)st);
            pNtClose(h);
        }
    }
    return fails == f;
}

static int run_self(const char *args, HANDLE err, DWORD timeout)
{
    char cmd[MAX_PATH + 64] = "\"";
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    snprintf(cmd + strlen(cmd), sizeof cmd - strlen(cmd), "\" %s", args);
    STARTUPINFOA si = { sizeof si };
    if (err) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = err;
    }
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, err != NULL, 0, NULL, NULL, &si, &pi)) return -1;
    if (WaitForSingleObject(pi.hProcess, timeout) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 98);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)code;
}

static void test_parent(void)
{
    DWORD p;
    parent_ok(&p);
    char args[32];
    snprintf(args, sizeof args, "child %lu", GetCurrentProcessId());
    int code = run_self(args, NULL, 30000);
    CHECK(code == 0, "the child's parent: exit code %d", code);
}

/* ---- 3: the dispatchers' unwind data, OutputDebugString ---- */
#ifdef _WIN64
static void check_machframe(const char *name)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    BYTE *f = (BYTE *)GetProcAddress(nt, name);
    DWORD64 base = 0;
    RUNTIME_FUNCTION *rf = f ? RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)f, &base, NULL) : NULL;
    CHECK(rf && base == (DWORD64)(ULONG_PTR)nt, "%s: no .pdata in ntdll", name);
    if (!rf || base != (DWORD64)(ULONG_PTR)nt) return;
    DWORD rva = (DWORD)((ULONG_PTR)f - (ULONG_PTR)nt);
    CHECK(rf->BeginAddress <= rva && rva < rf->EndAddress, "%s: entry %#lx-%#lx misses %#lx", name, rf->BeginAddress, rf->EndAddress, rva);
    const BYTE *ui = (const BYTE *)(ULONG_PTR)(base + rf->UnwindData);
    BOOL mf = FALSE;
    for (int i = 0; i < ui[2]; i++) {   /* UNWIND_CODE slots: an op and its extra slots */
        BYTE op = ui[4 + 2 * i + 1] & 0x0F, info = ui[4 + 2 * i + 1] >> 4;
        if (op == 10 /* UWOP_PUSH_MACHFRAME */) mf = TRUE;
        i += op == 1 /* ALLOC_LARGE */ ? 1 + info : op == 4 || op == 8 ? 1 : op == 5 || op == 9 ? 2 : 0;
    }
    CHECK((ui[0] & 7) == 1 && mf, "%s: unwind version %d, no UWOP_PUSH_MACHFRAME", name, ui[0] & 7);
}
#endif

struct seen { DWORD code, n; ULONG_PTR info[4]; char a[8]; };   /* a: the ANSI string, copied while it lives */
static struct seen ev[4];
static LONG nev;
static jmp_buf ri_av_jmp;
static volatile int ri_av_armed;
static volatile DWORD ri_av_code;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (ri_av_armed && r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        ri_av_armed = 0;
        ri_av_code = r->ExceptionCode;
        longjmp(ri_av_jmp, 1);
    }
    if (r->ExceptionCode != 0x40010006 && r->ExceptionCode != 0x4001000A) return EXCEPTION_CONTINUE_SEARCH;
    if (nev < 4) {
        struct seen *s = &ev[nev];
        memset(s, 0, sizeof *s);
        s->code = r->ExceptionCode;
        s->n = r->NumberParameters;
        for (DWORD i = 0; i < 4 && i < r->NumberParameters; i++) s->info[i] = r->ExceptionInformation[i];
        const char *a = (const char *)s->info[s->code == 0x4001000A ? 3 : 1];
        if (a) lstrcpynA(s->a, a, sizeof s->a);
    }
    nev++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_dispatch(void)
{
#ifdef _WIN64
    check_machframe("KiUserExceptionDispatcher");
    check_machframe("KiUserApcDispatcher");
#endif
    void *h = AddVectoredExceptionHandler(1, veh);
    static const char empty[] = "", inv[] = "inv";
    static const WCHAR winv[] = L"inv";
    nev = 0;
    OutputDebugStringA(empty);
    CHECK(nev == 1 && ev[0].code == 0x40010006 && ev[0].n == 2 && ev[0].info[0] == 1 && ev[0].info[1] == (ULONG_PTR)empty,
          "A(\"\"): %ld events, code %#lx n %lu {%#lx, %#lx}", nev, ev[0].code, ev[0].n, (unsigned long)ev[0].info[0], (unsigned long)ev[0].info[1]);
    nev = 0;
    OutputDebugStringA(inv);
    CHECK(nev == 1 && ev[0].code == 0x40010006 && ev[0].n == 2 && ev[0].info[0] == 4 && ev[0].info[1] == (ULONG_PTR)inv,
          "A(\"inv\"): %ld events, {%#lx, %#lx}", nev, (unsigned long)ev[0].info[0], (unsigned long)ev[0].info[1]);
    nev = 0;
    OutputDebugStringW(winv);
    CHECK(nev == 2 && ev[0].code == 0x4001000A && ev[0].n == 4 && ev[0].info[0] == 4 && ev[0].info[1] == (ULONG_PTR)winv &&
          ev[0].info[2] == 4 && !strcmp(ev[0].a, "inv"),
          "W(L\"inv\"): %ld events, code %#lx n %lu {%#lx, %#lx, %#lx}", nev, ev[0].code, ev[0].n, (unsigned long)ev[0].info[0],
          (unsigned long)ev[0].info[1], (unsigned long)ev[0].info[2]);
    CHECK(nev == 2 && ev[1].code == 0x40010006 && ev[1].n == 2 && ev[1].info[0] == 4 && !strcmp(ev[1].a, "inv"),
          "W(L\"inv\"): then DBG_PRINTEXCEPTION_C with the ANSI copy");
    /* Win 10.0.26100 (Wave 849): unreadable non-NULL strings raise STATUS_ACCESS_VIOLATION */
    nev = 0; ri_av_code = 0;
    if (setjmp(ri_av_jmp) == 0) { ri_av_armed = 1; OutputDebugStringA((LPCSTR)(ULONG_PTR)1); ri_av_armed = 0; }
    CHECK(nev == 0 && ri_av_code == EXCEPTION_ACCESS_VIOLATION, "unreadable A raised %#lx (ev %ld)", ri_av_code, nev);
    ri_av_code = 0;
    if (setjmp(ri_av_jmp) == 0) { ri_av_armed = 1; OutputDebugStringW((LPCWSTR)(ULONG_PTR)1); ri_av_armed = 0; }
    CHECK(nev == 0 && ri_av_code == EXCEPTION_ACCESS_VIOLATION, "unreadable W raised %#lx (ev %ld)", ri_av_code, nev);
    RemoveVectoredExceptionHandler(h);
}

/* ---- 4: volume and device paths ---- */
static void test_devices(void)
{
    WCHAR vol[64], vols[64] = L"";
    const WCHAR *paths[6] = { L"\\??\\C:", L"\\??\\C:\\", NULL, NULL, L"\\??\\PhysicalDrive0", L"\\??\\NUL" };
    BOOL got_vol = GetVolumeNameForVolumeMountPointW(L"C:\\", vols, 64);
    CHECK(got_vol && wcslen(vols) == 49, "volume name of C:");
    if (got_vol && wcslen(vols) == 49) {   /* "\\?\Volume{G}\" -> "\??\Volume{G}\" and "\??\Volume{G}" */
        vols[1] = L'?';
        wcscpy(vol, vols);
        vol[48] = 0;
        paths[2] = vol;
        paths[3] = vols;
    }
    /* Windows 26100: direct volume device opens ignore FILE_DIRECTORY_FILE (succeed with 0); its root directory rejects FILE_NON_DIRECTORY_FILE */
    static const NTSTATUS want[4][2] = { { 0, 0 }, { ST_FILE_IS_A_DIRECTORY, 0 }, { 0, 0 }, { ST_FILE_IS_A_DIRECTORY, 0 } };
    for (int p = 0; p < 6; p++) {
        if (!paths[p]) continue;
        size_t len = wcslen(paths[p]);
        for (int d = 0; d < 2; d++) {
            NTSTATUS st[2];
            for (int c = 0; c < 2; c++) {
                HANDLE h;
                st[c] = nt_open(paths[p], (USHORT)(len * sizeof(WCHAR)), SYNCHRONIZE | FILE_READ_ATTRIBUTES, (d ? OPT_DIR : OPT_NONDIR) | OPT_SYNC, !c, &h);
                if (!st[c]) pNtClose(h);
            }
            const char *kind = d ? "FILE_DIRECTORY_FILE" : "FILE_NON_DIRECTORY_FILE";
            CHECK(st[0] == st[1], "%ls %s: NtCreateFile %#lx, NtOpenFile %#lx", paths[p], kind, (unsigned long)st[0], (unsigned long)st[1]);
            if (paths[p][len - 1] != L'\\') CHECK(st[0] != ST_FILE_IS_A_DIRECTORY, "%ls %s: STATUS_FILE_IS_A_DIRECTORY", paths[p], kind);
            if (p < 4) CHECK(st[0] == want[p][d], "%ls %s: %#lx, Windows %#lx", paths[p], kind, (unsigned long)st[0], (unsigned long)want[p][d]);
            else if (!d) CHECK(st[0] == 0, "%ls %s: %#lx", paths[p], kind, (unsigned long)st[0]);
        }
    }
}

/* ---- 5: DuplicateHandle from a process another handle terminates ---- */
#define NH 32
static int holder(void)   /* NH events, their values on stdout, then it waits to be terminated */
{
    char line[NH * 20] = "";
    for (int i = 0; i < NH; i++) sprintf(line + strlen(line), "%lx ", (unsigned long)(ULONG_PTR)CreateEventW(NULL, TRUE, FALSE, NULL));
    strcat(line, "\n");
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)strlen(line), &n, NULL);
    Sleep(INFINITE);
    return 0;
}

static BOOL spawn_holder(PROCESS_INFORMATION *pi, ULONG_PTR *v)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    char cmd[MAX_PATH + 16] = "\"";
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" holder");
    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi);
    CloseHandle(wr);
    char buf[NH * 20 + 1] = "";
    DWORD got = 0, n;
    while (ok && got < sizeof buf - 1 && !strchr(buf, '\n') && ReadFile(rd, buf + got, (DWORD)(sizeof buf - 1 - got), &n, NULL) && n) {
        got += n;
        buf[got] = 0;
    }
    CloseHandle(rd);
    char *p = buf;
    for (int i = 0; i < NH; i++) v[i] = strtoul(p, &p, 16);
    return ok && v[NH - 1];
}

struct term { HANDLE h, go; };
static DWORD WINAPI terminator(void *a)
{
    struct term *t = a;
    WaitForSingleObject(t->go, INFINITE);
    return TerminateProcess(t->h, 42);
}

/* a failed pull through h2: the dying peer's error and status, h2 already signalled with the exit code */
static void check_dead_peer(HANDLE h2, const char *what)
{
    DWORD err = GetLastError();
    NTSTATUS st = pRtlGetLastNtStatus();
    DWORD w = WaitForSingleObject(h2, 0), ec = 0;
    BOOL got = GetExitCodeProcess(h2, &ec);
    CHECK(err == ERROR_ACCESS_DENIED && st == ST_PROCESS_IS_TERMINATING && w == WAIT_OBJECT_0 && got && ec == 42,
          "%s: err %lu status %#lx wait %lu exit %d/%lu", what, err, (unsigned long)st, w, got, ec);
}

static void race(int mode)
{
    static const char *const names[] = { "terminate CreateProcess handle, pull via OpenProcess handle",
                                         "terminate CreateProcess handle, pull via its duplicate",
                                         "terminate OpenProcess handle, pull via CreateProcess handle",
                                         "terminate duplicate, pull via OpenProcess handle" };
    PROCESS_INFORMATION pi = { 0 };
    ULONG_PTR v[NH];
    HANDLE self = GetCurrentProcess(), out;
    if (!spawn_holder(&pi, v)) {
        CHECK(0, "spawn the holder");
        if (pi.hProcess) { TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        return;
    }
    HANDLE op = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId), dup = NULL;
    DuplicateHandle(self, pi.hProcess, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(op && dup, "OpenProcess / DuplicateHandle of the holder");
    if (!mode) {   /* a live process: a handle it does not have, one without PROCESS_DUP_HANDLE, a bad output pointer */
        out = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(op, (HANDLE)(ULONG_PTR)0xBAD0, self, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_INVALID_HANDLE &&
              pRtlGetLastNtStatus() == ST_INVALID_HANDLE && !out, "live, no such handle: err %lu status %#lx", GetLastError(), (unsigned long)pRtlGetLastNtStatus());
        HANDLE lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        out = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(lim, (HANDLE)v[0], self, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED &&
              pRtlGetLastNtStatus() == ST_ACCESS_DENIED && !out, "live, no PROCESS_DUP_HANDLE: err %lu status %#lx", GetLastError(), (unsigned long)pRtlGetLastNtStatus());
        SetLastError(0);
        CHECK(!DuplicateHandle(op, (HANDLE)v[0], self, (HANDLE *)(ULONG_PTR)1, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_NOACCESS &&
              pRtlGetLastNtStatus() == ST_ACCESS_VIOLATION, "bad output pointer: err %lu status %#lx", GetLastError(), (unsigned long)pRtlGetLastNtStatus());
        CloseHandle(lim);
    }
    HANDLE pairs[4][2] = { { pi.hProcess, op }, { pi.hProcess, dup }, { op, pi.hProcess }, { dup, op } };
    HANDLE h2 = pairs[mode][1];
    /* the live peer answers (never taken for a dead one) */
    out = NULL;
    CHECK(DuplicateHandle(h2, (HANDLE)v[0], self, &out, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS) && out,
          "%s: pull from the live process: %lu", names[mode], GetLastError());
    if (out) CloseHandle(out);
    struct term t = { pairs[mode][0], CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, terminator, &t, 0, NULL);
    SetEvent(t.go);
    BOOL failed = FALSE;
    for (int i = 1; i < NH && !failed; i++) {
        out = NULL;
        SetLastError(0);
        if (DuplicateHandle(h2, (HANDLE)v[i], self, &out, 0, FALSE, DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS)) CloseHandle(out);
        else { failed = TRUE; check_dead_peer(h2, names[mode]); }
    }
    WaitForSingleObject(th, 10000);
    DWORD tok = 0;
    CHECK(GetExitCodeThread(th, &tok) && tok, "%s: TerminateProcess failed", names[mode]);
    if (!failed) {   /* every pull came before the kill: one more after it */
        SetLastError(0);
        CHECK(!DuplicateHandle(h2, (HANDLE)v[NH - 1], self, &out, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: pull from the dead process", names[mode]);
        check_dead_peer(h2, names[mode]);
    }
    TerminateProcess(pi.hProcess, 42);   /* never left behind (a no-op once dead) */
    CloseHandle(th);
    CloseHandle(t.go);
    CloseHandle(op);
    CloseHandle(dup);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- 6: the OpenProcess failure trace's budget ---- */
static int log_loop(void)
{
    int bad = 0;
    for (DWORD i = 0; i < 400; i++) {   /* no such process: far above any pid */
        SetLastError(0);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFF0000u - 4 * i);
        if (h || GetLastError() != ERROR_INVALID_PARAMETER) bad++;
        if (h) CloseHandle(h);
    }
    return bad ? 3 : 0;
}

static void test_log_budget(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) && GetTempFileNameW(dir, L"inv", 0, path), "temp file: %lu", GetLastError());
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { CHECK(0, "open %ls: %lu", path, GetLastError()); return; }
    int code = run_self("logloop", f, 60000);
    CHECK(code == 0, "logloop: exit code %d (OpenProcess of no process: NULL, ERROR_INVALID_PARAMETER)", code);
    CloseHandle(f);
    FILE *in = _wfopen(path, L"rb");
    int lines = 0, closing = 0;
    char l[1024];
    while (in && fgets(l, sizeof l, in)) {
        if (strstr(l, "OpenProcess(pid=") && strstr(l, ") failed")) lines++;
        if (strstr(l, "OpenProcess failures: further lines are not logged")) closing++;
    }
    if (in) fclose(in);
    DeleteFileW(path);
    CHECK(lines > 0, "no OpenProcess failure trace (run with TITANIA_DEBUG=2)");
    CHECK(lines <= 200 && closing == 1, "%d OpenProcess failure lines, %d closing lines (budget: 200 and one)", lines, closing);
    printf("log budget: %d lines, %d closing\n", lines, closing);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateFile = (void *)GetProcAddress(nt, "NtCreateFile");
    pNtOpenFile = (void *)GetProcAddress(nt, "NtOpenFile");
    pNtOpenProcess = (void *)GetProcAddress(nt, "NtOpenProcess");
    pNtQueryInformationProcess = (void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtQuerySystemInformation = (void *)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtClose = (void *)GetProcAddress(nt, "NtClose");
    pRtlGetLastNtStatus = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
    if (!pNtCreateFile || !pNtOpenFile || !pNtOpenProcess || !pNtQueryInformationProcess || !pNtQuerySystemInformation || !pNtClose || !pRtlGetLastNtStatus) {
        printf("FAIL: ntdll exports\n");
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "holder")) return holder();
    if (argc > 1 && !strcmp(argv[1], "logloop")) return log_loop();
    if (argc > 2 && !strcmp(argv[1], "child")) {
        DWORD p;
        BOOL ok = parent_ok(&p);
        if (p != strtoul(argv[2], NULL, 10)) printf("child: parent %lu, want %s\n", p, argv[2]);
        return ok && p == strtoul(argv[2], NULL, 10) ? 0 : 3;
    }
    if (argc > 1 && !strcmp(argv[1], "logbudget")) {
        test_log_budget();
        printf(fails ? "LOG BUDGET FAILED (%d)\n" : "LOG BUDGET OK\n", fails);
        return fails != 0;
    }
    test_backing_files();
    test_scm_and_kmod_stubs();
    test_parent();
    test_dispatch();
    test_devices();
    for (int round = 0; round < 2; round++)
        for (int mode = 0; mode < 4; mode++) race(mode);
    if (fails) { printf("RUNTIME INVARIANTS FAILED (%d)\n", fails); return 1; }
    printf("RUNTIME INVARIANTS OK\n");
    return 0;
}
