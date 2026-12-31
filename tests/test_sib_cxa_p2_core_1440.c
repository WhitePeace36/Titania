/*
 * Regression test for sib-h68-cxa-guard P2 Core Runtime/CRT/OS wave (18 files):
 *   misc, mpr, crt_c99, msvcrt, msvcrt_file, msvcrt_mbcs, msvcrt_str,
 *   rtl_path, rtl_env, spawn, kernel32_more, ntdll_obj, pipe, profile,
 *   wininet, schannel, sync, vcruntime.
 * Exercises concurrent cold-start init, functional parity, and Win64 XMM6-15 preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <errno.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&g_fails); printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OATTR;

/* ---- 1. misc.cpp: ucrt/msvcrt _beginthreadex + _endthreadex ---- */
typedef uintptr_t (__cdecl *pfn_beginthreadex)(void *, unsigned, unsigned (WINAPI *)(void *), void *, unsigned, unsigned *);
typedef void (__cdecl *pfn_endthreadex)(unsigned);
static pfn_endthreadex g_endthreadex;
static unsigned WINAPI bt_worker(void *p)
{
    unsigned code = (unsigned)(uintptr_t)p;
    if (g_endthreadex) g_endthreadex(code);
    return code;
}
static void call_misc_thread(void *p)
{
    HMODULE ucrt = (HMODULE)p;
    pfn_beginthreadex btex = (pfn_beginthreadex)GetProcAddress(ucrt, "_beginthreadex");
    CHECK(btex != NULL, "ucrt _beginthreadex missing");
    if (!btex) return;
    unsigned tid = 0;
    HANDLE h = (HANDLE)btex(NULL, 0, bt_worker, (void *)(uintptr_t)42, 0, &tid);
    CHECK(h != NULL && tid != 0, "_beginthreadex failed");
    if (h) {
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "_beginthreadex wait");
        DWORD ec = 0;
        CHECK(GetExitCodeThread(h, &ec) && ec == 42, "_endthreadex exit code %lu", (unsigned long)ec);
        CloseHandle(h);
    }
}

/* ---- 2. mpr.cpp: concurrent cold-start default_provider_u16 + mpr_state ---- */
typedef DWORD (WINAPI *pfn_WNetGetProviderNameW)(DWORD, LPWSTR, LPDWORD);
static pfn_WNetGetProviderNameW g_wnet_prov;
static HANDLE g_mpr_go;
static DWORD WINAPI mpr_race_worker(void *p)
{
    (void)p;
    WaitForSingleObject(g_mpr_go, 5000);
    WCHAR buf[128] = {0};
    DWORD len = 128;
    DWORD r = g_wnet_prov(0x00020000u /* WNNC_NET_LANMAN */, buf, &len);
    CHECK(r == NO_ERROR && wcscmp(buf, L"Microsoft Windows Network") == 0, "WNetGetProviderNameW r=%lu", (unsigned long)r);
    return 0;
}
static void call_mpr(void *p)
{
    (void)p;
    WCHAR buf[128] = {0};
    DWORD len = 128;
    DWORD r = g_wnet_prov(0x00020000u, buf, &len);
    CHECK(r == NO_ERROR && wcscmp(buf, L"Microsoft Windows Network") == 0, "WNetGetProviderNameW xmm r=%lu", (unsigned long)r);
}

/* ---- 3. crt_c99.cpp: acosl, strtoimax, _wcserror_s ---- */
typedef double (__cdecl *pfn_acosl)(double);
typedef long long (__cdecl *pfn_strtoimax)(const char *, char **, int);
typedef unsigned long long (__cdecl *pfn_strtoumax)(const char *, char **, int);
typedef int (__cdecl *pfn_wcserror_s)(WCHAR *, size_t, int);
typedef int *(__cdecl *pfn_errno)(void);
typedef struct { HMODULE msvcrt, ucrt; } CrtMods;
static void call_crt_c99(void *p)
{
    CrtMods *m = (CrtMods *)p;
    pfn_acosl fn_acosl = (pfn_acosl)GetProcAddress(m->ucrt, "acosl");
    pfn_strtoimax fn_si = (pfn_strtoimax)GetProcAddress(m->ucrt, "strtoimax");
    pfn_strtoumax fn_su = (pfn_strtoumax)GetProcAddress(m->ucrt, "strtoumax");
    pfn_wcserror_s fn_wes = (pfn_wcserror_s)GetProcAddress(m->msvcrt, "_wcserror_s");
    pfn_errno fn_err = (pfn_errno)GetProcAddress(m->msvcrt, "_errno");
    CHECK(fn_acosl && fn_si && fn_su && fn_wes && fn_err, "crt_c99 exports missing");
    if (!fn_acosl || !fn_si || !fn_su || !fn_wes || !fn_err) return;
    *fn_err() = 0;
    double r = fn_acosl(2.0);
    CHECK(isnan(r) && *fn_err() == EDOM, "acosl(2.0) errno=%d", *fn_err());
    CHECK(fn_si("-123456789012", NULL, 10) == -123456789012LL, "strtoimax");
    CHECK(fn_su("987654321098", NULL, 10) == 987654321098ULL, "strtoumax");
    WCHAR ebuf[64] = {0};
    CHECK(fn_wes(ebuf, 64, ENOENT) == 0 && ebuf[0] != 0, "_wcserror_s");
}

/* ---- 4. msvcrt.cpp: signal(SIGINT), _wfindfirst64/_findclose, _wfullpath ---- */
typedef void *(__cdecl *pfn_signal)(int, void *);
typedef WCHAR *(__cdecl *pfn_wfullpath)(WCHAR *, const WCHAR *, size_t);
typedef intptr_t (__cdecl *pfn_wfindfirst64)(const WCHAR *, void *);
typedef int (__cdecl *pfn_findclose)(intptr_t);
static void __cdecl dummy_sig(int s) { (void)s; }
static void call_msvcrt(void *p)
{
    CrtMods *m = (CrtMods *)p;
    pfn_signal sig_m = (pfn_signal)GetProcAddress(m->msvcrt, "signal");
    pfn_signal sig_u = (pfn_signal)GetProcAddress(m->ucrt, "signal");
    pfn_wfullpath wfp = (pfn_wfullpath)GetProcAddress(m->ucrt, "_wfullpath");
    pfn_wfindfirst64 wff = (pfn_wfindfirst64)GetProcAddress(m->ucrt, "_wfindfirst64");
    pfn_findclose fc = (pfn_findclose)GetProcAddress(m->ucrt, "_findclose");
    CHECK(sig_m && sig_u && wfp && wff && fc, "msvcrt exports missing");
    if (!sig_m || !sig_u || !wfp || !wff || !fc) return;
    void *prev = sig_m(2 /* SIGINT */, (void *)dummy_sig);
    CHECK(prev != (void *)-1, "msvcrt signal(SIGINT)");
    CHECK(sig_u(2, prev) == (void *)dummy_sig, "ucrt signal(SIGINT) restore");
    WCHAR fp[MAX_PATH] = {0};
    CHECK(wfp(fp, L".", MAX_PATH) == fp && fp[0] != 0, "_wfullpath");
    unsigned char fdata[1024] = {0};
    intptr_t fh = wff(L"C:\\windows\\*", fdata);
    CHECK(fh != -1, "_wfindfirst64");
    if (fh != -1) CHECK(fc(fh) == 0, "_findclose");
}

/* ---- 5-7. msvcrt_file, msvcrt_mbcs, msvcrt_str ---- */
typedef int (__cdecl *pfn_chdrive)(int);
typedef char *(__cdecl *pfn_getdcwd)(int, char *, int);
struct diskfree_ms { unsigned total_clusters, avail_clusters, sectors_per_cluster, bytes_per_sector; };
typedef unsigned (__cdecl *pfn_getdiskfree)(unsigned, struct diskfree_ms *);
typedef int (__cdecl *pfn_setmbcp)(int);
typedef unsigned short (__cdecl *pfn_wctrans)(const char *);
typedef WCHAR (__cdecl *pfn_towctrans)(WCHAR, unsigned short);
typedef WCHAR *(__cdecl *pfn_wgetenv)(const WCHAR *);
static void call_crt_file_mbcs_str(void *p)
{
    CrtMods *m = (CrtMods *)p;
    pfn_getdcwd gdc = (pfn_getdcwd)GetProcAddress(m->ucrt, "_getdcwd");
    pfn_chdrive chd = (pfn_chdrive)GetProcAddress(m->ucrt, "_chdrive");
    pfn_getdiskfree gdf = (pfn_getdiskfree)GetProcAddress(m->msvcrt, "_getdiskfree");
    pfn_setmbcp smb = (pfn_setmbcp)GetProcAddress(m->msvcrt, "_setmbcp");
    pfn_wctrans wct = (pfn_wctrans)GetProcAddress(m->ucrt, "wctrans");
    pfn_towctrans twct = (pfn_towctrans)GetProcAddress(m->ucrt, "towctrans");
    pfn_wgetenv wge = (pfn_wgetenv)GetProcAddress(m->ucrt, "_wgetenv");
    CHECK(gdc && chd && gdf && smb && wct && twct && wge, "crt_file/mbcs/str exports missing");
    if (!gdc || !chd || !gdf || !smb || !wct || !twct || !wge) return;
    char cwd[MAX_PATH] = {0};
    CHECK(gdc(0, cwd, MAX_PATH) == cwd && cwd[0] != 0, "_getdcwd");
    if (cwd[0] >= 'A' && cwd[0] <= 'Z') CHECK(chd(cwd[0] - 'A' + 1) == 0, "_chdrive");
    else if (cwd[0] >= 'a' && cwd[0] <= 'z') CHECK(chd(cwd[0] - 'a' + 1) == 0, "_chdrive");
    struct diskfree_ms df = {0};
    CHECK(gdf(0, &df) == 0 && df.bytes_per_sector > 0, "_getdiskfree");
    CHECK(smb(-3) == 0 && smb(-2) == 0 && smb(0) == 0 && smb(-99) == -1, "_setmbcp");
    unsigned short up = wct("toupper"), lo = wct("tolower");
    CHECK(up && lo && twct(L'a', up) == L'A' && twct(L'Z', lo) == L'z', "towctrans");
    SetEnvironmentVariableW(L"TT_P2_CORE_ENV", L"ok_val");
    WCHAR *ev = wge(L"TT_P2_CORE_ENV");
    CHECK(ev != NULL && wcscmp(ev, L"ok_val") == 0, "_wgetenv");
}

/* ---- 8-9. rtl_path + rtl_env ---- */
typedef BOOLEAN (WINAPI *pfn_RtlDosPathNameToNtPathName_U)(const WCHAR *, USTR *, WCHAR **, void *);
typedef LONG (WINAPI *pfn_RtlSetCurrentDirectory_U)(const USTR *);
typedef LONG (WINAPI *pfn_RtlCreateEnvironment)(BOOLEAN, WCHAR **);
typedef LONG (WINAPI *pfn_RtlDestroyEnvironment)(WCHAR *);
typedef LONG (WINAPI *pfn_RtlSetEnvironmentVariable)(WCHAR **, const USTR *, const USTR *);
typedef LONG (WINAPI *pfn_RtlQueryEnvironmentVariable_U)(WCHAR *, const USTR *, USTR *);
typedef void (WINAPI *pfn_RtlFreeUnicodeString)(USTR *);
static void call_rtl_path_env(void *p)
{
    HMODULE ntdll = (HMODULE)p;
    pfn_RtlDosPathNameToNtPathName_U d2n = (pfn_RtlDosPathNameToNtPathName_U)GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U");
    pfn_RtlSetCurrentDirectory_U scd = (pfn_RtlSetCurrentDirectory_U)GetProcAddress(ntdll, "RtlSetCurrentDirectory_U");
    pfn_RtlCreateEnvironment cenv = (pfn_RtlCreateEnvironment)GetProcAddress(ntdll, "RtlCreateEnvironment");
    pfn_RtlDestroyEnvironment denv = (pfn_RtlDestroyEnvironment)GetProcAddress(ntdll, "RtlDestroyEnvironment");
    pfn_RtlSetEnvironmentVariable senv = (pfn_RtlSetEnvironmentVariable)GetProcAddress(ntdll, "RtlSetEnvironmentVariable");
    pfn_RtlQueryEnvironmentVariable_U qenv = (pfn_RtlQueryEnvironmentVariable_U)GetProcAddress(ntdll, "RtlQueryEnvironmentVariable_U");
    pfn_RtlFreeUnicodeString fus = (pfn_RtlFreeUnicodeString)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    CHECK(d2n && scd && cenv && denv && senv && qenv && fus, "rtl_path/env exports missing");
    if (!d2n || !scd || !cenv || !denv || !senv || !qenv || !fus) return;

    USTR nt = {0};
    CHECK(d2n(L"C:\\windows\\nul", &nt, NULL, NULL) != 0 && nt.Buffer != NULL, "RtlDosPathNameToNtPathName_U");
    if (nt.Buffer) fus(&nt);

    WCHAR cwd[MAX_PATH] = {0};
    DWORD cl = GetCurrentDirectoryW(MAX_PATH, cwd);
    USTR cu = { (USHORT)(cl * 2), (USHORT)((cl + 1) * 2), cwd };
    CHECK(scd(&cu) == 0, "RtlSetCurrentDirectory_U");

    WCHAR *env = NULL;
    CHECK(cenv(FALSE, &env) == 0 && env != NULL, "RtlCreateEnvironment");
    WCHAR kbuf[] = L"TT_RTL_KEY", vbuf[] = L"hello123";
    USTR ku = { sizeof(kbuf) - 2, sizeof(kbuf), kbuf };
    USTR vu = { sizeof(vbuf) - 2, sizeof(vbuf), vbuf };
    CHECK(senv(&env, &ku, &vu) == 0, "RtlSetEnvironmentVariable private");
    WCHAR out[32] = {0};
    USTR ou = { 0, sizeof(out), out };
    CHECK(qenv(env, &ku, &ou) == 0 && wcscmp(out, L"hello123") == 0, "RtlQueryEnvironmentVariable_U");
    CHECK(senv(NULL, &ku, &vu) == 0 && senv(NULL, &ku, NULL) == 0, "RtlSetEnvironmentVariable proc");
    if (env) denv(env);
}

/* ---- 10. spawn.cpp: job_assign + tt_parent_pid ---- */
typedef LONG (WINAPI *pfn_NtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
static void call_spawn(void *p)
{
    HMODULE ntdll = (HMODULE)p;
    pfn_NtQueryInformationProcess qip = (pfn_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(qip != NULL, "NtQueryInformationProcess missing");
    if (qip) {
        ULONG_PTR pbi[6] = {0};
        ULONG retlen = 0;
        CHECK(qip(GetCurrentProcess(), 0 /* ProcessBasicInformation */, pbi, sizeof(pbi), &retlen) == 0, "NtQueryInformationProcess");
    }
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "CreateJobObjectW");
    if (job) {
        /* Exercises job_assign + test_job_put_pid without trapping our process if already in a job or not */
        BOOL ok = AssignProcessToJobObject(job, GetCurrentProcess());
        CHECK(ok || GetLastError() == ERROR_ACCESS_DENIED, "AssignProcessToJobObject le=%lu", (unsigned long)GetLastError());
        CloseHandle(job);
    }
}

/* ---- 11. kernel32_more.cpp: _lcreat/_lwrite/_llseek/_lread/_lclose/_lopen, ReOpenFile, Wow64Dir2, FinalPath ---- */
typedef UINT (WINAPI *pfn_GetSystemWow64Directory2W)(WCHAR *, UINT, WORD);
typedef DWORD (WINAPI *pfn_GetFinalPathNameByHandleA)(HANDLE, char *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_RtlUnicodeToMultiByteSize)(ULONG *, const WCHAR *, ULONG);
static void call_kernel32_more(void *p)
{
    HMODULE k32 = (HMODULE)p;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    char tmpdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof(path), "%stt_p2_core_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HFILE hf = _lcreat(path, 0);
    CHECK(hf != HFILE_ERROR, "_lcreat");
    if (hf != HFILE_ERROR) {
        CHECK(_lwrite(hf, "ABCDEF", 6) == 6, "_lwrite");
        CHECK(_llseek(hf, 2, 0) == 2, "_llseek");
        char rb[8] = {0};
        CHECK(_lread(hf, rb, 4) == 4 && memcmp(rb, "CDEF", 4) == 0, "_lread");
        CHECK(_llseek(hf, 3, 0) == 3 && _lwrite(hf, "", 0) == 0, "_lwrite truncate");
        CHECK(_lclose(hf) == 0, "_lclose");
    }
    hf = _lopen(path, OF_READ);
    CHECK(hf != HFILE_ERROR, "_lopen");
    if (hf != HFILE_ERROR) {
        char rb[8] = {0};
        CHECK(_lread(hf, rb, 8) == 3 && memcmp(rb, "ABC", 3) == 0, "_lread post-truncate");
        HANDLE rh = ReOpenFile((HANDLE)(LONG_PTR)hf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        CHECK(rh != INVALID_HANDLE_VALUE, "ReOpenFile le=%lu", (unsigned long)GetLastError());
        if (rh != INVALID_HANDLE_VALUE) {
            pfn_GetFinalPathNameByHandleA gfp = (pfn_GetFinalPathNameByHandleA)GetProcAddress(k32, "GetFinalPathNameByHandleA");
            if (gfp) {
                char fpa[MAX_PATH] = {0};
                CHECK(gfp(rh, fpa, MAX_PATH, 0) > 0, "GetFinalPathNameByHandleA");
            }
            CloseHandle(rh);
        }
        _lclose(hf);
    }
    DeleteFileA(path);
    pfn_GetSystemWow64Directory2W gw2 = (pfn_GetSystemWow64Directory2W)GetProcAddress(k32, "GetSystemWow64Directory2W");
    if (gw2) {
        WCHAR wd[MAX_PATH] = {0};
        CHECK(gw2(wd, MAX_PATH, 0x14C /* IMAGE_FILE_MACHINE_I386 */) > 0, "GetSystemWow64Directory2W");
    }
    pfn_RtlUnicodeToMultiByteSize u2m = (pfn_RtlUnicodeToMultiByteSize)GetProcAddress(ntdll, "RtlUnicodeToMultiByteSize");
    if (u2m) {
        ULONG bytes = 0;
        CHECK(u2m(&bytes, L"Hello", 10) == 0 && bytes == 5, "RtlUnicodeToMultiByteSize");
    }
}

/* ---- 12. ntdll_obj.cpp: concurrent cold-start NsColdMap + BaseGetNamedObjectDirectory ---- */
typedef LONG (WINAPI *pfn_BaseGetNamedObjectDirectory)(HANDLE *);
typedef LONG (WINAPI *pfn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, OATTR *);
typedef LONG (WINAPI *pfn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, OATTR *, USTR *);
typedef LONG (WINAPI *pfn_NtQuerySymbolicLinkObject)(HANDLE, USTR *, ULONG *);
static pfn_BaseGetNamedObjectDirectory g_bgno;
static pfn_NtCreateDirectoryObject g_ntcdo;
static pfn_NtCreateSymbolicLinkObject g_ntcsl;
static pfn_NtQuerySymbolicLinkObject g_ntqsl;
static HANDLE g_obj_go;
static DWORD WINAPI obj_race_worker(void *p)
{
    int idx = (int)(uintptr_t)p;
    WaitForSingleObject(g_obj_go, 5000);
    HANDLE bno = NULL;
    CHECK(g_bgno(&bno) == 0 && bno != NULL, "BaseGetNamedObjectDirectory");
    WCHAR dname[64];
    swprintf(dname, 64, L"tt_p2_dir_%lu_%d", (unsigned long)GetCurrentProcessId(), idx);
    USTR du = { (USHORT)(wcslen(dname) * 2), (USHORT)((wcslen(dname) + 1) * 2), dname };
    OATTR oa = { sizeof(oa), bno, &du, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE dh = NULL;
    LONG st = g_ntcdo(&dh, 0xF000F, &oa);
    CHECK(st == 0 && dh != NULL, "NtCreateDirectoryObject st=0x%lx", (unsigned long)st);
    if (dh) {
        WCHAR lname[] = L"lnk", tname[] = L"\\Device\\Null";
        USTR lu = { sizeof(lname) - 2, sizeof(lname), lname };
        USTR tu = { sizeof(tname) - 2, sizeof(tname), tname };
        OATTR loa = { sizeof(loa), dh, &lu, 0x40, NULL, NULL };
        HANDLE lh = NULL;
        st = g_ntcsl(&lh, 0xF0001, &loa, &tu);
        CHECK(st == 0 && lh != NULL, "NtCreateSymbolicLinkObject st=0x%lx", (unsigned long)st);
        if (lh) {
            WCHAR qbuf[64] = {0};
            USTR qu = { 0, sizeof(qbuf), qbuf };
            ULONG rlen = 0;
            CHECK(g_ntqsl(lh, &qu, &rlen) == 0 && qu.Length == tu.Length, "NtQuerySymbolicLinkObject");
            CloseHandle(lh);
        }
        CloseHandle(dh);
    }
    return 0;
}
static void call_ntdll_obj(void *p)
{
    (void)p;
    HANDLE bno = NULL;
    CHECK(g_bgno(&bno) == 0 && bno != NULL, "BaseGetNamedObjectDirectory xmm");
}

/* ---- 13. pipe.cpp: CallNamedPipeW ---- */
typedef struct { WCHAR name[128]; HANDLE ready; } PipeCtx;
static DWORD WINAPI pipe_srv_thread(void *p)
{
    PipeCtx *c = (PipeCtx *)p;
    HANDLE hp = CreateNamedPipeW(c->name, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 256, 256, 1000, NULL);
    SetEvent(c->ready);
    if (hp == INVALID_HANDLE_VALUE) return 1;
    if (ConnectNamedPipe(hp, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
        char buf[32] = {0};
        DWORD rd = 0, wr = 0;
        if (ReadFile(hp, buf, sizeof(buf), &rd, NULL) && rd == 4 && memcmp(buf, "PING", 4) == 0)
            WriteFile(hp, "PONG", 4, &wr, NULL);
        FlushFileBuffers(hp);
        DisconnectNamedPipe(hp);
    }
    CloseHandle(hp);
    return 0;
}
static void call_pipe(void *p)
{
    PipeCtx *c = (PipeCtx *)p;
    char in[4] = {'P','I','N','G'}, out[16] = {0};
    DWORD got = 0;
    BOOL ok = CallNamedPipeW(c->name, in, 4, out, sizeof(out), &got, 5000);
    CHECK(ok && got == 4 && memcmp(out, "PONG", 4) == 0, "CallNamedPipeW ok=%d got=%lu le=%lu", ok, (unsigned long)got, (unsigned long)GetLastError());
}

/* ---- 14. profile.cpp: GetVolumeInformationA, VerifyVersionInfoA, empty_ini_snap ---- */
static void call_profile(void *p)
{
    (void)p;
    char vname[64] = {0}, fsname[64] = {0};
    DWORD ser = 0, maxc = 0, fl = 0;
    CHECK(GetVolumeInformationA("C:\\", vname, sizeof(vname), &ser, &maxc, &fl, fsname, sizeof(fsname)), "GetVolumeInformationA");
    OSVERSIONINFOEXA ov;
    memset(&ov, 0, sizeof(ov));
    ov.dwOSVersionInfoSize = sizeof(ov);
    ov.dwMajorVersion = 6;
    ULONGLONG cond = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    CHECK(VerifyVersionInfoA(&ov, VER_MAJORVERSION, cond), "VerifyVersionInfoA >= 6");
    ov.dwMajorVersion = 10;
    SetLastError(0);
    CHECK(!VerifyVersionInfoA(&ov, VER_MAJORVERSION, cond) && GetLastError() == ERROR_OLD_WIN_VERSION, "VerifyVersionInfoA >= 10 unmanifested");
    WCHAR defout[32] = {0};
    DWORD n = GetPrivateProfileStringW(L"NoSec", L"NoKey", L"DEFVAL", defout, 32, L"C:\\no_such_tt_p2_core_1440.ini");
    CHECK(n == 6 && wcscmp(defout, L"DEFVAL") == 0, "GetPrivateProfileStringW empty_ini_snap");
}

/* ---- 15-16. wininet.cpp + schannel.cpp ---- */
typedef BOOL (WINAPI *pfn_InternetGetSecurityInfoByURLA)(const char *, void **, DWORD *);
typedef LONG (WINAPI *pfn_QueryContextAttributesW)(void *, ULONG, void *);
static void call_wininet_schannel(void *p)
{
    (void)p;
    HMODULE wi = LoadLibraryA("wininet.dll");
    if (wi) {
        pfn_InternetGetSecurityInfoByURLA gsi = (pfn_InternetGetSecurityInfoByURLA)GetProcAddress(wi, "InternetGetSecurityInfoByURLA");
        CHECK(gsi != NULL, "InternetGetSecurityInfoByURLA missing");
        if (gsi) {
            DWORD sf = 0;
            SetLastError(0);
            CHECK(!gsi("https://nonexistent.invalid/", NULL, &sf) && GetLastError() == 12028 /* ERROR_INTERNET_ITEM_NOT_FOUND */, "wininet gsi le=%lu", (unsigned long)GetLastError());
            CHECK(!gsi("https://nonexistent.invalid/", NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "wininet gsi null");
        }
        FreeLibrary(wi);
    }
    HMODULE sc = LoadLibraryA("secur32.dll");
    if (sc) {
        pfn_QueryContextAttributesW qca = (pfn_QueryContextAttributesW)GetProcAddress(sc, "QueryContextAttributesW");
        CHECK(qca != NULL, "QueryContextAttributesW missing");
        if (qca) {
            ULONG_PTR bad_h[2] = { 0xdeadbeef, 0x1234 };
            void *cert = NULL;
            LONG st = qca(bad_h, 0x54 /* SECPKG_ATTR_LOCAL_CERT_CONTEXT */, &cert);
            CHECK(st == (LONG)0x80090301L /* SEC_E_INVALID_HANDLE */, "schannel qca st=0x%lx", (unsigned long)st);
        }
        FreeLibrary(sc);
    }
}

/* ---- 17. sync.cpp: FlsAlloc / FlsSetValue / FlsFree (fls_free_slow_ms) ---- */
static volatile LONG g_fls_cb_hits = 0;
static void WINAPI fls_cb(void *val)
{
    if (val == (void *)(uintptr_t)0x55AA) InterlockedIncrement(&g_fls_cb_hits);
}
static void call_sync_fls(void *p)
{
    (void)p;
    DWORD idx = FlsAlloc(fls_cb);
    CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc");
    if (idx != FLS_OUT_OF_INDEXES) {
        CHECK(FlsSetValue(idx, (void *)(uintptr_t)0x55AA), "FlsSetValue");
        CHECK(FlsFree(idx), "FlsFree");
    }
}

/* ---- 18. vcruntime.cpp: __std_exception_copy / __std_exception_destroy ---- */
struct exc_data { const char *what; unsigned char do_free; };
typedef void (__cdecl *pfn_std_exc_copy)(const struct exc_data *, struct exc_data *);
typedef void (__cdecl *pfn_std_exc_destroy)(struct exc_data *);
static void call_vcruntime(void *p)
{
    HMODULE msvcrt = (HMODULE)p;
    pfn_std_exc_copy cpy = (pfn_std_exc_copy)GetProcAddress(msvcrt, "__std_exception_copy");
    pfn_std_exc_destroy dst = (pfn_std_exc_destroy)GetProcAddress(msvcrt, "__std_exception_destroy");
    CHECK(cpy && dst, "__std_exception_copy/destroy missing");
    if (!cpy || !dst) return;
    struct exc_data s = { "hello_exc_p2", 1 }, d = { NULL, 0 };
    cpy(&s, &d);
    CHECK(d.do_free == 1 && d.what != NULL && d.what != s.what && strcmp(d.what, "hello_exc_p2") == 0, "__std_exception_copy heap");
    dst(&d);
    CHECK(d.what == NULL && d.do_free == 0, "__std_exception_destroy");
    struct exc_data s2 = { "literal_exc", 0 }, d2 = { NULL, 1 };
    cpy(&s2, &d2);
    CHECK(d2.do_free == 0 && d2.what == s2.what, "__std_exception_copy literal");
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(k32 && ntdll && msvcrt && ucrt, "core modules missing");
    if (!k32 || !ntdll || !msvcrt || !ucrt) return 1;

    g_endthreadex = (pfn_endthreadex)GetProcAddress(msvcrt, "_endthreadex");
    CHECK(run_check_xmm(call_misc_thread, ucrt, 0x1001ULL), "XMM6-15 clobbered in misc");

    /* Concurrent cold-start race on mpr.cpp */
    HMODULE mpr = LoadLibraryA("mpr.dll");
    CHECK(mpr != NULL, "mpr.dll load");
    if (mpr) {
        g_wnet_prov = (pfn_WNetGetProviderNameW)GetProcAddress(mpr, "WNetGetProviderNameW");
        CHECK(g_wnet_prov != NULL, "WNetGetProviderNameW missing");
        if (g_wnet_prov) {
            g_mpr_go = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, mpr_race_worker, NULL, 0, NULL);
            SetEvent(g_mpr_go);
            WaitForMultipleObjects(4, th, TRUE, 5000);
            for (int i = 0; i < 4; i++) CloseHandle(th[i]);
            CloseHandle(g_mpr_go);
            CHECK(run_check_xmm(call_mpr, NULL, 0x1002ULL), "XMM6-15 clobbered in mpr");
        }
        FreeLibrary(mpr);
    }

    CrtMods mods = { msvcrt, ucrt };
    CHECK(run_check_xmm(call_crt_c99, &mods, 0x1003ULL), "XMM6-15 clobbered in crt_c99");
    CHECK(run_check_xmm(call_msvcrt, &mods, 0x1004ULL), "XMM6-15 clobbered in msvcrt");
    CHECK(run_check_xmm(call_crt_file_mbcs_str, &mods, 0x1005ULL), "XMM6-15 clobbered in crt_file/mbcs/str");
    CHECK(run_check_xmm(call_rtl_path_env, ntdll, 0x1006ULL), "XMM6-15 clobbered in rtl_path/env");
    CHECK(run_check_xmm(call_spawn, ntdll, 0x1007ULL), "XMM6-15 clobbered in spawn");
    CHECK(run_check_xmm(call_kernel32_more, k32, 0x1008ULL), "XMM6-15 clobbered in kernel32_more");

    /* Concurrent cold-start race on ntdll_obj.cpp */
    g_bgno = (pfn_BaseGetNamedObjectDirectory)GetProcAddress(k32, "BaseGetNamedObjectDirectory");
    g_ntcdo = (pfn_NtCreateDirectoryObject)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    g_ntcsl = (pfn_NtCreateSymbolicLinkObject)GetProcAddress(ntdll, "NtCreateSymbolicLinkObject");
    g_ntqsl = (pfn_NtQuerySymbolicLinkObject)GetProcAddress(ntdll, "NtQuerySymbolicLinkObject");
    CHECK(g_bgno && g_ntcdo && g_ntcsl && g_ntqsl, "ntdll_obj exports missing");
    if (g_bgno && g_ntcdo && g_ntcsl && g_ntqsl) {
        g_obj_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, obj_race_worker, (void *)(uintptr_t)i, 0, NULL);
        SetEvent(g_obj_go);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(g_obj_go);
        CHECK(run_check_xmm(call_ntdll_obj, NULL, 0x1009ULL), "XMM6-15 clobbered in ntdll_obj");
    }

    PipeCtx pctx;
    swprintf(pctx.name, 128, L"\\\\.\\pipe\\tt_p2_core_1440_%lu", (unsigned long)GetCurrentProcessId());
    pctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE pth = CreateThread(NULL, 0, pipe_srv_thread, &pctx, 0, NULL);
    WaitForSingleObject(pctx.ready, 5000);
    CHECK(run_check_xmm(call_pipe, &pctx, 0x100AULL), "XMM6-15 clobbered in pipe");
    WaitForSingleObject(pth, 5000);
    CloseHandle(pth);
    CloseHandle(pctx.ready);

    CHECK(run_check_xmm(call_profile, NULL, 0x100BULL), "XMM6-15 clobbered in profile");
    CHECK(run_check_xmm(call_wininet_schannel, NULL, 0x100CULL), "XMM6-15 clobbered in wininet/schannel");

    g_fls_cb_hits = 0;
    CHECK(run_check_xmm(call_sync_fls, NULL, 0x100DULL), "XMM6-15 clobbered in sync fls");
    CHECK(g_fls_cb_hits == 1, "FlsFree callback hits=%ld", (long)g_fls_cb_hits);

    CHECK(run_check_xmm(call_vcruntime, msvcrt, 0x100EULL), "XMM6-15 clobbered in vcruntime");

    if (g_fails) {
        printf("TEST_SIB_CXA_P2_CORE_1440 FAIL (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_P2_CORE_1440 OK\n");
    return 0;
}
