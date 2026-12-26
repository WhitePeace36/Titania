#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;

typedef struct {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
} DLLVERSIONINFO_;

typedef HRESULT (WINAPI *PFN_DllGetVersion)(DLLVERSIONINFO_ *);
typedef BOOL (WINAPI *PFN_CryptQueryObject)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, HCERTSTORE *, HCRYPTMSG *, const void **);

typedef struct {
    uint8_t *Buffer;
    uint8_t *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUFFER_;

typedef struct {
    RTL_BUFFER_ HeadersBuffer;
    HANDLE ProcessHandle;
    uint64_t DllHandle;
    ULONG Flags;
} LDR_OUT_OF_PROCESS_IMAGE_;

typedef struct {
    uint32_t OffsetToData;
    uint32_t Size;
    uint32_t CodePage;
    uint32_t Reserved;
} LDR_RES_DATA_;

typedef NTSTATUS_T (WINAPI *PFN_LdrCreateOutOfProcessImage)(ULONG, HANDLE, uint64_t, LDR_OUT_OF_PROCESS_IMAGE_ *);
typedef void (WINAPI *PFN_LdrDestroyOutOfProcessImage)(LDR_OUT_OF_PROCESS_IMAGE_ *);
typedef NTSTATUS_T (WINAPI *PFN_LdrFindCreateProcessManifest)(ULONG, LDR_OUT_OF_PROCESS_IMAGE_ *, const ULONG_PTR *, ULONG, LDR_RES_DATA_ *);
typedef NTSTATUS_T (WINAPI *PFN_LdrAccessOutOfProcessResource)(ULONG, LDR_OUT_OF_PROCESS_IMAGE_ *, const LDR_RES_DATA_ *, uint64_t *, ULONG *);

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static BOOL check_pe_file_w(const WCHAR *path, uint16_t want_mach, BOOL require_eat, BOOL require_rsrc, const char *label)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "FAIL [%s]: CreateFileW failed (gle=%lu)\n", label, (unsigned long)GetLastError());
        g_fail++;
        return FALSE;
    }
    uint8_t hdr[0x1000];
    DWORD got = 0;
    BOOL rok = ReadFile(hf, hdr, sizeof hdr, &got, NULL);
    CloseHandle(hf);
    if (!rok || got < 0x200) {
        fprintf(stderr, "FAIL [%s]: ReadFile failed or too short (%lu)\n", label, (unsigned long)got);
        g_fail++;
        return FALSE;
    }
    if (hdr[0] != 'M' || hdr[1] != 'Z') {
        fprintf(stderr, "FAIL [%s]: missing MZ signature\n", label);
        g_fail++;
        return FALSE;
    }
    uint32_t lf = rd32(hdr + 0x3C);
    if (lf > got - 0x100 || memcmp(hdr + lf, "PE\0\0", 4) != 0) {
        fprintf(stderr, "FAIL [%s]: invalid PE header (e_lfanew=0x%x)\n", label, lf);
        g_fail++;
        return FALSE;
    }
    uint16_t mach = rd16(hdr + lf + 4);
    if (mach != want_mach) {
        fprintf(stderr, "FAIL [%s]: machine 0x%04x != expected 0x%04x\n", label, mach, want_mach);
        g_fail++;
        return FALSE;
    }
    const uint8_t *oh = hdr + lf + 24;
    uint16_t magic = rd16(oh);
    uint16_t want_magic = (want_mach == 0x8664u) ? 0x020Bu : 0x010Bu;
    if (magic != want_magic) {
        fprintf(stderr, "FAIL [%s]: optional header magic 0x%04x != 0x%04x\n", label, magic, want_magic);
        g_fail++;
        return FALSE;
    }
    uint32_t csum = rd32(oh + 64);
    if (csum == 0) {
        fprintf(stderr, "FAIL [%s]: PE CheckSum is 0\n", label);
        g_fail++;
        return FALSE;
    }
    const uint8_t *dd = oh + (want_mach == 0x8664u ? 112 : 96);
    if (require_eat && rd32(dd + 0) == 0) {
        fprintf(stderr, "FAIL [%s]: EXPORT directory RVA is 0\n", label);
        g_fail++;
        return FALSE;
    }
    if (require_rsrc && rd32(dd + 2 * 8) == 0) {
        fprintf(stderr, "FAIL [%s]: RESOURCE directory RVA is 0\n", label);
        g_fail++;
        return FALSE;
    }
    return TRUE;
}

static void test_winsxs_comctl32_v6(void)
{
    WCHAR tmpdir[MAX_PATH] = {0}, mpath[MAX_PATH] = {0};
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    swprintf(mpath, MAX_PATH, L"%saion2_cc6_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    HANDLE mf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(mf != INVALID_HANDLE_VALUE, "create comctl32 v6 manifest");
    if (mf == INVALID_HANDLE_VALUE) return;
    DWORD nw = 0;
    CHECK(WriteFile(mf, manifest_xml, (DWORD)(sizeof(manifest_xml) - 1), &nw, NULL), "write manifest");
    CloseHandle(mf);

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = mpath;
    HANDLE hctx = CreateActCtxW(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW comctl32 v6");
    if (hctx != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx comctl32 v6");
        HMODULE hcc6 = LoadLibraryW(L"comctl32.dll");
        CHECK(hcc6 != NULL, "LoadLibraryW(comctl32.dll) v6");
        if (hcc6) {
            WCHAR mod_path[MAX_PATH] = {0};
            DWORD mn = GetModuleFileNameW(hcc6, mod_path, MAX_PATH);
            CHECK(mn > 0 && mn < MAX_PATH, "GetModuleFileNameW(comctl32 v6)");
            WCHAR low[MAX_PATH];
            for (DWORD i = 0; i <= mn; i++) low[i] = (mod_path[i] >= L'A' && mod_path[i] <= L'Z') ? (WCHAR)(mod_path[i] + 32) : mod_path[i];
            CHECK(wcsstr(low, L"\\winsxs\\") != NULL, "comctl32 v6 path in WinSxS");
            CHECK(wcsstr(low, L"microsoft.windows.common-controls_6595b64144ccf1df_6.0.") != NULL, "comctl32 v6 WinSxS assembly key");
            CHECK(wcsstr(low, L"\\comctl32.dll") != NULL, "comctl32 v6 path ends in comctl32.dll");

            PFN_DllGetVersion pGetVer = (PFN_DllGetVersion)GetProcAddress(hcc6, "DllGetVersion");
            CHECK(pGetVer != NULL, "comctl32 v6 DllGetVersion export");
            if (pGetVer) {
                DLLVERSIONINFO_ dvi;
                memset(&dvi, 0, sizeof dvi);
                dvi.cbSize = sizeof dvi;
                CHECK(pGetVer(&dvi) == S_OK && dvi.dwMajorVersion == 6 && dvi.dwMinorVersion == 10, "comctl32 v6 DllGetVersion == 6.10");
            }

            /* SIB-DLL-3: on-disk WinSxS comctl32.dll PE must exist and be readable for CreateFileW / CryptQueryObject */
            uint16_t my_mach = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;
            if (check_pe_file_w(mod_path, my_mach, TRUE, TRUE, "WinSxS comctl32.dll current-arch")) {
                DWORD dummy = 0;
                DWORD vsz = GetFileVersionInfoSizeW(mod_path, &dummy);
                CHECK(vsz > 0, "GetFileVersionInfoSizeW(WinSxS comctl32.dll) > 0");
                if (vsz > 0) {
                    void *vbuf = malloc(vsz);
                    CHECK(vbuf != NULL && GetFileVersionInfoW(mod_path, 0, vsz, vbuf), "GetFileVersionInfoW(WinSxS comctl32.dll)");
                    VS_FIXEDFILEINFO *ffi = NULL;
                    UINT ffilen = 0;
                    CHECK(vbuf != NULL && VerQueryValueW(vbuf, L"\\", (LPVOID *)&ffi, &ffilen) && ffi != NULL &&
                          ffi->dwFileVersionMS == 0x0006000Au, "WinSxS comctl32.dll VS_FIXEDFILEINFO == 6.10");
                    free(vbuf);
                }

                /* NCGuard calls CryptQueryObject(CERT_QUERY_OBJECT_FILE, mod_path, ...): must open file (not err=2) */
                HMODULE hcrypt = LoadLibraryW(L"crypt32.dll");
                PFN_CryptQueryObject pCQO = hcrypt ? (PFN_CryptQueryObject)GetProcAddress(hcrypt, "CryptQueryObject") : NULL;
                CHECK(pCQO != NULL, "CryptQueryObject resolved");
                if (pCQO) {
                    DWORD enc = 0, ctype = 0, ftype = 0;
                    SetLastError(0);
                    BOOL qok = pCQO(CERT_QUERY_OBJECT_FILE, mod_path, CERT_QUERY_CONTENT_FLAG_ALL,
                                    CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &ctype, &ftype, NULL, NULL, NULL);
                    DWORD qerr = GetLastError();
                    CHECK(qok || (qerr != ERROR_FILE_NOT_FOUND && qerr != ERROR_PATH_NOT_FOUND),
                          "CryptQueryObject(WinSxS comctl32.dll) must not fail with FILE_NOT_FOUND");
                }
            }

            /* Loading by full WinSxS path must return the builtin comctl32 v6 module (not map synthetic PE as native) */
            HMODULE hcc6_by_path = LoadLibraryW(mod_path);
            CHECK(hcc6_by_path == hcc6, "LoadLibraryW(WinSxS comctl32.dll full path) returns builtin v6 HMODULE");
            if (hcc6_by_path) FreeLibrary(hcc6_by_path);
            FreeLibrary(hcc6);
        }
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    DeleteFileW(mpath);

    /* Other architecture's WinSxS comctl32.dll must also exist on disk with valid PE headers */
    const WCHAR *other_pat = (sizeof(void *) == 8)
        ? L"C:\\windows\\WinSxS\\x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.*"
        : L"C:\\windows\\WinSxS\\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.*";
    uint16_t other_mach = (sizeof(void *) == 8) ? 0x014Cu : 0x8664u;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(other_pat, &fd);
    CHECK(hf != INVALID_HANDLE_VALUE, "other-arch WinSxS comctl32 directory exists");
    if (hf != INVALID_HANDLE_VALUE) {
        WCHAR other_dll[MAX_PATH] = {0};
        swprintf(other_dll, MAX_PATH, L"C:\\windows\\WinSxS\\%ls\\comctl32.dll", fd.cFileName);
        FindClose(hf);
        check_pe_file_w(other_dll, other_mach, FALSE, TRUE, "WinSxS comctl32.dll other-arch");
    }
}

static void test_wbem_unsecapp_and_dlls(void)
{
    WCHAR sysdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    UINT sn = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(sn > 0 && sn < MAX_PATH, "GetSystemDirectoryW");
    uint16_t my_mach = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;

    /* SIB-DLL-4: wbem\unsecapp.exe stub exists, is a valid PE, and runs cleanly */
    swprintf(path, MAX_PATH, L"%ls\\wbem\\unsecapp.exe", sysdir);
    check_pe_file_w(path, my_mach, FALSE, TRUE, "wbem\\unsecapp.exe");
    DWORD dummy = 0;
    CHECK(GetFileVersionInfoSizeW(path, &dummy) > 0, "GetFileVersionInfoSizeW(wbem\\unsecapp.exe) > 0");

    /* Check cross-arch unsecapp.exe on x64 (SysWOW64\wbem\unsecapp.exe) */
#ifdef __x86_64__
    WCHAR wowdir[MAX_PATH] = {0};
    if (GetSystemWow64DirectoryW(wowdir, MAX_PATH) > 0) {
        swprintf(path, MAX_PATH, L"%ls\\wbem\\unsecapp.exe", wowdir);
        check_pe_file_w(path, 0x014Cu, FALSE, TRUE, "SysWOW64\\wbem\\unsecapp.exe");
    }
#endif

    /* Verify wbem\wbemprox.dll and wbem\wbemdisp.dll exist on disk */
    swprintf(path, MAX_PATH, L"%ls\\wbem\\wbemprox.dll", sysdir);
    check_pe_file_w(path, my_mach, FALSE, TRUE, "wbem\\wbemprox.dll");
    swprintf(path, MAX_PATH, L"%ls\\wbem\\wbemdisp.dll", sysdir);
    check_pe_file_w(path, my_mach, FALSE, TRUE, "wbem\\wbemdisp.dll");

    /* Spawn wbem\unsecapp.exe and verify clean exit 0 */
    swprintf(path, MAX_PATH, L"%ls\\wbem\\unsecapp.exe", sysdir);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL cok = CreateProcessW(path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(cok, "CreateProcessW(wbem\\unsecapp.exe)");
    if (cok) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "unsecapp.exe exited");
        DWORD code = 999;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "unsecapp.exe exit code == 0");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void test_image_dlls_on_disk(void)
{
    WCHAR sysdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    UINT sn = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(sn > 0 && sn < MAX_PATH, "GetSystemDirectoryW for image_dlls");
    uint16_t my_mach = (sizeof(void *) == 8) ? 0x8664u : 0x014Cu;

    /* SIB-DLL-6 (20 missing OS builtins) + Push 134 builtins (dbgcore, upnp, clbcatq, lpk, dpapi, twinui) */
    static const char *const dlls[] = {
        "dbgcore.dll", "upnp.dll", "clbcatq.dll", "lpk.dll", "dpapi.dll", "twinui.dll",
        "kernel.appcore.dll", "winmmbase.dll", "firewallapi.dll", "gamemode.dll", "ism.dll", "clipc.dll",
        "mdmregistration.dll", "drvstore.dll", "mfperfhelper.dll", "msmpeg2adec.dll", "msmpeg2enc.dll",
        "mfaacenc.dll", "wmvdecod.dll", "colorcnv.dll", "resampledmo.dll", "mfsvr.dll",
        "webauthn.dll", "kbdus.dll", "d3dim.dll", "d3dim700.dll",
    };
    for (size_t i = 0; i < sizeof(dlls) / sizeof(dlls[0]); i++) {
        WCHAR wname[64];
        size_t j = 0;
        for (; dlls[i][j] && j < 63; j++) wname[j] = (WCHAR)(unsigned char)dlls[i][j];
        wname[j] = 0;
        swprintf(path, MAX_PATH, L"%ls\\%ls", sysdir, wname);
        check_pe_file_w(path, my_mach, FALSE, TRUE, dlls[i]);
    }
}

/* H18B-5: TOCTOU + guest-to-guest copy in LdrFindCreateProcessManifest / LdrAccessOutOfProcessResource */
typedef struct {
    volatile uint64_t *dll_handle_ptr;
    volatile LONG stop;
} oop_race_ctx;

static DWORD WINAPI oop_racer(void *arg)
{
    oop_race_ctx *rc = (oop_race_ctx *)arg;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        *rc->dll_handle_ptr = 0x12340000ULL;
        *rc->dll_handle_ptr = 0ULL;
    }
    return 0;
}

static void test_ldr_oop_manifest_and_resource(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    PFN_LdrCreateOutOfProcessImage pCreate = (PFN_LdrCreateOutOfProcessImage)GetProcAddress(nt, "LdrCreateOutOfProcessImage");
    PFN_LdrDestroyOutOfProcessImage pDestroy = (PFN_LdrDestroyOutOfProcessImage)GetProcAddress(nt, "LdrDestroyOutOfProcessImage");
    PFN_LdrFindCreateProcessManifest pFind = (PFN_LdrFindCreateProcessManifest)GetProcAddress(nt, "LdrFindCreateProcessManifest");
    PFN_LdrAccessOutOfProcessResource pAccess = (PFN_LdrAccessOutOfProcessResource)GetProcAddress(nt, "LdrAccessOutOfProcessResource");
    CHECK(pCreate && pDestroy && pFind && pAccess, "Ldr*OutOfProcess* exports resolved");
    if (!pCreate || !pDestroy || !pFind || !pAccess) return;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    LDR_OUT_OF_PROCESS_IMAGE_ img;
    memset(&img, 0, sizeof img);
    NTSTATUS_T st = pCreate(0, GetCurrentProcess(), (uint64_t)(uintptr_t)k32, &img);
    CHECK(st == 0, "LdrCreateOutOfProcessImage(kernel32) == STATUS_SUCCESS");

    /* Read-only out_entry must fail cleanly with STATUS_ACCESS_VIOLATION (0xC0000005), not crash host */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro_page) {
        ULONG_PTR vpath[3] = { 16 /* RT_VERSION */, 1, 0 };
        NTSTATUS_T rst = pFind(0, &img, vpath, 3, (LDR_RES_DATA_ *)ro_page);
        CHECK(rst == (NTSTATUS_T)0xC0000005L, "LdrFindCreateProcessManifest into PAGE_READONLY returns STATUS_ACCESS_VIOLATION");
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Normal RT_VERSION lookup & access */
    LDR_RES_DATA_ res_ent;
    memset(&res_ent, 0, sizeof res_ent);
    ULONG_PTR vpath[3] = { 16 /* RT_VERSION */, 1, 0 };
    st = pFind(0, &img, vpath, 3, &res_ent);
    CHECK(st == 0 && res_ent.Size > 0, "LdrFindCreateProcessManifest(RT_VERSION) succeeds");
    if (st == 0) {
        uint64_t raddr = 0;
        ULONG rsz = 0;
        st = pAccess(0, &img, &res_ent, &raddr, &rsz);
        CHECK(st == 0 && raddr != 0 && rsz == res_ent.Size, "LdrAccessOutOfProcessResource succeeds");
    }
    pDestroy(&img);

    /* Race DllHandle between invalid non-NULL 0x12340000 and 0: must never succeed by resolving NULL (main exe) */
    LDR_OUT_OF_PROCESS_IMAGE_ rimg;
    memset(&rimg, 0, sizeof rimg);
    rimg.ProcessHandle = GetCurrentProcess();
    rimg.DllHandle = 0x12340000ULL;
    oop_race_ctx rc = { (volatile uint64_t *)&rimg.DllHandle, 0 };
    HANDLE th = CreateThread(NULL, 0, oop_racer, &rc, 0, NULL);
    CHECK(th != NULL, "CreateThread oop_racer");
    if (th) {
        int bad_ok = 0;
        for (int i = 0; i < 4000; i++) {
            LDR_RES_DATA_ tmp_ent;
            NTSTATUS_T s1 = pFind(0, &rimg, vpath, 3, &tmp_ent);
            if (s1 == 0) { bad_ok++; break; }
            uint64_t a = 0; ULONG sz = 0;
            NTSTATUS_T s2 = pAccess(0, &rimg, &res_ent, &a, &sz);
            if (s2 == 0) { bad_ok++; break; }
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(bad_ok == 0, "Ldr*OutOfProcess* DllHandle TOCTOU race never resolves NULL");
    }
}

/* H17E-9-DISPATCH-FRAMES: verify dispatch_frames stack frame never skips the 4 KiB PAGE_GUARD */
static volatile LONG g_guard_exc_caught = 0;

static LONG WINAPI guard_top_filter(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        InterlockedIncrement(&g_guard_exc_caught);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void recurse_near_guard(int depth)
{
    volatile uint8_t pad[256];
    pad[0] = (uint8_t)depth;
    pad[255] = (uint8_t)depth;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void *)&pad[0], &mbi, sizeof mbi) == sizeof mbi) {
        uintptr_t sp = (uintptr_t)&pad[0];
        uintptr_t base = (uintptr_t)mbi.BaseAddress;
        if (sp > base && (sp - base) <= 1024u) {
            /* Only <= 1 KiB of committed stack remains above the 4 KiB PAGE_GUARD page.
             * A >4 KiB prologue in dispatch_frames (sub $0x1030, %rsp) skips straight over
             * the PAGE_GUARD page into MEM_RESERVE and crashes fatally. */
            RaiseException(0xE0001440u, 0, 0, NULL);
            return;
        }
    }
    if (depth > 0) recurse_near_guard(depth - 1);
}

static DWORD WINAPI guard_stack_worker(void *arg)
{
    (void)arg;
    recurse_near_guard(256);
    return 0;
}

static void test_seh_dispatch_stack_guard(void)
{
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(guard_top_filter);
    g_guard_exc_caught = 0;
    /* Small initial commit (8 KiB) with 128 KiB reservation so PAGE_GUARD sits just below */
    HANDLE th = CreateThread(NULL, 8192, guard_stack_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread guard_stack_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "guard_stack_worker completed without stack-guard skip crash");
        CloseHandle(th);
    }
    SetUnhandledExceptionFilter(prev);
    CHECK(g_guard_exc_caught == 1, "dispatch_frames near PAGE_GUARD caught exception cleanly");
}

/* H18B-2: SIG_SUSPEND during heavy int3 VEH traps must not deadlock SuspendThread */
static volatile LONG g_trap_stop = 0;
static volatile LONG g_trap_hits = 0;

static LONG WINAPI trap_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {
#ifdef __x86_64__
        ep->ContextRecord->Rip += 1;
#else
        ep->ContextRecord->Eip += 1;
#endif
        InterlockedIncrement(&g_trap_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI trap_worker(void *arg)
{
    int zero_gs = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_trap_stop, 0, 0)) {
#ifdef __x86_64__
        if (zero_gs) {
            /* Zero %gs base via push/pop %gs before int3 so tt_trap_entry/tt_sig_wait run with %gs=0 (rev R1 #1) */
            __asm__ volatile("push %%gs; pop %%gs; int3" ::: "memory");
        } else {
            __asm__ volatile("int3");
        }
#else
        (void)zero_gs;
        __asm__ volatile("int3");
#endif
    }
    return 0;
}

static void test_h18b2_sig_suspend_under_trap(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, trap_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler trap_veh");
    for (int mode = 0; mode < 2; mode++) {
#ifndef __x86_64__
        if (mode == 1) break;
#endif
        g_trap_stop = 0;
        g_trap_hits = 0;
        HANDLE th = CreateThread(NULL, 0, trap_worker, (void *)(intptr_t)mode, 0, NULL);
        CHECK(th != NULL, "CreateThread trap_worker");
        if (th) {
            while (InterlockedCompareExchange(&g_trap_hits, 0, 0) < 10) Sleep(1);
            for (int i = 0; i < 40; i++) {
                DWORD sc = SuspendThread(th);
                CHECK(sc != (DWORD)-1, "SuspendThread during int3 traps");
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_CONTROL;
                CHECK(GetThreadContext(th, &ctx), "GetThreadContext during int3 traps");
                CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread during int3 traps");
            }
            InterlockedExchange(&g_trap_stop, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "trap_worker exited cleanly");
            CloseHandle(th);
        }
        CHECK(g_trap_hits >= 10, "trap_worker hit int3 traps");
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
}

int main(void)
{
    test_winsxs_comctl32_v6();
    test_wbem_unsecapp_and_dlls();
    test_image_dlls_on_disk();
    test_ldr_oop_manifest_and_resource();
    test_seh_dispatch_stack_guard();
    test_h18b2_sig_suspend_under_trap();
    if (g_fail) {
        fprintf(stderr, "TEST_AION2_STUBS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_AION2_STUBS_1440 OK\n");
    return 0;
}
