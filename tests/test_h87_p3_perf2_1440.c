/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 perf2:
 *   - H87-PRF-07: out-of-line tt_sd_tail_lock (sd_tail.h / security_objects.cpp),
 *     atom shared_lock fast/slow split, taskschd ts::StateLock, msi PkgJournalScope.
 *   - H87-PRF-06: SysvScoped{,Rd,Wr}Lock sweep across 14 high-lock-density TUs
 *     (wmvcore, quartz, xembed, shobj, oleaut32_typelib, gdi_opm_icm_dpi, xps,
 *     avrt, syslink, fltlib, vfw_codecs, usp10, security_objects, crypt_asn1)
 *     plus x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <usp10.h>
#include <avrt.h>
#include <taskschd.h>
#include <wmsdk.h>
#include <dshow.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* 1. sd_tail (tt_sd_tail_lock) + security_objects */
typedef struct {
    HANDLE ev;
    PSECURITY_DESCRIPTOR big_sd;
    int idx;
} sd_thr_ctx_t;

static DWORD WINAPI sd_tail_worker(LPVOID arg)
{
    sd_thr_ctx_t *c = (sd_thr_ctx_t *)arg;
    BYTE buf[4096];
    for (int i = 0; i < 40; i++) {
        DWORD need = 0;
        BOOL ok = GetKernelObjectSecurity(c->ev, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &need);
        CHECK(ok && need > 2048, "GetKernelObjectSecurity tail-SD worker %d iter %d need=%lu", c->idx, i, (unsigned long)need);
        if ((i & 7) == 0 && c->idx == 0) {
            CHECK(SetKernelObjectSecurity(c->ev, DACL_SECURITY_INFORMATION, c->big_sd),
                  "SetKernelObjectSecurity tail-SD writer iter %d", i);
        }
    }
    return 0;
}

static __attribute__((noinline)) void test_sd_tail_and_security_objects(void)
{
    /* Build a self-relative SD > 2048 bytes so shobj stores it in the sd_tail (tt_sd_tail_lock). */
    BYTE acl_buf[3072];
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid");
    if (!world_sid) return;
    /* Add enough ACEs so DACL exceeds TT_SHOBJ_SD_MAX (2044 bytes). */
    int added = 0;
    for (int i = 0; i < 120; i++) {
        if (!AddAccessAllowedAce(dacl, ACL_REVISION, EVENT_ALL_ACCESS | READ_CONTROL | WRITE_DAC, world_sid))
            break;
        added++;
    }
    CHECK(added >= 100, "added %d ACEs for tail-SD", added);

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, dacl, FALSE), "SetSecurityDescriptorDacl");

    DWORD sr_len = 0;
    MakeSelfRelativeSD(&abs_sd, NULL, &sr_len);
    CHECK(sr_len > 2048 && sr_len < 4096, "self-relative tail SD len=%lu", (unsigned long)sr_len);
    BYTE sr_sd[4096];
    CHECK(MakeSelfRelativeSD(&abs_sd, sr_sd, &sr_len), "MakeSelfRelativeSD");

    SECURITY_ATTRIBUTES sa = { sizeof(sa), sr_sd, FALSE };
    WCHAR ev_name[96];
    swprintf(ev_name, 96, L"Local\\tt_h87_perf2_sdtail_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEventW with >2KB tail SD");
    if (ev) {
        BYTE out[4096];
        DWORD need = 0;
        CHECK(GetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, out, sizeof(out), &need),
              "GetKernelObjectSecurity initial");
        CHECK(need > 2048, "GetKernelObjectSecurity tail len=%lu", (unsigned long)need);

        sd_thr_ctx_t ctx[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].ev = ev;
            ctx[i].big_sd = sr_sd;
            ctx[i].idx = i;
            th[i] = CreateThread(NULL, 0, sd_tail_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread sd_tail %d", i);
        }
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        CloseHandle(ev);
    }

    /* Also exercise named FileMapping sd_tail path (security_objects.cpp mapping hold). */
    WCHAR map_name[96];
    swprintf(map_name, 96, L"Local\\tt_h87_perf2_map_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, map_name);
    CHECK(hm != NULL, "CreateFileMappingW with tail SD");
    if (hm) {
        BYTE out[4096];
        DWORD need = 0;
        CHECK(GetKernelObjectSecurity(hm, DACL_SECURITY_INFORMATION, out, sizeof(out), &need) && need > 2048,
              "GetKernelObjectSecurity mapping tail-SD need=%lu", (unsigned long)need);
        CloseHandle(hm);
    }
    FreeSid(world_sid);
}

/* 2. atom.cpp (shared_lock fast/slow split + contention) */
static DWORD WINAPI atom_worker(LPVOID arg)
{
    int idx = (int)(intptr_t)arg;
    WCHAR name[64];
    WCHAR out[64];
    for (int i = 0; i < 60; i++) {
        swprintf(name, 64, L"tt_h87_perf2_atom_%lu_%d_%d", (unsigned long)GetCurrentProcessId(), idx, i & 7);
        ATOM a = GlobalAddAtomW(name);
        CHECK(a >= 0xC000, "GlobalAddAtomW thr=%d i=%d", idx, i);
        ATOM f = GlobalFindAtomW(name);
        CHECK(f == a, "GlobalFindAtomW match");
        UINT n = GlobalGetAtomNameW(a, out, 64);
        CHECK(n > 0 && wcscmp(out, name) == 0, "GlobalGetAtomNameW match");
        CHECK(GlobalDeleteAtom(a) == 0, "GlobalDeleteAtom");
    }
    return 0;
}

static __attribute__((noinline)) void test_atom(void)
{
    UINT msg = RegisterWindowMessageW(L"TT_H87_PERF2_MSG");
    CHECK(msg >= 0xC000 && msg <= 0xFFFF, "RegisterWindowMessageW=0x%x", msg);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, atom_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread atom %d", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
}

/* 3. taskschd_model.cpp (ts::StateLock cold single-copy) */
static __attribute__((noinline)) void test_taskschd(void)
{
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance(CLSID_TaskScheduler) hr=0x%lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT vempty;
    VariantInit(&vempty);
    hr = ITaskService_Connect(svc, vempty, vempty, vempty, vempty);
    CHECK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%lx", (unsigned long)hr);

    ITaskFolder *root = NULL;
    BSTR b_root = SysAllocString(L"\\");
    hr = ITaskService_GetFolder(svc, b_root, &root);
    SysFreeString(b_root);
    CHECK(SUCCEEDED(hr) && root != NULL, "ITaskService::GetFolder hr=0x%lx", (unsigned long)hr);
    if (root) {
        WCHAR tname[64];
        swprintf(tname, 64, L"tt_h87_perf2_task_%lu", (unsigned long)GetCurrentProcessId());
        const WCHAR *xml =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            L"  <RegistrationInfo><Description>h87 perf2</Description></RegistrationInfo>\r\n"
            L"  <Settings><Enabled>false</Enabled></Settings>\r\n"
            L"  <Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>\r\n"
            L"</Task>\r\n";
        BSTR b_name = SysAllocString(tname);
        BSTR b_xml = SysAllocString(xml);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, b_name, b_xml, TASK_CREATE_OR_UPDATE, vempty, vempty,
                                      TASK_LOGON_NONE, vempty, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "ITaskFolder::RegisterTask hr=0x%lx", (unsigned long)hr);
        if (rt) {
            IRegisteredTask_Release(rt);
            rt = NULL;
            hr = ITaskFolder_GetTask(root, b_name, &rt);
            CHECK(SUCCEEDED(hr) && rt != NULL, "ITaskFolder::GetTask hr=0x%lx", (unsigned long)hr);
            if (rt) IRegisteredTask_Release(rt);
            hr = ITaskFolder_DeleteTask(root, b_name, 0);
            CHECK(SUCCEEDED(hr), "ITaskFolder::DeleteTask hr=0x%lx", (unsigned long)hr);
        }
        SysFreeString(b_xml);
        SysFreeString(b_name);
        ITaskFolder_Release(root);
    }
    ITaskService_Release(svc);
}

/* 4. msi_package.cpp (PkgJournalScope in Package::do_action / Package::sequence) */
static __attribute__((noinline)) void test_msi(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibrary(msi.dll)");
    if (!msi) return;

    typedef UINT (WINAPI *pfn_OpenDbW)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pfn_OpenViewW)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pfn_ViewExec)(DWORD, DWORD);
    typedef UINT (WINAPI *pfn_GetSumInfoW)(DWORD, LPCWSTR, UINT, DWORD *);
    typedef UINT (WINAPI *pfn_SetSumPropW)(DWORD, UINT, UINT, INT, FILETIME *, LPCWSTR);
    typedef UINT (WINAPI *pfn_PersistSum)(DWORD);
    typedef UINT (WINAPI *pfn_DbCommit)(DWORD);
    typedef UINT (WINAPI *pfn_Close)(DWORD);
    typedef UINT (WINAPI *pfn_OpenPkgW)(LPCWSTR, DWORD *);
    typedef UINT (WINAPI *pfn_DoActionW)(DWORD, LPCWSTR);
    typedef UINT (WINAPI *pfn_GetPropW)(DWORD, LPCWSTR, LPWSTR, DWORD *);

    pfn_OpenDbW pOpenDb = (pfn_OpenDbW)GetProcAddress(msi, "MsiOpenDatabaseW");
    pfn_OpenViewW pOpenView = (pfn_OpenViewW)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pfn_ViewExec pViewExec = (pfn_ViewExec)GetProcAddress(msi, "MsiViewExecute");
    pfn_GetSumInfoW pGetSum = (pfn_GetSumInfoW)GetProcAddress(msi, "MsiGetSummaryInformationW");
    pfn_SetSumPropW pSetSum = (pfn_SetSumPropW)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
    pfn_PersistSum pPersistSum = (pfn_PersistSum)GetProcAddress(msi, "MsiSummaryInfoPersist");
    pfn_DbCommit pCommit = (pfn_DbCommit)GetProcAddress(msi, "MsiDatabaseCommit");
    pfn_Close pClose = (pfn_Close)GetProcAddress(msi, "MsiCloseHandle");
    pfn_OpenPkgW pOpenPkg = (pfn_OpenPkgW)GetProcAddress(msi, "MsiOpenPackageW");
    pfn_DoActionW pDoAction = (pfn_DoActionW)GetProcAddress(msi, "MsiDoActionW");
    pfn_GetPropW pGetProp = (pfn_GetPropW)GetProcAddress(msi, "MsiGetPropertyW");

    CHECK(pOpenDb && pOpenView && pViewExec && pGetSum && pSetSum && pPersistSum &&
          pCommit && pClose && pOpenPkg && pDoAction && pGetProp, "msi.dll exports present");
    if (!pOpenDb || !pOpenView || !pViewExec || !pGetSum || !pSetSum || !pPersistSum ||
        !pCommit || !pClose || !pOpenPkg || !pDoAction || !pGetProp) {
        FreeLibrary(msi);
        return;
    }

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%lstt_h87_perf2_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    DWORD db = 0;
    UINT r = pOpenDb(path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW(CREATE) r=%u", r);
    if (r == ERROR_SUCCESS && db) {
        static const LPCWSTR stmts[] = {
            L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H87Perf2')",
            L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 800)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 1400)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 1500)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 6600)",
        };
        for (size_t i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
            DWORD v = 0;
            CHECK(pOpenView(db, stmts[i], &v) == ERROR_SUCCESS && v != 0, "MsiDatabaseOpenViewW[%zu]", i);
            if (v) {
                CHECK(pViewExec(v, 0) == ERROR_SUCCESS, "MsiViewExecute[%zu]", i);
                pClose(v);
            }
        }
        DWORD si = 0;
        if (pGetSum(db, NULL, 10, &si) == ERROR_SUCCESS && si) {
            pSetSum(si, 7 /* PIDSI_TEMPLATE */, VT_LPSTR, 0, NULL, L"Intel;1033");
            pSetSum(si, 9 /* PIDSI_REVNUMBER */, VT_LPSTR, 0, NULL, L"{66666666-7777-8888-9999-AAAAAAAAAAAA}");
            pSetSum(si, 14 /* PIDSI_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            pPersistSum(si);
            pClose(si);
        }
        CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
        pClose(db);

        DWORD pkg = 0;
        r = pOpenPkg(path, &pkg);
        CHECK(r == ERROR_SUCCESS && pkg != 0, "MsiOpenPackageW r=%u", r);
        if (r == ERROR_SUCCESS && pkg) {
            CHECK(pDoAction(pkg, L"INSTALL") == ERROR_SUCCESS, "MsiDoActionW(INSTALL)");
            WCHAR val[64] = {0};
            DWORD n = 64;
            CHECK(pGetProp(pkg, L"ProductName", val, &n) == ERROR_SUCCESS && wcscmp(val, L"H87Perf2") == 0,
                  "MsiGetPropertyW(ProductName)");
            pClose(pkg);
        }
    }
    DeleteFileW(path);
    FreeLibrary(msi);
}

/* 5. wmvcore.cpp */
static __attribute__((noinline)) void test_wmvcore(void)
{
    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_CreatePM)(IWMProfileManager **);
    typedef HRESULT (WINAPI *pfn_CreateWriter)(IUnknown *, IWMWriter **);
    pfn_CreatePM pPM = (pfn_CreatePM)GetProcAddress(mod, "WMCreateProfileManager");
    pfn_CreateWriter pWriter = (pfn_CreateWriter)GetProcAddress(mod, "WMCreateWriter");
    CHECK(pPM && pWriter, "wmvcore exports");

    if (pPM) {
        IWMProfileManager *pm = NULL;
        CHECK(SUCCEEDED(pPM(&pm)) && pm != NULL, "WMCreateProfileManager");
        if (pm) {
            IWMProfile *prof = NULL;
            CHECK(SUCCEEDED(IWMProfileManager_CreateEmptyProfile(pm, WMT_VER_9_0, &prof)) && prof != NULL,
                  "CreateEmptyProfile");
            if (prof) {
                CHECK(SUCCEEDED(IWMProfile_SetName(prof, L"Perf2Profile")), "SetName");
                WCHAR name[64] = {0};
                DWORD len = 64;
                CHECK(SUCCEEDED(IWMProfile_GetName(prof, name, &len)) && wcscmp(name, L"Perf2Profile") == 0, "GetName");
                CHECK(SUCCEEDED(IWMProfile_SetDescription(prof, L"H87Desc")), "SetDescription");
                DWORD sc = 99;
                CHECK(SUCCEEDED(IWMProfile_GetStreamCount(prof, &sc)) && sc == 0, "GetStreamCount==0");
                WMT_VERSION ver = 0;
                CHECK(SUCCEEDED(IWMProfile_GetVersion(prof, &ver)) && ver == WMT_VER_9_0, "GetVersion");
                IWMProfile2 *p2 = NULL;
                if (SUCCEEDED(IWMProfile_QueryInterface(prof, &IID_IWMProfile2, (void **)&p2)) && p2) {
                    GUID pid;
                    memset(&pid, 0, sizeof(pid));
                    CHECK(SUCCEEDED(IWMProfile2_GetProfileID(p2, &pid)), "GetProfileID");
                    IWMProfile2_Release(p2);
                }
                if (pWriter) {
                    IWMWriter *wr = NULL;
                    CHECK(SUCCEEDED(pWriter(NULL, &wr)) && wr != NULL, "WMCreateWriter");
                    if (wr) {
                        CHECK(SUCCEEDED(IWMWriter_SetProfile(wr, prof)), "IWMWriter::SetProfile");
                        DWORD ic = 99;
                        CHECK(SUCCEEDED(IWMWriter_GetInputCount(wr, &ic)) && ic == 0, "IWMWriter::GetInputCount==0");
                        IWMWriter_Release(wr);
                    }
                }
                IWMProfile_Release(prof);
            }
            IWMProfileManager_Release(pm);
        }
    }
    FreeLibrary(mod);
}

/* 6. quartz.cpp */
static __attribute__((noinline)) void test_quartz(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(SUCCEEDED(hr) && gb != NULL, "CoCreateInstance(CLSID_FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    IMediaEventEx *me = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaEventEx, (void **)&me);
    CHECK(SUCCEEDED(hr) && me != NULL, "QI IMediaEventEx");
    if (me) {
        LONG fl = -1;
        CHECK(SUCCEEDED(IMediaEventEx_GetNotifyFlags(me, &fl)) && fl == 0, "GetNotifyFlags==0");
        CHECK(SUCCEEDED(IMediaEventEx_SetNotifyFlags(me, AM_MEDIAEVENT_NONOTIFY)), "SetNotifyFlags(NONOTIFY)");
        CHECK(SUCCEEDED(IMediaEventEx_GetNotifyFlags(me, &fl)) && fl == AM_MEDIAEVENT_NONOTIFY, "GetNotifyFlags==NONOTIFY");
        CHECK(SUCCEEDED(IMediaEventEx_SetNotifyFlags(me, 0)), "SetNotifyFlags(0)");
        CHECK(SUCCEEDED(IMediaEventEx_SetNotifyWindow(me, 0, 0, 0)), "SetNotifyWindow(0)");
        CHECK(SUCCEEDED(IMediaEventEx_CancelDefaultHandling(me, EC_COMPLETE)), "CancelDefaultHandling");
        CHECK(SUCCEEDED(IMediaEventEx_RestoreDefaultHandling(me, EC_COMPLETE)), "RestoreDefaultHandling");
        IMediaEventEx_Release(me);
    }

    IMediaControl *mc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaControl, (void **)&mc);
    CHECK(SUCCEEDED(hr) && mc != NULL, "QI IMediaControl");
    if (mc) {
        OAFilterState st = -1;
        CHECK(SUCCEEDED(IMediaControl_GetState(mc, 0, &st)) && st == State_Stopped, "GetState==Stopped");
        CHECK(SUCCEEDED(IMediaControl_Stop(mc)), "IMediaControl::Stop");
        IMediaControl_Release(mc);
    }
    IGraphBuilder_Release(gb);
}

/* 7. oleaut32_typelib.cpp */
static __attribute__((noinline)) void test_oleaut32_typelib(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%lstt_h87_perf2_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (ctl) {
        CHECK(SUCCEEDED(ICreateTypeLib2_SetName(ctl, L"H87Perf2Lib")), "ICreateTypeLib2::SetName");
        ICreateTypeInfo *cti = NULL;
        hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IH87Perf2", TKIND_DISPATCH, &cti);
        CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo");
        if (cti) ICreateTypeInfo_Release(cti);
        CHECK(SUCCEEDED(ICreateTypeLib2_SaveAllChanges(ctl)), "SaveAllChanges");
        ICreateTypeLib2_Release(ctl);

        ITypeLib *tl = NULL;
        hr = LoadTypeLibEx(path, REGKIND_NONE, &tl);
        CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
        if (tl) {
            UINT cnt = ITypeLib_GetTypeInfoCount(tl);
            CHECK(cnt >= 1, "GetTypeInfoCount=%u", cnt);
            ITypeInfo *ti = NULL;
            CHECK(SUCCEEDED(ITypeLib_GetTypeInfo(tl, 0, &ti)) && ti != NULL, "GetTypeInfo(0)");
            if (ti) {
                TYPEATTR *ta = NULL;
                CHECK(SUCCEEDED(ITypeInfo_GetTypeAttr(ti, &ta)) && ta != NULL, "GetTypeAttr");
                if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                ITypeInfo_AddRef(ti);
                ITypeInfo_Release(ti);
                ITypeInfo_Release(ti);
            }
            ITypeLib_Release(tl);
        }
    }
    DeleteFileW(path);
}

/* 8. usp10.cpp */
static __attribute__((noinline)) void test_usp10(void)
{
    HMODULE mod = LoadLibraryA("usp10.dll");
    CHECK(mod != NULL, "LoadLibrary(usp10.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *pfn_Itemize)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
    typedef HRESULT (WINAPI *pfn_Shape)(HDC, SCRIPT_CACHE *, const WCHAR *, int, int, SCRIPT_ANALYSIS *, WORD *, WORD *, SCRIPT_VISATTR *, int *);
    typedef HRESULT (WINAPI *pfn_Place)(HDC, SCRIPT_CACHE *, const WORD *, int, const SCRIPT_VISATTR *, SCRIPT_ANALYSIS *, int *, GOFFSET *, ABC *);
    typedef HRESULT (WINAPI *pfn_GetCMap)(HDC, SCRIPT_CACHE *, const WCHAR *, int, DWORD, WORD *);
    typedef HRESULT (WINAPI *pfn_FreeCache)(SCRIPT_CACHE *);
    typedef HRESULT (WINAPI *pfn_SSAnalyse)(HDC, const void *, int, int, int, DWORD, int, SCRIPT_CONTROL *, SCRIPT_STATE *, const int *, SCRIPT_TABDEF *, const BYTE *, SCRIPT_STRING_ANALYSIS *);
    typedef const SIZE *(WINAPI *pfn_SSpSize)(SCRIPT_STRING_ANALYSIS);
    typedef const SCRIPT_LOGATTR *(WINAPI *pfn_SSpLogAttr)(SCRIPT_STRING_ANALYSIS);
    typedef HRESULT (WINAPI *pfn_SSFree)(SCRIPT_STRING_ANALYSIS *);

    pfn_Itemize pItem = (pfn_Itemize)GetProcAddress(mod, "ScriptItemize");
    pfn_Shape pShape = (pfn_Shape)GetProcAddress(mod, "ScriptShape");
    pfn_Place pPlace = (pfn_Place)GetProcAddress(mod, "ScriptPlace");
    pfn_GetCMap pCMap = (pfn_GetCMap)GetProcAddress(mod, "ScriptGetCMap");
    pfn_FreeCache pFree = (pfn_FreeCache)GetProcAddress(mod, "ScriptFreeCache");
    pfn_SSAnalyse pSSA = (pfn_SSAnalyse)GetProcAddress(mod, "ScriptStringAnalyse");
    pfn_SSpSize pSize = (pfn_SSpSize)GetProcAddress(mod, "ScriptString_pSize");
    pfn_SSpLogAttr pLog = (pfn_SSpLogAttr)GetProcAddress(mod, "ScriptString_pLogAttr");
    pfn_SSFree pSSFree = (pfn_SSFree)GetProcAddress(mod, "ScriptStringFree");

    CHECK(pItem && pShape && pPlace && pCMap && pFree && pSSA && pSize && pLog && pSSFree, "usp10 exports");
    if (pItem && pShape && pPlace && pCMap && pFree && pSSA && pSize && pLog && pSSFree) {
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL, "CreateCompatibleDC");
        if (hdc) {
            const WCHAR text[] = L"Hello Uniscribe";
            int len = (int)wcslen(text);
            SCRIPT_ITEM items[8];
            int nitems = 0;
            CHECK(SUCCEEDED(pItem(text, len, 7, NULL, NULL, items, &nitems)) && nitems >= 1, "ScriptItemize");
            SCRIPT_CACHE sc = NULL;
            WORD glyphs[32], logclust[32];
            SCRIPT_VISATTR sva[32];
            int nglyphs = 0;
            CHECK(SUCCEEDED(pShape(hdc, &sc, text, len, 32, &items[0].a, glyphs, logclust, sva, &nglyphs)) && nglyphs > 0,
                  "ScriptShape");
            int adv[32];
            GOFFSET goff[32];
            ABC abc;
            CHECK(SUCCEEDED(pPlace(hdc, &sc, glyphs, nglyphs, sva, &items[0].a, adv, goff, &abc)), "ScriptPlace");
            WORD cmap[32];
            CHECK(SUCCEEDED(pCMap(hdc, &sc, text, len, 0, cmap)), "ScriptGetCMap");
            SCRIPT_STRING_ANALYSIS ssa = NULL;
            CHECK(SUCCEEDED(pSSA(hdc, text, len, len * 2, -1, SSA_GLYPHS | SSA_BREAK, 0, NULL, NULL, NULL, NULL, NULL, &ssa)) && ssa != NULL,
                  "ScriptStringAnalyse");
            if (ssa) {
                CHECK(pSize(ssa) != NULL, "ScriptString_pSize");
                CHECK(pLog(ssa) != NULL, "ScriptString_pLogAttr");
                CHECK(SUCCEEDED(pSSFree(&ssa)), "ScriptStringFree");
            }
            CHECK(SUCCEEDED(pFree(&sc)), "ScriptFreeCache");
            DeleteDC(hdc);
        }
    }
    FreeLibrary(mod);
}

/* 9. crypt_asn1.cpp */
static BOOL WINAPI dummy_oid_cb(PCCRYPT_OID_INFO info, void *arg)
{
    int *cnt = (int *)arg;
    if (info && cnt) (*cnt)++;
    return (*cnt < 4);
}

static void WINAPI dummy_oid_fn(void) {}

static __attribute__((noinline)) void test_crypt_asn1(void)
{
    PCCRYPT_OID_INFO info = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_RSA_SHA256RSA, 0);
    CHECK(info != NULL, "CryptFindOIDInfo(SHA256RSA)");
    int cnt = 0;
    CHECK(CryptEnumOIDInfo(0, 0, &cnt, dummy_oid_cb) || cnt > 0, "CryptEnumOIDInfo cnt=%d", cnt);

    HCRYPTOIDFUNCSET set = CryptInitOIDFunctionSet("H87Perf2OidSet", 0);
    CHECK(set != NULL, "CryptInitOIDFunctionSet");
    if (set) {
        CRYPT_OID_FUNC_ENTRY ent = { "1.2.840.113549.1.99999", (void *)dummy_oid_fn };
        CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "H87Perf2OidSet", 1, &ent, 0),
              "CryptInstallOIDFunctionAddress");
        void *fn = NULL;
        HCRYPTOIDFUNCADDR haddr = NULL;
        CHECK(CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, "1.2.840.113549.1.99999", 0, &fn, &haddr),
              "CryptGetOIDFunctionAddress");
        CHECK(fn == (void *)dummy_oid_fn && haddr != NULL, "OID func address match");
        if (haddr) CHECK(CryptFreeOIDFunctionAddress(haddr, 0), "CryptFreeOIDFunctionAddress");
    }
}

/* 10. avrt.cpp */
static __attribute__((noinline)) void test_avrt(void)
{
    DWORD idx = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Audio", &idx);
    CHECK(h != NULL, "AvSetMmThreadCharacteristicsW(Audio)");
    if (h) {
        CHECK(AvSetMmThreadPriority(h, AVRT_PRIORITY_NORMAL), "AvSetMmThreadPriority");
        ULONG resp = 0;
        CHECK(AvQuerySystemResponsiveness(h, &resp), "AvQuerySystemResponsiveness");
        CHECK(AvRevertMmThreadCharacteristics(h), "AvRevertMmThreadCharacteristics");
    }
}

/* 11. shobj.cpp (BoundaryDescriptor + PrivateNamespace) */
static __attribute__((noinline)) void test_shobj(void)
{
    WCHAR bd_name[64], ns_name[64];
    swprintf(bd_name, 64, L"tt_h87_bd_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(ns_name, 64, L"tt_h87_ns_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = CreateBoundaryDescriptorW(bd_name, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW");
    if (bd) {
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID world_sid = NULL;
        CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
              "AllocateAndInitializeSid shobj");
        if (world_sid) {
            CHECK(AddSIDToBoundaryDescriptor(&bd, world_sid), "AddSIDToBoundaryDescriptor");
            HANDLE ns = CreatePrivateNamespaceW(NULL, bd, ns_name);
            CHECK(ns != NULL, "CreatePrivateNamespaceW");
            if (ns) {
                WCHAR ns_name2[64];
                swprintf(ns_name2, 64, L"tt_h87_ns2_%lu", (unsigned long)GetCurrentProcessId());
                HANDLE ns2 = OpenPrivateNamespaceW(bd, ns_name2);
                CHECK(ns2 != NULL, "OpenPrivateNamespaceW (second alias)");
                if (ns2) ClosePrivateNamespace(ns2, 0);
                ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
            }
            FreeSid(world_sid);
        }
        DeleteBoundaryDescriptor(bd);
    }
}

/* 12. gdi_opm_icm_dpi + fltlib + syslink */
static __attribute__((noinline)) void test_misc_14tu(void)
{
    /* gdi_opm_icm_dpi */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        typedef UINT (WINAPI *pfn_GetBmpDpi)(HBITMAP);
        pfn_GetBmpDpi pDpi = (pfn_GetBmpDpi)GetProcAddress(gdi, "GetBitmapDpiScaleValue");
        HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
        CHECK(bm != NULL, "CreateBitmap");
        if (bm) {
            if (pDpi) (void)pDpi(bm);
            DeleteObject(bm);
        }
    }
    /* fltlib */
    HMODULE flt = LoadLibraryA("fltlib.dll");
    if (flt) {
        typedef HRESULT (WINAPI *pfn_FilterFindFirst)(DWORD, LPVOID, DWORD, LPDWORD, LPHANDLE);
        typedef HRESULT (WINAPI *pfn_InstFindFirst)(LPCWSTR, DWORD, LPVOID, DWORD, LPDWORD, LPHANDLE);
        pfn_FilterFindFirst pFF = (pfn_FilterFindFirst)GetProcAddress(flt, "FilterFindFirst");
        pfn_InstFindFirst pIF = (pfn_InstFindFirst)GetProcAddress(flt, "FilterInstanceFindFirst");
        if (pFF) {
            DWORD br = 0; HANDLE hf = INVALID_HANDLE_VALUE;
            HRESULT hr = pFF(0, NULL, 0, &br, &hf);
            CHECK(FAILED(hr), "FilterFindFirst empty hr=0x%lx", (unsigned long)hr);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        }
        if (pIF) {
            DWORD br = 0; HANDLE hf = INVALID_HANDLE_VALUE;
            HRESULT hr = pIF(L"NoSuchFilterH87", 0, NULL, 0, &br, &hf);
            CHECK(FAILED(hr), "FilterInstanceFindFirst missing hr=0x%lx", (unsigned long)hr);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        }
        FreeLibrary(flt);
    }
    /* syslink */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);
    HWND hw = CreateWindowExW(0, L"SysLink", L"<a href=\"https://example.test\">H87</a>",
                              WS_POPUP, 0, 0, 120, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (hw) {
        SetWindowTextW(hw, L"<a id=\"x\">Updated</a>");
        DestroyWindow(hw);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    run_xmm_guarded(test_sd_tail_and_security_objects, "sd_tail+security_objects");
    run_xmm_guarded(test_atom, "atom");
    run_xmm_guarded(test_taskschd, "taskschd");
    run_xmm_guarded(test_msi, "msi");
    run_xmm_guarded(test_wmvcore, "wmvcore");
    run_xmm_guarded(test_quartz, "quartz");
    run_xmm_guarded(test_oleaut32_typelib, "oleaut32_typelib");
    run_xmm_guarded(test_usp10, "usp10");
    run_xmm_guarded(test_crypt_asn1, "crypt_asn1");
    run_xmm_guarded(test_avrt, "avrt");
    run_xmm_guarded(test_shobj, "shobj");
    run_xmm_guarded(test_misc_14tu, "misc_14tu");

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_PERF2_1440 FAILED: %ld/%ld failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H87_P3_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
