#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef struct ContextProperty_T {
    GUID policyId;
    ULONG flags;
    IUnknown *pUnk;
} ContextProperty_T;

typedef struct IEnumContextProps_T IEnumContextProps_T;
typedef struct IEnumContextPropsVtbl_T {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IEnumContextProps_T *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IEnumContextProps_T *);
    ULONG   (STDMETHODCALLTYPE *Release)(IEnumContextProps_T *);
    HRESULT (STDMETHODCALLTYPE *Next)(IEnumContextProps_T *, ULONG, ContextProperty_T *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Skip)(IEnumContextProps_T *, ULONG);
    HRESULT (STDMETHODCALLTYPE *Reset)(IEnumContextProps_T *);
    HRESULT (STDMETHODCALLTYPE *Clone)(IEnumContextProps_T *, IEnumContextProps_T **);
    HRESULT (STDMETHODCALLTYPE *Count)(IEnumContextProps_T *, ULONG *);
} IEnumContextPropsVtbl_T;
struct IEnumContextProps_T { IEnumContextPropsVtbl_T *lpVtbl; };

typedef struct IObjContext_T IObjContext_T;
typedef struct IObjContextVtbl_T {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IObjContext_T *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IObjContext_T *);
    ULONG   (STDMETHODCALLTYPE *Release)(IObjContext_T *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(IObjContext_T *, REFGUID, DWORD, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *RemoveProperty)(IObjContext_T *, REFGUID);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(IObjContext_T *, REFGUID, DWORD *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *EnumContextProps)(IObjContext_T *, IEnumContextProps_T **);
} IObjContextVtbl_T;
struct IObjContext_T { IObjContextVtbl_T *lpVtbl; };

static const GUID kIID_IObjContext =
    { 0x000001c6, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kTestPropId =
    { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

/* 1. H50-COM-03: EnumContextPropsImpl::Next bad pceltFetched / rgelt / lifecycle */
static void test_com_context_enum(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    typedef HRESULT (WINAPI *pfn_CoGetObjectContext)(REFIID, void **);
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    if (!ole) ole = LoadLibraryW(L"ole32.dll");
    pfn_CoGetObjectContext fn = ole ? (pfn_CoGetObjectContext)GetProcAddress(ole, "CoGetObjectContext") : NULL;
    CHECK(fn != NULL, "CoGetObjectContext lookup failed");
    if (!fn) { CoUninitialize(); return; }

    IObjContext_T *ctx = NULL;
    hr = fn(&kIID_IObjContext, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL, "CoGetObjectContext failed: 0x%08lx", (unsigned long)hr);
    if (!ctx) { CoUninitialize(); return; }

    IEnumContextProps_T *en = NULL;
    hr = ctx->lpVtbl->EnumContextProps(ctx, &en);
    CHECK(hr == S_OK && en != NULL, "EnumContextProps failed: 0x%08lx", (unsigned long)hr);

    if (en) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(ro != NULL && na != NULL, "VirtualAlloc failed");

        ContextProperty_T cps[2];
        memset(cps, 0, sizeof(cps));
        ULONG fetched = 99;

        if (ro) {
            hr = en->lpVtbl->Next(en, 1, cps, (ULONG *)ro);
            CHECK(hr == E_POINTER, "Next(readonly pceltFetched) got 0x%08lx, want E_POINTER", (unsigned long)hr);
            hr = en->lpVtbl->Next(en, 0, NULL, (ULONG *)ro);
            CHECK(hr == E_POINTER, "Next(0, readonly pceltFetched) got 0x%08lx, want E_POINTER", (unsigned long)hr);
        }
        if (na) {
            hr = en->lpVtbl->Next(en, 1, cps, (ULONG *)na);
            CHECK(hr == E_POINTER, "Next(noaccess pceltFetched) got 0x%08lx, want E_POINTER", (unsigned long)hr);
            hr = en->lpVtbl->Next(en, 1, (ContextProperty_T *)na, &fetched);
            CHECK(hr == E_POINTER, "Next(noaccess rgelt) got 0x%08lx, want E_POINTER", (unsigned long)hr);
        }
        hr = en->lpVtbl->Next(en, 2, cps, NULL);
        CHECK(hr == E_INVALIDARG, "Next(2, NULL pceltFetched) got 0x%08lx, want E_INVALIDARG", (unsigned long)hr);

        fetched = 77;
        hr = en->lpVtbl->Next(en, 1, cps, &fetched);
        CHECK(hr == S_FALSE && fetched == 0, "Next(1, valid) got 0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);

        IEnumContextProps_T *cl = NULL;
        hr = en->lpVtbl->Clone(en, &cl);
        CHECK(hr == S_OK && cl != NULL, "Clone failed: 0x%08lx", (unsigned long)hr);
        if (cl) {
            ULONG cnt = 99;
            hr = cl->lpVtbl->Count(cl, &cnt);
            CHECK(hr == S_OK && cnt == 0, "Count got 0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
            cl->lpVtbl->Release(cl);
        }

        DWORD flags = 99;
        IUnknown *u = (IUnknown *)(uintptr_t)0xdead;
        hr = ctx->lpVtbl->GetProperty(ctx, &kTestPropId, &flags, &u);
        CHECK(hr == S_OK && flags == 0 && u == NULL, "GetProperty(missing) got 0x%08lx flags=%lu u=%p", (unsigned long)hr, (unsigned long)flags, (void *)u);

        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (na) VirtualFree(na, 0, MEM_RELEASE);
        en->lpVtbl->Release(en);
    }

    ctx->lpVtbl->Release(ctx);
    CoUninitialize();
}

/* 2. H50-ABI-01: profile.cpp lock_and_read uses tt_file_read_host (works on non-LAA i386) */
static void test_profile_ini_i386(void)
{
    WCHAR tmp_dir[MAX_PATH], ini_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    swprintf(ini_path, MAX_PATH, L"%sh50_ini_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(ini_path);

    /* Create a non-empty INI file so WritePrivateProfileStringW enters lock_and_read() -> malloc() -> tt_file_read_host */
    HANDLE hf = CreateFileW(ini_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", ini_path, (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        const char init_data[] = "[s]\na=1\n";
        DWORD nw = 0;
        BOOL wok = WriteFile(hf, init_data, (DWORD)(sizeof(init_data) - 1), &nw, NULL);
        CHECK(wok && nw == sizeof(init_data) - 1, "WriteFile init ini failed");
        CloseHandle(hf);
    }

    SetLastError(0);
    BOOL ok = WritePrivateProfileStringW(L"s", L"a", L"2", ini_path);
    CHECK(ok, "WritePrivateProfileStringW failed err=%lu (non-LAA i386 ReadFile host-buf clamp?)", (unsigned long)GetLastError());

    WCHAR val[32] = { 0 };
    DWORD got = GetPrivateProfileStringW(L"s", L"a", L"bad", val, 32, ini_path);
    CHECK(got == 1 && wcscmp(val, L"2") == 0, "GetPrivateProfileStringW got '%ls' (%lu), want '2'", val, (unsigned long)got);

    DeleteFileW(ini_path);
}

/* 3. H50-UNI-02: pipe CallNamedPipeW + dirwatch / file_lock / pipe TerminateThread teardown */
static WCHAR g_pipe_name[128];
static HANDLE g_pipe_ready_ev;

static DWORD WINAPI pipe_server_proc(void *arg)
{
    (void)arg;
    HANDLE hp = CreateNamedPipeW(g_pipe_name, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 512, 512, 2000, NULL);
    if (hp == INVALID_HANDLE_VALUE) return 1;
    SetEvent(g_pipe_ready_ev);
    if (!ConnectNamedPipe(hp, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        CloseHandle(hp);
        return 2;
    }
    char buf[64] = { 0 };
    DWORD nr = 0, nw = 0;
    if (ReadFile(hp, buf, sizeof(buf), &nr, NULL) && nr == 4 && memcmp(buf, "ping", 4) == 0) {
        WriteFile(hp, "pong", 4, &nw, NULL);
        FlushFileBuffers(hp);
    }
    DisconnectNamedPipe(hp);
    CloseHandle(hp);
    return 0;
}

static DWORD WINAPI dw_block_proc(void *arg)
{
    HANDLE hdir = (HANDLE)arg;
    char buf[256];
    DWORD ret = 0;
    ReadDirectoryChangesW(hdir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &ret, NULL, NULL);
    return 0;
}

static DWORD WINAPI lock_block_proc(void *arg)
{
    HANDLE hf = (HANDLE)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov);
    return 0;
}

static void test_uni02_io_teardown(void)
{
    /* 3a. CallNamedPipeW exercises RetireObjPin(o, h) + PipePeerSyncGuard + ConnectNamedPipe/TransactNamedPipe */
    swprintf(g_pipe_name, 128, L"\\\\.\\pipe\\h50_core_io_%lu", (unsigned long)GetCurrentProcessId());
    g_pipe_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE srv = CreateThread(NULL, 0, pipe_server_proc, NULL, 0, NULL);
    CHECK(srv != NULL, "CreateThread pipe_server failed");
    if (srv) {
        WaitForSingleObject(g_pipe_ready_ev, 5000);
        char reply[32] = { 0 };
        DWORD got = 0;
        BOOL ok = CallNamedPipeW(g_pipe_name, (void *)"ping", 4, reply, sizeof(reply), &got, 5000);
        CHECK(ok && got == 4 && memcmp(reply, "pong", 4) == 0,
              "CallNamedPipeW failed ok=%d got=%lu err=%lu", (int)ok, (unsigned long)got, (unsigned long)GetLastError());
        WaitForSingleObject(srv, 5000);
        CloseHandle(srv);
    }
    CloseHandle(g_pipe_ready_ev);

    /* 3b. TerminateThread on blocked ReadDirectoryChangesW + last-ref close outside NoStop */
    WCHAR tmp_dir[MAX_PATH], sub_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(sub_dir, MAX_PATH, L"%sh50_dw_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);
    HANDLE hdir = CreateFileW(sub_dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "CreateFileW dir failed");
    if (hdir != INVALID_HANDLE_VALUE) {
        HANDLE th = CreateThread(NULL, 0, dw_block_proc, hdir, 0, NULL);
        CHECK(th != NULL, "CreateThread dw_block failed");
        if (th) {
            Sleep(50);
            TerminateThread(th, 0);
            DWORD w = WaitForSingleObject(th, 5000);
            CHECK(w == WAIT_OBJECT_0, "dw_block wait failed: %lu", (unsigned long)w);
            CloseHandle(th);
            CloseHandle(hdir);
            hdir = INVALID_HANDLE_VALUE;
        }
        if (hdir != INVALID_HANDLE_VALUE) CloseHandle(hdir);
    }
    /* Trigger drain via another handle op */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) CloseHandle(ev);
    CHECK(RemoveDirectoryW(sub_dir), "RemoveDirectoryW after dirwatch teardown failed err=%lu", (unsigned long)GetLastError());

    /* 3c. TerminateThread on blocked LockFileEx + last-ref close outside NoStop */
    WCHAR lock_path[MAX_PATH];
    swprintf(lock_path, MAX_PATH, L"%sh50_lk_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileW(lock_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(lock_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "lock files create failed");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov), "LockFileEx h1 failed");
        HANDLE th = CreateThread(NULL, 0, lock_block_proc, h2, 0, NULL);
        CHECK(th != NULL, "CreateThread lock_block failed");
        if (th) {
            Sleep(50);
            TerminateThread(th, 0);
            DWORD w = WaitForSingleObject(th, 5000);
            CHECK(w == WAIT_OBJECT_0, "lock_block wait failed: %lu", (unsigned long)w);
            CloseHandle(th);
            CloseHandle(h2);
            h2 = INVALID_HANDLE_VALUE;
        }
        UnlockFileEx(h1, 0, 16, 0, &ov);
        CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    }
    DeleteFileW(lock_path);
}

/* 4. H50-COM-04: MSI transaction rollback & registry notify */
static void test_com04_msi_reg(void)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL, "LoadLibraryW(msi.dll) failed");
    if (msi) {
        typedef UINT (WINAPI *pfn_Begin)(LPCWSTR, DWORD, DWORD *, HANDLE *);
        typedef UINT (WINAPI *pfn_Join)(DWORD, DWORD, HANDLE *);
        typedef UINT (WINAPI *pfn_End)(DWORD);
        pfn_Begin fn_begin = (pfn_Begin)GetProcAddress(msi, "MsiBeginTransactionW");
        pfn_Join fn_join = (pfn_Join)GetProcAddress(msi, "MsiJoinTransaction");
        pfn_End fn_end = (pfn_End)GetProcAddress(msi, "MsiEndTransaction");
        CHECK(fn_begin && fn_join && fn_end, "Msi*Transaction exports missing");
        if (fn_begin && fn_join && fn_end) {
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            DWORD tx = 0;
            HANDLE ev = NULL;
            if (ro) {
                UINT r_bad = fn_begin(L"h50_bad_tx", 0, (DWORD *)ro, &ev);
                CHECK(r_bad == ERROR_INVALID_PARAMETER, "MsiBeginTransactionW(ro phTx) got %u", r_bad);
            }
            UINT r = fn_begin(L"h50_ok_tx", 0, &tx, &ev);
            CHECK(r == ERROR_SUCCESS && tx != 0 && ev != NULL, "MsiBeginTransactionW failed: %u", r);
            if (r == ERROR_SUCCESS) {
                if (ro) {
                    UINT rj = fn_join(tx, 0, (HANDLE *)ro);
                    CHECK(rj == ERROR_INVALID_PARAMETER, "MsiJoinTransaction(ro) got %u", rj);
                }
                UINT re = fn_end(0 /* MSITRANSACTIONSTATE_ROLLBACK */);
                CHECK(re == ERROR_SUCCESS, "MsiEndTransaction failed: %u", re);
                if (ev) CloseHandle(ev);
            }
            if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        }
        FreeLibrary(msi);
    }
}

/* 5. msi sandbox regression: unlabeled disk file open under Restricted Token */
static void test_restricted_token_file_open(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(path, MAX_PATH, L"%sh50_rtok_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW setup failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, "hello", 5, &nw, NULL);
        CloseHandle(hf);
    }

    HANDLE tok = NULL, rtok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE, &tok),
          "OpenProcessToken failed err=%lu", (unsigned long)GetLastError());
    if (tok) {
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID restr_sid = NULL;
        CHECK(AllocateAndInitializeSid(&nt_auth, 1, SECURITY_RESTRICTED_CODE_RID, 0, 0, 0, 0, 0, 0, 0, &restr_sid),
              "AllocateAndInitializeSid failed");
        if (restr_sid) {
            SID_AND_ATTRIBUTES sa = { restr_sid, 0 };
            BOOL ok = CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, &sa, &rtok);
            CHECK(ok && rtok != NULL, "CreateRestrictedToken failed err=%lu", (unsigned long)GetLastError());
            FreeSid(restr_sid);
        }
        if (rtok) {
            HANDLE imp = NULL;
            BOOL dok = DuplicateToken(rtok, SecurityImpersonation, &imp);
            CHECK(dok && imp != NULL, "DuplicateToken failed err=%lu", (unsigned long)GetLastError());
            if (imp) {
                CHECK(ImpersonateLoggedOnUser(imp), "ImpersonateLoggedOnUser failed err=%lu", (unsigned long)GetLastError());
                HANDLE hro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hro != INVALID_HANDLE_VALUE,
                      "CreateFileW unlabeled file under Restricted Token failed err=%lu", (unsigned long)GetLastError());
                if (hro != INVALID_HANDLE_VALUE) {
                    char buf[8] = { 0 };
                    DWORD nr = 0;
                    CHECK(ReadFile(hro, buf, 5, &nr, NULL) && nr == 5 && memcmp(buf, "hello", 5) == 0,
                          "ReadFile under Restricted Token failed");
                    CloseHandle(hro);
                }
                RevertToSelf();
                CloseHandle(imp);
            }
            CloseHandle(rtok);
        }
        CloseHandle(tok);
    }
    DeleteFileW(path);
}

int main(void)
{
    test_com_context_enum();
    test_profile_ini_i386();
    test_uni02_io_teardown();
    test_com04_msi_reg();
    test_restricted_token_file_open();

    if (failures == 0) {
        printf("TEST_H50_P0_CORE_IO_COM3_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H50_P0_CORE_IO_COM3_1440 FAILED (%d failures)\n", failures);
    return 1;
}
