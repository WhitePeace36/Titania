/* Bug Hunt 32 Code Unification wave w1440-h32-unify-fd-sh regression test:
 * Exercises unified helpers across:
 *  - shobj.cpp + spawn.cpp: tt_send_fds/tt_recv_fds (named file-backed section & job inheritance),
 *    tt_open_eintr/tt_ftruncate_eintr
 *  - rstrtmgr.cpp: tt::try_make_shared<RmSession> + tt_read_regular_file("/proc/<pid>/stat")
 *  - cfb.cpp: tt::try_make_shared<Buf> (mini-stream & FAT stream compound file roundtrip)
 *  - dssenh.cpp: tt::try_make_shared<DssProv/DssKey/DssHash> (hash/key dup & RC4 roundtrip)
 *  - cmd_exe.cpp + builtin_programs.cpp: tt::try_make_shared<std::vector<ws>> (batch label call)
 *  - p4_doc_satellites.cpp: tt::try_make_shared<DrmUserObj/DrmRightObj> (msdrm.dll)
 *  - wininet.cpp: read_all_fd -> tt_read_some_fd (URL cache create/commit/retrieve)
 *  - crypt_msg.cpp: cr::read_all_fd -> tt_read_all_fd (CertOpenStore from file)
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Child mode: verify inherited named file-backed section & job handle ---- */
static int run_child(const char *sec_hex, const char *job_hex, const char *sec_name_a)
{
    HANDLE hSec = (HANDLE)(uintptr_t)strtoull(sec_hex, NULL, 16);
    HANDLE hJob = job_hex[0] ? (HANDLE)(uintptr_t)strtoull(job_hex, NULL, 16) : NULL;
    if (!hSec) return 10;

    char *p = (char *)MapViewOfFile(hSec, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
    if (!p) return 11;
    if (memcmp(p, "H32_UNIFY_SEC_PARENT_1440", 25) != 0) {
        UnmapViewOfFile(p);
        return 12;
    }
    memcpy(p, "H32_UNIFY_SEC_CHILD_OK!!", 25);
    FlushViewOfFile(p, 25);
    UnmapViewOfFile(p);

    WCHAR sec_name[128];
    MultiByteToWideChar(CP_ACP, 0, sec_name_a, -1, sec_name, 128);
    HANDLE hOpen = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, sec_name);
    if (!hOpen) return 13;
    char *p2 = (char *)MapViewOfFile(hOpen, FILE_MAP_READ, 0, 0, 4096);
    if (!p2) { CloseHandle(hOpen); return 14; }
    int ok = (memcmp(p2, "H32_UNIFY_SEC_CHILD_OK!!", 25) == 0);
    UnmapViewOfFile(p2);
    CloseHandle(hOpen);
    if (!ok) return 15;

    if (hJob) {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
        memset(&info, 0, sizeof(info));
        DWORD ret = 0;
        if (!QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &info, sizeof(info), &ret))
            return 16;
        CloseHandle(hJob);
    }
    CloseHandle(hSec);
    return 0;
}

/* ---- 1. Named file-backed section + Job inheritance (shobj.cpp + spawn.cpp SCM_RIGHTS) ---- */
static void test_scm_rights_inherit(const WCHAR *tmp_dir)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR fpath[MAX_PATH], sec_name[128], exe[MAX_PATH], cmd[1024];
    _snwprintf(fpath, MAX_PATH, L"%ls\\tt_h32_sec_%lu.bin", tmp_dir, (unsigned long)pid);
    _snwprintf(sec_name, 128, L"Local\\tt_h32_unify_sec_%lu", (unsigned long)pid);

    HANDLE hFile = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hFile != INVALID_HANDLE_VALUE, "CreateFileW sec backing failed (%lu)", GetLastError());
    if (hFile == INVALID_HANDLE_VALUE) return;

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    HANDLE hSec = CreateFileMappingW(hFile, &sa, PAGE_READWRITE, 0, 4096, sec_name);
    CHECK(hSec != NULL, "CreateFileMappingW named file-backed failed (%lu)", GetLastError());
    HANDLE hJob = CreateJobObjectW(&sa, NULL);
    CHECK(hJob != NULL, "CreateJobObjectW inheritable failed (%lu)", GetLastError());

    if (hSec && hJob) {
        char *p = (char *)MapViewOfFile(hSec, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        CHECK(p != NULL, "MapViewOfFile parent failed");
        if (p) {
            memcpy(p, "H32_UNIFY_SEC_PARENT_1440", 25);
            DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
            CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW failed");
            _snwprintf(cmd, 1024, L"\"%ls\" --child %llx %llx %ls", exe,
                       (unsigned long long)(uintptr_t)hSec,
                       (unsigned long long)(uintptr_t)hJob,
                       sec_name);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si));
            memset(&pi, 0, sizeof(pi));
            si.cb = sizeof(si);
            BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "CreateProcessW child failed (%lu)", GetLastError());
            if (ok) {
                DWORD w = WaitForSingleObject(pi.hProcess, 15000);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0, "child failed: wait=%lu exit=%lu", w, ec);
                CHECK(memcmp(p, "H32_UNIFY_SEC_CHILD_OK!!", 25) == 0,
                      "shared named section reply mismatch: %.25s", p);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            UnmapViewOfFile(p);
        }
    }
    if (hJob) CloseHandle(hJob);
    if (hSec) CloseHandle(hSec);
    CloseHandle(hFile);
    DeleteFileW(fpath);
}

/* ---- 2. Restart Manager (rstrtmgr.cpp: try_make_shared + tt_read_regular_file /proc) ---- */
typedef struct { DWORD dwProcessId; FILETIME ProcessStartTime; } RM_UNIQUE_PROCESS_;
typedef struct {
    RM_UNIQUE_PROCESS_ Process;
    WCHAR strAppName[256];
    WCHAR strServiceShortName[64];
    DWORD ApplicationType;
    ULONG AppStatus;
    DWORD TSSessionId;
    BOOL bRestartable;
} RM_PROCESS_INFO_;
typedef DWORD (WINAPI *pfn_RmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pfn_RmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, const RM_UNIQUE_PROCESS_ *, UINT, LPCWSTR *);
typedef DWORD (WINAPI *pfn_RmGetList)(DWORD, UINT *, UINT *, RM_PROCESS_INFO_ *, DWORD *);
typedef DWORD (WINAPI *pfn_RmEndSession)(DWORD);

static void test_rstrtmgr(const WCHAR *tmp_dir)
{
    HMODULE h = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(h != NULL, "LoadLibrary(rstrtmgr.dll) failed");
    if (!h) return;
    pfn_RmStartSession fnStart = (pfn_RmStartSession)GetProcAddress(h, "RmStartSession");
    pfn_RmRegisterResources fnReg = (pfn_RmRegisterResources)GetProcAddress(h, "RmRegisterResources");
    pfn_RmGetList fnList = (pfn_RmGetList)GetProcAddress(h, "RmGetList");
    pfn_RmEndSession fnEnd = (pfn_RmEndSession)GetProcAddress(h, "RmEndSession");
    CHECK(fnStart && fnReg && fnList && fnEnd, "rstrtmgr exports missing");
    if (fnStart && fnReg && fnList && fnEnd) {
        DWORD sess = 0;
        WCHAR key[64] = {0};
        DWORD rc = fnStart(&sess, 0, key);
        CHECK(rc == ERROR_SUCCESS, "RmStartSession failed (%lu)", rc);
        if (rc == ERROR_SUCCESS) {
            WCHAR fpath[MAX_PATH];
            _snwprintf(fpath, MAX_PATH, L"%ls\\tt_h32_rm_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            FILETIME ct, et, kt, ut;
            memset(&ct, 0, sizeof(ct));
            GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut);
            RM_UNIQUE_PROCESS_ up;
            up.dwProcessId = GetCurrentProcessId();
            up.ProcessStartTime = ct;
            LPCWSTR files[1] = { fpath };
            rc = fnReg(sess, hf != INVALID_HANDLE_VALUE ? 1 : 0, hf != INVALID_HANDLE_VALUE ? files : NULL,
                       1, &up, 0, NULL);
            CHECK(rc == ERROR_SUCCESS, "RmRegisterResources failed (%lu)", rc);

            UINT needed = 0, cnt = 4;
            RM_PROCESS_INFO_ infos[4];
            DWORD reason = 0;
            rc = fnList(sess, &needed, &cnt, infos, &reason);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA, "RmGetList failed (%lu)", rc);
            CHECK(needed >= 1 || cnt >= 1, "RmGetList found 0 procs (needed=%u cnt=%u)", needed, cnt);

            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            DeleteFileW(fpath);
            rc = fnEnd(sess);
            CHECK(rc == ERROR_SUCCESS, "RmEndSession failed (%lu)", rc);
        }
    }
    FreeLibrary(h);
}

/* ---- 3. Compound File Binary (cfb.cpp: tt::try_make_shared<Buf>) ---- */
typedef HRESULT (WINAPI *pfn_StgCreateDocfile)(const WCHAR *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pfn_StgOpenStorage)(const WCHAR *, IStorage *, DWORD, SNB, DWORD, IStorage **);

static void test_cfb(const WCHAR *tmp_dir)
{
    HMODULE h = LoadLibraryW(L"ole32.dll");
    CHECK(h != NULL, "LoadLibrary(ole32.dll) failed");
    if (!h) return;
    pfn_StgCreateDocfile fnCreate = (pfn_StgCreateDocfile)GetProcAddress(h, "StgCreateDocfile");
    pfn_StgOpenStorage fnOpen = (pfn_StgOpenStorage)GetProcAddress(h, "StgOpenStorage");
    CHECK(fnCreate && fnOpen, "ole32 Stg* exports missing");
    if (fnCreate && fnOpen) {
        WCHAR stg_path[MAX_PATH];
        _snwprintf(stg_path, MAX_PATH, L"%ls\\tt_h32_cfb_%lu.stg", tmp_dir, (unsigned long)GetCurrentProcessId());
        IStorage *stg = NULL;
        HRESULT hr = fnCreate(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile failed (0x%08lx)", (unsigned long)hr);
        if (SUCCEEDED(hr) && stg) {
            BYTE small_buf[128], large_buf[8192];
            for (size_t i = 0; i < sizeof(small_buf); i++) small_buf[i] = (BYTE)(i ^ 0x5Au);
            for (size_t i = 0; i < sizeof(large_buf); i++) large_buf[i] = (BYTE)((i * 7u) ^ 0xA5u);

            IStream *s1 = NULL, *s2 = NULL;
            ULONG wr = 0;
            hr = IStorage_CreateStream(stg, L"Small", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s1);
            CHECK(SUCCEEDED(hr) && s1, "CreateStream Small failed");
            if (s1) {
                hr = IStream_Write(s1, small_buf, sizeof(small_buf), &wr);
                CHECK(SUCCEEDED(hr) && wr == sizeof(small_buf), "Write Small failed");
                IStream_Release(s1);
            }
            hr = IStorage_CreateStream(stg, L"Large", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2);
            CHECK(SUCCEEDED(hr) && s2, "CreateStream Large failed");
            if (s2) {
                hr = IStream_Write(s2, large_buf, sizeof(large_buf), &wr);
                CHECK(SUCCEEDED(hr) && wr == sizeof(large_buf), "Write Large failed");
                IStream_Release(s2);
            }
            hr = IStorage_Commit(stg, STGC_DEFAULT);
            CHECK(SUCCEEDED(hr), "IStorage Commit failed");
            IStorage_Release(stg);

            IStorage *stg2 = NULL;
            hr = fnOpen(stg_path, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg2);
            CHECK(SUCCEEDED(hr) && stg2, "StgOpenStorage failed (0x%08lx)", (unsigned long)hr);
            if (stg2) {
                BYTE r1[128], r2[8192];
                ULONG rd = 0;
                if (SUCCEEDED(IStorage_OpenStream(stg2, L"Small", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s1))) {
                    hr = IStream_Read(s1, r1, sizeof(r1), &rd);
                    CHECK(SUCCEEDED(hr) && rd == sizeof(r1) && memcmp(r1, small_buf, sizeof(r1)) == 0, "Small mismatch");
                    IStream_Release(s1);
                } else CHECK(0, "OpenStream Small failed");
                if (SUCCEEDED(IStorage_OpenStream(stg2, L"Large", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s2))) {
                    hr = IStream_Read(s2, r2, sizeof(r2), &rd);
                    CHECK(SUCCEEDED(hr) && rd == sizeof(r2) && memcmp(r2, large_buf, sizeof(r2)) == 0, "Large mismatch");
                    IStream_Release(s2);
                } else CHECK(0, "OpenStream Large failed");
                IStorage_Release(stg2);
            }
        }
        DeleteFileW(stg_path);
    }
    FreeLibrary(h);
}

/* ---- 4. dssenh.dll (tt::try_make_shared<DssProv/DssKey/DssHash>) ---- */
static void test_dssenh(void)
{
    HCRYPTPROV hProv = 0;
    BOOL ok = CryptAcquireContextW(&hProv, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT);
    CHECK(ok && hProv != 0, "CryptAcquireContextW(PROV_DSS_DH) failed (%lu)", GetLastError());
    if (!ok || !hProv) return;

    HCRYPTHASH hHash = 0, hDup = 0;
    ok = CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash);
    CHECK(ok, "CryptCreateHash failed (%lu)", GetLastError());
    if (ok) {
        const BYTE msg[] = "H32_UNIFY_DSSENH_1440";
        CHECK(CryptHashData(hHash, msg, sizeof(msg) - 1, 0), "CryptHashData failed");
        CHECK(CryptDuplicateHash(hHash, NULL, 0, &hDup), "CryptDuplicateHash failed");
        BYTE d1[20], d2[20];
        DWORD l1 = sizeof(d1), l2 = sizeof(d2);
        CHECK(CryptGetHashParam(hHash, HP_HASHVAL, d1, &l1, 0), "GetHashParam 1 failed");
        CHECK(CryptGetHashParam(hDup, HP_HASHVAL, d2, &l2, 0), "GetHashParam 2 failed");
        CHECK(l1 == 20 && l2 == 20 && memcmp(d1, d2, 20) == 0, "duplicated SHA1 mismatch");

        HCRYPTKEY hKey = 0, hKey2 = 0;
        CHECK(CryptDeriveKey(hProv, CALG_RC4, hHash, 0, &hKey), "CryptDeriveKey failed");
        CHECK(CryptDuplicateKey(hKey, NULL, 0, &hKey2), "CryptDuplicateKey failed");
        if (hKey && hKey2) {
            BYTE buf[32];
            memcpy(buf, "SecretPayload_1440", 18);
            DWORD len = 18;
            CHECK(CryptEncrypt(hKey, 0, TRUE, 0, buf, &len, sizeof(buf)), "CryptEncrypt failed");
            CHECK(CryptDecrypt(hKey2, 0, TRUE, 0, buf, &len), "CryptDecrypt failed");
            CHECK(len == 18 && memcmp(buf, "SecretPayload_1440", 18) == 0, "RC4 roundtrip mismatch");
        }
        if (hKey2) CryptDestroyKey(hKey2);
        if (hKey) CryptDestroyKey(hKey);
        if (hDup) CryptDestroyHash(hDup);
        CryptDestroyHash(hHash);
    }
    CryptReleaseContext(hProv, 0);
}

/* ---- 5. cmd.exe batch label call (cmd_exe.cpp: tt::try_make_shared<vector<ws>>) ---- */
static void test_cmd_batch(const WCHAR *tmp_dir)
{
    WCHAR bat[MAX_PATH], cmd[1024];
    _snwprintf(bat, MAX_PATH, L"%ls\\tt_h32_cmd_%lu.bat", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create bat failed");
    if (hf == INVALID_HANDLE_VALUE) return;
    const char *script = "@echo off\r\ncall :sub\r\ngoto :eof\r\n:sub\r\necho H32_BAT_OK_1440\r\n";
    DWORD wr = 0;
    WriteFile(hf, script, (DWORD)strlen(script), &wr, NULL);
    CloseHandle(hf);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRd = NULL, hWr = NULL;
    CHECK(CreatePipe(&hRd, &hWr, &sa, 0), "CreatePipe failed");
    if (hRd && hWr) {
        SetHandleInformation(hRd, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hWr;
        si.hStdError = hWr;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        _snwprintf(cmd, 1024, L"cmd.exe /c \"%ls\"", bat);
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(hWr);
        CHECK(ok, "CreateProcessW cmd.exe failed (%lu)", GetLastError());
        if (ok) {
            char out[256];
            DWORD total = 0, got = 0;
            while (total + 1 < sizeof(out) && ReadFile(hRd, out + total, sizeof(out) - 1 - total, &got, NULL) && got > 0)
                total += got;
            out[total] = 0;
            DWORD w = WaitForSingleObject(pi.hProcess, 15000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "cmd.exe failed wait=%lu ec=%lu", w, ec);
            CHECK(strstr(out, "H32_BAT_OK_1440") != NULL, "cmd.exe output mismatch: '%s'", out);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hRd);
    }
    DeleteFileW(bat);
}

/* ---- 6. msdrm.dll (p4_doc_satellites.cpp: tt::try_make_shared<DrmUserObj/DrmRightObj>) ---- */
typedef DWORD DRMPUBHANDLE_;
typedef HRESULT (WINAPI *pfn_DRMCreateUser)(LPCWSTR, LPCWSTR, LPCWSTR, DRMPUBHANDLE_ *);
typedef HRESULT (WINAPI *pfn_DRMCreateRight)(LPCWSTR, SYSTEMTIME *, SYSTEMTIME *, UINT, LPCWSTR *, LPCWSTR *, DRMPUBHANDLE_ *);
typedef HRESULT (WINAPI *pfn_DRMClosePubHandle)(DRMPUBHANDLE_);

static void test_msdrm(void)
{
    HMODULE h = LoadLibraryW(L"msdrm.dll");
    CHECK(h != NULL, "LoadLibrary(msdrm.dll) failed");
    if (!h) return;
    pfn_DRMCreateUser fnUser = (pfn_DRMCreateUser)GetProcAddress(h, "DRMCreateUser");
    pfn_DRMCreateRight fnRight = (pfn_DRMCreateRight)GetProcAddress(h, "DRMCreateRight");
    pfn_DRMClosePubHandle fnClose = (pfn_DRMClosePubHandle)GetProcAddress(h, "DRMClosePubHandle");
    CHECK(fnUser && fnRight && fnClose, "msdrm exports missing");
    if (fnUser && fnRight && fnClose) {
        DRMPUBHANDLE_ hUser = 0, hRight = 0;
        HRESULT hr = fnUser(L"user@h32.local", NULL, L"Unspecified", &hUser);
        CHECK(SUCCEEDED(hr) && hUser != 0, "DRMCreateUser failed (0x%08lx)", (unsigned long)hr);
        hr = fnRight(L"VIEW", NULL, NULL, 0, NULL, NULL, &hRight);
        CHECK(SUCCEEDED(hr) && hRight != 0, "DRMCreateRight failed (0x%08lx)", (unsigned long)hr);
        if (hRight) CHECK(SUCCEEDED(fnClose(hRight)), "DRMClosePubHandle(right) failed");
        if (hUser) CHECK(SUCCEEDED(fnClose(hUser)), "DRMClosePubHandle(user) failed");
    }
    FreeLibrary(h);
}

/* ---- 7. wininet URL cache (wininet.cpp: read_all_fd -> tt_read_some_fd) ---- */
typedef BOOL (WINAPI *pfn_CreateUrlCacheEntryW)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
typedef BOOL (WINAPI *pfn_CommitUrlCacheEntryW)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPWSTR, DWORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pfn_RetrieveUrlCacheEntryFileW)(LPCWSTR, void *, LPDWORD, DWORD);
typedef BOOL (WINAPI *pfn_UnlockUrlCacheEntryFileW)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *pfn_DeleteUrlCacheEntryW)(LPCWSTR);

static void test_wininet_cache(void)
{
    HMODULE h = LoadLibraryW(L"wininet.dll");
    CHECK(h != NULL, "LoadLibrary(wininet.dll) failed");
    if (!h) return;
    pfn_CreateUrlCacheEntryW fnCreate = (pfn_CreateUrlCacheEntryW)GetProcAddress(h, "CreateUrlCacheEntryW");
    pfn_CommitUrlCacheEntryW fnCommit = (pfn_CommitUrlCacheEntryW)GetProcAddress(h, "CommitUrlCacheEntryW");
    pfn_RetrieveUrlCacheEntryFileW fnRetr = (pfn_RetrieveUrlCacheEntryFileW)GetProcAddress(h, "RetrieveUrlCacheEntryFileW");
    pfn_UnlockUrlCacheEntryFileW fnUnlock = (pfn_UnlockUrlCacheEntryFileW)GetProcAddress(h, "UnlockUrlCacheEntryFileW");
    pfn_DeleteUrlCacheEntryW fnDel = (pfn_DeleteUrlCacheEntryW)GetProcAddress(h, "DeleteUrlCacheEntryW");
    CHECK(fnCreate && fnCommit && fnRetr && fnUnlock && fnDel, "wininet cache exports missing");
    if (fnCreate && fnCommit && fnRetr && fnUnlock && fnDel) {
        WCHAR url[128], local[MAX_PATH];
        _snwprintf(url, 128, L"http://h32-unify.local/item_%lu.txt", (unsigned long)GetCurrentProcessId());
        if (fnCreate(url, 16, L"txt", local, 0)) {
            HANDLE hf = CreateFileW(local, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "H32_WININET_1440", 16, &wr, NULL);
                CloseHandle(hf);
            }
            FILETIME z = {0, 0};
            CHECK(fnCommit(url, local, z, z, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, L"txt", NULL),
                  "CommitUrlCacheEntryW failed (%lu)", GetLastError());
            BYTE info[2048];
            DWORD sz = sizeof(info);
            BOOL ok = fnRetr(url, info, &sz, 0);
            CHECK(ok, "RetrieveUrlCacheEntryFileW failed (%lu)", GetLastError());
            if (ok) fnUnlock(url, 0);
            fnDel(url);
        } else {
            CHECK(0, "CreateUrlCacheEntryW failed (%lu)", GetLastError());
        }
    }
    FreeLibrary(h);
}

/* ---- 8. crypt32 file store (crypt_msg.cpp: cr::read_all_fd -> tt_read_all_fd) ---- */
typedef void *HCERTSTORE_;
typedef HCERTSTORE_ (WINAPI *pfn_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV, DWORD, const void *);
typedef BOOL (WINAPI *pfn_CertSaveStore)(HCERTSTORE_, DWORD, DWORD, DWORD, void *, DWORD);
typedef BOOL (WINAPI *pfn_CertCloseStore)(HCERTSTORE_, DWORD);

static void test_crypt32_store(const WCHAR *tmp_dir)
{
    HMODULE h = LoadLibraryW(L"crypt32.dll");
    CHECK(h != NULL, "LoadLibrary(crypt32.dll) failed");
    if (!h) return;
    pfn_CertOpenStore fnOpen = (pfn_CertOpenStore)GetProcAddress(h, "CertOpenStore");
    pfn_CertSaveStore fnSave = (pfn_CertSaveStore)GetProcAddress(h, "CertSaveStore");
    pfn_CertCloseStore fnClose = (pfn_CertCloseStore)GetProcAddress(h, "CertCloseStore");
    CHECK(fnOpen && fnSave && fnClose, "crypt32 store exports missing");
    if (fnOpen && fnSave && fnClose) {
        WCHAR p[MAX_PATH];
        _snwprintf(p, MAX_PATH, L"%ls\\tt_h32_store_%lu.sst", tmp_dir, (unsigned long)GetCurrentProcessId());
        HCERTSTORE_ mem = fnOpen((LPCSTR)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
        CHECK(mem != NULL, "CertOpenStore(MEMORY) failed");
        if (mem) {
            BOOL ok = fnSave(mem, 0x10001 /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */,
                             1 /* CERT_STORE_SAVE_AS_STORE */,
                             4 /* CERT_STORE_SAVE_TO_FILENAME_W */, p, 0);
            CHECK(ok, "CertSaveStore failed (%lu)", GetLastError());
            fnClose(mem, 0);
            if (ok) {
                HCERTSTORE_ f = fnOpen((LPCSTR)(uintptr_t)8 /* CERT_STORE_PROV_FILENAME_W */,
                                       0x10001, 0, 0, p);
                CHECK(f != NULL, "CertOpenStore(FILENAME_W) failed (%lu)", GetLastError());
                if (f) fnClose(f, 0);
            }
        }
        DeleteFileW(p);
    }
    FreeLibrary(h);
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "--child") == 0)
        return run_child(argv[2], argv[3], argv[4]);

    WCHAR tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    while (n > 0 && (tmp_dir[n - 1] == L'\\' || tmp_dir[n - 1] == L'/')) tmp_dir[--n] = 0;

    test_scm_rights_inherit(tmp_dir);
    test_rstrtmgr(tmp_dir);
    test_cfb(tmp_dir);
    test_dssenh();
    test_cmd_batch(tmp_dir);
    test_msdrm();
    test_wininet_cache();
    test_crypt32_store(tmp_dir);

    if (g_fail) {
        fprintf(stderr, "TEST_H32_UNIFY_FD_SH_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_UNIFY_FD_SH_1440 OK\n");
    return 0;
}
