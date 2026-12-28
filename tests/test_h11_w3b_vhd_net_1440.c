/*
 * Hunt-11 Wave 3B regression test (H11O-10, H11O-11, H11S-13, H11W-18):
 *   1. H11O-10: OpenVirtualDisk probes full guest path string via tt_read_guest_wstr
 *      (unterminated path touching PAGE_NOACCESS returns ERROR_INVALID_PARAMETER, no crash),
 *      uses 64-bit pread for >2 GiB VHD files (works on i386 too, no 32-bit fseek EOVERFLOW),
 *      and retries open() on EINTR.
 *   2. H11W-18: CreateHostNameFromString uses tt_read_guest_wstr (no per-char probe / no crash
 *      on unterminated PAGE_NOACCESS strings, rejects >= 512 WCHARs); NetworkInformation::GetHostNames,
 *      RoOriginateErrorW, and AssocCreate/AssocQueryStringW succeed cleanly with nothrow allocs.
 *   3. H11O-11 / H11S-13: EINTR-resilient open() paths in virtdisk, kernelbase (BeginUpdateResourceW,
 *      EndUpdateResourceW, GetFileMUIInfo), and rpcrt4 under concurrent SIGUSR1 (Suspend/ResumeThread).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    ULONG DeviceId;
    GUID VendorId;
} VST_;

typedef DWORD (WINAPI *pOpenVirtualDisk_t)(VST_ *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
typedef HRESULT (WINAPI *pCreateHostNameFromString_t)(const WCHAR *, void **);
typedef HRESULT (WINAPI *pRoInitialize_t)(int);
typedef void (WINAPI *pRoUninitialize_t)(void);
typedef HRESULT (WINAPI *pWindowsCreateString_t)(const WCHAR *, UINT32, void **);
typedef HRESULT (WINAPI *pWindowsDeleteString_t)(void *);
typedef HRESULT (WINAPI *pRoGetActivationFactory_t)(void *, const GUID *, void **);
typedef BOOL (WINAPI *pRoOriginateErrorW_t)(HRESULT, UINT32, const WCHAR *);
typedef HRESULT (WINAPI *pGetRestrictedErrorInfo_t)(void **);
typedef HRESULT (WINAPI *pAssocCreate_t)(GUID, const GUID *, void **);
typedef HRESULT (WINAPI *pAssocQueryStringW_t)(DWORD, int, const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
typedef BOOL (WINAPI *pGetFileMUIInfo_t)(DWORD, const WCHAR *, void *, DWORD *);
typedef LONG (WINAPI *pRpcServerUseProtseqEpW_t)(const WCHAR *, unsigned int, const WCHAR *, void *);

static ULONG com_release(void *obj)
{
    if (!obj) return 0;
    typedef ULONG (WINAPI *rel_fn)(void *);
    void **vtbl = *(void ***)obj;
    return ((rel_fn)vtbl[2])(obj);
}

static void make_temp_path(WCHAR *out, size_t cap, const WCHAR *suffix)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW failed (%lu)", (unsigned long)n);
    _snwprintf(out, cap, L"%sh11w3b_%lu_%ls", dir, (unsigned long)GetCurrentProcessId(), suffix);
    out[cap - 1] = 0;
}

static void build_valid_vhd_footer(BYTE ftr[512], ULONGLONG vsz)
{
    memset(ftr, 0, 512);
    memcpy(ftr, "conectix", 8);
    ftr[11] = 2;                                      /* Features = 2 */
    ftr[13] = 1;                                      /* File Format Version = 0x00010000 */
    memset(ftr + 16, 0xFF, 8);                        /* Data Offset = ~0ULL (Fixed VHD) */
    for (int b = 0; b < 8; b++) {
        BYTE v = (BYTE)((vsz >> ((7 - b) * 8)) & 0xFFu);
        ftr[40 + b] = v;
        ftr[48 + b] = v;
    }
    ftr[63] = 2;                                      /* Disk Type = Fixed hard disk */
    DWORD sum = 0;
    for (int b = 0; b < 512; b++) sum += ftr[b];
    DWORD ck = ~sum;
    ftr[64] = (BYTE)((ck >> 24) & 0xFFu);
    ftr[65] = (BYTE)((ck >> 16) & 0xFFu);
    ftr[66] = (BYTE)((ck >> 8) & 0xFFu);
    ftr[67] = (BYTE)(ck & 0xFFu);
}

static void test_h11o_10_vhd_unterminated_and_big(void)
{
    HMODULE vd = LoadLibraryA("virtdisk.dll");
    CHECK(vd != NULL, "LoadLibrary(virtdisk.dll) failed (%lu)", (unsigned long)GetLastError());
    if (!vd) return;
    pOpenVirtualDisk_t pOpen = (pOpenVirtualDisk_t)GetProcAddress(vd, "OpenVirtualDisk");
    CHECK(pOpen != NULL, "GetProcAddress(OpenVirtualDisk) failed");
    if (!pOpen) return;

    /* 1. >2 GiB sparse VHD file (exceeds 32-bit signed long on i386 fseek) */
    WCHAR big_path[MAX_PATH];
    make_temp_path(big_path, MAX_PATH, L"over2g.vhd");
    HANDLE hf = CreateFileW(big_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(big VHD) failed (%lu)", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        const LONGLONG total_sz = (2LL << 30) + 4096LL; /* 2 GiB + 4 KiB */
        LARGE_INTEGER off;
        off.QuadPart = total_sz - 512LL;
        CHECK(SetFilePointerEx(hf, off, NULL, FILE_BEGIN), "SetFilePointerEx(>2GiB) failed (%lu)", (unsigned long)GetLastError());
        BYTE ftr[512];
        build_valid_vhd_footer(ftr, (ULONGLONG)(total_sz - 512LL));
        DWORD written = 0;
        CHECK(WriteFile(hf, ftr, sizeof(ftr), &written, NULL) && written == sizeof(ftr),
              "WriteFile(VHD footer) failed (%lu, w=%lu)", (unsigned long)GetLastError(), (unsigned long)written);
        CHECK(SetEndOfFile(hf), "SetEndOfFile failed (%lu)", (unsigned long)GetLastError());
        CloseHandle(hf);

        VST_ vst = { 2 /* VHD */, {0} };
        HANDLE hvd = INVALID_HANDLE_VALUE;
        DWORD rc = pOpen(&vst, big_path, 0, 0, NULL, &hvd);
        CHECK(rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE,
              "OpenVirtualDisk(>2GiB VHD) failed: rc=%lu hvd=%p", (unsigned long)rc, hvd);
        if (rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE) CloseHandle(hvd);

        /* Corrupt checksum with intact "conectix" magic on >2 GiB file must return ERROR_FILE_CORRUPT (1392) */
        hf = CreateFileW(big_path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "reopen big VHD for bad cksum failed");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(SetFilePointerEx(hf, off, NULL, FILE_BEGIN), "SetFilePointerEx bad cksum failed");
            ftr[67] ^= 0xFFu;
            written = 0;
            CHECK(WriteFile(hf, ftr, sizeof(ftr), &written, NULL) && written == sizeof(ftr), "WriteFile bad cksum failed");
            CloseHandle(hf);
        }
        hvd = (HANDLE)(ULONG_PTR)0x5678;
        rc = pOpen(&vst, big_path, 0, 0, NULL, &hvd);
        CHECK(rc == 1392 /* ERROR_FILE_CORRUPT */ && hvd == INVALID_HANDLE_VALUE,
              "OpenVirtualDisk(>2GiB bad cksum) got rc=%lu hvd=%p", (unsigned long)rc, hvd);

        /* Corrupt footer on >2 GiB file must return ERROR_FILE_CORRUPT (1392) */
        hf = CreateFileW(big_path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "reopen big VHD failed");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(SetFilePointerEx(hf, off, NULL, FILE_BEGIN), "SetFilePointerEx corrupt failed");
            memcpy(ftr, "badmagic", 8);
            written = 0;
            CHECK(WriteFile(hf, ftr, sizeof(ftr), &written, NULL) && written == sizeof(ftr), "WriteFile corrupt failed");
            CloseHandle(hf);
        }
        hvd = (HANDLE)(ULONG_PTR)0x5678;
        rc = pOpen(&vst, big_path, 0, 0, NULL, &hvd);
        CHECK(rc == 1392 /* ERROR_FILE_CORRUPT */ && hvd == INVALID_HANDLE_VALUE,
              "OpenVirtualDisk(>2GiB corrupt) got rc=%lu hvd=%p", (unsigned long)rc, hvd);

        DeleteFileW(big_path);
    }

    /* 2. Unterminated guest path ending at PAGE_NOACCESS must NOT crash host */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc failed");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");
        /* Place 8 WCHARs with NO NUL terminator flush against page 2 */
        WCHAR *unterm = (WCHAR *)(pages + 4096 - 8 * sizeof(WCHAR));
        const WCHAR sample[8] = { L'C', L':', L'\\', L'a', L'.', L'v', L'h', L'd' };
        memcpy(unterm, sample, sizeof(sample));

        VST_ vst = { 2 /* VHD */, {0} };
        HANDLE hvd = (HANDLE)(ULONG_PTR)0x1234;
        DWORD rc = pOpen(&vst, unterm, 0, 0, NULL, &hvd);
        CHECK(rc == ERROR_INVALID_PARAMETER, "OpenVirtualDisk(unterminated path) got %lu expected %u",
              (unsigned long)rc, (unsigned)ERROR_INVALID_PARAMETER);

        /* Completely unreadable path */
        rc = pOpen(&vst, (const WCHAR *)(pages + 4096), 0, 0, NULL, &hvd);
        CHECK(rc == ERROR_INVALID_PARAMETER, "OpenVirtualDisk(NOACCESS path) got %lu", (unsigned long)rc);

        /* Unreadable vtype / unwritable handle */
        rc = pOpen((VST_ *)(pages + 4096), L"C:\\x.vhd", 0, 0, NULL, &hvd);
        CHECK(rc == ERROR_INVALID_PARAMETER, "OpenVirtualDisk(NOACCESS vtype) got %lu", (unsigned long)rc);
        rc = pOpen(&vst, L"C:\\x.vhd", 0, 0, NULL, (HANDLE *)(pages + 4096));
        CHECK(rc == ERROR_INVALID_PARAMETER, "OpenVirtualDisk(NOACCESS handle) got %lu", (unsigned long)rc);

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 3. Small VHDX and ISO sanity */
    WCHAR small_path[MAX_PATH];
    make_temp_path(small_path, MAX_PATH, L"small.vhdx");
    hf = CreateFileW(small_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "vhdxfile01234567", 16, &w, NULL);
        CloseHandle(hf);
        VST_ vst = { 3 /* VHDX */, {0} };
        HANDLE hvd = INVALID_HANDLE_VALUE;
        DWORD rc = pOpen(&vst, small_path, 0, 0, NULL, &hvd);
        CHECK(rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE, "OpenVirtualDisk(VHDX) got %lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE) CloseHandle(hvd);
        DeleteFileW(small_path);
    }
}

static void test_h11w_18_hostname_winrt_assoc(void)
{
    /* 1. windows.networking.hostname.dll!CreateHostNameFromString */
    HMODULE hn = LoadLibraryA("windows.networking.hostname.dll");
    CHECK(hn != NULL, "LoadLibrary(windows.networking.hostname.dll) failed (%lu)", (unsigned long)GetLastError());
    if (hn) {
        pCreateHostNameFromString_t pFromStr = (pCreateHostNameFromString_t)GetProcAddress(hn, "CreateHostNameFromString");
        CHECK(pFromStr != NULL, "GetProcAddress(CreateHostNameFromString) failed");
        if (pFromStr) {
            void *obj = NULL;
            HRESULT hr = pFromStr(L"example.com", &obj);
            CHECK(hr == S_OK && obj != NULL, "CreateHostNameFromString(example.com) hr=0x%08lx", (unsigned long)hr);
            if (obj) com_release(obj);

            obj = (void *)(ULONG_PTR)1;
            hr = pFromStr(NULL, &obj);
            CHECK(hr == E_INVALIDARG && obj == NULL, "CreateHostNameFromString(NULL) hr=0x%08lx", (unsigned long)hr);

            obj = (void *)(ULONG_PTR)1;
            hr = pFromStr(L"", &obj);
            CHECK(hr == E_INVALIDARG && obj == NULL, "CreateHostNameFromString(empty) hr=0x%08lx", (unsigned long)hr);

            BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pages != NULL, "VirtualAlloc for hostname failed");
            if (pages) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect failed");

                /* Unwritable out pointer */
                hr = pFromStr(L"example.com", (void **)(pages + 4096));
                CHECK(hr == E_POINTER, "CreateHostNameFromString(NOACCESS out) hr=0x%08lx", (unsigned long)hr);

                /* Unterminated string flush against PAGE_NOACCESS */
                const WCHAR host[11] = { L'e', L'x', L'a', L'm', L'p', L'l', L'e', L'.', L'c', L'o', L'm' };
                WCHAR *unterm = (WCHAR *)(pages + 4096 - sizeof(host));
                memcpy(unterm, host, sizeof(host));
                obj = (void *)(ULONG_PTR)1;
                hr = pFromStr(unterm, &obj);
                CHECK(hr == E_INVALIDARG && obj == NULL, "CreateHostNameFromString(unterminated) hr=0x%08lx", (unsigned long)hr);

                /* 512 WCHARs with no NUL before PAGE_NOACCESS */
                WCHAR *long_unterm = (WCHAR *)(pages + 4096 - 512 * sizeof(WCHAR));
                for (int i = 0; i < 512; i++) long_unterm[i] = L'a';
                obj = (void *)(ULONG_PTR)1;
                hr = pFromStr(long_unterm, &obj);
                CHECK(hr == E_INVALIDARG && obj == NULL, "CreateHostNameFromString(512 unterm) hr=0x%08lx", (unsigned long)hr);

                /* 520 WCHARs NUL-terminated (> 512 limit) */
                WCHAR big[530];
                for (int i = 0; i < 520; i++) big[i] = (i % 20 == 19) ? L'.' : L'a';
                big[520] = 0;
                obj = (void *)(ULONG_PTR)1;
                hr = pFromStr(big, &obj);
                CHECK(hr == E_INVALIDARG && obj == NULL, "CreateHostNameFromString(520 chars) hr=0x%08lx", (unsigned long)hr);

                VirtualFree(pages, 0, MEM_RELEASE);
            }
        }
    }

    /* 2. WinRT NetworkInformation::GetHostNames (exercises append_if_hostnames nothrow path) & RoOriginateErrorW */
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll) failed");
    if (cb) {
        pRoInitialize_t pRoInit = (pRoInitialize_t)GetProcAddress(cb, "RoInitialize");
        pRoUninitialize_t pRoUninit = (pRoUninitialize_t)GetProcAddress(cb, "RoUninitialize");
        pWindowsCreateString_t pWcs = (pWindowsCreateString_t)GetProcAddress(cb, "WindowsCreateString");
        pWindowsDeleteString_t pWds = (pWindowsDeleteString_t)GetProcAddress(cb, "WindowsDeleteString");
        pRoGetActivationFactory_t pGetFact = (pRoGetActivationFactory_t)GetProcAddress(cb, "RoGetActivationFactory");
        pRoOriginateErrorW_t pOrigW = (pRoOriginateErrorW_t)GetProcAddress(cb, "RoOriginateErrorW");
        pGetRestrictedErrorInfo_t pGetRei = (pGetRestrictedErrorInfo_t)GetProcAddress(cb, "GetRestrictedErrorInfo");

        if (pRoInit && pRoUninit && pWcs && pWds && pGetFact) {
            HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            CHECK(SUCCEEDED(hr) || hr == S_FALSE, "RoInitialize hr=0x%08lx", (unsigned long)hr);
            static const WCHAR kCls[] = L"Windows.Networking.Connectivity.NetworkInformation";
            static const GUID IID_INetInfoStatics = { 0x5074f851, 0x950d, 0x4165, { 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea } };
            void *hstr = NULL;
            CHECK(pWcs(kCls, (UINT32)(sizeof(kCls) / sizeof(WCHAR) - 1), &hstr) == S_OK && hstr != NULL, "WindowsCreateString failed");
            if (hstr) {
                void *stat = NULL;
                hr = pGetFact(hstr, &IID_INetInfoStatics, &stat);
                CHECK(hr == S_OK && stat != NULL, "RoGetActivationFactory(NetworkInformation) hr=0x%08lx", (unsigned long)hr);
                if (stat) {
                    typedef HRESULT (WINAPI *get_hosts_fn)(void *, void **);
                    void **vtbl = *(void ***)stat;
                    void *view = NULL;
                    hr = ((get_hosts_fn)vtbl[9])(stat, &view);
                    CHECK(hr == S_OK && view != NULL, "INetworkInformationStatics::GetHostNames hr=0x%08lx", (unsigned long)hr);
                    if (view) com_release(view);
                    com_release(stat);
                }
                pWds(hstr);
            }
            if (pOrigW && pGetRei) {
                CHECK(pOrigW(E_FAIL, 0, L"h11w18 error") == TRUE, "RoOriginateErrorW failed");
                void *rei = NULL;
                CHECK(pGetRei(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo failed");
                if (rei) com_release(rei);
            }
            pRoUninit();
        }
    }

    /* 3. shlwapi.dll AssocCreate / AssocQueryStringW (nothrow QueryAssociations allocs) */
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary(shlwapi.dll) failed");
    if (sh) {
        pAssocCreate_t pCreate = (pAssocCreate_t)GetProcAddress(sh, "AssocCreate");
        pAssocQueryStringW_t pQuery = (pAssocQueryStringW_t)GetProcAddress(sh, "AssocQueryStringW");
        if (pCreate) {
            static const GUID CLSID_QA = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
            static const GUID IID_QA   = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
            void *qa = NULL;
            HRESULT hr = pCreate(CLSID_QA, &IID_QA, &qa);
            CHECK(hr == S_OK && qa != NULL, "AssocCreate hr=0x%08lx", (unsigned long)hr);
            if (qa) com_release(qa);
        }
        if (pQuery) {
            DWORD len = 0;
            HRESULT hr = pQuery(0, 1 /* ASSOCSTR_COMMAND */, L".h11w18_no_such_ext_xyz", NULL, NULL, &len);
            CHECK(hr == S_FALSE && len > 0, "AssocQueryStringW(Unknown fallback) hr=0x%08lx len=%lu",
                  (unsigned long)hr, (unsigned long)len);
            len = 0;
            hr = pQuery(0x400 /* ASSOCF_INIT_IGNOREUNKNOWN */, 1 /* ASSOCSTR_COMMAND */, L".h11w18_no_such_ext_xyz", NULL, NULL, &len);
            CHECK(hr == (HRESULT)0x80070483, "AssocQueryStringW(IGNOREUNKNOWN) hr=0x%08lx", (unsigned long)hr);
        }
    }
}

typedef struct {
    HANDLE target_thread;
    volatile LONG stop;
} SuspArg;

static DWORD WINAPI suspender_proc(void *p)
{
    SuspArg *a = (SuspArg *)p;
    for (int i = 0; i < 80 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        if (SuspendThread(a->target_thread) != (DWORD)-1) {
            ResumeThread(a->target_thread);
        }
        Sleep(1);
    }
    return 0;
}

static void test_h11_eintr_open_paths(void)
{
    /* Exercise open() paths under SIGUSR1 (SuspendThread/ResumeThread) delivery */
    WCHAR vhd_path[MAX_PATH], exe_path[MAX_PATH], copy_path[MAX_PATH];
    make_temp_path(vhd_path, MAX_PATH, L"eintr.vhd");
    make_temp_path(copy_path, MAX_PATH, L"eintr_pe.exe");

    HANDLE hf = CreateFileW(vhd_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create small vhd failed");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE ftr[512];
        build_valid_vhd_footer(ftr, 4096ull);
        DWORD w = 0;
        WriteFile(hf, ftr, sizeof(ftr), &w, NULL);
        CloseHandle(hf);
    }

    DWORD exelen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(exelen > 0 && exelen < MAX_PATH, "GetModuleFileNameW failed");
    BOOL copied = (exelen > 0) && CopyFileW(exe_path, copy_path, FALSE);
    CHECK(copied, "CopyFileW for resource update failed (%lu)", (unsigned long)GetLastError());

    HMODULE vd = LoadLibraryA("virtdisk.dll");
    pOpenVirtualDisk_t pOpenVD = vd ? (pOpenVirtualDisk_t)GetProcAddress(vd, "OpenVirtualDisk") : NULL;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGetFileMUIInfo_t pMui = k32 ? (pGetFileMUIInfo_t)GetProcAddress(k32, "GetFileMUIInfo") : NULL;
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    pRpcServerUseProtseqEpW_t pRpcUse = rpc ? (pRpcServerUseProtseqEpW_t)GetProcAddress(rpc, "RpcServerUseProtseqEpW") : NULL;

    HANDLE cur_th = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th, 0, FALSE, DUPLICATE_SAME_ACCESS);
    SuspArg sa = { cur_th, 0 };
    HANDLE sth = cur_th ? CreateThread(NULL, 0, suspender_proc, &sa, 0, NULL) : NULL;

    VST_ vst = { 2, {0} };
    for (int i = 0; i < 20; i++) {
        if (pOpenVD) {
            HANDLE hvd = INVALID_HANDLE_VALUE;
            DWORD rc = pOpenVD(&vst, vhd_path, 0, 0, NULL, &hvd);
            CHECK(rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE, "EINTR loop OpenVirtualDisk iter %d rc=%lu", i, (unsigned long)rc);
            if (rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE) CloseHandle(hvd);
        }
        if (pMui && exelen > 0) {
            DWORD sz = 0;
            BOOL ok = pMui(0x001 /* MUI_QUERY_TYPE */, exe_path, NULL, &sz);
            CHECK(ok && sz > 0, "EINTR loop GetFileMUIInfo iter %d ok=%d err=%lu", i, ok, (unsigned long)GetLastError());
        }
        if (copied && i < 5) {
            HANDLE hupd = BeginUpdateResourceW(copy_path, FALSE);
            CHECK(hupd != NULL, "EINTR loop BeginUpdateResourceW iter %d err=%lu", i, (unsigned long)GetLastError());
            if (hupd) {
                /* Commit on last iter (tests EndUpdateResourceW temp file open()), discard on earlier */
                BOOL ok = EndUpdateResourceW(hupd, (i == 4) ? FALSE : TRUE);
                CHECK(ok, "EINTR loop EndUpdateResourceW iter %d err=%lu", i, (unsigned long)GetLastError());
            }
        }
    }
    if (pRpcUse) {
        WCHAR ep[64];
        _snwprintf(ep, 64, L"h11w3b_ep_%lu", (unsigned long)GetCurrentProcessId());
        LONG st = pRpcUse(L"ncalrpc", 10, ep, NULL);
        CHECK(st == 0, "RpcServerUseProtseqEpW failed (%ld)", (long)st);
    }

    InterlockedExchange(&sa.stop, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    if (cur_th) CloseHandle(cur_th);

    DeleteFileW(vhd_path);
    DeleteFileW(copy_path);
}

int main(void)
{
    test_h11o_10_vhd_unterminated_and_big();
    test_h11w_18_hostname_winrt_assoc();
    test_h11_eintr_open_paths();

    if (g_fail) {
        fprintf(stderr, "TEST_H11_W3B_VHD_NET_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_H11_W3B_VHD_NET_1440 OK\n");
    return 0;
}
