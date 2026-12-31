/*
 * Focused dual-arch regression tests for Hunt 64 P0/P1 findings:
 *   - H64-AV-02: Zero-probe COM QueryInterface (shlwapi Stream/DummyStream,
 *                mfplat MediaType, wgi Factory/FactoryManager) & core Win32/Crypto/Shell
 *                zero-probe and post-alloc leak fixes (GetModuleFileNameA, FindFirstFileA,
 *                GetLogicalDriveStringsW/A, GetDllDirectoryW/A, IsWow64GuestMachineSupported,
 *                GetMachineTypeAttributes, GetNuma*, AllocateAndInitializeSid,
 *                ConvertSidToStringSidW/A, ILClone, SystemFunction001/002/003/006/007/008/010)
 *   - H64-AV-03: Post-probe raw memcpy/memset TOCTOU fixes across security.cpp,
 *                security_access.cpp (GetCurrentHwProfileA/W), and kernel32_ext.cpp
 *                (K32GetProcessImageFileName*, K32EnumProcessModules*, K32GetModuleInformation,
 *                 K32EnumProcesses, K32GetProcessMemoryInfo, K32GetPerformanceInfo,
 *                 GetNuma*, K32GetMappedFileName*)
 *   - H64-PAR-01: i386 >4 GiB st.st_size truncation in LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <shlwapi.h>
#include <sddl.h>
#include <psapi.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

static ULONG get_refcount(IUnknown *unk)
{
    IUnknown_AddRef(unk);
    return IUnknown_Release(unk);
}

/* 1. shlwapi: Stream::QueryInterface & DummyStream::QueryInterface */
static void test_shlwapi_qi(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibrary shlwapi");
    if (!shl) return;

    typedef IStream *(WINAPI *pSHCreateMemStream)(const BYTE *, UINT);
    typedef IStream *(WINAPI *pSHOpenRegStreamW)(HKEY, LPCWSTR, LPCWSTR, DWORD);
    pSHCreateMemStream fnMem = (pSHCreateMemStream)GetProcAddress(shl, "SHCreateMemStream");
    pSHOpenRegStreamW fnReg = (pSHOpenRegStreamW)GetProcAddress(shl, "SHOpenRegStreamW");
    CHECK(fnMem != NULL && fnReg != NULL, "shlwapi exports");

    /* SHCreateMemStream -> Stream (is_hglobal == false) */
    if (fnMem) {
        const BYTE data[4] = { 1, 2, 3, 4 };
        IStream *st = fnMem(data, sizeof(data));
        CHECK(st != NULL, "SHCreateMemStream");
        if (st) {
            ULONG r0 = get_refcount((IUnknown *)st);
            CHECK(IStream_QueryInterface(st, &IID_IStream, NULL) == E_POINTER, "mem stream QI NULL out -> E_POINTER");
            CHECK(IStream_QueryInterface(st, &IID_IStream, (void **)g_ro_page) == E_POINTER, "mem stream QI RO out -> E_POINTER");
            CHECK(IStream_QueryInterface(st, &IID_IStream, (void **)g_na_page) == E_POINTER, "mem stream QI NA out -> E_POINTER");
            CHECK(get_refcount((IUnknown *)st) == r0, "mem stream QI bad out did not leak ref");

            void *pv = (void *)(uintptr_t)0xdeadbeef;
            CHECK(IStream_QueryInterface(st, NULL, &pv) == E_POINTER && pv == NULL, "mem stream QI NULL iid");
            pv = (void *)(uintptr_t)0xdeadbeef;
            CHECK(IStream_QueryInterface(st, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "mem stream QI NA iid");
            CHECK(get_refcount((IUnknown *)st) == r0, "mem stream QI bad iid did not leak ref");

            pv = NULL;
            CHECK(IStream_QueryInterface(st, &IID_IStream, &pv) == S_OK && pv == st, "mem stream QI valid");
            if (pv) IUnknown_Release((IUnknown *)pv);
            CHECK(get_refcount((IUnknown *)st) == r0, "mem stream refcount restored");
            IStream_Release(st);
        }
    }

    /* CreateStreamOnHGlobal -> Stream (is_hglobal == true -> NULL out is E_INVALIDARG) */
    {
        IStream *st = NULL;
        HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &st);
        CHECK(hr == S_OK && st != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
        if (st) {
            ULONG r0 = get_refcount((IUnknown *)st);
            CHECK(IStream_QueryInterface(st, &IID_IStream, NULL) == E_INVALIDARG, "hglobal stream QI NULL out -> E_INVALIDARG");
            CHECK(IStream_QueryInterface(st, &IID_IStream, (void **)g_ro_page) == E_POINTER, "hglobal stream QI RO out -> E_POINTER");
            CHECK(IStream_QueryInterface(st, &IID_IStream, (void **)g_na_page) == E_POINTER, "hglobal stream QI NA out -> E_POINTER");
            CHECK(get_refcount((IUnknown *)st) == r0, "hglobal stream QI bad out did not leak ref");
            void *pv = (void *)(uintptr_t)0x1234;
            CHECK(IStream_QueryInterface(st, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "hglobal stream QI NA iid");
            IStream_Release(st);
        }
    }

    /* SHOpenRegStreamW on nonexistent key -> DummyStream */
    if (fnReg) {
        IStream *ds = fnReg(HKEY_CURRENT_USER, L"Software\\TitaniaNoSuchKey_H64_1440", L"NoVal", 0);
        CHECK(ds != NULL, "SHOpenRegStreamW dummy");
        if (ds) {
            CHECK(IStream_QueryInterface(ds, &IID_IStream, NULL) == E_POINTER, "DummyStream QI NULL out");
            CHECK(IStream_QueryInterface(ds, &IID_IStream, (void **)g_ro_page) == E_POINTER, "DummyStream QI RO out");
            CHECK(IStream_QueryInterface(ds, &IID_IStream, (void **)g_na_page) == E_POINTER, "DummyStream QI NA out");
            void *pv = (void *)(uintptr_t)0x1234;
            CHECK(IStream_QueryInterface(ds, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "DummyStream QI NA iid");
            pv = NULL;
            CHECK(IStream_QueryInterface(ds, &IID_IStream, &pv) == S_OK && pv == ds, "DummyStream QI valid");
            IStream_Release(ds);
        }
    }
}

/* 2. mfplat: MediaType::QueryInterface */
static void test_mfplat_qi(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary mfplat");
    if (!mf) return;
    typedef HRESULT (WINAPI *pMFCreateMediaType)(IUnknown **);
    pMFCreateMediaType fnCreate = (pMFCreateMediaType)GetProcAddress(mf, "MFCreateMediaType");
    CHECK(fnCreate != NULL, "MFCreateMediaType export");
    if (!fnCreate) return;

    static const GUID IID_IMFMediaType_ = { 0x44ae0fa8, 0xea31, 0x4109, { 0x8d, 0x2e, 0x4c, 0xae, 0x49, 0x97, 0xc5, 0x55 } };
    static const GUID IID_IMFVideoMediaType_ = { 0xb99f381f, 0xa8f9, 0x47a2, { 0xa5, 0xaf, 0xca, 0x3a, 0x22, 0x5a, 0x38, 0x90 } };
    static const GUID MF_MT_MAJOR_TYPE_ = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
    static const GUID MFMediaType_Video_ = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

    IUnknown *mt = NULL;
    HRESULT hr = fnCreate(&mt);
    CHECK(hr == S_OK && mt != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (!mt) return;

    /* Set MF_MT_MAJOR_TYPE = MFMediaType_Video via IMFAttributes::SetGUID (vtable slot 24) */
    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *pad[21];
        HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);
    } MFA_Vtbl;
    MFA_Vtbl *vt = *(MFA_Vtbl **)mt;
    hr = vt->SetGUID(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Video_);
    CHECK(hr == S_OK, "MediaType SetGUID hr=0x%08lx", (unsigned long)hr);

    ULONG r0 = get_refcount(mt);
    CHECK(IUnknown_QueryInterface(mt, &IID_IMFMediaType_, NULL) == E_POINTER, "MediaType QI NULL out");
    CHECK(IUnknown_QueryInterface(mt, &IID_IMFMediaType_, (void **)g_ro_page) == E_POINTER, "MediaType QI RO out");
    CHECK(IUnknown_QueryInterface(mt, &IID_IMFVideoMediaType_, (void **)g_ro_page) == E_POINTER, "MediaType video QI RO out");
    CHECK(IUnknown_QueryInterface(mt, &IID_IMFVideoMediaType_, (void **)g_na_page) == E_POINTER, "MediaType video QI NA out");
    CHECK(get_refcount(mt) == r0, "MediaType QI bad out did not leak ref");

    void *pv = (void *)(uintptr_t)0x5678;
    CHECK(IUnknown_QueryInterface(mt, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "MediaType QI NA iid");
    pv = NULL;
    CHECK(IUnknown_QueryInterface(mt, &IID_IMFVideoMediaType_, &pv) == S_OK && pv != NULL, "MediaType QI Video valid");
    if (pv) IUnknown_Release((IUnknown *)pv);
    CHECK(get_refcount(mt) == r0, "MediaType refcount restored");
    IUnknown_Release(mt);
}

/* 3. wgi: Factory & FactoryManager QueryInterface */
static void test_wgi_qi(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    if (!combase) return;
    typedef HRESULT (WINAPI *pRoGetActivationFactory)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pWindowsDeleteString)(void *);
    pRoGetActivationFactory fnRo = (pRoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    pWindowsCreateString fnStr = (pWindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    pWindowsDeleteString fnDel = (pWindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    if (!fnRo || !fnStr || !fnDel) return;

    static const GUID IID_IActivationFactory_ = { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    const WCHAR *classes[2] = {
        L"Windows.Gaming.Input.Gamepad",
        L"Windows.Gaming.Input.Custom.GameControllerFactoryManager",
    };
    for (int i = 0; i < 2; i++) {
        void *hs = NULL;
        if (fnStr(classes[i], (UINT32)wcslen(classes[i]), &hs) != S_OK || !hs) continue;
        IUnknown *fac = NULL;
        HRESULT hr = fnRo(hs, &IID_IActivationFactory_, (void **)&fac);
        fnDel(hs);
        CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (!fac) continue;
        CHECK(IUnknown_QueryInterface(fac, &IID_IActivationFactory_, NULL) == E_POINTER, "wgi[%d] QI NULL out", i);
        CHECK(IUnknown_QueryInterface(fac, &IID_IActivationFactory_, (void **)g_ro_page) == E_POINTER, "wgi[%d] QI RO out", i);
        CHECK(IUnknown_QueryInterface(fac, &IID_IActivationFactory_, (void **)g_na_page) == E_POINTER, "wgi[%d] QI NA out", i);
        void *pv = (void *)(uintptr_t)0x9999;
        CHECK(IUnknown_QueryInterface(fac, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "wgi[%d] QI NA iid", i);
        pv = NULL;
        CHECK(IUnknown_QueryInterface(fac, &IID_IActivationFactory_, &pv) == S_OK && pv == fac, "wgi[%d] QI valid", i);
        IUnknown_Release(fac);
    }
}

/* 4. loader_api: GetModuleFileNameA + i386 >4GiB LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) */
static void test_loader_api(void)
{
    SetLastError(0);
    CHECK(GetModuleFileNameA(NULL, NULL, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetModuleFileNameA NULL");
    SetLastError(0);
    CHECK(GetModuleFileNameA(NULL, (LPSTR)g_ro_page, 512) == 0 && GetLastError() == ERROR_NOACCESS, "GetModuleFileNameA RO full");
    SetLastError(0);
    CHECK(GetModuleFileNameA(NULL, (LPSTR)g_ro_page, 4) == 0 && GetLastError() == ERROR_NOACCESS, "GetModuleFileNameA RO trunc");
    SetLastError(0);
    CHECK(GetModuleFileNameA(NULL, (LPSTR)g_na_page, 512) == 0 && GetLastError() == ERROR_NOACCESS, "GetModuleFileNameA NA");
    char modbuf[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, modbuf, sizeof(modbuf));
    CHECK(len > 0 && len < sizeof(modbuf), "GetModuleFileNameA valid len=%lu", (unsigned long)len);

    /* H64-PAR-01: >4 GiB sparse PE datafile must fail on 32-bit instead of truncating st.st_size */
    if (sizeof(void *) == 4) {
        WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
        DWORD dl = GetTempPathW(MAX_PATH, tmpdir);
        CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathW");
        if (dl > 0 && GetTempFileNameW(tmpdir, L"h64", 0, path)) {
            HANDLE fh = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW sparse PE");
            if (fh != INVALID_HANDLE_VALUE) {
                BYTE hdr[0x80];
                memset(hdr, 0, sizeof(hdr));
                hdr[0] = 'M'; hdr[1] = 'Z';
                DWORD pe_off = 0x40;
                memcpy(hdr + 0x3C, &pe_off, 4);
                memcpy(hdr + 0x40, "PE\0\0", 4);
                DWORD wr = 0;
                WriteFile(fh, hdr, sizeof(hdr), &wr, NULL);
                LARGE_INTEGER pos;
                pos.QuadPart = (LONGLONG)0x100010000LL; /* 4 GiB + 64 KiB -> wraps to 64 KiB on 32-bit size_t */
                BOOL sp = SetFilePointerEx(fh, pos, NULL, FILE_BEGIN);
                BYTE tail = 0;
                BOOL wt = sp && WriteFile(fh, &tail, 1, &wr, NULL);
                CloseHandle(fh);
                if (wt) {
                    SetLastError(0);
                    HMODULE hm = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
                    DWORD err = GetLastError();
                    CHECK(hm == NULL && err == ERROR_NOT_ENOUGH_MEMORY,
                          "i386 >4GiB LoadLibraryExW(DATAFILE): hm=%p err=%lu", (void *)hm, (unsigned long)err);
                    if (hm) FreeLibrary(hm);
                }
            }
            DeleteFileW(path);
        }
    }
}

/* 5. file_path: FindFirstFileA */
static void test_find_first_a(void)
{
    WIN32_FIND_DATAA fd;
    SetLastError(0);
    CHECK(FindFirstFileA((LPCSTR)g_na_page, &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileA NA pat");
    SetLastError(0);
    CHECK(FindFirstFileA("C:\\*", (WIN32_FIND_DATAA *)g_ro_page) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileA RO fd");
    SetLastError(0);
    CHECK(FindFirstFileA("NUL", (WIN32_FIND_DATAA *)g_ro_page) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstFileA NUL RO fd");
    HANDLE h = FindFirstFileA("C:\\*", &fd);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstFileA valid");
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
}

/* 6. kernel32_ext: DriveStrings, DllDirectory, MachineType/Wow64, NUMA, PSAPI */
static void test_kernel32_ext(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandle kernel32");

    /* GetLogicalDriveStringsW/A */
    SetLastError(0);
    CHECK(GetLogicalDriveStringsW(256, NULL) == 0 && GetLastError() == ERROR_NOACCESS, "GetLogicalDriveStringsW NULL");
    SetLastError(0);
    CHECK(GetLogicalDriveStringsW(256, (LPWSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetLogicalDriveStringsW RO");
    SetLastError(0);
    CHECK(GetLogicalDriveStringsA(256, NULL) == 0 && GetLastError() == ERROR_NOACCESS, "GetLogicalDriveStringsA NULL");
    SetLastError(0);
    CHECK(GetLogicalDriveStringsA(256, (LPSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetLogicalDriveStringsA RO");
    WCHAR dw[256]; char da[256];
    CHECK(GetLogicalDriveStringsW(256, dw) > 0, "GetLogicalDriveStringsW valid");
    CHECK(GetLogicalDriveStringsA(256, da) > 0, "GetLogicalDriveStringsA valid");

    /* GetDllDirectoryW/A */
    CHECK(SetDllDirectoryW(L"C:\\Windows"), "SetDllDirectoryW");
    SetLastError(0);
    CHECK(GetDllDirectoryW(256, NULL) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryW NULL");
    SetLastError(0);
    CHECK(GetDllDirectoryW(256, (LPWSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryW RO");
    SetLastError(0);
    CHECK(GetDllDirectoryW(2, (LPWSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryW small RO");
    SetLastError(0);
    CHECK(GetDllDirectoryA(256, NULL) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryA NULL");
    SetLastError(0);
    CHECK(GetDllDirectoryA(256, (LPSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryA RO");
    SetLastError(0);
    CHECK(GetDllDirectoryA(2, (LPSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS, "GetDllDirectoryA small RO");
    CHECK(GetDllDirectoryW(256, dw) > 0 && wcscmp(dw, L"C:\\Windows") == 0, "GetDllDirectoryW valid");
    CHECK(GetDllDirectoryA(256, da) > 0 && strcmp(da, "C:\\Windows") == 0, "GetDllDirectoryA valid");
    SetDllDirectoryW(NULL);

    /* IsWow64GuestMachineSupported & GetMachineTypeAttributes */
    typedef HRESULT (WINAPI *pIsWow64Guest)(USHORT, BOOL *);
    typedef HRESULT (WINAPI *pGetMachAttr)(USHORT, int *);
    pIsWow64Guest fnWow = (pIsWow64Guest)GetProcAddress(k32, "IsWow64GuestMachineSupported");
    pGetMachAttr fnAttr = (pGetMachAttr)GetProcAddress(k32, "GetMachineTypeAttributes");
    if (fnWow) {
        BOOL sup = FALSE;
        CHECK(fnWow(0x14C, NULL) == E_INVALIDARG, "IsWow64GuestMachineSupported NULL");
        CHECK(fnWow(0x14C, (BOOL *)g_ro_page) == E_POINTER, "IsWow64GuestMachineSupported RO");
        CHECK(fnWow(0x14C, &sup) == S_OK, "IsWow64GuestMachineSupported valid");
    }
    if (fnAttr) {
        int attr = 0;
        CHECK(fnAttr(0x8664, NULL) == E_INVALIDARG, "GetMachineTypeAttributes NULL");
        CHECK(fnAttr(0x8664, (int *)g_ro_page) == E_POINTER, "GetMachineTypeAttributes RO");
        CHECK(fnAttr(0x8664, &attr) == S_OK && attr != 0, "GetMachineTypeAttributes valid");
    }

    /* NUMA functions */
    ULONG hi = 0;
    SetLastError(0);
    CHECK(!GetNumaHighestNodeNumber((ULONG *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNumaHighestNodeNumber RO");
    CHECK(GetNumaHighestNodeNumber(&hi), "GetNumaHighestNodeNumber valid");

    UCHAR n8 = 0;
    SetLastError(0);
    CHECK(!GetNumaProcessorNode(0, (UCHAR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNumaProcessorNode RO");
    SetLastError(0);
    CHECK(!GetNumaProcessorNode(255, (UCHAR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNumaProcessorNode bad cpu RO");
    CHECK(GetNumaProcessorNode(0, &n8), "GetNumaProcessorNode valid");

    typedef BOOL (WINAPI *pGetNumaProcNodeEx)(PPROCESSOR_NUMBER, PUSHORT);
    pGetNumaProcNodeEx fnNodeEx = (pGetNumaProcNodeEx)GetProcAddress(k32, "GetNumaProcessorNodeEx");
    if (fnNodeEx) {
        PROCESSOR_NUMBER pn = { 0, 0, 0 };
        USHORT n16 = 0;
        SetLastError(0);
        CHECK(!fnNodeEx((PPROCESSOR_NUMBER)g_na_page, &n16) && GetLastError() == ERROR_NOACCESS, "GetNumaProcessorNodeEx NA pn");
        SetLastError(0);
        CHECK(!fnNodeEx(&pn, (PUSHORT)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNumaProcessorNodeEx RO out");
        CHECK(fnNodeEx(&pn, &n16), "GetNumaProcessorNodeEx valid");
    }

    ULONGLONG mask = 0;
    SetLastError(0);
    CHECK(!GetNumaNodeProcessorMask(0, (PULONGLONG)g_ro_page) && GetLastError() == ERROR_NOACCESS, "GetNumaNodeProcessorMask RO");
    CHECK(GetNumaNodeProcessorMask(0, &mask) && mask != 0, "GetNumaNodeProcessorMask valid");

    /* PSAPI / K32* */
    HANDLE me = GetCurrentProcess();
    SetLastError(0);
    CHECK(K32GetProcessImageFileNameW(me, (LPWSTR)g_ro_page, 256) == 0 && GetLastError() == ERROR_NOACCESS, "K32GetProcessImageFileNameW RO");
    SetLastError(0);
    CHECK(K32GetProcessImageFileNameA(me, (LPSTR)g_ro_page, 256) == 0 && GetLastError() == ERROR_NOACCESS, "K32GetProcessImageFileNameA RO");
    CHECK(K32GetProcessImageFileNameW(me, dw, 256) > 0, "K32GetProcessImageFileNameW valid");
    CHECK(K32GetProcessImageFileNameA(me, da, 256) > 0, "K32GetProcessImageFileNameA valid");

    DWORD needed = 0;
    HMODULE mods[16];
    CHECK(!K32EnumProcessModules(me, (HMODULE *)g_ro_page, sizeof(mods), &needed), "K32EnumProcessModules RO mods");
    CHECK(!K32EnumProcessModules(me, mods, sizeof(mods), (DWORD *)g_ro_page), "K32EnumProcessModules RO needed");
    CHECK(K32EnumProcessModules(me, mods, sizeof(mods), &needed) && needed >= sizeof(HMODULE), "K32EnumProcessModules valid");

    MODULEINFO mi;
    CHECK(!K32GetModuleInformation(me, NULL, (LPMODULEINFO)g_ro_page, sizeof(mi)), "K32GetModuleInformation RO");
    CHECK(K32GetModuleInformation(me, NULL, &mi, sizeof(mi)) && mi.SizeOfImage > 0, "K32GetModuleInformation valid");

    DWORD pids[16];
    CHECK(!K32EnumProcesses((DWORD *)g_ro_page, sizeof(pids), &needed), "K32EnumProcesses RO pids");
    CHECK(!K32EnumProcesses(pids, sizeof(pids), (DWORD *)g_ro_page), "K32EnumProcesses RO needed");
    CHECK(K32EnumProcesses(pids, sizeof(pids), &needed) && needed >= sizeof(DWORD), "K32EnumProcesses valid");

    PROCESS_MEMORY_COUNTERS pmc;
    CHECK(!K32GetProcessMemoryInfo(me, (PROCESS_MEMORY_COUNTERS *)g_ro_page, sizeof(pmc)), "K32GetProcessMemoryInfo RO");
    CHECK(K32GetProcessMemoryInfo(me, &pmc, sizeof(pmc)), "K32GetProcessMemoryInfo valid");

    PERFORMANCE_INFORMATION pi;
    SetLastError(0);
    CHECK(!K32GetPerformanceInfo((PPERFORMANCE_INFORMATION)g_ro_page, sizeof(pi)) && GetLastError() == ERROR_NOACCESS, "K32GetPerformanceInfo RO");
    CHECK(K32GetPerformanceInfo(&pi, sizeof(pi)) && pi.PageSize == 4096, "K32GetPerformanceInfo valid");

    void *exe_base = (void *)GetModuleHandleW(NULL);
    SetLastError(0);
    CHECK(K32GetMappedFileNameW(me, exe_base, (LPWSTR)g_ro_page, 256) == 0 && GetLastError() == ERROR_NOACCESS, "K32GetMappedFileNameW RO");
    SetLastError(0);
    CHECK(K32GetMappedFileNameA(me, exe_base, (LPSTR)g_ro_page, 256) == 0 && GetLastError() == ERROR_NOACCESS, "K32GetMappedFileNameA RO");
    CHECK(K32GetMappedFileNameW(me, exe_base, dw, 256) > 0, "K32GetMappedFileNameW valid");
    CHECK(K32GetMappedFileNameA(me, exe_base, da, 256) > 0, "K32GetMappedFileNameA valid");
}

/* 7. security & security_access */
static void test_security_and_hwprofile(void)
{
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    SetLastError(0);
    CHECK(!AllocateAndInitializeSid((PSID_IDENTIFIER_AUTHORITY)g_na_page, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sid) && GetLastError() == ERROR_NOACCESS,
          "AllocateAndInitializeSid NA auth");
    SetLastError(0);
    CHECK(!AllocateAndInitializeSid(&nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, (PSID *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "AllocateAndInitializeSid RO out");
    CHECK(AllocateAndInitializeSid(&nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sid) && sid != NULL, "AllocateAndInitializeSid valid");

    LPWSTR ws = NULL;
    LPSTR as = NULL;
    SetLastError(0);
    CHECK(!ConvertSidToStringSidW(sid, (LPWSTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "ConvertSidToStringSidW RO");
    SetLastError(0);
    CHECK(!ConvertSidToStringSidA(sid, (LPSTR *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "ConvertSidToStringSidA RO");
    CHECK(ConvertSidToStringSidW(sid, &ws) && ws && wcscmp(ws, L"S-1-5-18") == 0, "ConvertSidToStringSidW valid");
    CHECK(ConvertSidToStringSidA(sid, &as) && as && strcmp(as, "S-1-5-18") == 0, "ConvertSidToStringSidA valid");
    if (ws) LocalFree(ws);
    if (as) LocalFree(as);

    BYTE sbuf[68];
    CHECK(!InitializeSid(g_ro_page, &nt_auth, 1) && GetLastError() == ERROR_NOACCESS, "InitializeSid RO");
    CHECK(InitializeSid(sbuf, &nt_auth, 1), "InitializeSid valid");
    *GetSidSubAuthority(sbuf, 0) = 18;
    CHECK(EqualSid(sid, sbuf), "EqualSid valid");
    CHECK(!EqualSid(sid, g_na_page), "EqualSid NA");
    CHECK(EqualPrefixSid(sid, sbuf), "EqualPrefixSid valid");
    CHECK(!EqualPrefixSid(sid, g_na_page), "EqualPrefixSid NA");

    /* CopySid including overlap */
    BYTE cbuf[68];
    CHECK(!CopySid(sizeof(cbuf), g_ro_page, sid) && GetLastError() == ERROR_NOACCESS, "CopySid RO dst");
    CHECK(CopySid(sizeof(cbuf), cbuf, sid) && EqualSid(cbuf, sid), "CopySid valid");
    CHECK(CopySid(sizeof(cbuf) - 4, cbuf + 4, cbuf) && EqualSid(cbuf + 4, sid), "CopySid overlap");

    DWORD cb = sizeof(cbuf);
    CHECK(!CreateWellKnownSid(WinWorldSid, NULL, g_ro_page, &cb) && GetLastError() == ERROR_NOACCESS, "CreateWellKnownSid RO");
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, cbuf, &cb), "CreateWellKnownSid valid");

    /* GetCurrentHwProfileA/W */
    HW_PROFILE_INFOA hpa;
    HW_PROFILE_INFOW hpw;
    CHECK(!GetCurrentHwProfileA((LPHW_PROFILE_INFOA)g_ro_page), "GetCurrentHwProfileA RO");
    CHECK(!GetCurrentHwProfileW((LPHW_PROFILE_INFOW)g_ro_page), "GetCurrentHwProfileW RO");
    CHECK(GetCurrentHwProfileA(&hpa) && hpa.szHwProfileGuid[0] == '{', "GetCurrentHwProfileA valid");
    CHECK(GetCurrentHwProfileW(&hpw) && hpw.szHwProfileGuid[0] == L'{', "GetCurrentHwProfileW valid");

    if (sid) FreeSid(sid);
}

/* 8. comdlg/shell32: ILClone */
static void test_ilclone(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary shell32");
    if (!sh32) return;
    typedef void *(WINAPI *pILClone)(const void *);
    typedef void *(WINAPI *pILCreateFromPathW)(LPCWSTR);
    pILClone fnClone = (pILClone)GetProcAddress(sh32, "ILClone");
    pILCreateFromPathW fnCreate = (pILCreateFromPathW)GetProcAddress(sh32, "ILCreateFromPathW");
    CHECK(fnClone != NULL && fnCreate != NULL, "shell32 ILClone/ILCreateFromPathW");
    if (!fnClone || !fnCreate) return;

    CHECK(fnClone(g_na_page) == NULL, "ILClone NA -> NULL");
    void *pidl = fnCreate(L"C:\\");
    CHECK(pidl != NULL, "ILCreateFromPathW C:\\");
    if (pidl) {
        void *cl = fnClone(pidl);
        CHECK(cl != NULL, "ILClone valid");
        if (cl) CoTaskMemFree(cl);
        CoTaskMemFree(pidl);
    }
}

/* 9. crypto: SystemFunction001/002/003/006/007/008/010 */
static void test_crypto_sf(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32");
    if (!adv) return;

    typedef NTSTATUS (WINAPI *pSF001)(const BYTE *, const BYTE *, BYTE *);
    typedef NTSTATUS (WINAPI *pSF003)(const BYTE *, BYTE *);
    typedef NTSTATUS (WINAPI *pSF006)(const char *, BYTE *);
    typedef NTSTATUS (WINAPI *pSF007)(const US_ *, BYTE *);
    typedef NTSTATUS (WINAPI *pSF008)(const BYTE *, const BYTE *, BYTE *);
    typedef NTSTATUS (WINAPI *pSF010)(void *, const BYTE *, BYTE *);

    pSF001 sf001 = (pSF001)GetProcAddress(adv, "SystemFunction001");
    pSF001 sf002 = (pSF001)GetProcAddress(adv, "SystemFunction002");
    pSF003 sf003 = (pSF003)GetProcAddress(adv, "SystemFunction003");
    pSF006 sf006 = (pSF006)GetProcAddress(adv, "SystemFunction006");
    pSF007 sf007 = (pSF007)GetProcAddress(adv, "SystemFunction007");
    pSF008 sf008 = (pSF008)GetProcAddress(adv, "SystemFunction008");
    pSF010 sf010 = (pSF010)GetProcAddress(adv, "SystemFunction010");
    CHECK(sf001 && sf002 && sf003 && sf006 && sf007 && sf008 && sf010, "SystemFunction* exports");
    if (!sf001 || !sf002 || !sf003 || !sf006 || !sf007 || !sf008 || !sf010) return;

    const BYTE key[7] = { 1, 2, 3, 4, 5, 6, 7 };
    const BYTE plain[8] = { 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H' };
    BYTE enc[8], dec[8], hash[16], resp[24];

    CHECK(sf001(plain, key, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF001 RO out");
    CHECK(sf001(plain, key, enc) == 0, "SF001 valid");
    CHECK(sf002(enc, key, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF002 RO out");
    CHECK(sf002(enc, key, dec) == 0 && memcmp(dec, plain, 8) == 0, "SF002 roundtrip");
    CHECK(sf003(key, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF003 RO out");
    CHECK(sf003(key, enc) == 0, "SF003 valid");
    CHECK(sf006("PASSWORD", (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF006 RO out");
    CHECK(sf006("PASSWORD", hash) == 0, "SF006 valid");

    /* SystemFunction007: empty MD4 known vector + >256-byte dynamic TryBuf staging + bad pointers */
    static const BYTE md4_empty[16] = {
        0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31,
        0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0
    };
    US_ empty_us = { 0, 0, NULL };
    CHECK(sf007(&empty_us, hash) == 0 && memcmp(hash, md4_empty, 16) == 0, "SF007 empty MD4 vector");
    US_ bad_us = { 16, 16, (WCHAR *)g_na_page };
    CHECK(sf007(&bad_us, hash) == (NTSTATUS)0xC0000001L, "SF007 NA buffer");
    CHECK(sf007((const US_ *)g_na_page, hash) == (NTSTATUS)0xC0000001L, "SF007 NA struct");
    CHECK(sf007(&empty_us, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF007 RO hash");

    WCHAR big_pw[300];
    for (int i = 0; i < 300; i++) big_pw[i] = (WCHAR)('A' + (i % 26));
    US_ big_us = { (USHORT)(300 * sizeof(WCHAR)), (USHORT)(300 * sizeof(WCHAR)), big_pw };
    BYTE h1[16], h2[16];
    CHECK(sf007(&big_us, h1) == 0 && sf007(&big_us, h2) == 0 && memcmp(h1, h2, 16) == 0, "SF007 >256B dynamic staging");

    CHECK(sf008(plain, hash, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF008 RO out");
    CHECK(sf008(plain, hash, resp) == 0, "SF008 valid");
    CHECK(sf010(NULL, hash, (BYTE *)g_ro_page) == (NTSTATUS)0xC0000001L, "SF010 RO out");
    CHECK(sf010(NULL, hash, h1) == 0, "SF010 valid");
}

/* 10. Concurrent VirtualProtect TOCTOU stress on fixed sites */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flip_worker(void *arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD oldp = 0;
    int i = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, (i++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS, &oldp);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_toctou_race(void)
{
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc race page");
    if (!pg) return;

    HMODULE adv = GetModuleHandleA("advapi32.dll");
    HMODULE sh32 = GetModuleHandleA("shell32.dll");
    typedef NTSTATUS (WINAPI *pSF007)(const US_ *, BYTE *);
    typedef void *(WINAPI *pILClone)(const void *);
    pSF007 sf007 = adv ? (pSF007)GetProcAddress(adv, "SystemFunction007") : NULL;
    pILClone ilclone = sh32 ? (pILClone)GetProcAddress(sh32, "ILClone") : NULL;

    /* Prepare a valid small PIDL at offset 512 (2-byte item + 2-byte terminator) */
    BYTE *pidl_mem = (BYTE *)pg + 512;
    USHORT cb_item = 6, cb_end = 0;
    memcpy(pidl_mem, &cb_item, 2);
    memcpy(pidl_mem + 2, "AB\0\0", 4);
    memcpy(pidl_mem + 6, &cb_end, 2);

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    AllocateAndInitializeSid(&nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sid);

    IStream *st = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &st);

    FlipCtx fc = { pg, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_worker, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread flip_worker");

    for (int i = 0; i < 400; i++) {
        if (sf007) {
            US_ us = { 64, 64, (WCHAR *)pg };
            BYTE out[16];
            (void)sf007(&us, out);
            US_ us_big = { 400, 400, (WCHAR *)pg };
            (void)sf007(&us_big, (BYTE *)pg + 1024);
        }
        if (ilclone) {
            void *c = ilclone(pidl_mem);
            if (c) CoTaskMemFree(c);
        }
        if (sid) {
            (void)CopySid(64, (BYTE *)pg + 2048, sid);
            PSID s2 = NULL;
            if (AllocateAndInitializeSid(&nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, (PSID *)pg)) {
                /* Wait: pg may flip to NOACCESS right after; only free via local copy */
            }
            (void)s2;
        }
        (void)GetLogicalDriveStringsW(128, (LPWSTR)((BYTE *)pg + 2560));
        (void)GetCurrentHwProfileA((LPHW_PROFILE_INFOA)((BYTE *)pg + 3072));
        PERFORMANCE_INFORMATION pi_local;
        (void)K32GetPerformanceInfo((PPERFORMANCE_INFORMATION)((BYTE *)pg + 3584), sizeof(pi_local));
        if (st) {
            void *out_pv = NULL;
            HRESULT hr = IStream_QueryInterface(st, &IID_IStream, (void **)((BYTE *)pg + 128));
            if (hr == S_OK) {
                /* release our ref; st itself is valid regardless of pg flipping */
                IStream_Release(st);
            }
            (void)out_pv;
        }
    }

    InterlockedExchange(&fc.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    /* Note: if AllocateAndInitializeSid succeeded on the last race iter and wrote a PSID into pg, free it cleanly */
    if (st) IStream_Release(st);
    if (sid) FreeSid(sid);
    VirtualFree(pg, 0, MEM_RELEASE);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();
    test_shlwapi_qi();
    test_mfplat_qi();
    test_wgi_qi();
    test_loader_api();
    test_find_first_a();
    test_kernel32_ext();
    test_security_and_hwprofile();
    test_ilclone();
    test_crypto_sf();
    test_toctou_race();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H64_P0_AV2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    puts("TEST_H64_P0_AV2_1440 OK");
    return 0;
}
