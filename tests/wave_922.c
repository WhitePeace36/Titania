/* Wave 922: setupapi + cfgmgr32 + dbghelp + version + cabinet Win11 10.0.26100
 * conformance & Matrix OK->EXC zero-kill regression tests. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pExtract_t)(void *psess, const char *szCabName);
typedef BOOL (WINAPI *pSetupDiGetDeviceInterfacePropertyW_t)(
    HDEVINFO, PSP_DEVICE_INTERFACE_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD);
typedef BOOL (WINAPI *pSetupDiSetDeviceInterfacePropertyW_t)(
    HDEVINFO, PSP_DEVICE_INTERFACE_DATA, const DEVPROPKEY *, DEVPROPTYPE, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *pSetupDiGetDevicePropertyW_t)(
    HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD);
typedef BOOL (WINAPI *pSetupDiSetDevicePropertyW_t)(
    HDEVINFO, PSP_DEVINFO_DATA, const DEVPROPKEY *, DEVPROPTYPE, const BYTE *, DWORD, DWORD);

static void test_cabinet_extract(void)
{
    HMODULE hcab = LoadLibraryA("cabinet.dll");
    CHECK(hcab != NULL, "LoadLibraryA(cabinet.dll) failed: %lu", GetLastError());
    if (!hcab) return;
    pExtract_t fn = (pExtract_t)GetProcAddress(hcab, "Extract");
    CHECK(fn != NULL, "GetProcAddress(Extract) failed");
    if (!fn) return;

    BYTE sess[1024];
    memset(sess, 0, sizeof(sess));
    /* Win11 26100: empty path -> HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) = 0x80070003 */
    HRESULT hr = fn(sess, "");
    CHECK(hr == (HRESULT)0x80070003, "Extract(\"\") expected 0x80070003, got 0x%08lx", (unsigned long)hr);

    /* Win11 26100: nonexistent file in existing dir -> 0x80070002 (ERROR_FILE_NOT_FOUND) */
    char tmpdir[MAX_PATH], missing[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(missing, sizeof(missing), "%s\\w922_nonexistent_file.cab", tmpdir);
    DeleteFileA(missing);
    memset(sess, 0, sizeof(sess));
    hr = fn(sess, missing);
    CHECK(hr == (HRESULT)0x80070002, "Extract(missing_in_existing_dir) expected 0x80070002, got 0x%08lx", (unsigned long)hr);

    /* Nonexistent parent directory -> 0x80070003 (ERROR_PATH_NOT_FOUND) */
    snprintf(missing, sizeof(missing), "%s\\w922_no_such_dir_xyz\\missing.cab", tmpdir);
    memset(sess, 0, sizeof(sess));
    hr = fn(sess, missing);
    CHECK(hr == (HRESULT)0x80070003, "Extract(missing_parent_dir) expected 0x80070003, got 0x%08lx", (unsigned long)hr);
}

/* Matrix OK->EXC zero-kill probes (must NOT raise AV / must return cleanly) */
static void test_matrix_ok_probes(void)
{
    /* dbghelp.dll */
    CHECK(ImagehlpApiVersionEx(NULL) != NULL, "ImagehlpApiVersionEx(NULL) returned NULL");
    CHECK(!MakeSureDirectoryPathExists(NULL), "MakeSureDirectoryPathExists(NULL) succeeded");
    CHECK(SymEnumSymbolsW(NULL, 0, NULL, NULL, NULL), "SymEnumSymbolsW(NULL,...) expected TRUE (Win11 26100)");
    CHECK(!StackWalk(IMAGE_FILE_MACHINE_I386, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
          "StackWalk(NULL,...) succeeded");

    /* setupapi.dll INF/setup probes */
    SetLastError(0xdeadbeef);
    SetupCloseInfFile(NULL);
    CHECK(GetLastError() == 0xdeadbeef, "SetupCloseInfFile(NULL) expected GLE unchanged (Win11 26100), got %lu", GetLastError());

    CHECK(SetupOpenInfFileA(NULL, NULL, INF_STYLE_WIN4, NULL) == INVALID_HANDLE_VALUE, "SetupOpenInfFileA(NULL) succeeded");
    CHECK(SetupOpenInfFileW(NULL, NULL, INF_STYLE_WIN4, NULL) == INVALID_HANDLE_VALUE, "SetupOpenInfFileW(NULL) succeeded");
    CHECK(!SetupFindFirstLineA(INVALID_HANDLE_VALUE, NULL, NULL, NULL), "SetupFindFirstLineA(INVALID) succeeded");
    CHECK(SetupGetLineCountA(INVALID_HANDLE_VALUE, NULL) == -1, "SetupGetLineCountA(INVALID) != -1");
    CHECK(SetupGetLineCountW(INVALID_HANDLE_VALUE, NULL) == -1, "SetupGetLineCountW(INVALID) != -1");
    CHECK(!SetupGetLineByIndexA(INVALID_HANDLE_VALUE, NULL, 0, NULL), "SetupGetLineByIndexA(INVALID) succeeded");
    CHECK(!SetupGetLineByIndexW(INVALID_HANDLE_VALUE, NULL, 0, NULL), "SetupGetLineByIndexW(INVALID) succeeded");
    CHECK(!SetupGetLineTextA(NULL, INVALID_HANDLE_VALUE, NULL, NULL, NULL, 0, NULL), "SetupGetLineTextA(NULL) succeeded");
    CHECK(!SetupGetLineTextW(NULL, INVALID_HANDLE_VALUE, NULL, NULL, NULL, 0, NULL), "SetupGetLineTextW(NULL) succeeded");
    CHECK(!SetupQueryInfFileInformationA(NULL, 0, NULL, 0, NULL), "SetupQueryInfFileInformationA(NULL) succeeded");
    CHECK(!SetupQueryInfFileInformationW(NULL, 0, NULL, 0, NULL), "SetupQueryInfFileInformationW(NULL) succeeded");
    CHECK(!SetupQueryInfVersionInformationA(NULL, 0, NULL, NULL, 0, NULL), "SetupQueryInfVersionInformationA(NULL) succeeded");
    CHECK(!SetupQueryInfVersionInformationW(NULL, 0, NULL, NULL, 0, NULL), "SetupQueryInfVersionInformationW(NULL) succeeded");
    SetupTermDefaultQueueCallback(NULL);
    CHECK(SetupDecompressOrCopyFileA(NULL, NULL, NULL) != 0, "SetupDecompressOrCopyFileA(NULL) returned 0");
    CHECK(SetupDecompressOrCopyFileW(NULL, NULL, NULL) != 0, "SetupDecompressOrCopyFileW(NULL) returned 0");

    /* setupapi.dll SetupDi* probes */
    CHECK(!SetupDiClassNameFromGuidA(NULL, NULL, 0, NULL), "SetupDiClassNameFromGuidA(NULL) succeeded");
    CHECK(!SetupDiClassNameFromGuidW(NULL, NULL, 0, NULL), "SetupDiClassNameFromGuidW(NULL) succeeded");
    CHECK(!SetupDiGetClassDescriptionA(NULL, NULL, 0, NULL), "SetupDiGetClassDescriptionA(NULL) succeeded");
    CHECK(!SetupDiGetClassDescriptionW(NULL, NULL, 0, NULL), "SetupDiGetClassDescriptionW(NULL) succeeded");
    CHECK(SetupDiOpenClassRegKey(NULL, KEY_READ) != INVALID_HANDLE_VALUE || GetLastError() != 0,
          "SetupDiOpenClassRegKey(NULL) unexpected");
    CHECK(!SetupDiGetClassImageList(NULL), "SetupDiGetClassImageList(NULL) succeeded");
    CHECK(!SetupDiDestroyClassImageList(NULL), "SetupDiDestroyClassImageList(NULL) succeeded");
    CHECK(!SetupDiGetClassImageIndex(NULL, NULL, NULL), "SetupDiGetClassImageIndex(NULL) succeeded");
    CHECK(SetupDiLoadClassIcon(NULL, NULL, NULL), "SetupDiLoadClassIcon(NULL) expected TRUE (Win11 26100)");
    CHECK(!SetupDiGetClassBitmapIndex(NULL, NULL), "SetupDiGetClassBitmapIndex(NULL) succeeded");
    CHECK(!SetupDiBuildClassInfoList(0, NULL, 0, NULL), "SetupDiBuildClassInfoList(NULL) succeeded");
    CHECK(!SetupDiClassGuidsFromNameA(NULL, NULL, 0, NULL), "SetupDiClassGuidsFromNameA(NULL) succeeded");
    CHECK(!SetupDiClassGuidsFromNameW(NULL, NULL, 0, NULL), "SetupDiClassGuidsFromNameW(NULL) succeeded");
    CHECK(!SetupDiGetINFClassA(NULL, NULL, NULL, 0, NULL), "SetupDiGetINFClassA(NULL) succeeded");
    CHECK(!SetupDiGetINFClassW(NULL, NULL, NULL, 0, NULL), "SetupDiGetINFClassW(NULL) succeeded");
}

static DWORD g_cb_mask = 0;
static BOOL CALLBACK minidump_cb(PVOID param, const PMINIDUMP_CALLBACK_INPUT in, PMINIDUMP_CALLBACK_OUTPUT out)
{
    (void)param;
    if (in && in->CallbackType < 32)
        g_cb_mask |= (1u << in->CallbackType);
    if (out && in && in->CallbackType == ModuleCallback)
        out->ModuleWriteFlags = ModuleWriteModule | ModuleWriteCodeSegs;
    return TRUE;
}

static void test_dbghelp(void)
{
    /* Search path default includes _NT_SYMBOL_PATH & _NT_ALT_SYMBOL_PATH */
    SetEnvironmentVariableA("_NT_SYMBOL_PATH", "C:\\w922_sym1");
    SetEnvironmentVariableA("_NT_ALT_SYMBOL_PATH", "C:\\w922_sym2");
    HANDLE proc = (HANDLE)(ULONG_PTR)0x92201u;
    CHECK(SymInitialize(proc, NULL, FALSE), "SymInitialize failed: %lu", GetLastError());
    char spath[1024] = "";
    CHECK(SymGetSearchPath(proc, spath, sizeof(spath)), "SymGetSearchPath failed");
    CHECK(strstr(spath, "C:\\w922_sym1") != NULL, "SearchPath missing _NT_SYMBOL_PATH: %s", spath);
    CHECK(strstr(spath, "C:\\w922_sym2") != NULL, "SearchPath missing _NT_ALT_SYMBOL_PATH: %s", spath);

    /* SymLoadModuleEx + overlap replacement + SymAddSymbol SYMFLAG_VIRTUAL */
    DWORD64 b1 = SymLoadModuleExW(proc, NULL, L"w922_mod_a.dll", L"mod_a", 0x10000000ull, 0x20000, NULL, SLMFLAG_VIRTUAL);
    CHECK(b1 == 0x10000000ull, "SymLoadModuleExW #1 returned 0x%llx", (unsigned long long)b1);
    /* Overlapping base replaces module */
    DWORD64 b2 = SymLoadModuleExW(proc, NULL, L"w922_mod_b.dll", L"mod_b", 0x10010000ull, 0x20000, NULL, SLMFLAG_VIRTUAL);
    CHECK(b2 == 0x10010000ull, "SymLoadModuleExW overlap returned 0x%llx", (unsigned long long)b2);
    CHECK(SymAddSymbolW(proc, b2, L"w922_virt_sym", b2 + 0x100, 0x40, 0), "SymAddSymbolW failed: %lu", GetLastError());

    BYTE sbuf[sizeof(SYMBOL_INFOW) + 256];
    memset(sbuf, 0, sizeof(sbuf));
    SYMBOL_INFOW *si = (SYMBOL_INFOW *)sbuf;
    si->SizeOfStruct = sizeof(SYMBOL_INFOW);
    si->MaxNameLen = 128;
    CHECK(SymFromNameW(proc, L"mod_b!w922_virt_sym", si), "SymFromNameW(alias!sym) failed: %lu", GetLastError());
    CHECK(si->Address == b2 + 0x100, "SymFromNameW wrong addr: 0x%llx", (unsigned long long)si->Address);
    CHECK((si->Flags & SYMFLAG_VIRTUAL) != 0, "SymFromNameW missing SYMFLAG_VIRTUAL: 0x%lx", si->Flags);
    CHECK(si->Size == 0x40, "SymFromNameW wrong size: %lu", si->Size);

    /* SymCleanup */
    CHECK(SymCleanup(proc), "SymCleanup failed");
    SetEnvironmentVariableA("_NT_SYMBOL_PATH", NULL);
    SetEnvironmentVariableA("_NT_ALT_SYMBOL_PATH", NULL);

    /* MiniDumpWriteDump with callback & MiniDumpWithCodeSegs */
    char tmpdir[MAX_PATH], dmp_path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(dmp_path, sizeof(dmp_path), "%s\\w922_test.dmp", tmpdir);
    HANDLE hf = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(dmp) failed: %lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        g_cb_mask = 0;
        MINIDUMP_CALLBACK_INFORMATION cbi;
        cbi.CallbackRoutine = minidump_cb;
        cbi.CallbackParam = NULL;
        BOOL ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hf,
                                    (MINIDUMP_TYPE)(MiniDumpNormal | MiniDumpWithCodeSegs),
                                    NULL, NULL, &cbi);
        CHECK(ok, "MiniDumpWriteDump failed: %lu", GetLastError());
        /* Key Win11 callback types: ModuleCallback (0), ThreadCallback (1), IncludeThreadCallback (3), IncludeModuleCallback (4), MemoryCallback (5) */
        CHECK((g_cb_mask & ((1u << 0) | (1u << 1) | (1u << 3) | (1u << 4))) == ((1u << 0) | (1u << 1) | (1u << 3) | (1u << 4)),
              "MiniDump callback mask missing expected bits: 0x%lx", g_cb_mask);
        DWORD fsz = GetFileSize(hf, NULL);
        CHECK(fsz > 256, "MiniDump file too small: %lu", fsz);
        CloseHandle(hf);
        DeleteFileA(dmp_path);
    }
}

static void test_setupapi_devinst(void)
{
    static const GUID test_cls = { 0x6a55b5a4, 0x3f65, 0x11db, { 0xb7, 0x04, 0x00, 0x11, 0x95, 0x5c, 0x2b, 0x99 } };
    static const GUID test_ifc = { 0xdeadbeef, 0x3f65, 0x11db, { 0xb7, 0x04, 0x00, 0x11, 0x95, 0x5c, 0x2b, 0x99 } };
    static const GUID net_cls  = { 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };

    /* Net class is built-in */
    GUID guids[4];
    DWORD req = 0;
    CHECK(SetupDiClassGuidsFromNameA("Net", guids, 4, &req) && req >= 1 && IsEqualGUID(&guids[0], &net_cls),
          "SetupDiClassGuidsFromNameA(Net) failed (req=%lu, err=%lu)", req, GetLastError());

    /* SetupDiGetINFClass missing file -> ERROR_FILE_NOT_FOUND even with empty buf */
    GUID ig;
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetINFClassA("C:\\w922_no_such_inf_file.inf", &ig, NULL, 0, NULL),
          "SetupDiGetINFClassA(missing) succeeded");
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "SetupDiGetINFClassA(missing) expected 2, got %lu", GetLastError());

    /* SetupDiCreateDeviceInfo -> Phantom=1 & lowercase ClassGUID; Register removes Phantom; OpenDeviceInfo validates ID & clears GLE */
    HDEVINFO set = SetupDiCreateDeviceInfoList(&test_cls, NULL);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList failed");
    if (set == INVALID_HANDLE_VALUE) return;

    SP_DEVINFO_DATA dev = { sizeof(dev) };
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiOpenDeviceInfoA(set, "Root\\ONLY_TWO", NULL, 0, &dev), "OpenDeviceInfo(invalid ID) succeeded");
    CHECK(GetLastError() == ERROR_INVALID_DEVINST_NAME, "OpenDeviceInfo(invalid ID) expected 0xe0000205, got 0x%lx", GetLastError());

    CHECK(SetupDiCreateDeviceInfoA(set, "Root\\W922_DEV\\0000", &test_cls, "W922 Test Dev", NULL, 0, &dev),
          "SetupDiCreateDeviceInfoA failed: 0x%lx", GetLastError());

    HKEY ek = NULL;
    LONG lr = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\W922_DEV\\0000", 0, KEY_READ, &ek);
    CHECK(lr == ERROR_SUCCESS, "Enum key not created by CreateDeviceInfo: %ld", lr);
    if (lr == ERROR_SUCCESS) {
        DWORD ph = 0, pt = 0, psz = sizeof(ph);
        lr = RegQueryValueExA(ek, "Phantom", NULL, &pt, (BYTE *)&ph, &psz);
        CHECK(lr == ERROR_SUCCESS && pt == REG_DWORD && ph == 1, "Phantom check failed: lr=%ld pt=%lu ph=%lu", lr, pt, ph);

        /* Unregistered device: OpenDevRegKey -> ERROR_DEVINFO_NOT_REGISTERED */
        SetLastError(0xdeadbeef);
        CHECK(SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_DEVINFO_NOT_REGISTERED,
              "Unregistered OpenDevRegKey expected ERROR_DEVINFO_NOT_REGISTERED, got 0x%lx", GetLastError());

        CHECK(SetupDiRegisterDeviceInfo(set, &dev, 0, NULL, NULL, NULL), "SetupDiRegisterDeviceInfo failed: 0x%lx", GetLastError());
        psz = sizeof(ph);
        lr = RegQueryValueExA(ek, "Phantom", NULL, NULL, (BYTE *)&ph, &psz);
        CHECK(lr == ERROR_FILE_NOT_FOUND, "Phantom not cleared after Register: lr=%ld", lr);
        RegCloseKey(ek);
    }

    /* Registered custom device without driver key has no SPDRP_DRIVER */
    char drvbuf[128];
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceRegistryPropertyA(set, &dev, SPDRP_DRIVER, NULL, (BYTE *)drvbuf, sizeof(drvbuf), NULL),
          "SPDRP_DRIVER unexpectedly succeeded before CreateDevRegKey");

    /* OpenDeviceInfo clears GLE on success */
    HDEVINFO set2 = SetupDiCreateDeviceInfoList(&test_cls, NULL);
    SP_DEVINFO_DATA dev2 = { sizeof(dev2) };
    SetLastError(0xdeadbeef);
    CHECK(SetupDiOpenDeviceInfoA(set2, "Root\\W922_DEV\\0000", NULL, 0, &dev2), "OpenDeviceInfo failed: 0x%lx", GetLastError());
    CHECK(GetLastError() == 0, "OpenDeviceInfo expected GLE=0, got 0x%lx", GetLastError());
    SetupDiDestroyDeviceInfoList(set2);

    /* Device interface property DEVPKEY_DeviceInterface_Enabled read-only enforcement */
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof(ifd) };
    CHECK(SetupDiCreateDeviceInterfaceA(set, &dev, &test_ifc, NULL, 0, &ifd), "CreateDeviceInterface failed: 0x%lx", GetLastError());
    HMODULE hsetup = GetModuleHandleA("setupapi.dll");
    pSetupDiSetDeviceInterfacePropertyW_t pSetIfProp =
        (pSetupDiSetDeviceInterfacePropertyW_t)GetProcAddress(hsetup, "SetupDiSetDeviceInterfacePropertyW");
    if (pSetIfProp) {
        static const DEVPROPKEY k_enabled = { { 0x026e516e, 0xb814, 0x414b, { 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 } }, 3 };
        BYTE b = 0xFF; /* DEVPROP_TRUE */
        CHECK(!pSetIfProp(set, &ifd, &k_enabled, DEVPROP_TYPE_BOOLEAN, &b, 1, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetDeviceInterfaceProperty(Enabled=TRUE) expected ACCESS_DENIED, got 0x%lx", GetLastError());
        b = 0x00; /* DEVPROP_FALSE = current state -> no-op success */
        CHECK(pSetIfProp(set, &ifd, &k_enabled, DEVPROP_TYPE_BOOLEAN, &b, 1, 0),
              "SetDeviceInterfaceProperty(Enabled=FALSE) expected TRUE, got 0x%lx", GetLastError());
        b = 0xDE;
        CHECK(!pSetIfProp(set, &ifd, &k_enabled, DEVPROP_TYPE_BOOLEAN, &b, 1, 0) && GetLastError() == ERROR_INVALID_DATA,
              "SetDeviceInterfaceProperty(Enabled=0xde) expected INVALID_DATA, got 0x%lx", GetLastError());
    }

    /* SetupDiCallClassInstaller(DIF_REMOVE) invokes SetupDiRemoveDevice and cleans Enum key */
    CHECK(SetupDiCallClassInstaller(DIF_REMOVE, set, &dev), "CallClassInstaller(DIF_REMOVE) failed: 0x%lx", GetLastError());
    lr = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\ROOT\\W922_DEV", 0, KEY_READ, &ek);
    CHECK(lr == ERROR_FILE_NOT_FOUND, "Enum parent key not pruned after DIF_REMOVE: %ld", lr);
    if (lr == ERROR_SUCCESS) RegCloseKey(ek);

    SetupDiDestroyDeviceInfoList(set);
}

int main(void)
{
    test_cabinet_extract();
    test_matrix_ok_probes();
    test_dbghelp();
    test_setupapi_devinst();

    if (g_fails) {
        fprintf(stderr, "WAVE_922 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_922 OK\n");
    return 0;
}
