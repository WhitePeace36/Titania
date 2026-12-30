/*
 * test_h50_p2_uni9_caps_1440: Regression tests for Hunt 50 H50-UNI-09 (dynamic readlink/realpath
 * without fixed-buffer truncation, removal of artificial UAW/DBCS/loadperf/shlwapi/advpack/shell/
 * kernel32 caps) and H50-UNI-08 disjoint BSTR helpers (combase_winrt_co_ext, p123_com_classes).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef struct {
    DWORD cbSize;
    DWORD dwSignature;
    BYTE data[16];
} TEST_DBH;

static void test_long_path_symlink_and_find(void)
{
    WCHAR tmp[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");

    /* Build a >300-char extended-length directory chain and symlink target (>256 chars) */
    WCHAR base[1024];
    swprintf(base, 1024, L"\\\\?\\%sh50_uni9_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL), "CreateDirectoryW base gle=%lu", (unsigned long)GetLastError());

    WCHAR deep[1024];
    wcscpy(deep, base);
    WCHAR seg[64];
    for (int i = 0; i < 6; i++) {
        swprintf(seg, 64, L"\\sub_%d_0123456789abcdef0123456789abcdef0123456789", i);
        wcscat(deep, seg);
        CHECK(CreateDirectoryW(deep, NULL), "CreateDirectoryW deep %d gle=%lu", i, (unsigned long)GetLastError());
    }

    WCHAR target[1200];
    swprintf(target, 1200, L"%s\\target.txt", deep);
    HANDLE hf = CreateFileW(target, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW deep target gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "hi", 2, &wr, NULL) && wr == 2, "WriteFile target");
        WCHAR final_path[1200] = { 0 };
        DWORD fn = GetFinalPathNameByHandleW(hf, final_path, 1200, FILE_NAME_NORMALIZED);
        CHECK(fn > 300 && fn < 1200, "GetFinalPathNameByHandleW deep len=%lu gle=%lu",
              (unsigned long)fn, (unsigned long)GetLastError());
        CloseHandle(hf);
    }

    /* Symlink with >260 char target exercises dynamic readlink in file_path.cpp (case_alias_target / FindFirstFile) */
    WCHAR link_path[1024];
    swprintf(link_path, 1024, L"%s\\longlink.txt", base);
    BOOL mk = CreateSymbolicLinkW(link_path, target, 0);
    if (mk) {
        HANDLE hl = CreateFileW(link_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hl != INVALID_HANDLE_VALUE, "open long symlink gle=%lu", (unsigned long)GetLastError());
        if (hl != INVALID_HANDLE_VALUE) {
            WCHAR fp[1200] = { 0 };
            DWORD fn = GetFinalPathNameByHandleW(hl, fp, 1200, FILE_NAME_NORMALIZED);
            CHECK(fn > 300 && fn < 1200, "GetFinalPathNameByHandleW symlink len=%lu", (unsigned long)fn);
            CloseHandle(hl);
        }
        /* Enumerate base dir so tt_dir_case_alias -> case_alias_target runs on the >260 char symlink */
        WCHAR pat[1024];
        swprintf(pat, 1024, L"%s\\*", base);
        WIN32_FIND_DATAW fd;
        HANDLE hfnd = FindFirstFileW(pat, &fd);
        CHECK(hfnd != INVALID_HANDLE_VALUE, "FindFirstFileW base");
        int saw_link = 0;
        if (hfnd != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L"longlink.txt") == 0) saw_link = 1;
            } while (FindNextFileW(hfnd, &fd));
            FindClose(hfnd);
        }
        CHECK(saw_link == 1, "FindFirstFileW saw longlink.txt");
        DeleteFileW(link_path);
    }

    DeleteFileW(target);
    for (int i = 5; i >= 0; i--) {
        WCHAR *sl = wcsrchr(deep, L'\\');
        RemoveDirectoryW(deep);
        if (sl) *sl = 0;
    }
    RemoveDirectoryW(base);
}

static void test_uaw_and_strchra_mb(void)
{
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hkb = GetModuleHandleW(L"kernelbase.dll");
    CHECK(hk32 != NULL && hkb != NULL, "GetModuleHandle kernel32/kernelbase");

    typedef SIZE_T (__cdecl *uaw_wcslen_t)(const void *);
    typedef void *(__cdecl *uaw_wcschr_t)(const void *, WCHAR);
    typedef void *(__cdecl *uaw_wcsrchr_t)(const void *, WCHAR);
    typedef int (__cdecl *uaw_wcsicmp_t)(const void *, const void *);
    typedef void *(__cdecl *uaw_wcscpy_t)(void *, const void *);
    typedef char *(WINAPI *StrChrA_MB_t)(const char *, WORD, DWORD);

    uaw_wcslen_t p_len = (uaw_wcslen_t)GetProcAddress(hk32, "uaw_wcslen");
    if (!p_len) p_len = (uaw_wcslen_t)GetProcAddress(hkb, "uaw_wcslen");
    uaw_wcschr_t p_chr = (uaw_wcschr_t)GetProcAddress(hk32, "uaw_wcschr");
    if (!p_chr) p_chr = (uaw_wcschr_t)GetProcAddress(hkb, "uaw_wcschr");
    uaw_wcsrchr_t p_rchr = (uaw_wcsrchr_t)GetProcAddress(hk32, "uaw_wcsrchr");
    if (!p_rchr) p_rchr = (uaw_wcsrchr_t)GetProcAddress(hkb, "uaw_wcsrchr");
    uaw_wcsicmp_t p_icmp = (uaw_wcsicmp_t)GetProcAddress(hk32, "uaw_wcsicmp");
    if (!p_icmp) p_icmp = (uaw_wcsicmp_t)GetProcAddress(hkb, "uaw_wcsicmp");
    uaw_wcscpy_t p_cpy = (uaw_wcscpy_t)GetProcAddress(hk32, "uaw_wcscpy");
    if (!p_cpy) p_cpy = (uaw_wcscpy_t)GetProcAddress(hkb, "uaw_wcscpy");
    StrChrA_MB_t p_strchr = (StrChrA_MB_t)GetProcAddress(hkb, "StrChrA_MB");

    CHECK(p_len && p_chr && p_rchr && p_icmp && p_cpy, "uaw_* exports present");
    if (p_len && p_chr && p_rchr && p_icmp && p_cpy) {
        /* Unaligned (odd-byte offset) wide strings */
        BYTE raw[128] = { 0 };
        BYTE dst[128] = { 0 };
        const WCHAR src[] = L"AbCdEf_XyZ_AbC";
        memcpy(raw + 1, src, sizeof(src));
        CHECK(p_len(raw + 1) == 14, "uaw_wcslen=%zu", (size_t)p_len(raw + 1));
        CHECK(p_chr(raw + 1, L'X') == raw + 1 + 7 * 2, "uaw_wcschr");
        CHECK(p_rchr(raw + 1, L'A') == raw + 1 + 11 * 2, "uaw_wcsrchr");
        CHECK(p_icmp(raw + 1, L"abcdef_xyz_abc") == 0, "uaw_wcsicmp eq");
        CHECK(p_icmp(raw + 1, L"abcdef_xyz_abd") < 0, "uaw_wcsicmp lt");
        CHECK(p_cpy(dst + 1, raw + 1) == dst + 1, "uaw_wcscpy ret");
        CHECK(memcmp(dst + 1, src, sizeof(src)) == 0, "uaw_wcscpy content");
    }

    CHECK(p_strchr != NULL, "StrChrA_MB export present");
    if (p_strchr) {
        /* Test beyond the old 16 MiB (0x1000000) cap */
        size_t big = 0x1000100u;
        char *buf = (char *)VirtualAlloc(NULL, big + 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 16MiB+ for StrChrA_MB");
        if (buf) {
            memset(buf, 'a', big);
            buf[big] = 'Z';
            buf[big + 1] = '\0';
            char *hit = p_strchr(buf, 'Z', 0);
            CHECK(hit == buf + big, "StrChrA_MB past 16 MiB hit=%p exp=%p", (void *)hit, (void *)(buf + big));
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }
}

static void test_shlwapi_datablock(void)
{
    HMODULE hsh = LoadLibraryW(L"shlwapi.dll");
    CHECK(hsh != NULL, "LoadLibrary shlwapi");
    if (!hsh) return;
    typedef BOOL (WINAPI *SHAddDataBlock_t)(void **, const void *);
    typedef void *(WINAPI *SHFindDataBlock_t)(void *, DWORD);
    typedef BOOL (WINAPI *SHRemoveDataBlock_t)(void **, DWORD);
    typedef void (WINAPI *SHFreeDataBlockList_t)(void *);

    SHAddDataBlock_t pAdd = (SHAddDataBlock_t)GetProcAddress(hsh, "SHAddDataBlock");
    SHFindDataBlock_t pFind = (SHFindDataBlock_t)GetProcAddress(hsh, "SHFindDataBlock");
    SHRemoveDataBlock_t pRem = (SHRemoveDataBlock_t)GetProcAddress(hsh, "SHRemoveDataBlock");
    SHFreeDataBlockList_t pFree = (SHFreeDataBlockList_t)GetProcAddress(hsh, "SHFreeDataBlockList");
    CHECK(pAdd && pFind && pRem && pFree, "SH*DataBlock exports");
    if (pAdd && pFind && pRem && pFree) {
        void *list = NULL;
        TEST_DBH item = { sizeof(TEST_DBH), 0xA0000001u, { 1, 2, 3, 4 } };
        CHECK(pAdd(&list, &item), "SHAddDataBlock valid");
        TEST_DBH *found = (TEST_DBH *)pFind(list, 0xA0000001u);
        CHECK(found && found->cbSize == sizeof(TEST_DBH) && found->data[0] == 1, "SHFindDataBlock");
        /* Overflowing odd size (near UINT32_MAX) must fail cleanly without wrap */
        struct { DWORD cbSize; DWORD sig; } bad = { 0xFFFFFFFDu, 0xA0000002u };
        CHECK(!pAdd(&list, &bad), "SHAddDataBlock rejects wrapping odd size");
        CHECK(pRem(&list, 0xA0000001u) && list == NULL, "SHRemoveDataBlock clears list");
        pFree(list);
    }
    FreeLibrary(hsh);
}

static void test_loadperf_high_symbol_offset(void)
{
    HMODULE hlp = LoadLibraryW(L"loadperf.dll");
    CHECK(hlp != NULL, "LoadLibrary loadperf");
    if (!hlp) return;
    typedef DWORD (WINAPI *LoadPerfW_t)(const WCHAR *, BOOL);
    typedef DWORD (WINAPI *UnloadPerfW_t)(const WCHAR *, BOOL);
    LoadPerfW_t pLoad = (LoadPerfW_t)GetProcAddress(hlp, "LoadPerfCounterTextStringsW");
    UnloadPerfW_t pUnload = (UnloadPerfW_t)GetProcAddress(hlp, "UnloadPerfCounterTextStringsW");
    CHECK(pLoad && pUnload, "LoadPerfCounterTextStringsW exports");
    if (pLoad && pUnload) {
        WCHAR tmp[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmp);
        WCHAR dir[MAX_PATH];
        swprintf(dir, MAX_PATH, L"%sh50_lp_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        WCHAR sym[MAX_PATH], ini[MAX_PATH];
        swprintf(sym, MAX_PATH, L"%s\\sym.h", dir);
        swprintf(ini, MAX_PATH, L"%s\\perf.ini", dir);

        /* Symbol value > 0x100000 (old artificial 1M cap) */
        const char *sym_txt = "#define MY_OBJ 0x200000\r\n";
        const char *ini_txt =
            "[info]\r\n"
            "drivername=H50Uni9TestSvc\r\n"
            "symbolfile=sym.h\r\n"
            "[languages]\r\n"
            "009=English\r\n"
            "[text]\r\n"
            "MY_OBJ_009_NAME=HighOffsetObj\r\n"
            "MY_OBJ_009_HELP=HighOffsetHelp\r\n";
        HANDLE hf = CreateFileW(sym, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(hf, sym_txt, (DWORD)strlen(sym_txt), &w, NULL); CloseHandle(hf); }
        hf = CreateFileW(ini, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(hf, ini_txt, (DWORD)strlen(ini_txt), &w, NULL); CloseHandle(hf); }

        WCHAR cmd[MAX_PATH + 32];
        swprintf(cmd, MAX_PATH + 32, L"lodctr \"%s\"", ini);
        DWORD rc = pLoad(cmd, TRUE);
        CHECK(rc == ERROR_SUCCESS, "LoadPerfCounterTextStringsW high offset rc=%lu", (unsigned long)rc);

        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\H50Uni9TestSvc\\Performance",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD first_c = 0, last_c = 0, sz = sizeof(DWORD);
            RegQueryValueExW(hk, L"First Counter", NULL, NULL, (BYTE *)&first_c, &sz);
            sz = sizeof(DWORD);
            RegQueryValueExW(hk, L"Last Counter", NULL, NULL, (BYTE *)&last_c, &sz);
            CHECK(last_c - first_c == 0x200000u, "loadperf applied offset > 0x100000: first=%lu last=%lu",
                  (unsigned long)first_c, (unsigned long)last_c);
            RegCloseKey(hk);
        } else {
            CHECK(0, "RegOpenKeyExW H50Uni9TestSvc\\Performance");
        }
        pUnload(L"unlodctr H50Uni9TestSvc", TRUE);
        DeleteFileW(sym);
        DeleteFileW(ini);
        RemoveDirectoryW(dir);
    }
    FreeLibrary(hlp);
}

static void test_advpack_and_shell_and_k32(void)
{
    /* kernel32_ext: K32GetModuleFileNameExW/A & K32GetProcessImageFileNameW/A */
    WCHAR modw[512] = { 0 };
    char moda[512] = { 0 };
    DWORD nw = K32GetModuleFileNameExW(GetCurrentProcess(), NULL, modw, 512);
    DWORD na = K32GetModuleFileNameExA(GetCurrentProcess(), NULL, moda, 512);
    CHECK(nw > 0 && na > 0, "K32GetModuleFileNameEx W=%lu A=%lu", (unsigned long)nw, (unsigned long)na);
    DWORD piw = K32GetProcessImageFileNameW(GetCurrentProcess(), modw, 512);
    DWORD pia = K32GetProcessImageFileNameA(GetCurrentProcess(), moda, 512);
    CHECK(piw > 0 && pia > 0, "K32GetProcessImageFileName W=%lu A=%lu", (unsigned long)piw, (unsigned long)pia);

    /* advpack: FileSaveRestoreW round-trip */
    HMODULE hadv = LoadLibraryW(L"advpack.dll");
    CHECK(hadv != NULL, "LoadLibrary advpack");
    if (hadv) {
        typedef HRESULT (WINAPI *FileSaveRestoreW_t)(HWND, WCHAR *, WCHAR *, WCHAR *, DWORD);
        FileSaveRestoreW_t pFSR = (FileSaveRestoreW_t)GetProcAddress(hadv, "FileSaveRestoreW");
        CHECK(pFSR != NULL, "FileSaveRestoreW export");
        if (pFSR) {
            WCHAR tmp[MAX_PATH] = { 0 };
            GetTempPathW(MAX_PATH, tmp);
            WCHAR bdir[MAX_PATH], fpath[MAX_PATH];
            swprintf(bdir, MAX_PATH, L"%sh50_adv_%lu", tmp, (unsigned long)GetCurrentProcessId());
            CreateDirectoryW(bdir, NULL);
            swprintf(fpath, MAX_PATH, L"%s\\sample.txt", bdir);
            HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(hf, "orig", 4, &w, NULL); CloseHandle(hf); }

            WCHAR flist[MAX_PATH + 4] = { 0 };
            wcscpy(flist, fpath);
            HRESULT hr = pFSR(NULL, flist, bdir, L"h50bak", 0 /* backup */);
            CHECK(SUCCEEDED(hr), "FileSaveRestoreW backup hr=0x%08lx", (unsigned long)hr);
            /* Overwrite then restore without explicit file list (exercises INI key+val enumeration) */
            hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(hf, "new!", 4, &w, NULL); CloseHandle(hf); }
            hr = pFSR(NULL, NULL, bdir, L"h50bak", 0x01 /* IE4_RESTORE */);
            CHECK(SUCCEEDED(hr), "FileSaveRestoreW restore hr=0x%08lx", (unsigned long)hr);
            char rd[8] = { 0 };
            hf = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD r = 0; ReadFile(hf, rd, 4, &r, NULL); CloseHandle(hf); }
            CHECK(memcmp(rd, "orig", 4) == 0, "FileSaveRestoreW restored content '%s'", rd);

            DeleteFileW(fpath);
            WCHAR ini[MAX_PATH];
            swprintf(ini, MAX_PATH, L"%s\\h50bak.INI", bdir);
            SetFileAttributesW(ini, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(ini);
            RemoveDirectoryW(bdir);
        }
        FreeLibrary(hadv);
    }

    /* shell_ext: ShellExecuteExW with SEE_MASK_IDLIST on a nonexistent PIDL fails cleanly */
    SHELLEXECUTEINFOW sei = { 0 };
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_IDLIST | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"open";
    sei.nShow = SW_HIDE;
    CHECK(!ShellExecuteExW(&sei), "ShellExecuteExW null idlist fails cleanly");
}

typedef struct IRestrictedErrorInfo_T IRestrictedErrorInfo_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRestrictedErrorInfo_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IRestrictedErrorInfo_T *);
    ULONG (WINAPI *Release)(IRestrictedErrorInfo_T *);
    HRESULT (WINAPI *GetErrorDetails)(IRestrictedErrorInfo_T *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(IRestrictedErrorInfo_T *, BSTR *);
} IRestrictedErrorInfo_Vtbl;
struct IRestrictedErrorInfo_T { const IRestrictedErrorInfo_Vtbl *lpVtbl; };

typedef struct IADsDNWithString_T IADsDNWithString_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsDNWithString_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IADsDNWithString_T *);
    ULONG (WINAPI *Release)(IADsDNWithString_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsDNWithString_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsDNWithString_T *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsDNWithString_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsDNWithString_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_StringValue)(IADsDNWithString_T *, BSTR *);
    HRESULT (WINAPI *put_StringValue)(IADsDNWithString_T *, BSTR);
    HRESULT (WINAPI *get_DNString)(IADsDNWithString_T *, BSTR *);
    HRESULT (WINAPI *put_DNString)(IADsDNWithString_T *, BSTR);
} IADsDNWithString_Vtbl;
struct IADsDNWithString_T { const IADsDNWithString_Vtbl *lpVtbl; };

static void test_bstr_helpers(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    /* combase_winrt_co_ext: RoGetMatchingRestrictedErrorInfo -> alloc_bstr_u16 -> tt_alloc_bstr */
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase");
    if (hcb) {
        typedef HRESULT (WINAPI *RoGetMatchingREI_t)(HRESULT, void **);
        RoGetMatchingREI_t pGet = (RoGetMatchingREI_t)GetProcAddress(hcb, "RoGetMatchingRestrictedErrorInfo");
        CHECK(pGet != NULL, "RoGetMatchingRestrictedErrorInfo export");
        if (pGet) {
            IRestrictedErrorInfo_T *rei = NULL;
            hr = pGet(E_ACCESSDENIED, (void **)&rei);
            CHECK(SUCCEEDED(hr) && rei != NULL, "RoGetMatchingRestrictedErrorInfo hr=0x%08lx", (unsigned long)hr);
            if (rei) {
                BSTR desc = NULL, rdesc = NULL, sid = NULL, ref = NULL;
                HRESULT err = S_OK;
                hr = rei->lpVtbl->GetErrorDetails(rei, &desc, &err, &rdesc, &sid);
                CHECK(SUCCEEDED(hr) && err == E_ACCESSDENIED && desc != NULL && SysStringLen(desc) > 0,
                      "GetErrorDetails desc len=%u", desc ? SysStringLen(desc) : 0);
                hr = rei->lpVtbl->GetReference(rei, &ref);
                CHECK(SUCCEEDED(hr) && ref != NULL && SysStringLen(ref) > 0, "GetReference");
                SysFreeString(desc);
                SysFreeString(rdesc);
                SysFreeString(sid);
                SysFreeString(ref);
                rei->lpVtbl->Release(rei);
            }
        }
        FreeLibrary(hcb);
    }

    /* p123_com_classes: CLSID_DNWithString -> alloc_bstr_u16 & alloc_bstr_utf8 (via ITypeInfo) */
    static const GUID CLSID_DNWithString_ = { 0x334857CC, 0xF934, 0x11D2, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
    static const GUID IID_IADsDNWithString_ = { 0x370DF02E, 0xF934, 0x11D2, { 0xBA, 0x96, 0x00, 0xC0, 0x4F, 0xB6, 0xD0, 0xD1 } };
    IADsDNWithString_T *dn = NULL;
    hr = CoCreateInstance(&CLSID_DNWithString_, NULL, CLSCTX_INPROC_SERVER, &IID_IADsDNWithString_, (void **)&dn);
    CHECK(SUCCEEDED(hr) && dn != NULL, "CoCreateInstance DNWithString hr=0x%08lx", (unsigned long)hr);
    if (dn) {
        BSTR in = SysAllocString(L"hello_uni8_bstr");
        BSTR out = NULL;
        CHECK(SUCCEEDED(dn->lpVtbl->put_StringValue(dn, in)), "put_StringValue");
        CHECK(SUCCEEDED(dn->lpVtbl->get_StringValue(dn, &out)) && out && wcscmp(out, L"hello_uni8_bstr") == 0,
              "get_StringValue round-trip");
        SysFreeString(in);
        SysFreeString(out);

        /* Exercise alloc_bstr_utf8 via ITypeInfo::GetDocumentation */
        ITypeInfo *ti = NULL;
        hr = dn->lpVtbl->GetTypeInfo(dn, 0, 0, &ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "DNWithString GetTypeInfo");
        if (ti) {
            BSTR tname = NULL;
            hr = ti->lpVtbl->GetDocumentation(ti, MEMBERID_NIL, &tname, NULL, NULL, NULL);
            CHECK(SUCCEEDED(hr) && tname && wcscmp(tname, L"IADsDNWithString") == 0, "GetDocumentation name");
            SysFreeString(tname);
            ti->lpVtbl->Release(ti);
        }
        dn->lpVtbl->Release(dn);
    }

    CoUninitialize();
}

int main(void)
{
    test_long_path_symlink_and_find();
    test_uaw_and_strchra_mb();
    test_shlwapi_datablock();
    test_loadperf_high_symbol_offset();
    test_advpack_and_shell_and_k32();
    test_bstr_helpers();

    if (fails) {
        printf("TEST_H50_P2_UNI9_CAPS_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H50_P2_UNI9_CAPS_1440 OK\n");
    return 0;
}
