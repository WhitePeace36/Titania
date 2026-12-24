/*
 * Wave 971 regression test: Sweep Pack 17 Win11 10.0.26100 behavioral parity
 * across Encode/DecodePointer, Global/Local memory, Loader, Resources, ActCtx & WoW64 VM.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "raises.h"

#define GLE_SENTINEL 0x55AA1234u
#define BOGUS_HMOD ((HMODULE)(uintptr_t)0xDEAD0000u)

#ifndef LOAD_LIBRARY_SEARCH_APPLICATION_DIR
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x00000200u
#define LOAD_LIBRARY_SEARCH_SYSTEM32        0x00000800u
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS    0x00001000u
#endif
#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE      0x00000020u
#endif
#ifndef LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
#define LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE  0x00000040u
#endif
#ifndef RESOURCE_ENUM_LN
#define RESOURCE_ENUM_LN                    0x0001u
#define RESOURCE_ENUM_MUI                   0x0002u
#endif
#ifndef QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE 0x00000008u
#define QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS 0x00000010u
#endif

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); fails++; } } while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void test_pointer_encoding(void)
{
    typedef PVOID (WINAPI *fn_ptr_t)(PVOID);
    typedef LONG  (WINAPI *fn_nqip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef HRESULT (WINAPI *fn_erp_t)(HANDLE, PVOID, PVOID *);

    fn_ptr_t pEP  = (fn_ptr_t)gpa("kernel32.dll", "EncodePointer");
    fn_ptr_t pDP  = (fn_ptr_t)gpa("kernel32.dll", "DecodePointer");
    fn_ptr_t pESP = (fn_ptr_t)gpa("kernel32.dll", "EncodeSystemPointer");
    fn_ptr_t pDSP = (fn_ptr_t)gpa("kernel32.dll", "DecodeSystemPointer");
    fn_ptr_t pREP = (fn_ptr_t)gpa("ntdll.dll", "RtlEncodePointer");
    fn_ptr_t pRDP = (fn_ptr_t)gpa("ntdll.dll", "RtlDecodePointer");
    fn_nqip_t pNQIP = (fn_nqip_t)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_erp_t pERP = (fn_erp_t)gpa("kernelbase.dll", "EncodeRemotePointer");
    fn_erp_t pDRP = (fn_erp_t)gpa("kernelbase.dll", "DecodeRemotePointer");

    CHECK(pEP && pDP && pESP && pDSP && pREP && pRDP, "pointer encode/decode exports missing");
    int local = 42;
    PVOID vals[3] = { NULL, (PVOID)(uintptr_t)0x12345678u, &local };
    for (int i = 0; i < 3; i++) {
        PVOID e = pEP(vals[i]);
        CHECK(e != vals[i] && pDP(e) == vals[i], "Encode/DecodePointer[%d] failed", i);
        CHECK(pREP(vals[i]) == e && pRDP(e) == vals[i], "RtlEncode/DecodePointer[%d] mismatch", i);
        PVOID es = pESP(vals[i]);
        CHECK(es != vals[i] && pDSP(es) == vals[i], "Encode/DecodeSystemPointer[%d] failed", i);
    }

    /* Matches NtQueryInformationProcess(ProcessCookie = 36) formula */
    if (pNQIP) {
        ULONG cookie = 0;
        CHECK(pNQIP(GetCurrentProcess(), 36, &cookie, sizeof(cookie), NULL) == 0 && cookie != 0,
              "ProcessCookie failed");
        const unsigned bits = (unsigned)(sizeof(uintptr_t) * 8u);
        unsigned s = cookie & (bits - 1u);
        uintptr_t v = (uintptr_t)vals[1] ^ (uintptr_t)cookie;
        PVOID expected = (PVOID)(s ? ((v >> s) | (v << (bits - s))) : v);
        CHECK(pEP(vals[1]) == expected, "EncodePointer does not match ProcessCookie formula");
    }

    /* EncodeRemotePointer/DecodeRemotePointer for self matches EncodePointer/DecodePointer */
    if (pERP && pDRP) {
        PVOID re = NULL, rd = NULL;
        CHECK(pERP(GetCurrentProcess(), vals[2], &re) == S_OK && re == pEP(vals[2]), "EncodeRemotePointer self mismatch");
        CHECK(pDRP(GetCurrentProcess(), re, &rd) == S_OK && rd == vals[2], "DecodeRemotePointer self mismatch");
    }

    /* RtlEncodeRemotePointer/RtlDecodeRemotePointer probing, handle validation & real OpenProcess(self) */
    {
        typedef LONG (WINAPI *fn_rerp_t)(HANDLE, PVOID, PVOID *);
        fn_rerp_t pRERP = (fn_rerp_t)gpa("ntdll.dll", "RtlEncodeRemotePointer");
        fn_rerp_t pRDRP = (fn_rerp_t)gpa("ntdll.dll", "RtlDecodeRemotePointer");
        CHECK(pRERP && pRDRP, "RtlEncode/DecodeRemotePointer exports missing");
        if (pRERP && pRDRP) {
            PVOID out = NULL;
            /* recorded on Windows 26100: the result is written unchecked, a failure is the NTSTATUS as an HRESULT */
            CHECK(RAISES_AV(pRERP(GetCurrentProcess(), vals[2], NULL)), "RtlEncodeRemotePointer NULL out");
            CHECK(RAISES_AV(pRERP(GetCurrentProcess(), vals[2], (PVOID *)(uintptr_t)0x1000u)), "RtlEncodeRemotePointer bad out");
            CHECK(RAISES_AV(pRDRP(GetCurrentProcess(), vals[2], (PVOID *)(uintptr_t)0x1000u)), "RtlDecodeRemotePointer bad out");
            CHECK(pRERP((HANDLE)(uintptr_t)0xDEADu, vals[2], &out) == (LONG)0xD0000008u, "RtlEncodeRemotePointer bad handle");
            HANDLE hSelf = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
            CHECK(hSelf != NULL, "OpenProcess(self)");
            if (hSelf) {
                PVOID re = NULL, rd = NULL;
                CHECK(pRERP(hSelf, vals[2], &re) == 0 && re == pEP(vals[2]) && pDP(re) == vals[2],
                      "RtlEncodeRemotePointer(OpenProcess self) mismatch");
                CHECK(pRDRP(hSelf, re, &rd) == 0 && rd == vals[2],
                      "RtlDecodeRemotePointer(OpenProcess self) mismatch");
                CloseHandle(hSelf);
            }
        }
    }
}

static void test_global_local_mem(void)
{
    /* Fixed block grow without GMEM_MOVEABLE / LMEM_MOVEABLE fails with ERROR_NOT_ENOUGH_MEMORY */
    HGLOBAL gf = GlobalAlloc(GPTR, 32);
    CHECK(gf != NULL, "GlobalAlloc(GPTR, 32)");
    if (gf) {
        SetLastError(GLE_SENTINEL);
        HGLOBAL gf2 = GlobalReAlloc(gf, 64, GMEM_ZEROINIT);
        CHECK(gf2 == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && GlobalSize(gf) == 32,
              "GlobalReAlloc fixed grow without GMEM_MOVEABLE");
        /* With GMEM_MOVEABLE it succeeds */
        gf2 = GlobalReAlloc(gf, 64, GMEM_MOVEABLE | GMEM_ZEROINIT);
        CHECK(gf2 != NULL && GlobalSize(gf2) == 64, "GlobalReAlloc fixed grow with GMEM_MOVEABLE");
        GlobalFree(gf2 ? gf2 : gf);
    }

    HLOCAL lf = LocalAlloc(LPTR, 32);
    CHECK(lf != NULL, "LocalAlloc(LPTR, 32)");
    if (lf) {
        SetLastError(GLE_SENTINEL);
        HLOCAL lf2 = LocalReAlloc(lf, 64, LMEM_ZEROINIT);
        CHECK(lf2 == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && LocalSize(lf) == 32,
              "LocalReAlloc fixed grow without LMEM_MOVEABLE");
        lf2 = LocalReAlloc(lf, 64, LMEM_MOVEABLE | LMEM_ZEROINIT);
        CHECK(lf2 != NULL && LocalSize(lf2) == 64, "LocalReAlloc fixed grow with LMEM_MOVEABLE");
        LocalFree(lf2 ? lf2 : lf);
    }

    /* Invalid flags rejected with ERROR_INVALID_PARAMETER */
    static const UINT bad_flags[] = { 0x8000u, 0xFFFFu };
    for (int i = 0; i < 2; i++) {
        SetLastError(GLE_SENTINEL);
        CHECK(GlobalAlloc(bad_flags[i], 16) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "GlobalAlloc bad flag 0x%x", bad_flags[i]);
        SetLastError(GLE_SENTINEL);
        CHECK(LocalAlloc(bad_flags[i], 16) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "LocalAlloc bad flag 0x%x", bad_flags[i]);
    }

    /* NULL error code parity */
    SetLastError(GLE_SENTINEL);
    CHECK(GlobalHandle(NULL) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "GlobalHandle(NULL)");
    SetLastError(GLE_SENTINEL);
    CHECK(GlobalFlags(NULL) == GMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE, "GlobalFlags(NULL)");
    SetLastError(GLE_SENTINEL);
    CHECK(LocalFlags(NULL) == LMEM_INVALID_HANDLE && GetLastError() == ERROR_NOACCESS, "LocalFlags(NULL)");
    SetLastError(GLE_SENTINEL);
    CHECK(LocalHandle(NULL) == NULL && GetLastError() == ERROR_NOACCESS, "LocalHandle(NULL)");

    /* LocalFlags on readable non-heap / interior fixed pointer -> ERROR_INVALID_HANDLE (not ERROR_NOACCESS) */
    {
        BYTE *blk = (BYTE *)LocalAlloc(LPTR, 64);
        CHECK(blk != NULL, "LocalAlloc(64)");
        if (blk) {
            SetLastError(GLE_SENTINEL);
            CHECK(LocalFlags(blk + 16) == LMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE,
                  "LocalFlags(interior ptr)");
            LocalFree(blk);
        }
        static __attribute__((aligned(16))) uint64_t non_heap_buf[4];
        SetLastError(GLE_SENTINEL);
        CHECK(LocalFlags(&non_heap_buf[2]) == LMEM_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE,
              "LocalFlags(readable non-heap ptr)");
    }
}

static void test_loader(void)
{
    WCHAR wbuf[MAX_PATH];
    char abuf[MAX_PATH];
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");

    /* GetModuleFileNameW/A clear LastError on non-truncated success */
    SetLastError(GLE_SENTINEL);
    DWORD n = GetModuleFileNameW(NULL, wbuf, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH && GetLastError() == 0, "GetModuleFileNameW(self) gle");
    SetLastError(GLE_SENTINEL);
    n = GetModuleFileNameA(NULL, abuf, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH && GetLastError() == 0, "GetModuleFileNameA(self) gle");
    SetLastError(GLE_SENTINEL);
    n = GetModuleFileNameW(hK32, wbuf, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH && GetLastError() == 0, "GetModuleFileNameW(k32) gle");
    SetLastError(GLE_SENTINEL);
    n = GetModuleFileNameA(hK32, abuf, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH && GetLastError() == 0, "GetModuleFileNameA(k32) gle");

    /* LoadLibraryExW on already-loaded bare kernel32.dll with ALTERED | SEARCH_* succeeds */
    static const DWORD mutex_flags[] = {
        LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_SYSTEM32,
        LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_APPLICATION_DIR
    };
    for (int i = 0; i < 3; i++) {
        SetLastError(GLE_SENTINEL);
        HMODULE m = LoadLibraryExW(L"kernel32.dll", NULL, mutex_flags[i]);
        CHECK(m == hK32 && GetLastError() == GLE_SENTINEL, "LoadLibraryExW mutex k32[%d]", i);
        if (m) FreeLibrary(m);

        /* Non-loaded bare DLL still fails with ERROR_INVALID_PARAMETER */
        SetLastError(GLE_SENTINEL);
        HMODULE m2 = LoadLibraryExW(L"__no_such_w971__.dll", NULL, mutex_flags[i]);
        CHECK(m2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadLibraryExW mutex missing[%d]", i);
    }

    /* LoadLibraryExW datafile/image-resource clears LastError on success */
    static const DWORD df_flags[] = {
        LOAD_LIBRARY_AS_DATAFILE,
        LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
    };
    for (int i = 0; i < 4; i++) {
        SetLastError(GLE_SENTINEL);
        HMODULE m = LoadLibraryExW(L"version.dll", NULL, df_flags[i]);
        CHECK(m != NULL && GetLastError() == 0, "LoadLibraryExW datafile[%d]", i);
        if (m) FreeLibrary(m);
    }
}

static LONG g_res_cnt;
static BOOL CALLBACK count_types_cb(HMODULE m, LPWSTR t, LONG_PTR lp) { (void)m; (void)t; (void)lp; g_res_cnt++; return TRUE; }
static BOOL CALLBACK count_names_cb(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR lp) { (void)m; (void)t; (void)n; (void)lp; g_res_cnt++; return TRUE; }
static BOOL CALLBACK count_langs_cb(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR lp) { (void)m; (void)t; (void)n; (void)l; (void)lp; g_res_cnt++; return TRUE; }

static void test_resources(void)
{
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    HRSRC hr = FindResourceExW(hK32, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), 0);
    CHECK(hr != NULL, "FindResourceExW k32 RT_VERSION");

    /* Bogus HMODULE validation */
    SetLastError(GLE_SENTINEL);
    CHECK(SizeofResource(BOGUS_HMOD, hr) == 0 && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND, "SizeofResource bogus_mod");
    SetLastError(GLE_SENTINEL);
    CHECK(LoadResource(BOGUS_HMOD, hr) == NULL && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND, "LoadResource bogus_mod");

    typedef BOOL (WINAPI *fn_erte_t)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR, DWORD, LANGID);
    typedef BOOL (WINAPI *fn_erne_t)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR, DWORD, LANGID);
    fn_erte_t pERTE = (fn_erte_t)gpa("kernel32.dll", "EnumResourceTypesExW");
    fn_erne_t pERNE = (fn_erne_t)gpa("kernel32.dll", "EnumResourceNamesExW");
    if (pERTE && pERNE) {
        g_res_cnt = 0;
        SetLastError(GLE_SENTINEL);
        CHECK(pERTE(hK32, count_types_cb, 0, RESOURCE_ENUM_MUI, 0) && g_res_cnt > 0 && GetLastError() == GLE_SENTINEL,
              "EnumResourceTypesExW k32 MUI");
        SetLastError(GLE_SENTINEL);
        CHECK(!pERNE(hK32, MAKEINTRESOURCEW(999), count_names_cb, 0, RESOURCE_ENUM_LN, 0) &&
              GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "EnumResourceNamesExW missing type");
        SetLastError(GLE_SENTINEL);
        CHECK(!pERTE(BOGUS_HMOD, count_types_cb, 0, RESOURCE_ENUM_LN, 0) &&
              GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND, "EnumResourceTypesExW bogus_mod");
    }
    {
        typedef BOOL (WINAPI *fn_erle_t)(HMODULE, LPCWSTR, LPCWSTR, ENUMRESLANGPROCW, LONG_PTR, DWORD, LANGID);
        fn_erle_t pERLE = (fn_erle_t)gpa("kernel32.dll", "EnumResourceLanguagesExW");
        if (pERLE) {
            g_res_cnt = 0;
            SetLastError(GLE_SENTINEL);
            CHECK(pERLE(hK32, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), count_langs_cb, 0, RESOURCE_ENUM_MUI, 0) &&
                  g_res_cnt > 0, "EnumResourceLanguagesExW k32 MUI");
        }
    }

    /* BeginUpdateResourceW bad chars -> ERROR_INVALID_NAME; EndUpdateResourceW(INVALID_HANDLE_VALUE, TRUE) -> TRUE + 0 */
    SetLastError(GLE_SENTINEL);
    CHECK(BeginUpdateResourceW(L"C:\\bad|name?.exe", FALSE) == NULL && GetLastError() == ERROR_INVALID_NAME,
          "BeginUpdateResourceW bad_chars");
    SetLastError(GLE_SENTINEL);
    CHECK(EndUpdateResourceW(INVALID_HANDLE_VALUE, TRUE) == TRUE && GetLastError() == 0,
          "EndUpdateResourceW(INVALID_HANDLE_VALUE, TRUE)");
    SetLastError(GLE_SENTINEL);
    CHECK(EndUpdateResourceW(INVALID_HANDLE_VALUE, FALSE) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "EndUpdateResourceW(INVALID_HANDLE_VALUE, FALSE)");
}

static void test_actctx(void)
{
    ACTCTXW ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ACTCTXW) + 4;
    ac.lpSource = L"C:\\__no_such_w971__.manifest";
    SetLastError(GLE_SENTINEL);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CreateActCtxW cb_over");

    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ACTCTXW);
    ac.lpSource = L"";
    SetLastError(GLE_SENTINEL);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "CreateActCtxW empty_src");

    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ACTCTXW);
    ac.dwFlags = ACTCTX_FLAG_HMODULE_VALID | ACTCTX_FLAG_RESOURCE_NAME_VALID;
    ac.hModule = BOGUS_HMOD;
    ac.lpResourceName = MAKEINTRESOURCEW(1);
    SetLastError(GLE_SENTINEL);
    CHECK(CreateActCtxW(&ac) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_MOD_NOT_FOUND,
          "CreateActCtxW hmod_bogus");

    ULONG_PTR ck = 0;
    SetLastError(GLE_SENTINEL);
    CHECK(!ActivateActCtx(INVALID_HANDLE_VALUE, &ck) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ActivateActCtx(INVALID_HANDLE_VALUE)");

    /* Valid XML manifest clears LastError; QueryActCtxW flags 0x2 and IS_ADDRESS on stack -> ERROR_MOD_NOT_FOUND */
    WCHAR tdir[MAX_PATH], mpath[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"w97", 0, mpath)) {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"Titania.Wave971.Test\" version=\"1.0.0.0\"/>\r\n"
            "</assembly>\r\n";
        HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &bw, NULL);
            CloseHandle(hf);
        }
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ACTCTXW);
        ac.lpSource = mpath;
        SetLastError(GLE_SENTINEL);
        HANDLE hAct = CreateActCtxW(&ac);
        CHECK(hAct != INVALID_HANDLE_VALUE && GetLastError() == 0, "CreateActCtxW valid_xml");
        if (hAct != INVALID_HANDLE_VALUE) {
            BYTE qbuf[64];
            SIZE_T req = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            CHECK(!QueryActCtxW(2u, hAct, NULL, 1, qbuf, sizeof(qbuf), &req) && GetLastError() == ERROR_MOD_NOT_FOUND,
                  "QueryActCtxW badflag_2");
            int stack_var = 7;
            req = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            CHECK(!QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS, (HANDLE)&stack_var, NULL, 1, qbuf, sizeof(qbuf), &req) &&
                  GetLastError() == ERROR_MOD_NOT_FOUND, "QueryActCtxW addr_stack_basic");
            ReleaseActCtx(hAct);
        }
        DeleteFileW(mpath);
    }
}

static void test_vm_wow64(void)
{
    void *vp = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(vp != NULL, "VirtualAlloc");
    if (!vp) return;
    static const DWORD bad_prots[] = { 0, 0xFFFFFFFFu, PAGE_GUARD };
    for (int i = 0; i < 3; i++) {
        DWORD oldp = 0xDEADBEEFu;
        SetLastError(GLE_SENTINEL);
        BOOL ok = VirtualProtect(vp, 4096, bad_prots[i], &oldp);
#if defined(_WIN64)
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && oldp == 0xDEADBEEFu, "VP x64 bad_prot[%d] old=0x%lx", i, (unsigned long)oldp);
#else
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && oldp == 0u, "VP x86 bad_prot[%d] old=0x%lx", i, (unsigned long)oldp);
#endif
    }
    VirtualFree(vp, 0, MEM_RELEASE);
}

int main(void)
{
    test_pointer_encoding();
    test_global_local_mem();
    test_loader();
    test_resources();
    test_actctx();
    test_vm_wow64();
    if (fails) { printf("WAVE_971 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_971 OK\n");
    return 0;
}
