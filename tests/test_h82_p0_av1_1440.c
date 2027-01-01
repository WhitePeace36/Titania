/* Regression test for Bug Hunt 82 Domain 2 Part A:
 *   - H82-AV-01 (P0): kernel32_ext.cpp SetDllDirectoryA unprobed ptr & GetDllDirectoryA
 *   - H82-AV-02 (P0): kernel32_ext.cpp LoadUserProfileW/A unprobed lpUserName & struct peek/poke
 *   - H82-AV-03 (P0): ui.h text_in/text_out via SysTabControl32 & msctls_statusbar32
 *   - H82-AV-04 (P0) + H82-AV-09 (P1): propsys.cpp PropVariantCompareEx / VariantCompare / InitVariantFromBuffer
 *   - H82-AV-05 (P1): file_path.cpp, kernel32_win10_txf.cpp, advapi32_ext.cpp, rasapi32.cpp
 *   - H82-AV-06 (P1) + H82-AV-14 (P2): msvcrt*.cpp dynamic >255 args in _spawnl/_execl
 *   - H82-AV-07 (P1): process_env.cpp ExpandEnvironmentStringsA size==0 write & SetEnvironmentStringsA probe
 *   - H82-AV-10 (P1): ntdll_rtl_str_ext.cpp RtlMultiAppendUnicodeStringBuffer ByteBuffer peek/poke
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <oleauto.h>
#include <process.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- H82-AV-01: SetDllDirectoryA / GetDllDirectoryA ---- */
static void test_dll_dir(void *na_page)
{
    CHECK(SetDllDirectoryA("C:\\Windows"), "SetDllDirectoryA valid err=%lu", (unsigned long)GetLastError());

    /* Unmapped guest pointer must fail cleanly without clobbering existing dir */
    SetLastError(0);
    BOOL ok = SetDllDirectoryA((LPCSTR)na_page);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetDllDirectoryA(na_page) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    char buf[128] = {0};
    DWORD n = GetDllDirectoryA(sizeof(buf), buf);
    CHECK(n == 10 && strcmp(buf, "C:\\Windows") == 0,
          "GetDllDirectoryA preserved n=%lu buf='%s'", (unsigned long)n, buf);

    CHECK(SetDllDirectoryA(NULL), "SetDllDirectoryA(NULL) clear");
    n = GetDllDirectoryA(sizeof(buf), buf);
    CHECK(n == 0 && buf[0] == '\0', "GetDllDirectoryA after clear n=%lu", (unsigned long)n);
}

/* ---- H82-AV-02: LoadUserProfileW / LoadUserProfileA ---- */
typedef struct {
    DWORD  dwSize;
    DWORD  dwFlags;
    LPWSTR lpUserName;
    LPWSTR lpProfilePath;
    LPWSTR lpDefaultPath;
    LPWSTR lpServerName;
    LPWSTR lpPolicyPath;
    HANDLE hProfile;
} PROFILEINFOW_T;

typedef struct {
    DWORD  dwSize;
    DWORD  dwFlags;
    LPSTR  lpUserName;
    LPSTR  lpProfilePath;
    LPSTR  lpDefaultPath;
    LPSTR  lpServerName;
    LPSTR  lpPolicyPath;
    HANDLE hProfile;
} PROFILEINFOA_T;

static void test_load_user_profile(void *na_page, void *ro_page)
{
    HMODULE ue = LoadLibraryA("userenv.dll");
    CHECK(ue != NULL, "LoadLibraryA(userenv.dll)");
    if (!ue) return;
    typedef BOOL (WINAPI *lupw_t)(HANDLE, PROFILEINFOW_T *);
    typedef BOOL (WINAPI *lupa_t)(HANDLE, PROFILEINFOA_T *);
    typedef BOOL (WINAPI *uup_t)(HANDLE, HANDLE);
    lupw_t pW = (lupw_t)GetProcAddress(ue, "LoadUserProfileW");
    lupa_t pA = (lupa_t)GetProcAddress(ue, "LoadUserProfileA");
    uup_t pUnload = (uup_t)GetProcAddress(ue, "UnloadUserProfile");
    CHECK(pW && pA && pUnload, "userenv exports");
    if (!pW || !pA || !pUnload) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &tok),
          "OpenProcessToken err=%lu", (unsigned long)GetLastError());
    if (!tok) return;

    /* Unmapped struct & read-only struct */
    SetLastError(0);
    CHECK(!pW(tok, (PROFILEINFOW_T *)na_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadUserProfileW(na_page) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pA(tok, (PROFILEINFOA_T *)na_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadUserProfileA(na_page) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pW(tok, (PROFILEINFOW_T *)ro_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadUserProfileW(ro_page) err=%lu", (unsigned long)GetLastError());

    /* Valid struct with unmapped lpUserName must NOT SIGSEGV */
    PROFILEINFOW_T piw;
    memset(&piw, 0, sizeof(piw));
    piw.dwSize = sizeof(piw);
    piw.lpUserName = (LPWSTR)na_page;
    SetLastError(0);
    CHECK(!pW(tok, &piw) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadUserProfileW(bad lpUserName) err=%lu", (unsigned long)GetLastError());

    PROFILEINFOA_T pia;
    memset(&pia, 0, sizeof(pia));
    pia.dwSize = sizeof(pia);
    pia.lpUserName = (LPSTR)na_page;
    SetLastError(0);
    CHECK(!pA(tok, &pia) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadUserProfileA(bad lpUserName) err=%lu", (unsigned long)GetLastError());

    /* Valid calls succeed and unload cleanly */
    piw.lpUserName = (LPWSTR)L"TestUser";
    CHECK(pW(tok, &piw) && piw.hProfile != NULL, "LoadUserProfileW valid err=%lu", (unsigned long)GetLastError());
    if (piw.hProfile) CHECK(pUnload(tok, piw.hProfile), "UnloadUserProfile W");

    pia.lpUserName = (LPSTR)"TestUser";
    CHECK(pA(tok, &pia) && pia.hProfile != NULL, "LoadUserProfileA valid err=%lu", (unsigned long)GetLastError());
    if (pia.hProfile) CHECK(pUnload(tok, pia.hProfile), "UnloadUserProfile A");

    CloseHandle(tok);
}

/* ---- H82-AV-03: ui.h text_in / text_out ---- */
static void test_ui_text_probes(void *na_page, void *ro_page)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryA(comctl32.dll)");
    if (!cc) return;
    typedef BOOL (WINAPI *iccex_t)(const INITCOMMONCONTROLSEX *);
    iccex_t pInit = (iccex_t)GetProcAddress(cc, "InitCommonControlsEx");
    if (pInit) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES | ICC_BAR_CLASSES };
        pInit(&icc);
    }

    HWND hTab = CreateWindowExW(0, L"SysTabControl32", L"", WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hTab != NULL, "CreateWindowExW SysTabControl32 err=%lu", (unsigned long)GetLastError());
    if (hTab) {
        TCITEMW tw;
        memset(&tw, 0, sizeof(tw));
        tw.mask = TCIF_TEXT;
        tw.pszText = (LPWSTR)na_page;
        SendMessageW(hTab, TCM_INSERTITEMW, 0, (LPARAM)&tw);

        TCITEMA ta;
        memset(&ta, 0, sizeof(ta));
        ta.mask = TCIF_TEXT;
        ta.pszText = (LPSTR)na_page;
        SendMessageA(hTab, TCM_INSERTITEMA, 1, (LPARAM)&ta);

        tw.pszText = (LPWSTR)L"TabOne";
        LRESULT idx = SendMessageW(hTab, TCM_INSERTITEMW, 2, (LPARAM)&tw);
        CHECK(idx >= 0, "TCM_INSERTITEMW valid idx=%ld", (long)idx);

        /* Bad/read-only output buffers in text_out must not crash */
        tw.pszText = (LPWSTR)na_page;
        tw.cchTextMax = 32;
        SendMessageW(hTab, TCM_GETITEMW, (WPARAM)idx, (LPARAM)&tw);

        tw.pszText = (LPWSTR)ro_page;
        tw.cchTextMax = 32;
        SendMessageW(hTab, TCM_GETITEMW, (WPARAM)idx, (LPARAM)&tw);

        ta.pszText = (LPSTR)ro_page;
        ta.cchTextMax = 32;
        SendMessageA(hTab, TCM_GETITEMA, (WPARAM)idx, (LPARAM)&ta);

        WCHAR wbuf[32] = {0};
        tw.pszText = wbuf;
        tw.cchTextMax = 32;
        CHECK(SendMessageW(hTab, TCM_GETITEMW, (WPARAM)idx, (LPARAM)&tw) != 0 && wcscmp(wbuf, L"TabOne") == 0,
              "TCM_GETITEMW valid");
        char abuf[32] = {0};
        ta.pszText = abuf;
        ta.cchTextMax = 32;
        CHECK(SendMessageA(hTab, TCM_GETITEMA, (WPARAM)idx, (LPARAM)&ta) != 0 && strcmp(abuf, "TabOne") == 0,
              "TCM_GETITEMA valid buf='%s'", abuf);
        DestroyWindow(hTab);
    }

    HWND hSb = CreateWindowExW(0, L"msctls_statusbar32", L"", WS_POPUP, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    CHECK(hSb != NULL, "CreateWindowExW msctls_statusbar32 err=%lu", (unsigned long)GetLastError());
    if (hSb) {
        SendMessageW(hSb, SB_SETTEXTW, 0, (LPARAM)na_page);
        SendMessageA(hSb, SB_SETTEXTA, 0, (LPARAM)na_page);
        SendMessageW(hSb, SB_SETTEXTW, 0, (LPARAM)L"StatusOK");
        WCHAR sbw[32] = {0};
        SendMessageW(hSb, SB_GETTEXTW, 0, (LPARAM)sbw);
        CHECK(wcscmp(sbw, L"StatusOK") == 0, "SB_GETTEXTW valid");
        DestroyWindow(hSb);
    }
}

/* ---- H82-AV-04 & H82-AV-09: propsys.cpp ---- */
typedef struct {
    VARTYPE vt;
    WORD wReserved1, wReserved2, wReserved3;
    union {
        LONG lVal;
        LPSTR pszVal;
        LPWSTR pwszVal;
        GUID *puuid;
        struct { ULONG cElems; void *pElems; } ca;
    };
} PV_T;

static void test_propsys(void *na_page, void *ro_page)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibraryA(propsys.dll)");
    if (!ps) return;
    typedef INT (WINAPI *pvce_t)(const PV_T *, const PV_T *, INT, INT);
    typedef INT (WINAPI *vc_t)(const VARIANT *, const VARIANT *);
    typedef HRESULT (WINAPI *ivfb_t)(const void *, UINT, VARIANT *);
    pvce_t pCmp = (pvce_t)GetProcAddress(ps, "PropVariantCompareEx");
    vc_t pVarCmp = (vc_t)GetProcAddress(ps, "VariantCompare");
    ivfb_t pInitBuf = (ivfb_t)GetProcAddress(ps, "InitVariantFromBuffer");
    CHECK(pCmp && pVarCmp && pInitBuf, "propsys exports");
    if (!pCmp || !pVarCmp || !pInitBuf) return;

    /* 1. VT_BLOB / VT_VECTOR|VT_UI1 with unmapped pElems */
    BYTE good_bytes[4] = { 1, 2, 3, 4 };
    PV_T a, b;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.vt = VT_BLOB; a.ca.cElems = 4; a.ca.pElems = na_page;
    b.vt = VT_BLOB; b.ca.cElems = 4; b.ca.pElems = good_bytes;
    (void)pCmp(&a, &b, 0, 0);
    a.vt = VT_VECTOR | VT_UI1; b.vt = VT_VECTOR | VT_UI1;
    (void)pCmp(&a, &b, 0, 0);
    a.ca.pElems = good_bytes;
    CHECK(pCmp(&a, &b, 0, 0) == 0, "PropVariantCompareEx valid VT_VECTOR|VT_UI1");

    /* 2. VT_VECTOR|VT_LPWSTR with unmapped array and unmapped element */
    WCHAR *good_strs[2] = { (WCHAR *)L"alpha", (WCHAR *)L"beta" };
    WCHAR *bad_elem[2] = { (WCHAR *)na_page, (WCHAR *)L"beta" };
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.vt = VT_VECTOR | VT_LPWSTR; a.ca.cElems = 2; a.ca.pElems = na_page;
    b.vt = VT_VECTOR | VT_LPWSTR; b.ca.cElems = 2; b.ca.pElems = good_strs;
    (void)pCmp(&a, &b, 0, 0);
    a.ca.pElems = bad_elem;
    (void)pCmp(&a, &b, 0, 0);
    a.ca.pElems = good_strs;
    CHECK(pCmp(&a, &b, 0, 0) == 0, "PropVariantCompareEx valid VT_VECTOR|VT_LPWSTR");

    /* 3. Numeric vs unmapped VT_LPWSTR / VT_LPSTR */
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.vt = VT_I4; a.lVal = 42;
    b.vt = VT_LPWSTR; b.pwszVal = (LPWSTR)na_page;
    (void)pCmp(&a, &b, 0, 0);
    b.vt = VT_LPSTR; b.pszVal = (LPSTR)na_page;
    (void)pCmp(&a, &b, 0, 0);
    b.vt = VT_LPWSTR; b.pwszVal = (LPWSTR)L"42";
    CHECK(pCmp(&a, &b, 0, 0) == 0, "PropVariantCompareEx VT_I4 vs L'42'");
    b.vt = VT_LPSTR; b.pszVal = (LPSTR)"42";
    CHECK(pCmp(&a, &b, 0, 0) == 0, "PropVariantCompareEx VT_I4 vs '42'");

    /* 4. VT_CLSID vs unmapped VT_LPWSTR */
    GUID g = { 0x12345678, 0x1234, 0x5678, {1,2,3,4,5,6,7,8} };
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.vt = VT_CLSID; a.puuid = &g;
    b.vt = VT_LPWSTR; b.pwszVal = (LPWSTR)na_page;
    (void)pCmp(&a, &b, 0, 0);

    /* 5. String vs string with unmapped pwszVal / pszVal (pv_to_u16) */
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.vt = VT_LPWSTR; a.pwszVal = (LPWSTR)na_page;
    b.vt = VT_LPWSTR; b.pwszVal = (LPWSTR)L"abc";
    (void)pCmp(&a, &b, 0, 0);
    a.vt = VT_LPSTR; a.pszVal = (LPSTR)na_page;
    b.vt = VT_LPSTR; b.pszVal = (LPSTR)"abc";
    (void)pCmp(&a, &b, 0, 0);

    /* 6. VariantCompare with unmapped VT_BSTR */
    VARIANT v1, v2;
    memset(&v1, 0, sizeof(v1)); memset(&v2, 0, sizeof(v2));
    v1.vt = VT_BSTR; v1.bstrVal = (BSTR)na_page;
    v2.vt = VT_BSTR; v2.bstrVal = (BSTR)L"x";
    (void)pVarCmp(&v1, &v2);

    /* 7. InitVariantFromBuffer fault safety */
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    typedef HRESULT (WINAPI *vc_clear_t)(VARIANT *);
    vc_clear_t pVarClear = oa ? (vc_clear_t)GetProcAddress(oa, "VariantClear") : NULL;
    VARIANT vb;
    memset(&vb, 0, sizeof(vb));
    HRESULT hr = pInitBuf(na_page, 16, &vb);
    CHECK(hr == E_INVALIDARG && vb.vt == VT_EMPTY, "InitVariantFromBuffer(na_page) hr=0x%08lx", (unsigned long)hr);
    hr = pInitBuf(good_bytes, 4, (VARIANT *)ro_page);
    CHECK(hr == E_POINTER, "InitVariantFromBuffer(ro_page) hr=0x%08lx", (unsigned long)hr);
    hr = pInitBuf(good_bytes, 4, &vb);
    CHECK(hr == S_OK && vb.vt == (VT_ARRAY | VT_UI1), "InitVariantFromBuffer(valid) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pVarClear) pVarClear(&vb);
}

/* ---- H82-AV-05: file_path, txf, advapi32, rasapi32 ---- */
static void test_av05_sanity(void *na_page)
{
    CHECK(GetDriveTypeA("C:\\") == DRIVE_FIXED, "GetDriveTypeA(C:\\)");
    ULARGE_INTEGER avail = {0}, total = {0}, freeb = {0};
    CHECK(GetDiskFreeSpaceExA("C:\\", &avail, &total, &freeb) && total.QuadPart > 0,
          "GetDiskFreeSpaceExA(C:\\)");

    typedef HANDLE (WINAPI *cfmn_t)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR, DWORD);
    cfmn_t pMap = (cfmn_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateFileMappingNumaA");
    if (pMap) {
        SetLastError(0);
        HANDLE h = pMap(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, (LPCSTR)na_page, 0);
        CHECK(!h && GetLastError() == ERROR_NOACCESS,
              "CreateFileMappingNumaA(na_page) h=%p err=%lu", h, (unsigned long)GetLastError());
        h = pMap(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "Local\\h82_av05_map", 0);
        CHECK(h != NULL, "CreateFileMappingNumaA(valid) err=%lu", (unsigned long)GetLastError());
        if (h) CloseHandle(h);
    }

    HMODULE adv = LoadLibraryA("advapi32.dll");
    typedef BOOL (WINAPI *lpdna_t)(LPCSTR, LPCSTR, LPSTR, LPDWORD, LPDWORD);
    lpdna_t pLpdnA = adv ? (lpdna_t)GetProcAddress(adv, "LookupPrivilegeDisplayNameA") : NULL;
    CHECK(pLpdnA != NULL, "LookupPrivilegeDisplayNameA export");
    if (pLpdnA) {
        char disp[128] = {0};
        DWORD cch = sizeof(disp), lang = 0;
        CHECK(pLpdnA(NULL, "SeDebugPrivilege", disp, &cch, &lang) && cch > 0,
              "LookupPrivilegeDisplayNameA valid err=%lu", (unsigned long)GetLastError());
        cch = sizeof(disp);
        SetLastError(0);
        CHECK(!pLpdnA("\\\\nonexistent_remote_host_h82", "SeDebugPrivilege", disp, &cch, &lang) &&
              GetLastError() == RPC_S_SERVER_UNAVAILABLE,
              "LookupPrivilegeDisplayNameA remote err=%lu", (unsigned long)GetLastError());
    }

    HMODULE ras = LoadLibraryA("rasapi32.dll");
    if (ras) {
        typedef DWORD (WINAPI *rven_t)(LPCSTR, LPCSTR);
        rven_t pVal = (rven_t)GetProcAddress(ras, "RasValidateEntryNameA");
        if (pVal) {
            DWORD r = pVal((LPCSTR)na_page, "MyConn");
            CHECK(r == ERROR_INVALID_PARAMETER, "RasValidateEntryNameA(na_page) r=%lu", (unsigned long)r);
            r = pVal(NULL, (LPCSTR)na_page);
            CHECK(r == ERROR_INVALID_NAME || r == ERROR_INVALID_PARAMETER,
                  "RasValidateEntryNameA(NULL, na_page) r=%lu", (unsigned long)r);
        }
    }
}

/* ---- H82-AV-07: ExpandEnvironmentStringsA size==0 & SetEnvironmentStringsA probe ---- */
static void test_process_env(void *na_page, void *ro_page)
{
    /* size == 0 MUST NOT write to dst (ro_page would SIGSEGV if written!) */
    DWORD n = ExpandEnvironmentStringsA("hello_h82", (LPSTR)ro_page, 0);
    CHECK(n == 11, "ExpandEnvironmentStringsA(ro_page, 0) n=%lu", (unsigned long)n);

    char sentinel[4] = { 0x5A, 0x5A, 0x5A, 0x5A };
    n = ExpandEnvironmentStringsA("hello_h82", sentinel, 0);
    CHECK(n == 11 && sentinel[0] == 0x5A, "ExpandEnvironmentStringsA(sentinel, 0) n=%lu s0=0x%02x",
          (unsigned long)n, (unsigned char)sentinel[0]);

    char out[32] = {0};
    n = ExpandEnvironmentStringsA("hello_h82", out, sizeof(out));
    CHECK(n == 10 && strcmp(out, "hello_h82") == 0, "ExpandEnvironmentStringsA normal n=%lu out='%s'",
          (unsigned long)n, out);

    /* SetEnvironmentStringsA with unmapped ptr must fail cleanly without SIGSEGV */
    typedef BOOL (WINAPI *sesa_t)(LPCH);
    sesa_t pSetEnvA = (sesa_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetEnvironmentStringsA");
    if (pSetEnvA) {
        SetLastError(0);
        BOOL ok = pSetEnvA((LPCH)na_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "SetEnvironmentStringsA(na_page) ok=%d err=%lu", ok, (unsigned long)GetLastError());
    }
}

/* ---- H82-AV-10: RtlMultiAppendUnicodeStringBuffer ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_T;
typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    PVOID ReservedForIMalloc;
} RTL_BUF_T;
typedef struct {
    USTR_T String;
    RTL_BUF_T ByteBuffer;
    BYTE MinimumStaticBufferForTerminalNul[sizeof(WCHAR)];
} RTL_USTR_BUF_T;

static void test_rtl_multi_append(void *na_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *ma_t)(RTL_USTR_BUF_T *, ULONG, const USTR_T *);
    ma_t pAppend = (ma_t)GetProcAddress(nt, "RtlMultiAppendUnicodeStringBuffer");
    CHECK(pAppend != NULL, "RtlMultiAppendUnicodeStringBuffer export");
    if (!pAppend) return;

    WCHAR sbuf[4] = {0};
    RTL_USTR_BUF_T dst;
    memset(&dst, 0, sizeof(dst));
    dst.ByteBuffer.Buffer = (BYTE *)sbuf;
    dst.ByteBuffer.StaticBuffer = (BYTE *)sbuf;
    dst.ByteBuffer.Size = sizeof(sbuf);
    dst.ByteBuffer.StaticSize = sizeof(sbuf);
    dst.String.Buffer = sbuf;
    dst.String.Length = 0;
    dst.String.MaximumLength = sizeof(sbuf);

    WCHAR w1[] = L"Hello_";
    WCHAR w2[] = L"World_H82_Growing";
    USTR_T srcs[2] = {
        { (USHORT)(wcslen(w1) * 2), (USHORT)(wcslen(w1) * 2 + 2), w1 },
        { (USHORT)(wcslen(w2) * 2), (USHORT)(wcslen(w2) * 2 + 2), w2 }
    };
    LONG st = pAppend(&dst, 2, srcs);
    CHECK(st == 0 && dst.String.Length == (USHORT)((wcslen(w1) + wcslen(w2)) * 2) &&
          wcscmp(dst.String.Buffer, L"Hello_World_H82_Growing") == 0,
          "RtlMultiAppendUnicodeStringBuffer valid st=0x%08lx", (unsigned long)st);

    if (dst.ByteBuffer.Buffer && dst.ByteBuffer.Buffer != dst.ByteBuffer.StaticBuffer)
        HeapFree(GetProcessHeap(), 0, dst.ByteBuffer.Buffer);

    /* Unmapped dst and wrapped/above-user-max ByteBuffer.Buffer must fail with STATUS_ACCESS_VIOLATION */
    st = pAppend((RTL_USTR_BUF_T *)na_page, 1, srcs);
    CHECK(st == (LONG)0xC0000005u, "RtlMultiAppendUnicodeStringBuffer(na_page dst) st=0x%08lx", (unsigned long)st);

    memset(&dst, 0, sizeof(dst));
    dst.ByteBuffer.Buffer = (BYTE *)(uintptr_t)-4;
    dst.ByteBuffer.StaticBuffer = (BYTE *)(uintptr_t)-4;
    dst.ByteBuffer.Size = 64;
    dst.ByteBuffer.StaticSize = 64;
    st = pAppend(&dst, 1, srcs);
    CHECK(st == (LONG)0xC0000005u, "RtlMultiAppendUnicodeStringBuffer(wrap buf) st=0x%08lx", (unsigned long)st);
}

/* ---- H82-AV-14: _spawnl / _execl > 255 arguments (no E2BIG cap) ---- */
#define A10 "a","a","a","a","a","a","a","a","a","a"
#define A50 A10, A10, A10, A10, A10
#define A260 A50, A50, A50, A50, A50, A10

static void test_crt_spawnl_260(void)
{
    errno = 0;
    intptr_t r = _spawnl(_P_WAIT, "C:\\nonexistent_h82_p0_av1_1440.exe", "arg0", A260, (const char *)NULL);
    CHECK(r == -1 && errno != E2BIG && errno == ENOENT,
          "_spawnl 261 args r=%lld errno=%d (expected ENOENT=%d, not E2BIG=%d)",
          (long long)r, errno, ENOENT, E2BIG);

    errno = 0;
    r = _execl("C:\\nonexistent_h82_p0_av1_1440.exe", "arg0", A260, (const char *)NULL);
    CHECK(r == -1 && errno != E2BIG && errno == ENOENT,
          "_execl 261 args r=%lld errno=%d (expected ENOENT=%d, not E2BIG=%d)",
          (long long)r, errno, ENOENT, E2BIG);
}

int main(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(na_page && ro_page, "VirtualAlloc test pages");
    if (!na_page || !ro_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro_page");

    test_dll_dir(na_page);
    test_load_user_profile(na_page, ro_page);
    test_ui_text_probes(na_page, ro_page);
    test_propsys(na_page, ro_page);
    test_av05_sanity(na_page);
    test_process_env(na_page, ro_page);
    test_rtl_multi_append(na_page);
    test_crt_spawnl_260();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H82_P0_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H82_P0_AV1_1440 OK\n");
    return 0;
}
