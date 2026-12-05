/* Export parity regression tests (topic 304):
 *  - Builtin OS DLL forwarders: sechost, dsrole, netutils, wkscli, sfc_os
 *  - Cross-DLL forwarders: ntdll, shell32, msvcrt/ucrtbase, netapi32, ole32,
 *    crypt32, gdi32, kernel32/kernelbase (_local_unwind), shlwapi
 *  - Verified win32u forwarders: NtGdi*, NtGdiDdDDI*, NtUser*
 *  - Single-sided A/W twins across user32, kernel32, advapi32, gdi32
 *    (success, failure, NULL/misuse, buffer sizes, LastError, CP_ACP conversion)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <ddeml.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); fails++; } \
} while (0)

typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STR_;

static void test_builtin_os_dlls(void)
{
    /* sechost.dll: SCM, Cred, SD/SID, LSA */
    HMODULE sechost = LoadLibraryA("sechost.dll");
    CHECK(sechost != NULL);
    if (sechost) {
        SC_HANDLE (WINAPI *pOpenSCMA)(LPCSTR, LPCSTR, DWORD) = (void *)GetProcAddress(sechost, "OpenSCManagerA");
        BOOL (WINAPI *pCloseSH)(SC_HANDLE) = (void *)GetProcAddress(sechost, "CloseServiceHandle");
        VOID (WINAPI *pCredFree)(PVOID) = (void *)GetProcAddress(sechost, "CredFree");
        BOOL (WINAPI *pSidToStrW)(PSID, LPWSTR *) = (void *)GetProcAddress(sechost, "ConvertSidToStringSidW");
        CHECK(pOpenSCMA && pCloseSH && pCredFree && pSidToStrW);
        if (pOpenSCMA && pCloseSH) {
            SC_HANDLE scm = pOpenSCMA(NULL, NULL, SC_MANAGER_CONNECT);
            CHECK(scm != NULL);
            if (scm) CHECK(pCloseSH(scm));
            SetLastError(0);
            CHECK(!pCloseSH(NULL));
        }
        if (pCredFree) pCredFree(NULL);
        if (pSidToStrW) {
            LPWSTR s = (LPWSTR)(uintptr_t)0xdeadbeef;
            SetLastError(0);
            CHECK(!pSidToStrW(NULL, &s) && GetLastError() != 0);
        }
        FreeLibrary(sechost);
    }

    /* dsrole.dll */
    HMODULE dsrole = LoadLibraryA("dsrole.dll");
    CHECK(dsrole != NULL);
    if (dsrole) {
        DWORD (WINAPI *pGetDom)(LPCWSTR, DWORD, void **) = (void *)GetProcAddress(dsrole, "DsRoleGetPrimaryDomainInformation");
        void (WINAPI *pFree)(void *) = (void *)GetProcAddress(dsrole, "DsRoleFreeMemory");
        CHECK(pGetDom && pFree);
        if (pGetDom && pFree) {
            void *info = NULL;
            CHECK(pGetDom(NULL, 1 /* DsRolePrimaryDomainInfoBasic */, &info) == ERROR_SUCCESS && info != NULL);
            pFree(info);
            CHECK(pGetDom(NULL, 1, NULL) == ERROR_INVALID_PARAMETER);
        }
        FreeLibrary(dsrole);
    }

    /* netutils.dll */
    HMODULE netutils = LoadLibraryA("netutils.dll");
    CHECK(netutils != NULL);
    if (netutils) {
        DWORD (WINAPI *pFree)(void *) = (void *)GetProcAddress(netutils, "NetApiBufferFree");
        CHECK(pFree != NULL);
        if (pFree) CHECK(pFree(NULL) == ERROR_SUCCESS);
        FreeLibrary(netutils);
    }

    /* wkscli.dll */
    HMODULE wkscli = LoadLibraryA("wkscli.dll");
    CHECK(wkscli != NULL);
    if (wkscli) {
        DWORD (WINAPI *pJoin)(LPCWSTR, LPWSTR *, DWORD *) = (void *)GetProcAddress(wkscli, "NetGetJoinInformation");
        DWORD (WINAPI *pFree)(void *) = (void *)GetProcAddress(GetModuleHandleA("netapi32.dll") ? GetModuleHandleA("netapi32.dll") : LoadLibraryA("netapi32.dll"), "NetApiBufferFree");
        CHECK(pJoin != NULL);
        if (pJoin) {
            LPWSTR name = NULL;
            DWORD status = 99;
            CHECK(pJoin(NULL, &name, &status) == ERROR_SUCCESS && name != NULL);
            if (name && pFree) pFree(name);
            CHECK(pJoin(NULL, NULL, &status) == ERROR_INVALID_PARAMETER);
        }
        FreeLibrary(wkscli);
    }

    /* sfc_os.dll */
    HMODULE sfcos = LoadLibraryA("sfc_os.dll");
    CHECK(sfcos != NULL);
    if (sfcos) {
        BOOL (WINAPI *pProt)(HANDLE, LPCWSTR) = (void *)GetProcAddress(sfcos, "SfcIsFileProtected");
        CHECK(pProt != NULL);
        if (pProt) CHECK(!pProt(NULL, L"C:\\no_such_protected_file.txt"));
        FreeLibrary(sfcos);
    }
}

static LONG WINAPI dummy_vch(PEXCEPTION_POINTERS ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }

static void test_cross_dll_forwarders(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(nt && k32 && kb);

    /* ntdll Rtl* forwarded from kernel32 */
    void (WINAPI *pRestore)(DWORD) = (void *)GetProcAddress(nt, "RtlRestoreLastWin32Error");
    void *(WINAPI *pEncSys)(void *) = (void *)GetProcAddress(nt, "RtlEncodeSystemPointer");
    void *(WINAPI *pDecSys)(void *) = (void *)GetProcAddress(nt, "RtlDecodeSystemPointer");
    void (WINAPI *pProcEx)(PROCESSOR_NUMBER *) = (void *)GetProcAddress(nt, "RtlGetCurrentProcessorNumberEx");
    void *(WINAPI *pAddVch)(ULONG, PVECTORED_EXCEPTION_HANDLER) = (void *)GetProcAddress(nt, "RtlAddVectoredContinueHandler");
    ULONG (WINAPI *pRemVch)(void *) = (void *)GetProcAddress(nt, "RtlRemoveVectoredContinueHandler");
    CHECK(pRestore && pEncSys && pDecSys && pProcEx && pAddVch && pRemVch);

    if (pRestore) {
        pRestore(12345);
        CHECK(GetLastError() == 12345);
    }
    if (pEncSys && pDecSys) {
        void *orig = (void *)(uintptr_t)0x12345678;
        CHECK(pDecSys(pEncSys(orig)) == orig);
        CHECK(pDecSys(pEncSys(NULL)) == NULL);
    }
    if (pProcEx) {
        PROCESSOR_NUMBER pn = { 0xFFFF, 0xFF, 0xFF };
        pProcEx(&pn);
        CHECK(pn.Group == 0 && pn.Reserved == 0);
        pProcEx(NULL); /* NULL must not crash */
    }
    if (pAddVch && pRemVch) {
        void *h = pAddVch(1, dummy_vch);
        CHECK(h != NULL);
        CHECK(pRemVch(h) != 0);
        CHECK(pRemVch(NULL) == 0);
    }

#ifndef _WIN64
    /* i386-only ntdll!RtlInterlockedCompareExchange64 */
    LONGLONG (WINAPI *pIce64)(volatile LONGLONG *, LONGLONG, LONGLONG) =
        (void *)GetProcAddress(nt, "RtlInterlockedCompareExchange64");
    CHECK(pIce64 != NULL);
    if (pIce64) {
        volatile LONGLONG v = 0x1122334455667788LL;
        CHECK(pIce64(&v, 0x0102030405060708LL, 0x1122334455667788LL) == 0x1122334455667788LL);
        CHECK(v == 0x0102030405060708LL);
        CHECK(pIce64(&v, 0x7777777777777777LL, 0x1122334455667788LL) == 0x0102030405060708LL);
        CHECK(v == 0x0102030405060708LL);
    }
    /* _local_unwind is x64-only in kernel32/kernelbase */
    CHECK(GetProcAddress(k32, "_local_unwind") == NULL);
#else
    CHECK(GetProcAddress(k32, "_local_unwind") != NULL);
    CHECK(GetProcAddress(kb, "_local_unwind") != NULL);
#endif

    /* ntdll window/dialog default procs */
    LRESULT (WINAPI *pDefWA)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(nt, "NtdllDefWindowProc_A");
    LRESULT (WINAPI *pDefWW)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(nt, "NtdllDefWindowProc_W");
    LRESULT (WINAPI *pDefDA)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(nt, "NtdllDialogWndProc_A");
    LRESULT (WINAPI *pDefDW)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(nt, "NtdllDialogWndProc_W");
    CHECK(pDefWA && pDefWW && pDefDA && pDefDW);
    if (pDefWA && pDefWW && pDefDA && pDefDW) {
        CHECK(pDefWA(NULL, WM_NULL, 0, 0) == 0);
        CHECK(pDefWW(NULL, WM_NULL, 0, 0) == 0);
        CHECK(pDefDA(NULL, WM_NULL, 0, 0) == 0);
        CHECK(pDefDW(NULL, WM_NULL, 0, 0) == 0);
    }

    /* shell32 forwarders */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL);
    if (sh32) {
        BOOL (WINAPI *pFreeA)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER) =
            (void *)GetProcAddress(sh32, "SHGetDiskFreeSpaceA");
        BOOL (WINAPI *pFreeExA)(LPCSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER) =
            (void *)GetProcAddress(sh32, "SHGetDiskFreeSpaceExA");
        BOOL (WINAPI *pFreeExW)(LPCWSTR, PULARGE_INTEGER, PULARGE_INTEGER, PULARGE_INTEGER) =
            (void *)GetProcAddress(sh32, "SHGetDiskFreeSpaceExW");
        LPSTR (WINAPI *pStrNCpyA)(LPSTR, LPCSTR, int) = (void *)GetProcAddress(sh32, "StrNCpyA");
        int (WINAPI *pStrNCmpA)(LPCSTR, LPCSTR, int) = (void *)GetProcAddress(sh32, "StrNCmpA");
        int (WINAPI *pStrNCmpW)(LPCWSTR, LPCWSTR, int) = (void *)GetProcAddress(sh32, "StrNCmpW");
        int (WINAPI *pStrNCmpIA)(LPCSTR, LPCSTR, int) = (void *)GetProcAddress(sh32, "StrNCmpIA");
        int (WINAPI *pStrNCmpIW)(LPCWSTR, LPCWSTR, int) = (void *)GetProcAddress(sh32, "StrNCmpIW");
        CHECK(pFreeA && pFreeExA && pFreeExW && pStrNCpyA && pStrNCmpA && pStrNCmpW && pStrNCmpIA && pStrNCmpIW);
        if (pFreeA && pFreeExA && pFreeExW) {
            ULARGE_INTEGER av = { 0 }, tot = { 0 }, fr = { 0 };
            CHECK(pFreeA("C:\\", &av, &tot, &fr) && tot.QuadPart > 0);
            CHECK(pFreeExA("C:\\", &av, &tot, &fr) && tot.QuadPart > 0);
            CHECK(pFreeExW(L"C:\\", &av, &tot, &fr) && tot.QuadPart > 0);
            CHECK(!pFreeExA("C:\\no_such_dir_304_xyz\\", &av, &tot, &fr));
        }
        if (pStrNCpyA) {
            char b[8] = "ZZZZZZZ";
            CHECK(pStrNCpyA(b, "abcdef", 4) == b && !strcmp(b, "abc"));
            CHECK(pStrNCpyA(b, "xy", 8) == b && !strcmp(b, "xy"));
        }
        if (pStrNCmpA && pStrNCmpW && pStrNCmpIA && pStrNCmpIW) {
            CHECK(pStrNCmpA("HelloWorld", "HelloThere", 5) == 0);
            CHECK(pStrNCmpA("HelloWorld", "helloWorld", 5) != 0);
            CHECK(pStrNCmpIA("HelloWorld", "helloThere", 5) == 0);
            CHECK(pStrNCmpW(L"HelloWorld", L"HelloThere", 5) == 0);
            CHECK(pStrNCmpIW(L"HelloWorld", L"helloThere", 5) == 0);
        }
        FreeLibrary(sh32);
    }

    /* msvcrt + ucrtbase reverse forwarders */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(crt && ucrt);
    if (crt && ucrt) {
        uintptr_t (__cdecl *pTH)(void) = (void *)GetProcAddress(crt, "__threadhandle");
        unsigned long (__cdecl *pTID)(void) = (void *)GetProcAddress(crt, "__threadid");
        unsigned long (__cdecl *pDrv)(void) = (void *)GetProcAddress(crt, "_getdrives");
        unsigned long (__cdecl *pODrv)(void) = (void *)GetProcAddress(ucrt, "_o__getdrives");
        CHECK(pTH && pTID && pDrv && pODrv);
        if (pTH && pTID && pDrv && pODrv) {
            CHECK(pTH() == (uintptr_t)GetCurrentThread());
            CHECK(pTID() == GetCurrentThreadId());
            DWORD drv = GetLogicalDrives();
            CHECK(pDrv() == drv && pODrv() == drv && (drv & (1u << 2))); /* C: */
        }
        FreeLibrary(ucrt);
        FreeLibrary(crt);
    }

    /* netapi32 reverse forwarders */
    HMODULE net32 = LoadLibraryA("netapi32.dll");
    CHECK(net32 != NULL);
    if (net32) {
        void (WINAPI *pInitOem)(ANSI_STR_ *, const char *) = (void *)GetProcAddress(net32, "NetpInitOemString");
        LONG (WINAPI *pDelSD)(void **) = (void *)GetProcAddress(net32, "NetpDeleteSecurityObject");
        CHECK(pInitOem && pDelSD);
        if (pInitOem) {
            ANSI_STR_ as = { 0 };
            pInitOem(&as, "hello");
            CHECK(as.Length == 5 && as.MaximumLength == 6 && !strcmp(as.Buffer, "hello"));
            pInitOem(&as, NULL);
            CHECK(as.Length == 0 && as.MaximumLength == 0 && as.Buffer == NULL);
        }
        FreeLibrary(net32);
    }

    /* ole32 DOS/FILETIME forwarders */
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL);
    if (ole32) {
        BOOL (WINAPI *pDos2Ft)(WORD, WORD, FILETIME *) = (void *)GetProcAddress(ole32, "CoDosDateTimeToFileTime");
        BOOL (WINAPI *pFt2Dos)(const FILETIME *, WORD *, WORD *) = (void *)GetProcAddress(ole32, "CoFileTimeToDosDateTime");
        CHECK(pDos2Ft && pFt2Dos);
        if (pDos2Ft && pFt2Dos) {
            WORD d = (WORD)(((2024 - 1980) << 9) | (6 << 5) | 15), t = (WORD)((12 << 11) | (30 << 5) | 10);
            FILETIME ft = { 0, 0 };
            WORD d2 = 0, t2 = 0;
            CHECK(pDos2Ft(d, t, &ft));
            CHECK(pFt2Dos(&ft, &d2, &t2) && d2 == d && t2 == t);
            CHECK(!pDos2Ft(0, 0, &ft)); /* month=0/day=0 invalid */
        }
        FreeLibrary(ole32);
    }

    /* crypt32 CryptAcquireContextU & CreateFileU */
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL);
    if (c32) {
        BOOL (WINAPI *pAcqU)(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD) =
            (void *)GetProcAddress(c32, "CryptAcquireContextU");
        HANDLE (WINAPI *pCfU)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) =
            (void *)GetProcAddress(c32, "CreateFileU");
        CHECK(pAcqU && pCfU);
        if (pAcqU) {
            HCRYPTPROV prov = 0;
            CHECK(pAcqU(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) && prov != 0);
            if (prov) CryptReleaseContext(prov, 0);
            SetLastError(0);
            CHECK(!pAcqU(NULL, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
        }
        if (pCfU) {
            WCHAR tmp[MAX_PATH], path[MAX_PATH];
            CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
            wsprintfW(path, L"%s\\ep304_cfu_%lu.tmp", tmp, GetCurrentProcessId());
            HANDLE f = pCfU(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(f != INVALID_HANDLE_VALUE);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            DeleteFileW(path);
            SetLastError(0);
            CHECK(pCfU(L"C:\\no_such_dir_304\\no_file.tmp", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE &&
                  GetLastError() != 0);
        }
        FreeLibrary(c32);
    }

    /* gdi32!GdiDescribePixelFormat & shlwapi!DelayLoadFailureHook */
    HMODULE g32 = LoadLibraryA("gdi32.dll");
    HMODULE shlw = LoadLibraryA("shlwapi.dll");
    CHECK(g32 && shlw);
    if (g32) {
        int (WINAPI *pGdiDPF)(HDC, int, UINT, LPPIXELFORMATDESCRIPTOR) =
            (void *)GetProcAddress(g32, "GdiDescribePixelFormat");
        CHECK(pGdiDPF != NULL);
        if (pGdiDPF) {
            PIXELFORMATDESCRIPTOR pfd = { 0 }, pfd2 = { 0 };
            HDC dc = CreateCompatibleDC(NULL);
            CHECK(dc != NULL);
            int n = pGdiDPF(dc, 1, sizeof pfd, &pfd);
            int n2 = DescribePixelFormat(dc, 1, sizeof pfd2, &pfd2);
            CHECK(n == n2 && n >= 0);
            SetLastError(0);
            CHECK(pGdiDPF(dc, 0, sizeof pfd, &pfd) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            if (dc) DeleteDC(dc);
        }
        FreeLibrary(g32);
    }
    if (shlw) {
        CHECK(GetProcAddress(shlw, "DelayLoadFailureHook") != NULL);
        FreeLibrary(shlw);
    }
    if (kb) FreeLibrary(kb);
}

static void test_win32u_forwarders(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL);
    if (!w32) return;

    /* NtGdi* region, flush, palette, bitmap dimension */
    HRGN (WINAPI *pCreateRect)(int, int, int, int) = (void *)GetProcAddress(w32, "NtGdiCreateRectRgn");
    HRGN (WINAPI *pCreateRound)(int, int, int, int, int, int) = (void *)GetProcAddress(w32, "NtGdiCreateRoundRectRgn");
    BOOL (WINAPI *pPtIn)(HRGN, int, int) = (void *)GetProcAddress(w32, "NtGdiPtInRegion");
    BOOL (WINAPI *pRectIn)(HRGN, const RECT *) = (void *)GetProcAddress(w32, "NtGdiRectInRegion");
    BOOL (WINAPI *pSetRect)(HRGN, int, int, int, int) = (void *)GetProcAddress(w32, "NtGdiSetRectRgn");
    BOOL (WINAPI *pFlush)(void) = (void *)GetProcAddress(w32, "NtGdiFlush");
    BOOL (WINAPI *pDelObj)(HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiDeleteObjectApp");
    BOOL (WINAPI *pSetDim)(HBITMAP, int, int, LPSIZE) = (void *)GetProcAddress(w32, "NtGdiSetBitmapDimension");
    BOOL (WINAPI *pGetDim)(HBITMAP, LPSIZE) = (void *)GetProcAddress(w32, "NtGdiGetBitmapDimension");
    CHECK(pCreateRect && pCreateRound && pPtIn && pRectIn && pSetRect && pFlush && pDelObj && pSetDim && pGetDim);

    if (pCreateRect && pCreateRound && pPtIn && pRectIn && pSetRect && pFlush && pDelObj) {
        HRGN r = pCreateRound(0, 0, 20, 20, 4, 4);
        CHECK(r != NULL);
        CHECK(pPtIn(r, 10, 10));
        CHECK(!pPtIn(r, 25, 25));
        RECT rc = { 5, 5, 15, 15 };
        CHECK(pRectIn(r, &rc));
        CHECK(pSetRect(r, 100, 100, 110, 110));
        CHECK(!pPtIn(r, 10, 10) && pPtIn(r, 105, 105));
        CHECK(pFlush());
        CHECK(pDelObj(r));
        CHECK(!pPtIn(NULL, 0, 0));
    }
    if (pSetDim && pGetDim && pDelObj) {
        HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
        CHECK(bmp != NULL);
        SIZE prev = { 0, 0 }, got = { 0, 0 };
        CHECK(pSetDim(bmp, 42, 84, &prev));
        CHECK(pGetDim(bmp, &got) && got.cx == 42 && got.cy == 84);
        CHECK(!pGetDim(NULL, &got));
        pDelObj(bmp);
    }

    /* NtGdiDdDDI* */
    LONG (WINAPI *pEnumAdapters2)(void *) = (void *)GetProcAddress(w32, "NtGdiDdDDIEnumAdapters2");
    LONG (WINAPI *pCloseAdapter)(void *) = (void *)GetProcAddress(w32, "NtGdiDdDDICloseAdapter");
    CHECK(pEnumAdapters2 && pCloseAdapter);
    if (pEnumAdapters2) {
        CHECK(pEnumAdapters2(NULL) != 0);
    }

    /* NtUser* menu, accelerator, winsta/desktop, clipcursor */
    HMENU (WINAPI *pCreateMenu)(void) = (void *)GetProcAddress(w32, "NtUserCreateMenu");
    HMENU (WINAPI *pCreatePopup)(void) = (void *)GetProcAddress(w32, "NtUserCreatePopupMenu");
    BOOL (WINAPI *pDestroyMenu)(HMENU) = (void *)GetProcAddress(w32, "NtUserDestroyMenu");
    HACCEL (WINAPI *pCreateAccel)(LPACCEL, int) = (void *)GetProcAddress(w32, "NtUserCreateAcceleratorTable");
    int (WINAPI *pCopyAccel)(HACCEL, LPACCEL, int) = (void *)GetProcAddress(w32, "NtUserCopyAcceleratorTable");
    BOOL (WINAPI *pDestroyAccel)(HACCEL) = (void *)GetProcAddress(w32, "NtUserDestroyAcceleratorTable");
    HWINSTA (WINAPI *pGetWS)(void) = (void *)GetProcAddress(w32, "NtUserGetProcessWindowStation");
    BOOL (WINAPI *pGetObjInfo)(HANDLE, int, void *, DWORD, DWORD *) = (void *)GetProcAddress(w32, "NtUserGetObjectInformation");
    BOOL (WINAPI *pGetClip)(LPRECT) = (void *)GetProcAddress(w32, "NtUserGetClipCursor");
    CHECK(pCreateMenu && pCreatePopup && pDestroyMenu && pCreateAccel && pCopyAccel && pDestroyAccel && pGetWS && pGetObjInfo && pGetClip);

    if (pCreateMenu && pCreatePopup && pDestroyMenu) {
        HMENU m = pCreateMenu(), pm = pCreatePopup();
        CHECK(m != NULL && pm != NULL);
        CHECK(pDestroyMenu(m) && pDestroyMenu(pm));
        CHECK(!pDestroyMenu(NULL));
    }
    if (pCreateAccel && pCopyAccel && pDestroyAccel) {
        ACCEL a = { FVIRTKEY, 'A', 101 }, out = { 0 };
        HACCEL ha = pCreateAccel(&a, 1);
        CHECK(ha != NULL);
        CHECK(pCopyAccel(ha, NULL, 0) == 1);
        CHECK(pCopyAccel(ha, &out, 1) == 1 && out.cmd == 101);
        CHECK(pDestroyAccel(ha));
    }
    if (pGetWS && pGetObjInfo) {
        HWINSTA ws = pGetWS();
        CHECK(ws != NULL);
        WCHAR nm[64] = { 0 };
        DWORD need = 0;
        CHECK(pGetObjInfo(ws, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"WinSta0"));
    }
    if (pGetClip) {
        RECT r = { -1, -1, -1, -1 };
        CHECK(pGetClip(&r) && r.right > r.left && r.bottom > r.top);
    }

    FreeLibrary(w32);
}

struct enum_ctx {
    int count;
    int found_default;
    int found_custom;
    int stop_after;
    const char *want_default;
    const char *want_custom;
};

static BOOL CALLBACK enum_cb_a(LPSTR name, LPARAM lp)
{
    struct enum_ctx *c = (struct enum_ctx *)lp;
    c->count++;
    if (c->want_default && !lstrcmpiA(name, c->want_default)) c->found_default = 1;
    if (c->want_custom && !lstrcmpiA(name, c->want_custom)) c->found_custom = 1;
    if (c->stop_after > 0 && c->count >= c->stop_after) return FALSE;
    return TRUE;
}

static void test_aw_user32(void)
{
    /* Window station & desktop A twins + CP_ACP non-ASCII name */
    const char *ws_name = "WinSta_304_\xE9";
    const char *dk_name = "Desk_304_\xE9";
    HWINSTA ws = CreateWindowStationA(ws_name, 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(ws != NULL);
    HWINSTA ws2 = OpenWindowStationA(ws_name, FALSE, WINSTA_ALL_ACCESS);
    CHECK(ws2 == ws);
    SetLastError(0);
    CHECK(OpenWindowStationA("NoSuchWinSta_304", FALSE, WINSTA_ALL_ACCESS) == NULL &&
          GetLastError() == ERROR_FILE_NOT_FOUND);

    HDESK dk = CreateDesktopA(dk_name, NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(dk != NULL);

    /* GetUserObjectInformationA verifies CP_ACP roundtrip of non-ASCII name */
    char got_ws[64] = { 0 }, got_dk[64] = { 0 };
    DWORD need = 0;
    CHECK(GetUserObjectInformationA(ws, UOI_NAME, got_ws, sizeof got_ws, &need) && !strcmp(got_ws, ws_name));
    CHECK(GetUserObjectInformationA(dk, UOI_NAME, got_dk, sizeof got_dk, &need) && !strcmp(got_dk, dk_name));

    /* EnumWindowStationsA & EnumDesktopsA (full, early-stop, NULL callback) */
    struct enum_ctx c = { 0, 0, 0, 0, "WinSta0", ws_name };
    CHECK(EnumWindowStationsA(enum_cb_a, (LPARAM)&c) && c.found_default && c.found_custom);
    c.count = 0; c.stop_after = 1;
    CHECK(!EnumWindowStationsA(enum_cb_a, (LPARAM)&c) && c.count == 1);
    SetLastError(0);
    CHECK(!EnumWindowStationsA(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    struct enum_ctx dc = { 0, 0, 0, 0, "Default", dk_name };
    CHECK(EnumDesktopsA(ws, enum_cb_a, (LPARAM)&dc) && dc.found_default && dc.found_custom);
    dc.count = 0; dc.stop_after = 1;
    CHECK(!EnumDesktopsA(ws, enum_cb_a, (LPARAM)&dc) && dc.count == 1);
    SetLastError(0);
    CHECK(!EnumDesktopsA(ws, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* SetUserObjectInformationA */
    USEROBJECTFLAGS uof = { FALSE, FALSE, 0 };
    CHECK(SetUserObjectInformationA(ws, UOI_FLAGS, &uof, sizeof uof));
    SetLastError(0);
    CHECK(!SetUserObjectInformationA((HANDLE)(uintptr_t)0x1234, UOI_FLAGS, &uof, sizeof uof) &&
          GetLastError() == ERROR_INVALID_HANDLE);

    CloseDesktop(dk);
    CloseWindowStation(ws);

    /* DdeInitializeA & DdeCreateStringHandleA */
    DWORD inst = 0;
    CHECK(DdeInitializeA(&inst, NULL, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR && inst != 0);
    CHECK(DdeInitializeA(NULL, NULL, 0, 0) == DMLERR_INVALIDPARAMETER);
    HSZ hsz = DdeCreateStringHandleA(inst, "TestTopic", CP_WINANSI);
    CHECK(hsz != NULL);
    HSZ hsz0 = DdeCreateStringHandleA(inst, "DefaultCP", 0);
    CHECK(hsz0 != NULL);
    CHECK(DdeCreateStringHandleA(inst, NULL, CP_WINANSI) == NULL);
    CHECK(DdeCreateStringHandleA(inst, "BadCP", 9999) == NULL);
    DdeFreeStringHandle(inst, hsz);
    DdeFreeStringHandle(inst, hsz0);
    DdeUninitialize(inst);
}

static void test_aw_kernel32(void)
{
    /* GetSystemWindowsDirectoryA */
    char buf[32] = { 0 };
    UINT n = GetSystemWindowsDirectoryA(buf, sizeof buf);
    CHECK(n == 10 && !lstrcmpiA(buf, "C:\\windows"));
    /* exact fit (10 + NUL = 11) */
    memset(buf, 'X', sizeof buf);
    CHECK(GetSystemWindowsDirectoryA(buf, 11) == 10 && !lstrcmpiA(buf, "C:\\windows"));
    /* too small (10 bytes: needs 11) */
    CHECK(GetSystemWindowsDirectoryA(buf, 10) == 11);
    /* NULL buffer */
    CHECK(GetSystemWindowsDirectoryA(NULL, 0) == 11);
    CHECK(GetSystemWindowsDirectoryA(NULL, 32) == 11);

    /* CreateDirectoryExA (success, already-exists, NULL path, CP_ACP non-ASCII) */
    char tmp[MAX_PATH], dir1[MAX_PATH], dir2[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, tmp) > 0);
    wsprintfA(dir1, "%s\\ep304_dir_%lu", tmp, GetCurrentProcessId());
    RemoveDirectoryA(dir1);
    CHECK(CreateDirectoryExA(NULL, dir1, NULL));
    DWORD attr = GetFileAttributesA(dir1);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));
    SetLastError(0);
    CHECK(!CreateDirectoryExA(NULL, dir1, NULL) && GetLastError() == ERROR_ALREADY_EXISTS);
    RemoveDirectoryA(dir1);
    SetLastError(0);
    CHECK(!CreateDirectoryExA(NULL, NULL, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND);
    wsprintfA(dir2, "%s\\ep304_caf\xE9_%lu", tmp, GetCurrentProcessId());
    RemoveDirectoryA(dir2);
    CHECK(CreateDirectoryExA(tmp, dir2, NULL));
    CHECK(GetFileAttributesA(dir2) != INVALID_FILE_ATTRIBUTES);
    RemoveDirectoryA(dir2);

    /* GetVolumeNameForVolumeMountPointA */
    char vol[128] = { 0 };
    CHECK(GetVolumeNameForVolumeMountPointA("C:\\", vol, sizeof vol));
    CHECK(!strncmp(vol, "\\\\?\\Volume{", 11));
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA("C:\\", vol, 10) && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA("notadrive", vol, sizeof vol) && GetLastError() == ERROR_NOT_A_REPARSE_POINT);
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA(NULL, vol, sizeof vol) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointA("C:\\", NULL, sizeof vol) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* FindResourceExA (misuse + missing resources; real embedded resource tested in rtl.c) */
    SetLastError(0);
    CHECK(FindResourceExA(NULL, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(9999), 0) == NULL && GetLastError() != 0);
    SetLastError(0);
    CHECK(FindResourceExA(NULL, "NOSUCHTYPE", "NOSUCHNAME", 0) == NULL && GetLastError() != 0);

    /* SetEnvironmentStringsA: save, replace with CP_ACP entry, test invalid rejection, restore */
    LPWCH saved = GetEnvironmentStringsW();
    CHECK(saved != NULL);
    if (saved) {
        size_t slen = 0;
        while (saved[slen]) slen += wcslen(saved + slen) + 1;
        WCHAR *backup = (WCHAR *)malloc((slen + 2) * sizeof(WCHAR));
        CHECK(backup != NULL);
        if (backup) {
            memcpy(backup, saved, (slen + 1) * sizeof(WCHAR));
            backup[slen + 1] = 0;

            char newenv[] = "EP304_A=hello\0EP304_ACP=caf\xE9\0";
            CHECK(SetEnvironmentStringsA(newenv));
            char va[64] = { 0 };
            WCHAR vw[64] = { 0 };
            CHECK(GetEnvironmentVariableA("EP304_A", va, 64) == 5 && !strcmp(va, "hello"));
            CHECK(GetEnvironmentVariableA("EP304_ACP", va, 64) == 4 && !strcmp(va, "caf\xE9"));
            CHECK(GetEnvironmentVariableW(L"EP304_ACP", vw, 64) == 4 &&
                  vw[0] == L'c' && vw[1] == L'a' && vw[2] == L'f' && vw[3] == 0x00E9);

            /* malformed block (no '=') fails with ERROR_INVALID_PARAMETER and leaves env intact */
            char badenv[] = "NOEQUALSHERE\0";
            SetLastError(0);
            CHECK(!SetEnvironmentStringsA(badenv) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(GetEnvironmentVariableA("EP304_A", va, 64) == 5 && !strcmp(va, "hello"));

            SetLastError(0);
            CHECK(!SetEnvironmentStringsA(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

            CHECK(SetEnvironmentStringsW(backup));
            free(backup);
        }
        FreeEnvironmentStringsW(saved);
    }
}

static void test_aw_advapi32_gdi32(void)
{
    /* advapi32!LookupPrivilegeNameA */
    LUID luid = { 0, 0 };
    CHECK(LookupPrivilegeValueA(NULL, "SeShutdownPrivilege", &luid));
    char pname[64] = { 0 };
    DWORD plen = sizeof pname;
    CHECK(LookupPrivilegeNameA(NULL, &luid, pname, &plen) &&
          !strcmp(pname, "SeShutdownPrivilege") && plen == strlen("SeShutdownPrivilege"));
    /* too small buffer reports required length including NUL */
    plen = 5;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, &luid, pname, &plen) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && plen == strlen("SeShutdownPrivilege") + 1);
    /* NULL buffer with non-zero len */
    plen = 64;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, &luid, NULL, &plen) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && plen == strlen("SeShutdownPrivilege") + 1);
    /* invalid LUID */
    LUID bad = { 99999, 0 };
    plen = sizeof pname;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, &bad, pname, &plen) && GetLastError() == ERROR_NO_SUCH_PRIVILEGE);
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, NULL, pname, &plen) && GetLastError() == ERROR_NO_SUCH_PRIVILEGE);

    /* advapi32!LogonUserA */
    HANDLE tok = (HANDLE)(uintptr_t)0xdeadbeef;
    SetLastError(0);
    CHECK(!LogonUserA("user", ".", "pass", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok) &&
          tok == NULL && GetLastError() == ERROR_LOGON_FAILURE);
    SetLastError(0);
    CHECK(!LogonUserA("user", NULL, "pass", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, NULL) &&
          GetLastError() == ERROR_LOGON_FAILURE);

    /* advapi32!BuildSecurityDescriptorA */
    TRUSTEE_A own = { 0 };
    own.TrusteeForm = TRUSTEE_IS_NAME;
    own.TrusteeType = TRUSTEE_IS_USER;
    own.ptstrName = (LPSTR)"CURRENT_USER";
    EXPLICIT_ACCESS_A ea = { 0 };
    ea.grfAccessPermissions = GENERIC_READ;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee = own;
    ULONG sd_sz = 0;
    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(BuildSecurityDescriptorA(&own, NULL, 1, &ea, 0, NULL, NULL, &sd_sz, &sd) == ERROR_SUCCESS &&
          sd != NULL && sd_sz > 0 && IsValidSecurityDescriptor(sd));
    if (sd) LocalFree(sd);
    /* misuse: NULL size/out, non-zero count with NULL array, unmapped trustee */
    CHECK(BuildSecurityDescriptorA(&own, NULL, 0, NULL, 0, NULL, NULL, NULL, &sd) == ERROR_INVALID_PARAMETER);
    CHECK(BuildSecurityDescriptorA(&own, NULL, 0, NULL, 0, NULL, NULL, &sd_sz, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(BuildSecurityDescriptorA(&own, NULL, 1, NULL, 0, NULL, NULL, &sd_sz, &sd) == ERROR_INVALID_PARAMETER);
    TRUSTEE_A bogus = own;
    bogus.ptstrName = (LPSTR)"NoSuchAccount_304_XYZ";
    CHECK(BuildSecurityDescriptorA(&bogus, NULL, 0, NULL, 0, NULL, NULL, &sd_sz, &sd) == ERROR_NONE_MAPPED);

    /* gdi32!CreateFontIndirectExA */
    ENUMLOGFONTEXDVA elf = { 0 };
    elf.elfEnumLogfontEx.elfLogFont.lfHeight = -16;
    elf.elfEnumLogfontEx.elfLogFont.lfWeight = FW_BOLD;
    lstrcpynA(elf.elfEnumLogfontEx.elfLogFont.lfFaceName, "Arial", LF_FACESIZE);
    HFONT hf = CreateFontIndirectExA(&elf);
    CHECK(hf != NULL);
    if (hf) {
        LOGFONTW lfw = { 0 };
        CHECK(GetObjectW(hf, sizeof lfw, &lfw) == sizeof lfw &&
              lfw.lfHeight == -16 && lfw.lfWeight == FW_BOLD && !wcscmp(lfw.lfFaceName, L"Arial"));
        DeleteObject(hf);
    }
    SetLastError(0);
    CHECK(CreateFontIndirectExA(NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
}

int main(void)
{
    test_builtin_os_dlls();
    test_cross_dll_forwarders();
    test_win32u_forwarders();
    test_aw_user32();
    test_aw_kernel32();
    test_aw_advapi32_gdi32();
    if (fails) { printf("EXPORT PARITY FAIL (%d)\n", fails); return 1; }
    printf("EXPORT PARITY OK\n");
    return 0;
}
