/*
 * Topic 545 regression test: Whole-Codebase Systemic Sibling Closure
 *   Part 1: Host pointers passed to tt_probe_* callees (Cat A, Cat B, Cat C)
 *           — verified on BOTH x64 and non-LAA i386 (0x7FFEFFFF)
 *   Part 2: tt_handle_close_if TOCTOU, wrong-handle-type rejection, and
 *           state-before-close protection under HANDLE_FLAG_PROTECT_FROM_CLOSE
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } AS_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = 0;
    while (s[n]) n++;
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}

static void init_as(AS_ *a, const char *s)
{
    size_t n = strlen(s);
    a->Length = (USHORT)n;
    a->MaximumLength = (USHORT)(n + 1);
    a->Buffer = (char *)s;
}

/* ---- Part 1: Cat A (*A -> *W / *Ex wrappers) ---- */
static void test_cat_a(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL);

    /* SetComputerNameExA + DnsHostnameToComputerNameA (kernelbase_p3_ext.cpp) */
    {
        typedef BOOL (WINAPI *scn_a_t)(int, LPCSTR);
        typedef BOOL (WINAPI *dh2cn_a_t)(LPCSTR, LPSTR, LPDWORD);
        scn_a_t pScnA = (scn_a_t)GetProcAddress(k32, "SetComputerNameExA");
        dh2cn_a_t pDhA = (dh2cn_a_t)GetProcAddress(k32, "DnsHostnameToComputerNameA");
        CHECK(pScnA && pDhA);
        if (pScnA) {
            CHECK(pScnA(5 /* ComputerNamePhysicalDnsHostname */, "titania-host-545"), "err=%lu", GetLastError());
            /* Bad guest pointer must still fail with ERROR_NOACCESS */
            SetLastError(0);
            CHECK(!pScnA(5, (LPCSTR)(uintptr_t)0x10) && GetLastError() == ERROR_NOACCESS, "err=%lu", GetLastError());
        }
        if (pDhA) {
            char nb[32] = {};
            DWORD nbl = sizeof(nb);
            CHECK(pDhA("mybox545.example.com", nb, &nbl), "err=%lu", GetLastError());
            CHECK(strcmp(nb, "MYBOX545") == 0 && nbl == 8, "got='%s' len=%lu", nb, nbl);
        }
    }

    /* SetLocaleInfoA / SetCalendarInfoA (kernelbase_p3_ext.cpp) */
    {
        typedef BOOL (WINAPI *sli_a_t)(DWORD, DWORD, LPCSTR);
        typedef int  (WINAPI *sci_a_t)(DWORD, DWORD, DWORD, LPCSTR);
        sli_a_t pSliA = (sli_a_t)GetProcAddress(k32, "SetLocaleInfoA");
        sci_a_t pSciA = (sci_a_t)GetProcAddress(k32, "SetCalendarInfoA");
        CHECK(pSliA && pSciA);
        if (pSliA) CHECK(pSliA(0x0409, 0x0E /* LOCALE_SDECIMAL */, "."), "err=%lu", GetLastError());
        if (pSciA) CHECK(pSciA(0x0409, 1, 0x05 /* CAL_SSHORTDATE */, "M/d/yyyy") != 0, "err=%lu", GetLastError());
    }

    /* kernel32_p3_ext.cpp *A wrappers */
    {
        typedef BOOL   (WINAPI *ddd_a_t)(DWORD, LPCSTR, LPCSTR);
        typedef BOOL   (WINAPI *svl_a_t)(LPCSTR, LPCSTR);
        typedef BOOL   (WINAPI *cnl_a_t)(LPCSTR, LPSTR, DWORD, BOOL *, BOOL *);
        typedef HANDLE (WINAPI *cms_a_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
        typedef BOOL   (WINAPI *aca_a_t)(LPCSTR, LPCSTR, LPCSTR);
        typedef DWORD  (WINAPI *gca_a_t)(LPCSTR, LPSTR, DWORD, LPCSTR);
        typedef void   (WINAPI *ech_a_t)(LPCSTR);
        typedef BOOL   (WINAPI *scie_a_t)(LPCSTR);
        typedef BOOL   (WINAPI *gcie_a_t)(DWORD, LPSTR);
        typedef BOOL   (WINAPI *svmp_a_t)(LPCSTR, LPCSTR);
        typedef BOOL   (WINAPI *dvmp_a_t)(LPCSTR);
        typedef HANDLE (WINAPI *ffvmp_a_t)(LPCSTR, LPSTR, DWORD);
        typedef BOOL   (WINAPI *fvmpc_t)(HANDLE);

        ddd_a_t   pDddA   = (ddd_a_t)GetProcAddress(k32, "DefineDosDeviceA");
        svl_a_t   pSvlA   = (svl_a_t)GetProcAddress(k32, "SetVolumeLabelA");
        cnl_a_t   pCnlA   = (cnl_a_t)GetProcAddress(k32, "CheckNameLegalDOS8Dot3A");
        cms_a_t   pCmsA   = (cms_a_t)GetProcAddress(k32, "CreateMailslotA");
        aca_a_t   pAcaA   = (aca_a_t)GetProcAddress(k32, "AddConsoleAliasA");
        gca_a_t   pGcaA   = (gca_a_t)GetProcAddress(k32, "GetConsoleAliasA");
        ech_a_t   pEchA   = (ech_a_t)GetProcAddress(k32, "ExpungeConsoleCommandHistoryA");
        scie_a_t  pScieA  = (scie_a_t)GetProcAddress(k32, "SetConsoleInputExeNameA");
        gcie_a_t  pGcieA  = (gcie_a_t)GetProcAddress(k32, "GetConsoleInputExeNameA");
        svmp_a_t  pSvmpA  = (svmp_a_t)GetProcAddress(k32, "SetVolumeMountPointA");
        dvmp_a_t  pDvmpA  = (dvmp_a_t)GetProcAddress(k32, "DeleteVolumeMountPointA");
        ffvmp_a_t pFfvmpA = (ffvmp_a_t)GetProcAddress(k32, "FindFirstVolumeMountPointA");
        fvmpc_t   pFvmpc  = (fvmpc_t)GetProcAddress(k32, "FindVolumeMountPointClose");

        if (pDddA) {
            CHECK(pDddA(0, "Sib545Dev", "C:\\Windows"), "err=%lu", GetLastError());
            CHECK(pDddA(2 /* DDD_REMOVE_DEFINITION */, "Sib545Dev", NULL), "err=%lu", GetLastError());
        }
        if (pSvlA) CHECK(pSvlA("C:\\", "SIB545VOL"), "err=%lu", GetLastError());
        if (pCnlA) {
            BOOL sp = TRUE, legal = FALSE;
            char oem[32] = {};
            CHECK(pCnlA("TEST.TXT", oem, sizeof(oem), &sp, &legal) && !sp && legal, "err=%lu", GetLastError());
        }
        if (pCmsA) {
            HANDLE hm = pCmsA("\\\\.\\mailslot\\sib545_slot", 0, 0, NULL);
            CHECK(hm != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
            if (hm != INVALID_HANDLE_VALUE) CloseHandle(hm);
        }
        if (pAcaA && pGcaA) {
            CHECK(pAcaA("ll", "dir /w", "sib545.exe"), "err=%lu", GetLastError());
            char out[64] = {};
            DWORD got = pGcaA("ll", out, sizeof(out), "sib545.exe");
            CHECK(got > 0 && strcmp(out, "dir /w") == 0, "got=%lu '%s'", got, out);
            CHECK(pAcaA("ll", NULL, "sib545.exe"), "err=%lu", GetLastError());
        }
        if (pEchA) pEchA("sib545.exe");
        if (pScieA && pGcieA) {
            CHECK(pScieA("sib545.exe"), "err=%lu", GetLastError());
            char exe[64] = {};
            CHECK(pGcieA(sizeof(exe), exe) && strcmp(exe, "sib545.exe") == 0, "exe='%s'", exe);
        }
        if (pSvmpA && pDvmpA && pFfvmpA && pFvmpc) {
            char tmpdir[MAX_PATH] = {};
            GetTempPathA(MAX_PATH, tmpdir);
            char mp[MAX_PATH] = {};
            snprintf(mp, sizeof(mp), "%ssib545_mp\\", tmpdir);
            CreateDirectoryA(mp, NULL);
            /* sweep130 mount.SetVolumeMountPointA.unknown_guid, .drive_C: no such volume, a folder is no volume's root, a
             * plain folder no mount point; C:'s volume can be mounted there */
            SetLastError(0);
            CHECK(!pSvmpA(mp, "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\") && GetLastError() == ERROR_INVALID_PARAMETER, "err=%lu", GetLastError());
            char found[MAX_PATH] = {}, vol[64] = {};
            SetLastError(0);
            CHECK(pFfvmpA(tmpdir, found, sizeof(found)) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!pDvmpA(mp) && GetLastError() == ERROR_NOT_A_REPARSE_POINT, "err=%lu", GetLastError());
            CHECK(GetVolumeNameForVolumeMountPointA("C:\\", vol, sizeof vol) && pSvmpA(mp, vol), "err=%lu", GetLastError());
            HANDLE hf = pFfvmpA("C:\\", found, sizeof(found));
            CHECK(hf != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
            if (hf != INVALID_HANDLE_VALUE) {
                /* Part 2: protect FindVolumeMountPointClose handle */
                CHECK(SetHandleInformation(hf, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                SetLastError(0);
                CHECK(!pFvmpc(hf) && GetLastError() == ERROR_INVALID_HANDLE, "err=%lu", GetLastError());
                CHECK(SetHandleInformation(hf, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                CHECK(pFvmpc(hf), "err=%lu", GetLastError());
            }
            CHECK(pDvmpA(mp), "err=%lu", GetLastError());
            RemoveDirectoryA(mp);
        }
    }

    /* winspool.drv: SetPrinterDataExA / GetPrinterDataExA / DeletePrinterDataExA */
    {
        HMODULE ws = LoadLibraryA("winspool.drv");
        if (ws) {
            typedef BOOL  (WINAPI *op_w_t)(LPWSTR, HANDLE *, void *);
            typedef BOOL  (WINAPI *cp_t)(HANDLE);
            typedef DWORD (WINAPI *spde_a_t)(HANDLE, LPCSTR, LPCSTR, DWORD, LPBYTE, DWORD);
            typedef DWORD (WINAPI *gpde_a_t)(HANDLE, LPCSTR, LPCSTR, LPDWORD, LPBYTE, DWORD, LPDWORD);
            typedef DWORD (WINAPI *dpde_a_t)(HANDLE, LPCSTR, LPCSTR);
            op_w_t pOp = (op_w_t)GetProcAddress(ws, "OpenPrinterW");
            cp_t pCp = (cp_t)GetProcAddress(ws, "ClosePrinter");
            spde_a_t pSpdeA = (spde_a_t)GetProcAddress(ws, "SetPrinterDataExA");
            gpde_a_t pGpdeA = (gpde_a_t)GetProcAddress(ws, "GetPrinterDataExA");
            dpde_a_t pDpdeA = (dpde_a_t)GetProcAddress(ws, "DeletePrinterDataExA");
            if (pOp && pCp && pSpdeA && pGpdeA && pDpdeA) {
                HANDLE hp = NULL;
                if (pOp(NULL, &hp, NULL) && hp) {
                    const char *val = "hello545";
                    CHECK(pSpdeA(hp, "Sib545Key", "SibVal", REG_SZ, (LPBYTE)val, (DWORD)strlen(val) + 1) == ERROR_SUCCESS);
                    char buf[64] = {};
                    DWORD type = 0, need = 0;
                    CHECK(pGpdeA(hp, "Sib545Key", "SibVal", &type, (LPBYTE)buf, sizeof(buf), &need) == ERROR_SUCCESS);
                    CHECK(type == REG_SZ && strcmp(buf, "hello545") == 0, "buf='%s'", buf);
                    CHECK(pDpdeA(hp, "Sib545Key", "SibVal") == ERROR_SUCCESS);
                    pCp(hp);
                }
            }
            FreeLibrary(ws);
        }
    }

    /* prntvpt.dll: PTOpenProvider */
    {
        HMODULE pv = LoadLibraryA("prntvpt.dll");
        if (pv) {
            typedef HRESULT (WINAPI *pt_open_t)(LPCWSTR, DWORD, HANDLE *);
            typedef HRESULT (WINAPI *pt_close_t)(HANDLE);
            pt_open_t pOpen = (pt_open_t)GetProcAddress(pv, "PTOpenProvider");
            pt_close_t pClose = (pt_close_t)GetProcAddress(pv, "PTCloseProvider");
            if (pOpen && pClose) {
                HANDLE prov = NULL;
                HRESULT hr = pOpen(L"Microsoft Print to PDF", 1, &prov);
                /* E_INVALIDARG (0x80070057) would indicate host &used probe failure! */
                CHECK(hr != (HRESULT)0x80070057, "hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && prov) pClose(prov);
            }
            FreeLibrary(pv);
        }
    }

    /* odbc32.dll: SQLSetConnectAttr / SQLSetCursorName / SQLGetInstalledDrivers (ANSI) */
    {
        HMODULE odbc = LoadLibraryA("odbc32.dll");
        if (odbc) {
            typedef short (WINAPI *alloc_t)(short, void *, void **);
            typedef short (WINAPI *free_t)(short, void *);
            typedef short (WINAPI *setea_t)(void *, int, void *, int);
            typedef short (WINAPI *setca_t)(void *, int, void *, int);
            typedef short (WINAPI *setcn_t)(void *, unsigned char *, short);
            alloc_t pAlloc = (alloc_t)GetProcAddress(odbc, "SQLAllocHandle");
            free_t  pFree  = (free_t)GetProcAddress(odbc, "SQLFreeHandle");
            setea_t pSetEA = (setea_t)GetProcAddress(odbc, "SQLSetEnvAttr");
            setca_t pSetCA = (setca_t)GetProcAddress(odbc, "SQLSetConnectAttr");
            setcn_t pSetCN = (setcn_t)GetProcAddress(odbc, "SQLSetCursorName");
            if (pAlloc && pFree && pSetEA && pSetCA && pSetCN) {
                void *env = NULL, *dbc = NULL, *stmt = NULL;
                CHECK(pAlloc(1 /* ENV */, NULL, &env) == 0 && env);
                if (env) {
                    CHECK(pSetEA(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0);
                    CHECK(pAlloc(2 /* DBC */, env, &dbc) == 0 && dbc);
                    if (dbc) {
                        /* SQL_ATTR_CURRENT_CATALOG = 109 (string attribute) */
                        CHECK(pSetCA(dbc, 109, (void *)"mydb545", 7) == 0);
                        /* Win11 26100 (p4_db_459): SQLAllocHandle(STMT) on an unconnected DBC fails SQL_ERROR (-1, 08003) */
                        CHECK(pAlloc(3 /* STMT */, dbc, &stmt) == -1 && !stmt);
                        /* SQLSetCursorName still probes the ANSI guest string cleanly before rejecting NULL handle (-2) */
                        CHECK(pSetCN(NULL, (unsigned char *)"CUR545", 6) == -2);
                        pFree(2, dbc);
                    }
                    pFree(1, env);
                }
            }
            FreeLibrary(odbc);
        }
    }
}

/* ---- Part 1: Cat B (Internal DuplicateHandle callers) ---- */
static volatile LONG tp_wait_fired;
static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    InterlockedIncrement(&tp_wait_fired);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_cat_b(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* NtDuplicateObject with non-NULL TargetHandle */
    {
        typedef NTSTATUS_ (WINAPI *ndup_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
        ndup_t pNtDup = (ndup_t)GetProcAddress(nt, "NtDuplicateObject");
        CHECK(pNtDup != NULL);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        HANDLE dup = NULL;
        NTSTATUS_ st = pNtDup(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, 0, DUPLICATE_SAME_ACCESS);
        CHECK(st == 0 && dup != NULL, "st=%#lx", (unsigned long)st);
        if (dup) CloseHandle(dup);
        CloseHandle(ev);

        /* Guest DuplicateHandle probe must STILL reject invalid dst */
        ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        SetLastError(0);
        CHECK(!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), (HANDLE *)(uintptr_t)0x10, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(GetLastError() == ERROR_NOACCESS, "err=%lu", GetLastError());
        CloseHandle(ev);
    }

    /* CRT _dup / _dup2 */
    {
        char tmpdir[MAX_PATH] = {}, path[MAX_PATH] = {};
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(path, sizeof(path), "%ssib545_dup.tmp", tmpdir);
        int fd = _open(path, _O_CREAT | _O_RDWR | _O_TRUNC, 0600);
        CHECK(fd >= 0);
        if (fd >= 0) {
            int d1 = _dup(fd);
            CHECK(d1 >= 0, "_dup failed");
            int d2 = _dup(fd);
            CHECK(d2 >= 0, "_dup #2 failed");
            if (d1 >= 0 && d2 >= 0) {
                CHECK(_dup2(fd, d2) == 0, "_dup2 failed");
            }
            if (d1 >= 0) _close(d1);
            if (d2 >= 0) _close(d2);
            _close(fd);
            DeleteFileA(path);
        }
    }

    /* SetThreadpoolWait (wait_arm duplicates the event handle) */
    {
        HANDLE trig = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, done, NULL);
        CHECK(trig && done && w);
        if (trig && done && w) {
            tp_wait_fired = 0;
            SetThreadpoolWait(w, trig, NULL);
            SetEvent(trig);
            CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "tp wait never fired!");
            CHECK(tp_wait_fired == 1);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            CloseThreadpoolWait(w);
        }
        if (trig) CloseHandle(trig);
        if (done) CloseHandle(done);
    }

    /* CreatePseudoConsole / ClosePseudoConsole */
    {
        typedef HRESULT (WINAPI *cpc_t)(COORD, HANDLE, HANDLE, DWORD, void **);
        typedef void    (WINAPI *clpc_t)(void *);
        cpc_t pCpc = (cpc_t)GetProcAddress(k32, "CreatePseudoConsole");
        clpc_t pClpc = (clpc_t)GetProcAddress(k32, "ClosePseudoConsole");
        if (pCpc && pClpc) {
            HANDLE r1 = NULL, w1 = NULL, r2 = NULL, w2 = NULL;
            CHECK(CreatePipe(&r1, &w1, NULL, 0) && CreatePipe(&r2, &w2, NULL, 0));
            void *hpcon = NULL;
            COORD sz = { 80, 25 };
            HRESULT hr = pCpc(sz, r1, w2, 0, &hpcon);
            CHECK(SUCCEEDED(hr) && hpcon != NULL, "hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && hpcon) pClpc(hpcon);
            CloseHandle(r1); CloseHandle(w1); CloseHandle(r2); CloseHandle(w2);
        }
    }

    /* ConvertToGlobalHandle */
    {
        typedef HANDLE (WINAPI *ctgh_t)(HANDLE);
        ctgh_t pCtgh = (ctgh_t)k32_fn("ConvertToGlobalHandle");
        if (pCtgh) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE gh = pCtgh(ev);
            CHECK(gh != NULL && gh != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
            if (gh && gh != INVALID_HANDLE_VALUE) CloseHandle(gh);
            CloseHandle(ev);
        }
    }
}

/* ---- Part 1: Cat C (Internal Nt / Rtl / API callers) ---- */
static DWORD WINAPI simple_thread_fn(LPVOID p) { return (DWORD)(uintptr_t)p + 7; }

static __attribute__((noinline)) void capture_callers(void **c1, void **c2)
{
    typedef void (WINAPI *gca_t)(void **, void **);
    gca_t pGca = (gca_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetCallersAddress");
    if (pGca) pGca(c1, c2);
}

static void test_cat_c(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");

    /* RtlImageNtHeader */
    {
        typedef IMAGE_NT_HEADERS *(WINAPI *rinh_t)(PVOID);
        rinh_t pRinh = (rinh_t)GetProcAddress(nt, "RtlImageNtHeader");
        CHECK(pRinh != NULL);
        IMAGE_NT_HEADERS *nth = pRinh(GetModuleHandleA(NULL));
        CHECK(nth != NULL && nth->Signature == IMAGE_NT_SIGNATURE);
    }

    /* SetFileInformationByHandle + FlushViewOfFile + MapViewOfFile3 */
    {
        char tmpdir[MAX_PATH] = {}, path[MAX_PATH] = {};
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(path, sizeof(path), "%ssib545_file.tmp", tmpdir);
        HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            FILE_END_OF_FILE_INFO eof = {};
            eof.EndOfFile.QuadPart = 4096;
            CHECK(SetFileInformationByHandle(hf, FileEndOfFileInfo, &eof, sizeof(eof)), "err=%lu", GetLastError());

            HANDLE hm = CreateFileMappingA(hf, NULL, PAGE_READWRITE, 0, 4096, NULL);
            CHECK(hm != NULL, "err=%lu", GetLastError());
            if (hm) {
                void *v = MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 4096);
                CHECK(v != NULL);
                if (v) {
                    ((char *)v)[0] = 'Z';
                    CHECK(FlushViewOfFile(v, 4096), "FlushViewOfFile err=%lu", GetLastError());
                    UnmapViewOfFile(v);
                }
                typedef void *(WINAPI *mv3_t)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
                mv3_t pMv3 = (mv3_t)GetProcAddress(k32, "MapViewOfFile3");
                if (pMv3) {
                    void *v3 = pMv3(hm, GetCurrentProcess(), NULL, 0, 4096, 0, PAGE_READWRITE, NULL, 0);
                    CHECK(v3 != NULL, "MapViewOfFile3 err=%lu", GetLastError());
                    if (v3) UnmapViewOfFile(v3);
                }
                CloseHandle(hm);
            }
            FILE_DISPOSITION_INFO disp = { TRUE };
            CHECK(SetFileInformationByHandle(hf, FileDispositionInfo, &disp, sizeof(disp)), "disp err=%lu", GetLastError());
            CloseHandle(hf);
        }
    }

    /* VirtualAlloc2 + VirtualLock + VirtualUnlock */
    {
        typedef void *(WINAPI *va2_t)(HANDLE, void *, SIZE_T, ULONG, ULONG, void *, ULONG);
        va2_t pVa2 = (va2_t)GetProcAddress(k32, "VirtualAlloc2");
        if (pVa2) {
            void *p = pVa2(GetCurrentProcess(), NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0);
            CHECK(p != NULL, "VirtualAlloc2 err=%lu", GetLastError());
            if (p) {
                /* VirtualLock may fail with ERROR_WORKING_SET_QUOTA in constrained containers, never ERROR_NOACCESS */
                SetLastError(0);
                BOOL locked = VirtualLock(p, 4096);
                CHECK(locked || GetLastError() != ERROR_NOACCESS, "VirtualLock err=%lu", GetLastError());
                if (locked) CHECK(VirtualUnlock(p, 4096), "VirtualUnlock err=%lu", GetLastError());
                VirtualFree(p, 0, MEM_RELEASE);
            }
        }
    }

    /* CreateRemoteThread / CreateRemoteThreadEx + GetProcessIdOfThread + GetProcessHandleCount */
    {
        DWORD tid = 0;
        HANDLE ht = CreateRemoteThread(GetCurrentProcess(), NULL, 0, simple_thread_fn, (LPVOID)35, 0, &tid);
        CHECK(ht != NULL && tid != 0, "CreateRemoteThread err=%lu", GetLastError());
        if (ht) {
            CHECK(GetProcessIdOfThread(ht) == GetCurrentProcessId(), "pid=%lu", GetProcessIdOfThread(ht));
            WaitForSingleObject(ht, 5000);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(ht, &ec) && ec == 42, "ec=%lu", ec);
            CloseHandle(ht);
        }
        DWORD hcnt = 0;
        CHECK(GetProcessHandleCount(GetCurrentProcess(), &hcnt) && hcnt > 0, "err=%lu cnt=%lu", GetLastError(), hcnt);
    }

    /* QueryInformationJobObject */
    {
        HANDLE hj = CreateJobObjectA(NULL, NULL);
        CHECK(hj != NULL);
        if (hj) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION bai = {};
            DWORD ret = 0;
            CHECK(QueryInformationJobObject(hj, JobObjectBasicAccountingInformation, &bai, sizeof(bai), &ret),
                  "QueryInformationJobObject err=%lu", GetLastError());
            CHECK(ret == sizeof(bai), "ret=%lu", ret);
            CloseHandle(hj);
        }
    }

    /* RtlGetCallersAddress */
    {
        void *c1 = NULL, *c2 = NULL;
        capture_callers(&c1, &c2);
        CHECK(c1 != NULL, "RtlGetCallersAddress returned NULL caller");
    }

    /* RtlAnsiStringToUnicodeSize */
    {
        typedef DWORD (WINAPI *astu_t)(const AS_ *);
        astu_t pAstu = (astu_t)GetProcAddress(nt, "RtlAnsiStringToUnicodeSize");
        CHECK(pAstu != NULL);
        AS_ a;
        init_as(&a, "Hello545");
        DWORD bytes = pAstu(&a);
        CHECK(bytes == (8 + 1) * 2, "bytes=%lu (expected 18)", bytes);
    }

    /* BaseGetNamedObjectDirectory */
    {
        typedef NTSTATUS_ (WINAPI *bgno_t)(HANDLE *);
        bgno_t pBgno = (bgno_t)GetProcAddress(k32, "BaseGetNamedObjectDirectory");
        if (pBgno) {
            HANDLE hd = NULL;
            NTSTATUS_ st = pBgno(&hd);
            CHECK(st == 0 && hd != NULL, "st=%#lx", (unsigned long)st);
        }
    }

    /* RtlCreateEnvironment / RtlDestroyEnvironment */
    {
        typedef NTSTATUS_ (WINAPI *rce_t)(BOOLEAN, void **);
        typedef NTSTATUS_ (WINAPI *rde_t)(void *);
        rce_t pRce = (rce_t)GetProcAddress(nt, "RtlCreateEnvironment");
        rde_t pRde = (rde_t)GetProcAddress(nt, "RtlDestroyEnvironment");
        if (pRce && pRde) {
            void *env = NULL;
            CHECK(pRce(FALSE, &env) == 0 && env != NULL);
            if (env) CHECK(pRde(env) == 0);
        }
    }

    /* RtlIsNameLegalDOS8Dot3 with oem == NULL */
    {
        typedef BOOLEAN (WINAPI *dos83_t)(const US_ *, AS_ *, BOOLEAN *);
        dos83_t pDos83 = (dos83_t)GetProcAddress(nt, "RtlIsNameLegalDOS8Dot3");
        if (pDos83) {
            US_ u;
            init_us(&u, L"VALID.TXT");
            BOOLEAN sp = TRUE;
            CHECK(pDos83(&u, NULL, &sp) == TRUE && !sp);
        }
    }

    /* Rtl*Registry* + RtlInitializeRXact / RtlApplyRXact */
    {
        typedef NTSTATUS_ (WINAPI *rcrk_t)(ULONG, WCHAR *);
        typedef NTSTATUS_ (WINAPI *rchk_t)(ULONG, WCHAR *);
        typedef NTSTATUS_ (WINAPI *rwrv_t)(ULONG, const WCHAR *, const WCHAR *, ULONG, void *, ULONG);
        typedef NTSTATUS_ (WINAPI *rdrv_t)(ULONG, const WCHAR *, const WCHAR *);
        rcrk_t pCreate = (rcrk_t)GetProcAddress(nt, "RtlCreateRegistryKey");
        rchk_t pCheck  = (rchk_t)GetProcAddress(nt, "RtlCheckRegistryKey");
        rwrv_t pWrite  = (rwrv_t)GetProcAddress(nt, "RtlWriteRegistryValue");
        rdrv_t pDel    = (rdrv_t)GetProcAddress(nt, "RtlDeleteRegistryValue");
        if (pCreate && pCheck && pWrite && pDel) {
            WCHAR sub[] = L"Software\\TitaniaSib545";
            CHECK(pCreate(5 /* RTL_REGISTRY_USER */, sub) == 0);
            CHECK(pCheck(5, sub) == 0);
            DWORD val = 0x545u;
            CHECK(pWrite(5, sub, L"TestDword", REG_DWORD, &val, sizeof(val)) == 0);
            CHECK(pDel(5, sub, L"TestDword") == 0);

            /* Kernel-space guest WCHAR * pointers MUST be rejected with STATUS_ACCESS_VIOLATION */
#ifdef _WIN64
            const WCHAR *kptr = (const WCHAR *)(uintptr_t)0xFFFF800000000000ULL;
#else
            const WCHAR *kptr = (const WCHAR *)(uintptr_t)0xFFFF0000u;
#endif
            CHECK(pWrite(5, sub, kptr, REG_DWORD, &val, sizeof(val)) == (NTSTATUS_)0xC0000005u);
            CHECK(pDel(5, sub, kptr) == (NTSTATUS_)0xC0000005u);
            CHECK(pCheck(5, (WCHAR *)kptr) == (NTSTATUS_)0xC0000005u);
            typedef NTSTATUS_ (WINAPI *qifeo_t)(const US_ *, const WCHAR *, ULONG, void *, ULONG, ULONG *);
            qifeo_t pQifeo = (qifeo_t)GetProcAddress(nt, "LdrQueryImageFileExecutionOptions");
            if (pQifeo) {
                US_ ku;
                init_us(&ku, L"siblings_545.exe");
                DWORD outv = 0, outsz = 0;
                CHECK(pQifeo(&ku, kptr, REG_DWORD, &outv, sizeof(outv), &outsz) == (NTSTATUS_)0xC0000005u);
            }
        }

        typedef NTSTATUS_ (WINAPI *rx_init_t)(HANDLE, BOOLEAN, void **);
        typedef NTSTATUS_ (WINAPI *rx_start_t)(void *);
        typedef NTSTATUS_ (WINAPI *rx_add_t)(void *, ULONG, const US_ *, HANDLE, const US_ *, ULONG, const void *, ULONG);
        typedef NTSTATUS_ (WINAPI *rx_apply_t)(void *);
        rx_init_t  pRxInit  = (rx_init_t)GetProcAddress(nt, "RtlInitializeRXact");
        rx_start_t pRxStart = (rx_start_t)GetProcAddress(nt, "RtlStartRXact");
        rx_add_t   pRxAdd   = (rx_add_t)GetProcAddress(nt, "RtlAddAttributeActionToRXact");
        rx_apply_t pRxApply = (rx_apply_t)GetProcAddress(nt, "RtlApplyRXact");
        if (pRxInit && pRxStart && pRxAdd && pRxApply) {
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaSib545RXact", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
                void *ctx = NULL;
                NTSTATUS_ st = pRxInit((HANDLE)hk, FALSE, &ctx);
                CHECK(st >= 0 && ctx != NULL, "RtlInitializeRXact st=%#lx", (unsigned long)st);
                if (ctx) {
                    CHECK(pRxStart(ctx) == 0);
                    US_ sk, vn;
                    init_us(&sk, L"Sub");
                    init_us(&vn, L"Val");
                    DWORD v = 0x12345678u;
                    CHECK(pRxAdd(ctx, 4 /* RXACT_OP_SET_ATTR */, &sk, NULL, &vn, REG_DWORD, &v, sizeof(v)) == 0);
                    CHECK(pRxApply(ctx) == 0, "RtlApplyRXact failed");
                    HKEY hsub = NULL;
                    if (RegOpenKeyExW(hk, L"Sub", 0, KEY_READ, &hsub) == ERROR_SUCCESS && hsub) {
                        DWORD got = 0, sz = sizeof(got);
                        CHECK(RegQueryValueExW(hsub, L"Val", NULL, NULL, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == 0x12345678u,
                              "got=%#lx", (unsigned long)got);
                        RegCloseKey(hsub);
                    } else {
                        CHECK(0, "RXact Sub key not created");
                    }
                }
                RegCloseKey(hk);
            }
        }
    }

    /* DbgUiConnectToDbg + DebugSetProcessKillOnExit */
    {
        typedef NTSTATUS_ (WINAPI *dbg_conn_t)(void);
        typedef HANDLE    (WINAPI *dbg_get_t)(void);
        typedef void      (WINAPI *dbg_set_t)(HANDLE);
        dbg_conn_t pConn = (dbg_conn_t)GetProcAddress(nt, "DbgUiConnectToDbg");
        dbg_get_t  pGet  = (dbg_get_t)GetProcAddress(nt, "DbgUiGetThreadDebugObject");
        dbg_set_t  pSet  = (dbg_set_t)GetProcAddress(nt, "DbgUiSetThreadDebugObject");
        if (pConn && pGet && pSet) {
            NTSTATUS_ st = pConn();
            HANDLE hdbg = pGet();
            CHECK(st == 0 && hdbg != NULL, "DbgUiConnectToDbg st=%#lx", (unsigned long)st);
            if (hdbg) {
                CHECK(DebugSetProcessKillOnExit(FALSE), "DebugSetProcessKillOnExit err=%lu", GetLastError());
                pSet(NULL);
                CloseHandle(hdbg);
            }
        }
    }

    /* SCM caller_access (services.cpp) */
    if (adv) {
        typedef SC_HANDLE (WINAPI *oscm_a_t)(LPCSTR, LPCSTR, DWORD);
        typedef BOOL      (WINAPI *cs_t)(SC_HANDLE);
        oscm_a_t pOscm = (oscm_a_t)GetProcAddress(adv, "OpenSCManagerA");
        cs_t     pCs   = (cs_t)GetProcAddress(adv, "CloseServiceHandle");
        if (pOscm && pCs) {
            SC_HANDLE hscm = pOscm(NULL, NULL, SC_MANAGER_CONNECT);
            CHECK(hscm != NULL, "OpenSCManagerA err=%lu", GetLastError());
            if (hscm) CHECK(pCs(hscm), "CloseServiceHandle err=%lu", GetLastError());
        }
    }

    /* dbghelp!MiniDumpWriteDump (bonus fix: NtQueryInformationThread in ntdll not kernel32) */
    {
        HMODULE dh = LoadLibraryA("dbghelp.dll");
        if (dh) {
            typedef BOOL (WINAPI *mdwd_t)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
            mdwd_t pMdwd = (mdwd_t)GetProcAddress(dh, "MiniDumpWriteDump");
            if (pMdwd) {
                char tmpdir[MAX_PATH] = {}, path[MAX_PATH] = {};
                GetTempPathA(MAX_PATH, tmpdir);
                snprintf(path, sizeof(path), "%ssib545.dmp", tmpdir);
                HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    CHECK(pMdwd(GetCurrentProcess(), GetCurrentProcessId(), hf, 0, NULL, NULL, NULL),
                          "MiniDumpWriteDump err=%lu", GetLastError());
                    CloseHandle(hf);
                    DeleteFileA(path);
                }
            }
            FreeLibrary(dh);
        }
    }
    if (adv) FreeLibrary(adv);
}

/* ---- Part 2: tt_handle_close_if TOCTOU / State-Before-Close / Wrong-Type Rejection ---- */
static void test_handle_close_hardening(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");

    /* 1. FindClose: wrong-type rejection + HANDLE_FLAG_PROTECT_FROM_CLOSE */
    {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        SetLastError(0);
        CHECK(!FindClose(ev) && GetLastError() == ERROR_INVALID_HANDLE, "FindClose closed event! err=%lu", GetLastError());
        /* Event must still be valid! */
        CHECK(SetEvent(ev), "event handle corrupted by FindClose!");
        CloseHandle(ev);

        char tmpdir[MAX_PATH] = {}, pat[MAX_PATH] = {};
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(pat, sizeof(pat), "%s*", tmpdir);
        WIN32_FIND_DATAA fd = {};
        HANDLE hf = FindFirstFileA(pat, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(SetHandleInformation(hf, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
            SetLastError(0);
            CHECK(!FindClose(hf) && GetLastError() == ERROR_INVALID_HANDLE, "err=%lu", GetLastError());
            CHECK(SetHandleInformation(hf, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
            CHECK(FindClose(hf));
        }
    }

    /* 2. CloseServiceHandle + LsaClose + LsaDelete (wrong-type + protected state preservation) */
    if (adv) {
        typedef SC_HANDLE (WINAPI *oscm_a_t)(LPCSTR, LPCSTR, DWORD);
        typedef BOOL      (WINAPI *cs_t)(SC_HANDLE);
        typedef NTSTATUS_ (WINAPI *lsa_open_t)(US_ *, OA_ *, DWORD, HANDLE *);
        typedef NTSTATUS_ (WINAPI *lsa_close_t)(HANDLE);
        typedef NTSTATUS_ (WINAPI *lsa_csec_t)(HANDLE, US_ *, DWORD, HANDLE *);
        typedef NTSTATUS_ (WINAPI *lsa_osec_t)(HANDLE, US_ *, DWORD, HANDLE *);
        typedef NTSTATUS_ (WINAPI *lsa_del_t)(HANDLE);

        oscm_a_t    pOscm    = (oscm_a_t)GetProcAddress(adv, "OpenSCManagerA");
        cs_t        pCs      = (cs_t)GetProcAddress(adv, "CloseServiceHandle");
        lsa_open_t  pLsaOpen = (lsa_open_t)GetProcAddress(adv, "LsaOpenPolicy");
        lsa_close_t pLsaCl   = (lsa_close_t)GetProcAddress(adv, "LsaClose");
        lsa_csec_t  pLsaCSec = (lsa_csec_t)GetProcAddress(adv, "LsaCreateSecret");
        lsa_osec_t  pLsaOSec = (lsa_osec_t)GetProcAddress(adv, "LsaOpenSecret");
        lsa_del_t   pLsaDel  = (lsa_del_t)GetProcAddress(adv, "LsaDelete");

        if (pOscm && pCs && pLsaOpen && pLsaCl) {
            OA_ oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
            HANDLE pol = NULL;
            CHECK(pLsaOpen(NULL, &oa, 0x000F0FFFu, &pol) == 0 && pol != NULL);
            if (pol) {
                /* CloseServiceHandle MUST NOT close an LSA custom handle! */
                SetLastError(0);
                CHECK(!pCs((SC_HANDLE)pol) && GetLastError() == ERROR_INVALID_HANDLE,
                      "CloseServiceHandle closed LSA handle! err=%lu", GetLastError());
                /* Protected LSA handle must fail LsaClose and stay open */
                CHECK(SetHandleInformation(pol, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                CHECK(pLsaCl(pol) != 0);

                /* LsaDelete state-before-close test on a protected secret handle */
                if (pLsaCSec && pLsaOSec && pLsaDel) {
                    US_ sname;
                    init_us(&sname, L"L$TitaniaSib545Secret");
                    HANDLE hsec = NULL;
                    NTSTATUS_ st = pLsaCSec(pol, &sname, 0x000F0003u, &hsec);
                    CHECK(st == 0 && hsec != NULL, "LsaCreateSecret st=%#lx", (unsigned long)st);
                    if (hsec) {
                        CHECK(SetHandleInformation(hsec, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                        NTSTATUS_ dst = pLsaDel(hsec);
                        CHECK(dst != 0, "LsaDelete succeeded on protected handle!");
                        /* Secret MUST still exist in g_lsa_secret_records! */
                        HANDLE hsec2 = NULL;
                        NTSTATUS_ ost = pLsaOSec(pol, &sname, 0x00020002u, &hsec2);
                        CHECK(ost == 0 && hsec2 != NULL, "Protected LsaDelete erased secret! ost=%#lx", (unsigned long)ost);
                        if (hsec2) CHECK(pLsaCl(hsec2) == 0);
                        /* Now unprotect and delete cleanly */
                        CHECK(SetHandleInformation(hsec, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                        CHECK(pLsaDel(hsec) == 0);
                    }
                }

                CHECK(SetHandleInformation(pol, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                CHECK(pLsaCl(pol) == 0);
            }
            /* Protected SCM handle */
            SC_HANDLE hscm = pOscm(NULL, NULL, SC_MANAGER_CONNECT);
            CHECK(hscm != NULL);
            if (hscm) {
                CHECK(SetHandleInformation((HANDLE)hscm, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                SetLastError(0);
                CHECK(!pCs(hscm) && GetLastError() == ERROR_INVALID_HANDLE);
                CHECK(SetHandleInformation((HANDLE)hscm, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                CHECK(pCs(hscm));
            }
        }
        FreeLibrary(adv);
    }

    /* 3. ClosePrivateNamespace: protected handle with PRIVATE_NAMESPACE_FLAG_DESTROY must NOT unlink namespace */
    {
        HANDLE bd = CreateBoundaryDescriptorW(L"Sib545BD", 0);
        CHECK(bd != NULL);
        if (bd) {
            BYTE sid_buf[64];
            DWORD sid_sz = sizeof(sid_buf);
            CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz));
            CHECK(AddSIDToBoundaryDescriptor(&bd, sid_buf));
            HANDLE pns = CreatePrivateNamespaceW(NULL, bd, L"Sib545Alias");
            CHECK(pns != NULL, "CreatePrivateNamespaceW err=%lu", GetLastError());
            if (pns) {
                CHECK(SetHandleInformation(pns, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                SetLastError(0);
                CHECK(!ClosePrivateNamespace(pns, 1 /* PRIVATE_NAMESPACE_FLAG_DESTROY */));
                CHECK(GetLastError() == ERROR_INVALID_HANDLE, "err=%lu", GetLastError());
                /* Namespace must STILL be openable! */
                HANDLE pns2 = OpenPrivateNamespaceW(bd, L"Sib545Alias2");
                CHECK(pns2 != NULL, "Protected ClosePrivateNamespace destroyed namespace! err=%lu", GetLastError());
                if (pns2) CHECK(ClosePrivateNamespace(pns2, 0));
                CHECK(SetHandleInformation(pns, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                CHECK(ClosePrivateNamespace(pns, 1));
            }
            DeleteBoundaryDescriptor(bd);
        }
    }

    /* 4. FindCloseChangeNotification: protected handle must NOT destroy watch state */
    {
        char tmpdir[MAX_PATH] = {};
        GetTempPathA(MAX_PATH, tmpdir);
        HANDLE hcn = FindFirstChangeNotificationA(tmpdir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
        CHECK(hcn != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
        if (hcn != INVALID_HANDLE_VALUE) {
            CHECK(SetHandleInformation(hcn, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
            SetLastError(0);
            CHECK(!FindCloseChangeNotification(hcn) && GetLastError() == ERROR_INVALID_HANDLE,
                  "protected FindCloseChangeNotification failed check err=%lu", GetLastError());
            /* Watch must still be intact! */
            CHECK(FindNextChangeNotification(hcn), "Protected FindCloseChangeNotification destroyed watch!");
            CHECK(SetHandleInformation(hcn, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
            CHECK(FindCloseChangeNotification(hcn));
        }
    }

    /* 5. closesocket + WSACloseEvent */
    {
        WSADATA wd = {};
        CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(s != INVALID_SOCKET);
        if (s != INVALID_SOCKET) {
            CHECK(SetHandleInformation((HANDLE)s, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
            CHECK(closesocket(s) == SOCKET_ERROR);
            CHECK(SetHandleInformation((HANDLE)s, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
            CHECK(closesocket(s) == 0);
        }
        SetLastError(0);
        WSASetLastError(0);
        CHECK(!WSACloseEvent((HANDLE)(uintptr_t)0xdead0));
        CHECK(WSAGetLastError() == WSA_INVALID_HANDLE, "wsaerr=%d", WSAGetLastError());
        WSACleanup();
    }

    /* 6. CloseConsoleHandle + FindVolumeMountPointClose */
    {
        typedef BOOL (WINAPI *cch_t)(HANDLE);
        cch_t pCch = (cch_t)GetProcAddress(k32, "CloseConsoleHandle");
        if (pCch) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            SetLastError(0);
            /* it closes any handle: Wine kernel32 console.c:1796-1797 (test_DuplicateConsoleHandle) passes on 10.0.26100 */
            CHECK(pCch(ev) && GetLastError() == 0, "err=%lu", GetLastError());
            SetLastError(0);
            CHECK(!SetEvent(ev) && GetLastError() == ERROR_INVALID_HANDLE);

            HANDLE cb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            if (cb && cb != INVALID_HANDLE_VALUE) {
                CHECK(SetHandleInformation(cb, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                SetLastError(0);
                CHECK(!pCch(cb) && GetLastError() == ERROR_INVALID_HANDLE);
                CHECK(SetHandleInformation(cb, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                CHECK(pCch(cb));
            }
        }

        typedef BOOL (WINAPI *fvmpc_t)(HANDLE);
        fvmpc_t pFvmpc = (fvmpc_t)GetProcAddress(k32, "FindVolumeMountPointClose");
        if (pFvmpc) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            SetLastError(0);
            CHECK(!pFvmpc(ev) && GetLastError() == ERROR_INVALID_HANDLE, "err=%lu", GetLastError());
            CHECK(SetEvent(ev), "event handle corrupted by FindVolumeMountPointClose!");
            CloseHandle(ev);
        }
    }

    /* 7. FindClosePrinterChangeNotification: protected handle must NOT drop registration */
    {
        HMODULE ws = LoadLibraryA("winspool.drv");
        if (ws) {
            typedef BOOL   (WINAPI *op_w_t)(LPWSTR, HANDLE *, void *);
            typedef BOOL   (WINAPI *cp_t)(HANDLE);
            typedef HANDLE (WINAPI *ffpcn_t)(HANDLE, DWORD, DWORD, void *);
            typedef BOOL   (WINAPI *fnpcn_t)(HANDLE, DWORD *, void *, void **);
            typedef BOOL   (WINAPI *fcpcn_t)(HANDLE);
            op_w_t  pOp = (op_w_t)GetProcAddress(ws, "OpenPrinterW");
            cp_t    pCp = (cp_t)GetProcAddress(ws, "ClosePrinter");
            ffpcn_t pFf = (ffpcn_t)GetProcAddress(ws, "FindFirstPrinterChangeNotification");
            fnpcn_t pFn = (fnpcn_t)GetProcAddress(ws, "FindNextPrinterChangeNotification");
            fcpcn_t pFc = (fcpcn_t)GetProcAddress(ws, "FindClosePrinterChangeNotification");
            if (pOp && pCp && pFf && pFn && pFc) {
                HANDLE hp = NULL;
                if (pOp(NULL, &hp, NULL) && hp) {
                    HANDLE hch = pFf(hp, 0x100 /* PRINTER_CHANGE_ADD_JOB */, 0, NULL);
                    CHECK(hch != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
                    if (hch != INVALID_HANDLE_VALUE) {
                        CHECK(SetHandleInformation(hch, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE));
                        SetLastError(0);
                        CHECK(!pFc(hch) && GetLastError() == ERROR_INVALID_HANDLE, "err=%lu", GetLastError());
                        DWORD ch = 0;
                        CHECK(pFn(hch, &ch, NULL, NULL), "Protected FindClosePrinterChangeNotification lost registration!");
                        CHECK(SetHandleInformation(hch, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0));
                        CHECK(pFc(hch));
                    }
                    pCp(hp);
                }
            }
            FreeLibrary(ws);
        }
    }
}

int main(void)
{
    test_cat_a();
    test_cat_b();
    test_cat_c();
    test_handle_close_hardening();

    if (fails) {
        printf("SIBLINGS_545 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("SIBLINGS_545 OK\n");
    return 0;
}
