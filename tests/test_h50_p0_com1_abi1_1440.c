#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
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

typedef LONG NTSTATUS;

typedef struct UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_T;

typedef struct OBJECT_ATTRIBUTES_T {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;

#define OBJ_PERMANENT_T 0x00000010u
#define OBJ_OPENIF_T    0x00000080u

static void init_ustr(UNICODE_STRING_T *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = buf;
}

/* 1. H50-COM-01: WinHTTP/WinINet async callback longjmp/SEH unwind (heap-boxed CbWorkerState) */
static jmp_buf g_http_jb;
static volatile LONG g_http_jumped = 0;
static volatile LONG g_http_cb_hits = 0;
static DWORD g_http_main_tid = 0;

typedef void *HINTERNET_T;
typedef void (WINAPI *WH_CB_T)(HINTERNET_T, DWORD_PTR, DWORD, void *, DWORD);
typedef void (WINAPI *WI_CB_T)(HINTERNET_T, DWORD_PTR, DWORD, void *, DWORD);

static void WINAPI on_winhttp_cb(HINTERNET_T h, DWORD_PTR ctx, DWORD st, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    InterlockedIncrement(&g_http_cb_hits);
    if (st == 0x00000800u /* WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING */ &&
        GetCurrentThreadId() == g_http_main_tid &&
        InterlockedCompareExchange(&g_http_jumped, 1, 0) == 0) {
        longjmp(g_http_jb, 1);
    }
}

static void WINAPI on_wininet_cb(HINTERNET_T h, DWORD_PTR ctx, DWORD st, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    InterlockedIncrement(&g_http_cb_hits);
    if (st == 70u /* INTERNET_STATUS_HANDLE_CLOSING */ &&
        GetCurrentThreadId() == g_http_main_tid &&
        InterlockedCompareExchange(&g_http_jumped, 1, 0) == 0) {
        longjmp(g_http_jb, 1);
    }
}

static void test_h50_com_01_http_cb_unwind(void)
{
    g_http_main_tid = GetCurrentThreadId();

    HMODULE wh = LoadLibraryW(L"winhttp.dll");
    CHECK(wh != NULL, "LoadLibraryW(winhttp.dll) failed");
    if (wh) {
        typedef HINTERNET_T (WINAPI *pfn_Open)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
        typedef HINTERNET_T (WINAPI *pfn_Conn)(HINTERNET_T, const WCHAR *, WORD, DWORD);
        typedef HINTERNET_T (WINAPI *pfn_Req)(HINTERNET_T, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
        typedef WH_CB_T (WINAPI *pfn_SetCb)(HINTERNET_T, WH_CB_T, DWORD, DWORD_PTR);
        typedef BOOL (WINAPI *pfn_Close)(HINTERNET_T);
        pfn_Open fnOpen = (pfn_Open)GetProcAddress(wh, "WinHttpOpen");
        pfn_Conn fnConn = (pfn_Conn)GetProcAddress(wh, "WinHttpConnect");
        pfn_Req fnReq = (pfn_Req)GetProcAddress(wh, "WinHttpOpenRequest");
        pfn_SetCb fnSetCb = (pfn_SetCb)GetProcAddress(wh, "WinHttpSetStatusCallback");
        pfn_Close fnClose = (pfn_Close)GetProcAddress(wh, "WinHttpCloseHandle");
        CHECK(fnOpen && fnConn && fnReq && fnSetCb && fnClose, "winhttp exports missing");
        if (fnOpen && fnConn && fnReq && fnSetCb && fnClose) {
            HINTERNET_T s = fnOpen(L"h50-com-01", 1 /* NO_PROXY */, NULL, NULL, 0x10000000u /* WINHTTP_FLAG_ASYNC */);
            CHECK(s != NULL, "WinHttpOpen async failed: %lu", GetLastError());
            if (s) {
                fnSetCb(s, on_winhttp_cb, 0xFFFFFFFFu, 0);
                HINTERNET_T c = fnConn(s, L"127.0.0.1", 80, 0);
                HINTERNET_T r = c ? fnReq(c, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
                CHECK(c != NULL && r != NULL, "WinHttpConnect/OpenRequest failed");
                g_http_jumped = 0;
                if (setjmp(g_http_jb) == 0) {
                    if (r) fnClose(r);
                }
                /* Follow-up operations after longjmp out of status callback must stay clean */
                HINTERNET_T r2 = c ? fnReq(c, L"GET", L"/ok", NULL, NULL, NULL, 0) : NULL;
                CHECK(r2 != NULL, "WinHttpOpenRequest after unwind failed");
                if (r2) CHECK(fnClose(r2), "WinHttpCloseHandle(r2) failed");
                if (c) CHECK(fnClose(c), "WinHttpCloseHandle(c) failed");
                CHECK(fnClose(s), "WinHttpCloseHandle(s) failed");
            }
        }
        FreeLibrary(wh);
    }

    HMODULE wi = LoadLibraryW(L"wininet.dll");
    CHECK(wi != NULL, "LoadLibraryW(wininet.dll) failed");
    if (wi) {
        typedef HINTERNET_T (WINAPI *pfn_IOpen)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
        typedef WI_CB_T (WINAPI *pfn_ISetCb)(HINTERNET_T, WI_CB_T);
        typedef BOOL (WINAPI *pfn_IClose)(HINTERNET_T);
        pfn_IOpen fnIOpen = (pfn_IOpen)GetProcAddress(wi, "InternetOpenW");
        pfn_ISetCb fnISetCb = (pfn_ISetCb)GetProcAddress(wi, "InternetSetStatusCallbackW");
        pfn_IClose fnIClose = (pfn_IClose)GetProcAddress(wi, "InternetCloseHandle");
        CHECK(fnIOpen && fnISetCb && fnIClose, "wininet exports missing");
        if (fnIOpen && fnISetCb && fnIClose) {
            HINTERNET_T s = fnIOpen(L"h50-com-01", 1 /* DIRECT */, NULL, NULL, 0x10000000u /* INTERNET_FLAG_ASYNC */);
            CHECK(s != NULL, "InternetOpenW async failed: %lu", GetLastError());
            if (s) {
                fnISetCb(s, on_wininet_cb);
                g_http_jumped = 0;
                if (setjmp(g_http_jb) == 0) {
                    fnIClose(s);
                }
                HINTERNET_T s2 = fnIOpen(L"h50-com-01-2", 1, NULL, NULL, 0x10000000u);
                CHECK(s2 != NULL, "InternetOpenW after unwind failed");
                if (s2) CHECK(fnIClose(s2), "InternetCloseHandle(s2) failed");
            }
        }
        FreeLibrary(wi);
    }
    CHECK(g_http_cb_hits > 0, "expected at least one HTTP callback hit");
}

/* 2. H50-ABI-01: non-LAA i386 host-buffer ReadFile/WriteFile paths */
static void test_h50_abi_01_host_io_paths(void)
{
    WCHAR tmpdir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 64, "GetTempPathW failed");
    if (!tlen) return;
    DWORD pid = GetCurrentProcessId();

    /* 2a. file_save.h: WritePrivateProfileStringW + GetPrivateProfileStringW */
    {
        WCHAR ini_path[MAX_PATH];
        swprintf(ini_path, MAX_PATH, L"%sh50_ini_%lu.ini", tmpdir, (unsigned long)pid);
        DeleteFileW(ini_path);
        BOOL ok1 = WritePrivateProfileStringW(L"Sec", L"Key", L"Val1", ini_path);
        BOOL ok2 = WritePrivateProfileStringW(L"Sec", L"Key", L"Val2_Updated", ini_path);
        CHECK(ok1 && ok2, "WritePrivateProfileStringW failed: ok1=%d ok2=%d gle=%lu", ok1, ok2, GetLastError());
        WCHAR out[64] = {0};
        DWORD n = GetPrivateProfileStringW(L"Sec", L"Key", L"DEF", out, 64, ini_path);
        CHECK(n == 12 && wcscmp(out, L"Val2_Updated") == 0, "GetPrivateProfileStringW got n=%lu '%ls'", (unsigned long)n, out);
        DeleteFileW(ini_path);
    }

    /* 2b. dbghelp.cpp: MiniDumpWriteDump + SymLoadModuleExW */
    {
        HMODULE dh = LoadLibraryW(L"dbghelp.dll");
        CHECK(dh != NULL, "LoadLibraryW(dbghelp.dll) failed");
        if (dh) {
            typedef BOOL (WINAPI *pfn_MDWD)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
            typedef BOOL (WINAPI *pfn_SymInit)(HANDLE, const WCHAR *, BOOL);
            typedef BOOL (WINAPI *pfn_SymClean)(HANDLE);
            typedef DWORD64 (WINAPI *pfn_SymLoadExW)(HANDLE, HANDLE, const WCHAR *, const WCHAR *, DWORD64, DWORD, void *, DWORD);
            pfn_MDWD fnMDWD = (pfn_MDWD)GetProcAddress(dh, "MiniDumpWriteDump");
            pfn_SymInit fnInit = (pfn_SymInit)GetProcAddress(dh, "SymInitializeW");
            pfn_SymClean fnClean = (pfn_SymClean)GetProcAddress(dh, "SymCleanup");
            pfn_SymLoadExW fnLoad = (pfn_SymLoadExW)GetProcAddress(dh, "SymLoadModuleExW");
            CHECK(fnMDWD && fnInit && fnClean && fnLoad, "dbghelp exports missing");

            WCHAR dmp_path[MAX_PATH];
            swprintf(dmp_path, MAX_PATH, L"%sh50_dmp_%lu.dmp", tmpdir, (unsigned long)pid);
            HANDLE hf = CreateFileW(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW dmp failed: %lu", GetLastError());
            if (hf != INVALID_HANDLE_VALUE && fnMDWD) {
                BOOL mok = fnMDWD(GetCurrentProcess(), pid, hf, 0 /* MiniDumpNormal */, NULL, NULL, NULL);
                CHECK(mok, "MiniDumpWriteDump failed: %lu", GetLastError());
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                char magic[4] = {0};
                DWORD got = 0;
                CHECK(ReadFile(hf, magic, 4, &got, NULL) && got == 4 && memcmp(magic, "MDMP", 4) == 0,
                      "MiniDumpWriteDump magic mismatch got=%lu", (unsigned long)got);
                CloseHandle(hf);
            }
            DeleteFileW(dmp_path);

            if (fnInit && fnLoad && fnClean) {
                WCHAR exe_path[MAX_PATH];
                DWORD elen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
                if (elen > 0 && fnInit(GetCurrentProcess(), NULL, FALSE)) {
                    DWORD64 base = fnLoad(GetCurrentProcess(), NULL, exe_path, NULL, 0, 0, NULL, 0);
                    CHECK(base != 0, "SymLoadModuleExW(self exe) failed: %lu", GetLastError());
                    fnClean(GetCurrentProcess());
                }
            }
            FreeLibrary(dh);
        }
    }

    /* 2c. metafile.cpp: disk EMF CreateEnhMetaFileW + CloseEnhMetaFile */
    {
        WCHAR emf_path[MAX_PATH];
        swprintf(emf_path, MAX_PATH, L"%sh50_emf_%lu.emf", tmpdir, (unsigned long)pid);
        DeleteFileW(emf_path);
        HDC hdc = CreateEnhMetaFileW(NULL, emf_path, NULL, L"H50\0EMF\0");
        CHECK(hdc != NULL, "CreateEnhMetaFileW failed: %lu", GetLastError());
        if (hdc) {
            Rectangle(hdc, 0, 0, 32, 32);
            HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
            CHECK(hemf != NULL, "CloseEnhMetaFile disk failed: %lu", GetLastError());
            if (hemf) DeleteEnhMetaFile(hemf);
        }
        HANDLE hf = CreateFileW(emf_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "EMF file not created on disk");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD fsz = GetFileSize(hf, NULL);
            CHECK(fsz >= 88, "EMF file too small: %lu", (unsigned long)fsz);
            CloseHandle(hf);
        }
        DeleteFileW(emf_path);
    }

    /* 2d. eventlog.cpp: BackupEventLogW */
    {
        WCHAR evt_path[MAX_PATH];
        swprintf(evt_path, MAX_PATH, L"%sh50_evt_%lu.evt", tmpdir, (unsigned long)pid);
        DeleteFileW(evt_path);
        HANDLE hel = OpenEventLogW(NULL, L"Application");
        CHECK(hel != NULL, "OpenEventLogW failed: %lu", GetLastError());
        if (hel) {
            BOOL bok = BackupEventLogW(hel, evt_path);
            CHECK(bok, "BackupEventLogW failed: %lu", GetLastError());
            CloseEventLog(hel);
        }
        HANDLE hf = CreateFileW(evt_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "BackupEventLogW file missing");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD fsz = GetFileSize(hf, NULL);
            CHECK(fsz >= 48, "BackupEventLogW file too small: %lu", (unsigned long)fsz);
            CloseHandle(hf);
        }
        DeleteFileW(evt_path);
    }

    /* 2e. gdi_ext.cpp: CreateScalableFontResourceW */
    {
        WCHAR fot_path[MAX_PATH], ttf_path[MAX_PATH];
        swprintf(fot_path, MAX_PATH, L"%sh50_font_%lu.fot", tmpdir, (unsigned long)pid);
        swprintf(ttf_path, MAX_PATH, L"%sh50_font_%lu.ttf", tmpdir, (unsigned long)pid);
        DeleteFileW(fot_path);
        HANDLE ht = CreateFileW(ttf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ht != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(ht, "OTTO", 4, &wr, NULL);
            CloseHandle(ht);
        }
        BOOL fok = CreateScalableFontResourceW(0, fot_path, ttf_path, NULL);
        CHECK(fok, "CreateScalableFontResourceW failed: %lu", GetLastError());
        DeleteFileW(fot_path);
        DeleteFileW(ttf_path);
    }
}

/* 3. H50-ABI-05: NtCreatePort/NtAlpcCreatePort OBJ_PERMANENT + NtCreateEvent access precedence */
static void test_h50_abi_05_nt_security(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll handle missing");
    if (!nt) return;

    typedef NTSTATUS (NTAPI *pfn_NtCreatePort)(HANDLE *, OBJECT_ATTRIBUTES_T *, ULONG, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *pfn_NtAlpcCreatePort)(HANDLE *, OBJECT_ATTRIBUTES_T *, void *);
    typedef NTSTATUS (NTAPI *pfn_NtCreateEvent)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, int, BOOLEAN);
    typedef NTSTATUS (NTAPI *pfn_NtCreateMutant)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, BOOLEAN);
    typedef NTSTATUS (NTAPI *pfn_NtClose)(HANDLE);

    pfn_NtCreatePort fnPort = (pfn_NtCreatePort)GetProcAddress(nt, "NtCreatePort");
    pfn_NtCreatePort fnWPort = (pfn_NtCreatePort)GetProcAddress(nt, "NtCreateWaitablePort");
    pfn_NtAlpcCreatePort fnAlpc = (pfn_NtAlpcCreatePort)GetProcAddress(nt, "NtAlpcCreatePort");
    pfn_NtCreateEvent fnEvent = (pfn_NtCreateEvent)GetProcAddress(nt, "NtCreateEvent");
    pfn_NtCreateMutant fnMutant = (pfn_NtCreateMutant)GetProcAddress(nt, "NtCreateMutant");
    pfn_NtClose fnClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(fnPort && fnWPort && fnAlpc && fnEvent && fnMutant && fnClose, "ntdll exports missing");

    DWORD pid = GetCurrentProcessId();

    /* 3a. OBJ_PERMANENT -> STATUS_PRIVILEGE_NOT_HELD (0xC0000061) on port creation */
    if (fnPort && fnWPort && fnAlpc && fnClose) {
        WCHAR pname[128];
        UNICODE_STRING_T us;
        OBJECT_ATTRIBUTES_T oa;
        HANDLE h = NULL;

        swprintf(pname, 128, L"\\RPC Control\\h50_perm_lpc_%lu", (unsigned long)pid);
        init_ustr(&us, pname);
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = OBJ_PERMANENT_T;
        NTSTATUS st = fnPort(&h, &oa, 64, 128, 0);
        CHECK(st == (NTSTATUS)0xC0000061 && h == NULL,
              "NtCreatePort(OBJ_PERMANENT) got 0x%08lx, want STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        st = fnWPort(&h, &oa, 64, 128, 0);
        CHECK(st == (NTSTATUS)0xC0000061 && h == NULL,
              "NtCreateWaitablePort(OBJ_PERMANENT) got 0x%08lx, want STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        st = fnAlpc(&h, &oa, NULL);
        CHECK(st == (NTSTATUS)0xC0000061 && h == NULL,
              "NtAlpcCreatePort(OBJ_PERMANENT) got 0x%08lx, want STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        oa.Attributes = 0;
        st = fnAlpc(&h, &oa, NULL);
        CHECK(st == 0 && h != NULL, "NtAlpcCreatePort(non-permanent) failed: 0x%08lx", (unsigned long)st);
        if (h) fnClose(h);
    }

    /* 3b. sync.cpp create_named_: invalid/reserved access bits & OBJ_OPENIF !access AHEAD of SeSecurityPrivilege */
    if (fnEvent && fnMutant && fnClose) {
        WCHAR ename[128];
        swprintf(ename, 128, L"\\BaseNamedObjects\\h50_ev_%lu", (unsigned long)pid);
        UNICODE_STRING_T us;
        init_ustr(&us, ename);
        OBJECT_ATTRIBUTES_T oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0;

        HANDLE h1 = NULL;
        NTSTATUS st = fnEvent(&h1, EVENT_ALL_ACCESS, &oa, 0, FALSE);
        CHECK(st == 0 && h1 != NULL, "NtCreateEvent(base) failed: 0x%08lx", (unsigned long)st);

        oa.Attributes = OBJ_OPENIF_T;
        HANDLE h2 = NULL;

        /* Reserved bit (0x08000000) + ACCESS_SYSTEM_SECURITY (0x01000000) -> ACCESS_DENIED first */
        st = fnEvent(&h2, 0x09000000u, &oa, 0, FALSE);
        CHECK(st == (NTSTATUS)0xC0000022 && h2 == NULL,
              "NtCreateEvent(OBJ_OPENIF, reserved|SACL) got 0x%08lx, want STATUS_ACCESS_DENIED", (unsigned long)st);

        /* Invalid Event specific bit (0x00000004) + ACCESS_SYSTEM_SECURITY -> ACCESS_DENIED first */
        st = fnEvent(&h2, 0x01000004u, &oa, 0, FALSE);
        CHECK(st == (NTSTATUS)0xC0000022 && h2 == NULL,
              "NtCreateEvent(OBJ_OPENIF, bad_bit|SACL) got 0x%08lx, want STATUS_ACCESS_DENIED", (unsigned long)st);

        /* Invalid Mutant specific bit (0x00000002) + ACCESS_SYSTEM_SECURITY -> ACCESS_DENIED first */
        st = fnMutant(&h2, 0x01000002u, NULL, FALSE);
        CHECK(st == (NTSTATUS)0xC0000022 && h2 == NULL,
              "NtCreateMutant(unnamed, bad_bit|SACL) got 0x%08lx, want STATUS_ACCESS_DENIED", (unsigned long)st);

        /* Valid ACCESS_SYSTEM_SECURITY alone (no SeSecurityPrivilege) -> PRIVILEGE_NOT_HELD */
        st = fnEvent(&h2, 0x01000000u, &oa, 0, FALSE);
        CHECK(st == (NTSTATUS)0xC0000061 && h2 == NULL,
              "NtCreateEvent(OBJ_OPENIF, SACL) got 0x%08lx, want STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        /* OBJ_OPENIF existing object with access == 0 -> STATUS_ACCESS_DENIED */
        st = fnEvent(&h2, 0, &oa, 0, FALSE);
        CHECK(st == (NTSTATUS)0xC0000022 && h2 == NULL,
              "NtCreateEvent(OBJ_OPENIF, 0) got 0x%08lx, want STATUS_ACCESS_DENIED", (unsigned long)st);

        /* Win32 CreateEventExW on existing named event with access == 0 -> ERROR_ACCESS_DENIED */
        WCHAR k32_name[64];
        swprintf(k32_name, 64, L"h50_k32_ev_%lu", (unsigned long)pid);
        HANDLE hk = CreateEventW(NULL, FALSE, FALSE, k32_name);
        CHECK(hk != NULL, "CreateEventW(base) failed: %lu", GetLastError());
        SetLastError(0);
        HANDLE h3 = CreateEventExW(NULL, k32_name, 0, 0);
        CHECK(h3 == NULL && GetLastError() == ERROR_ACCESS_DENIED,
              "CreateEventExW(existing, 0) got h=%p gle=%lu", h3, GetLastError());
        if (h3) CloseHandle(h3);
        if (hk) CloseHandle(hk);

        /* Brand new unnamed event with access == 0 must still succeed */
        HANDLE h4 = CreateEventExW(NULL, NULL, 0, 0);
        CHECK(h4 != NULL, "CreateEventExW(unnamed, 0) failed: %lu", GetLastError());
        if (h4) CloseHandle(h4);

        if (h1) fnClose(h1);
    }
}

/* 4. H50-UNI-02: httpapi.cpp RetireObjPin queue lifecycle */
static void test_h50_uni_02_httpapi(void)
{
    HMODULE ha = LoadLibraryW(L"httpapi.dll");
    CHECK(ha != NULL, "LoadLibraryW(httpapi.dll) failed");
    if (!ha) return;
    typedef ULONG (WINAPI *pfn_Init)(DWORD, ULONG, void *);
    typedef ULONG (WINAPI *pfn_Term)(ULONG, void *);
    typedef ULONG (WINAPI *pfn_CreateQ)(DWORD, const WCHAR *, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pfn_CloseQ)(HANDLE);
    typedef ULONG (WINAPI *pfn_WaitDS)(HANDLE, LPOVERLAPPED);
    pfn_Init fnInit = (pfn_Init)GetProcAddress(ha, "HttpInitialize");
    pfn_Term fnTerm = (pfn_Term)GetProcAddress(ha, "HttpTerminate");
    pfn_CreateQ fnCreateQ = (pfn_CreateQ)GetProcAddress(ha, "HttpCreateRequestQueue");
    pfn_CloseQ fnCloseQ = (pfn_CloseQ)GetProcAddress(ha, "HttpCloseRequestQueue");
    pfn_WaitDS fnWaitDS = (pfn_WaitDS)GetProcAddress(ha, "HttpWaitForDemandStart");
    CHECK(fnInit && fnTerm && fnCreateQ && fnCloseQ && fnWaitDS, "httpapi exports missing");
    if (fnInit && fnTerm && fnCreateQ && fnCloseQ && fnWaitDS) {
        DWORD ver2 = 0x00000002u; /* HTTPAPI_VERSION_2 {2, 0} */
        ULONG r = fnInit(ver2, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
        CHECK(r == NO_ERROR, "HttpInitialize failed: %lu", r);
        if (r == NO_ERROR) {
            HANDLE q = NULL;
            r = fnCreateQ(ver2, NULL, NULL, 2 /* HTTP_CREATE_REQUEST_QUEUE_FLAG_CONTROLLER */, &q);
            CHECK(r == NO_ERROR && q != NULL, "HttpCreateRequestQueue failed: %lu", r);
            if (q) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                ULONG wr = fnWaitDS(q, &ov);
                CHECK(wr == ERROR_IO_PENDING || wr == NO_ERROR, "HttpWaitForDemandStart returned %lu", wr);
                CHECK(fnCloseQ(q) == NO_ERROR, "HttpCloseRequestQueue failed");
                if (ov.hEvent) CloseHandle(ov.hEvent);
            }
            fnTerm(1, NULL);
        }
    }
    FreeLibrary(ha);
}

int main(void)
{
    test_h50_com_01_http_cb_unwind();
    test_h50_abi_01_host_io_paths();
    test_h50_abi_05_nt_security();
    test_h50_uni_02_httpapi();
    if (failures) {
        fprintf(stderr, "TEST_H50_P0_COM1_ABI1_1440 FAILED (%d)\n", failures);
        return 1;
    }
    printf("TEST_H50_P0_COM1_ABI1_1440 OK\n");
    return 0;
}
