/*
 * Regression tests for Wave 1438 Hunt-6 Siblings Batch 3:
 *  1. stdctrls BM_CLICK on disabled button must NOT fire BN_CLICKED or toggle check;
 *     enabled button MUST fire BN_CLICKED and toggle check.
 *  2. ws2_32_dns GetAddrInfoExW rejects negative timeval (tv_sec < 0 || tv_usec < 0) with
 *     WSAEINVAL and handles huge tv_sec = INT32_MAX cleanly without spinning on i386/x64.
 *  3. ascii.h / codepage / wininet / crypt32 / odbc32 locale-independent ASCII folding.
 *  4. EndUpdateResourceW lstat(S_ISREG) protection + KTM CreateFileTransactedW(CREATE_NEW)
 *     and MoveFileTransactedW (without MOVEFILE_REPLACE_EXISTING) RENAME_NOREPLACE protection.
 *  5. com_box.h guest COM teardown safety (faulting / SEH guest Release() and corrupted vtable
 *     during RevokeDragDrop without host crash or deadlock).
 *  6. Non-regular device rejection on O_NONBLOCK + fstat(S_ISREG) hardened paths (e.g. /dev/zero).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s (le=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); } \
} while (0)

/* ---- 1. BM_CLICK on disabled vs enabled button ---- */
static int g_btn_clicks = 0;
static WORD g_btn_last_id = 0;
static WORD g_btn_last_code = 0;

static LRESULT CALLBACK btn_host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND) {
        g_btn_clicks++;
        g_btn_last_id = LOWORD(wp);
        g_btn_last_code = HIWORD(wp);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_bm_click_disabled(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = btn_host_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"Hunt6BtnHost1438";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, wc.lpszClassName, L"host", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 120, NULL, NULL, inst, NULL);
    CHECK(par != NULL, "parent window created");
    HWND cb = CreateWindowExW(0, L"BUTTON", L"chk", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                              10, 10, 80, 24, par, (HMENU)701, inst, NULL);
    HWND pb = CreateWindowExW(0, L"BUTTON", L"ok", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                              10, 40, 80, 24, par, (HMENU)702, inst, NULL);
    CHECK(cb != NULL && pb != NULL, "buttons created");

    /* Enabled: BM_CLICK must toggle checkbox and fire BN_CLICKED */
    g_btn_clicks = 0; g_btn_last_id = 0; g_btn_last_code = 0;
    SendMessageW(cb, BM_CLICK, 0, 0);
    CHECK(g_btn_clicks == 1 && g_btn_last_id == 701 && g_btn_last_code == BN_CLICKED,
          "enabled checkbox BM_CLICK fires BN_CLICKED");
    CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_CHECKED,
          "enabled checkbox BM_CLICK toggles to BST_CHECKED");

    /* Disabled checkbox: BM_CLICK must NOT fire BN_CLICKED or change check state */
    EnableWindow(cb, FALSE);
    g_btn_clicks = 0; g_btn_last_id = 0;
    SendMessageW(cb, BM_CLICK, 0, 0);
    CHECK(g_btn_clicks == 0 && g_btn_last_id == 0, "disabled checkbox BM_CLICK does not fire BN_CLICKED");
    CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_CHECKED, "disabled checkbox BM_CLICK leaves state intact");

    /* Disabled pushbutton: BM_CLICK must NOT fire BN_CLICKED */
    EnableWindow(pb, FALSE);
    g_btn_clicks = 0;
    SendMessageW(pb, BM_CLICK, 0, 0);
    CHECK(g_btn_clicks == 0, "disabled pushbutton BM_CLICK does not fire BN_CLICKED");

    /* Re-enabled pushbutton: BM_CLICK must fire BN_CLICKED */
    EnableWindow(pb, TRUE);
    SendMessageW(pb, BM_CLICK, 0, 0);
    CHECK(g_btn_clicks == 1 && g_btn_last_id == 702 && g_btn_last_code == BN_CLICKED,
          "re-enabled pushbutton BM_CLICK fires BN_CLICKED");

    DestroyWindow(par);
}

/* ---- 2. GetAddrInfoExW negative timeval + INT32_MAX timeout ---- */
typedef int (WINAPI *pfn_GetAddrInfoExW)(
    PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *,
    PADDRINFOEXW *, struct timeval *, LPOVERLAPPED, void *, LPHANDLE);
typedef void (WINAPI *pfn_FreeAddrInfoExW)(PADDRINFOEXW);
typedef int (WINAPI *pfn_GetAddrInfoExOverlappedResult)(LPOVERLAPPED);

static void test_getaddrinfoex_timeval(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    pfn_GetAddrInfoExW pGai = (pfn_GetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW");
    pfn_FreeAddrInfoExW pFree = (pfn_FreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW");
    pfn_GetAddrInfoExOverlappedResult pRes = (pfn_GetAddrInfoExOverlappedResult)GetProcAddress(ws2, "GetAddrInfoExOverlappedResult");
    CHECK(pGai && pFree && pRes, "GetAddrInfoExW exports resolved");
    if (!pGai || !pFree || !pRes) { WSACleanup(); return; }

    /* Negative tv_sec rejected with WSAEINVAL */
    PADDRINFOEXW res = (PADDRINFOEXW)(uintptr_t)0x1;
    struct timeval neg_sec = { -1, 0 };
    int r = pGai(L"localhost", NULL, NS_DNS, NULL, NULL, &res, &neg_sec, NULL, NULL, NULL);
    CHECK(r == WSAEINVAL && WSAGetLastError() == WSAEINVAL && res == NULL,
          "GetAddrInfoExW rejects tv_sec < 0 with WSAEINVAL");

    /* Negative tv_usec rejected with WSAEINVAL */
    res = (PADDRINFOEXW)(uintptr_t)0x1;
    struct timeval neg_usec = { 0, -5 };
    OVERLAPPED ov = {0};
    r = pGai(L"localhost", NULL, NS_DNS, NULL, NULL, &res, &neg_usec, &ov, NULL, NULL);
    CHECK(r == WSAEINVAL && WSAGetLastError() == WSAEINVAL && res == NULL,
          "GetAddrInfoExW rejects tv_usec < 0 with WSAEINVAL");

    /* Huge tv_sec = INT32_MAX must not overflow 32-bit time_t or spin */
    res = NULL;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct timeval huge_tv = { 2147483647L, 999999L };
    DWORD t0 = GetTickCount();
    r = pGai(L"localhost", NULL, NS_DNS, NULL, NULL, &res, &huge_tv, &ov, NULL, NULL);
    CHECK(r == WSA_IO_PENDING, "GetAddrInfoExW async with tv_sec=INT32_MAX returns WSA_IO_PENDING");
    if (r == WSA_IO_PENDING) {
        DWORD wr = WaitForSingleObject(ov.hEvent, 5000);
        DWORD dt = GetTickCount() - t0;
        CHECK(wr == WAIT_OBJECT_0 && dt < 4500, "GetAddrInfoExW huge timeval completes without spin");
        int ovr = pRes(&ov);
        CHECK(ovr == 0 && res != NULL, "GetAddrInfoExW huge timeval resolved localhost");
        if (res) pFree(res);
    }
    CloseHandle(ov.hEvent);
    WSACleanup();
}

/* ---- 3. ascii.h / wininet / crypt32 / odbc32 case-insensitive sanity ---- */
static void test_ascii_case_folding(void)
{
    /* WinINet URL canonicalize/crack with mixed-case ASCII 'I'/'i' */
    char canon[256] = {0};
    DWORD clen = sizeof(canon);
    CHECK(InternetCanonicalizeUrlA("HTTP://EXAMPLE.COM/Index.html", canon, &clen, 0),
          "InternetCanonicalizeUrlA mixed-case HTTP/Index");
    URL_COMPONENTSA uc = {0};
    char host[64] = {0};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = sizeof(host);
    CHECK(InternetCrackUrlA("HTTPS://API.EXAMPLE.COM/item", 0, 0, &uc) &&
          uc.nScheme == INTERNET_SCHEME_HTTPS && strcmp(host, "API.EXAMPLE.COM") == 0,
          "InternetCrackUrlA HTTPS mixed-case");

    /* Crypt32 ASCII store provider & system store names */
    HCERTSTORE mem = CertOpenStore("MEMORY", 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore(\"MEMORY\") case-insensitive");
    if (mem) CertCloseStore(mem, 0);
    HCERTSTORE sys = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                   CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
                                   L"authroot");
    CHECK(sys != NULL, "CertOpenStore system store \"authroot\" case-insensitive");
    if (sys) CertCloseStore(sys, 0);

    /* ODBC32 ASCII DSN/DRIVER parsing */
    HMODULE odbc = LoadLibraryW(L"odbc32.dll");
    CHECK(odbc != NULL, "odbc32.dll loaded");
    if (odbc) {
        typedef short (WINAPI *pfn_SQLAllocHandle)(short, void *, void **);
        typedef short (WINAPI *pfn_SQLFreeHandle)(short, void *);
        typedef short (WINAPI *pfn_SQLSetEnvAttr)(void *, int, void *, int);
        typedef short (WINAPI *pfn_SQLDriverConnectA)(void *, HWND, unsigned char *, short, unsigned char *, short, short *, unsigned short);
        pfn_SQLAllocHandle pAlloc = (pfn_SQLAllocHandle)GetProcAddress(odbc, "SQLAllocHandle");
        pfn_SQLFreeHandle pFreeH = (pfn_SQLFreeHandle)GetProcAddress(odbc, "SQLFreeHandle");
        pfn_SQLSetEnvAttr pSetEnv = (pfn_SQLSetEnvAttr)GetProcAddress(odbc, "SQLSetEnvAttr");
        pfn_SQLDriverConnectA pDrvConn = (pfn_SQLDriverConnectA)GetProcAddress(odbc, "SQLDriverConnectA");
        if (pAlloc && pFreeH && pSetEnv && pDrvConn) {
            void *env = NULL, *dbc = NULL;
            CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
            CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr v3");
            CHECK(pAlloc(2 /* SQL_HANDLE_DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle DBC");
            /* Unknown DSN parsed case-insensitively ("dsn=" / "driver=") returns SQL_ERROR (-1), not crash */
            short out_len = 0;
            unsigned char out_buf[128] = {0};
            short rc = pDrvConn(dbc, NULL, (unsigned char *)"dsn=NoSuchDsn1438;driver={NoSuchDrv};", -3 /* SQL_NTS */,
                                out_buf, sizeof(out_buf), &out_len, 0);
            CHECK(rc == -1, "SQLDriverConnectA lowercase dsn/driver cleanly fails");
            pFreeH(2, dbc);
            pFreeH(1, env);
        }
        FreeLibrary(odbc);
    }
}

/* ---- 4. EndUpdateResourceW lstat(S_ISREG) & KTM RENAME_NOREPLACE ---- */
static BOOL write_text_file(const WCHAR *path, const char *txt)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, txt, (DWORD)strlen(txt), &wr, NULL) && wr == strlen(txt);
    CloseHandle(h);
    return ok;
}

static BOOL read_text_file(const WCHAR *path, char *buf, DWORD cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, cap - 1, &rd, NULL);
    CloseHandle(h);
    if (ok) buf[rd] = '\0';
    return ok;
}

static void test_endupdateresource_and_ktm_noreplace(void)
{
    WCHAR tmpdir[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");

    /* 4a: EndUpdateResourceW refuses overwrite if target was swapped to a non-regular file (directory) */
    WCHAR self_exe[MAX_PATH] = {0}, pe_copy[MAX_PATH] = {0};
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameW");
    swprintf(pe_copy, MAX_PATH, L"%ls\\hunt6_rsrc_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pe_copy);
    RemoveDirectoryW(pe_copy);
    CHECK(CopyFileW(self_exe, pe_copy, FALSE), "CopyFileW minimal PE for EndUpdateResource");
    HANDLE hupd = BeginUpdateResourceW(pe_copy, FALSE);
    CHECK(hupd != NULL, "BeginUpdateResourceW succeeded");
    if (hupd) {
        static const char payload[] = "RSRC1438";
        CHECK(UpdateResourceW(hupd, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(99), 0x0409, (void *)payload, sizeof(payload)),
              "UpdateResourceW staged");
        /* Swap target regular file with a directory before commit */
        CHECK(DeleteFileW(pe_copy) && CreateDirectoryW(pe_copy, NULL), "swapped target to directory");
        BOOL er = EndUpdateResourceW(hupd, FALSE);
        CHECK(!er, "EndUpdateResourceW refuses replacing non-regular target");
        DWORD attr = GetFileAttributesW(pe_copy);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
              "EndUpdateResourceW left directory intact");
        RemoveDirectoryW(pe_copy);
    }

    /* 4b: KTM CreateFileTransactedW(CREATE_NEW) and MoveFileTransactedW(non-replace) RENAME_NOREPLACE */
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef HANDLE (WINAPI *pfn_CreateTransaction)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL (WINAPI *pfn_CommitTransaction)(HANDLE);
    typedef HANDLE (WINAPI *pfn_CreateFileTransactedW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);
    typedef BOOL (WINAPI *pfn_MoveFileTransactedW)(LPCWSTR, LPCWSTR, LPPROGRESS_ROUTINE, LPVOID, DWORD, HANDLE);
    pfn_CreateTransaction pCreateTx = ktm ? (pfn_CreateTransaction)GetProcAddress(ktm, "CreateTransaction") : NULL;
    pfn_CommitTransaction pCommitTx = ktm ? (pfn_CommitTransaction)GetProcAddress(ktm, "CommitTransaction") : NULL;
    pfn_CreateFileTransactedW pCreateFileTx = (pfn_CreateFileTransactedW)GetProcAddress(k32, "CreateFileTransactedW");
    pfn_MoveFileTransactedW pMoveFileTx = (pfn_MoveFileTransactedW)GetProcAddress(k32, "MoveFileTransactedW");
    CHECK(pCreateTx && pCommitTx && pCreateFileTx && pMoveFileTx, "KTM/TxF exports resolved");
    if (pCreateTx && pCommitTx && pCreateFileTx && pMoveFileTx) {
        WCHAR f_new[MAX_PATH], f_src[MAX_PATH], f_dst[MAX_PATH], f_rep_src[MAX_PATH], f_rep_dst[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        swprintf(f_new, MAX_PATH, L"%ls\\hunt6_tx_new_%lu.txt", tmpdir, (unsigned long)pid);
        swprintf(f_src, MAX_PATH, L"%ls\\hunt6_tx_src_%lu.txt", tmpdir, (unsigned long)pid);
        swprintf(f_dst, MAX_PATH, L"%ls\\hunt6_tx_dst_%lu.txt", tmpdir, (unsigned long)pid);
        swprintf(f_rep_src, MAX_PATH, L"%ls\\hunt6_tx_rsrc_%lu.txt", tmpdir, (unsigned long)pid);
        swprintf(f_rep_dst, MAX_PATH, L"%ls\\hunt6_tx_rdst_%lu.txt", tmpdir, (unsigned long)pid);
        DeleteFileW(f_new); DeleteFileW(f_src); DeleteFileW(f_dst); DeleteFileW(f_rep_src); DeleteFileW(f_rep_dst);

        /* CREATE_NEW staged: nobody else can make the file before the commit (Windows 11 26100 own-tests, this file :288, :292) */
        HANDLE tx1 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx1 != INVALID_HANDLE_VALUE && tx1 != NULL, "CreateTransaction #1");
        HANDLE hf = pCreateFileTx(f_new, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL, tx1, NULL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW(CREATE_NEW)");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "STAGED_NEW", 10, &wr, NULL);
            CloseHandle(hf);
        }
        SetLastError(0);
        CHECK(!write_text_file(f_new, "RACER_KEEP") && GetLastError() == 6800 /* ERROR_TRANSACTIONAL_CONFLICT */, "racer cannot create target before commit");
        CHECK(pCommitTx(tx1), "CommitTransaction #1");
        CloseHandle(tx1);
        char got[64] = {0};
        CHECK(read_text_file(f_new, got, sizeof(got)) && strcmp(got, "STAGED_NEW") == 0,
              "CreateFileTransactedW(CREATE_NEW) commit made the file");

        /* MoveFileTransactedW without MOVEFILE_REPLACE_EXISTING: nor its new name (own-tests, this file :300, :304). What happens
         * when another process takes the name: test_held_files_1440 */
        CHECK(write_text_file(f_src, "MOVE_SRC"), "created move source");
        HANDLE tx2 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx2 != INVALID_HANDLE_VALUE && tx2 != NULL, "CreateTransaction #2");
        CHECK(pMoveFileTx(f_src, f_dst, NULL, NULL, 0, tx2), "MoveFileTransactedW non-replace staged");
        SetLastError(0);
        CHECK(!write_text_file(f_dst, "DST_PROTECTED") && GetLastError() == 6800, "racer cannot create move destination before commit");
        CHECK(pCommitTx(tx2), "CommitTransaction #2");
        CloseHandle(tx2);
        memset(got, 0, sizeof(got));
        CHECK(read_text_file(f_dst, got, sizeof(got)) && strcmp(got, "MOVE_SRC") == 0,
              "MoveFileTransactedW(0) commit moved the file");

        /* MoveFileTransactedW WITH MOVEFILE_REPLACE_EXISTING DOES replace dst on commit */
        CHECK(write_text_file(f_rep_src, "NEW_CONTENT"), "created replace source");
        CHECK(write_text_file(f_rep_dst, "OLD_CONTENT"), "created replace dst");
        HANDLE tx3 = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx3 != INVALID_HANDLE_VALUE && tx3 != NULL, "CreateTransaction #3");
        CHECK(pMoveFileTx(f_rep_src, f_rep_dst, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx3),
              "MoveFileTransactedW(MOVEFILE_REPLACE_EXISTING) staged");
        CHECK(pCommitTx(tx3), "CommitTransaction #3");
        CloseHandle(tx3);
        memset(got, 0, sizeof(got));
        CHECK(read_text_file(f_rep_dst, got, sizeof(got)) && strcmp(got, "NEW_CONTENT") == 0,
              "MoveFileTransactedW(MOVEFILE_REPLACE_EXISTING) replaced dst");

        DeleteFileW(f_new); DeleteFileW(f_src); DeleteFileW(f_dst); DeleteFileW(f_rep_src); DeleteFileW(f_rep_dst);
    }
    if (ktm) FreeLibrary(ktm);
}

/* ---- 5. com_box.h guest COM teardown safety (oledrag RegisterDragDrop/RevokeDragDrop) ---- */
static DWORD g_veh_tid = 0;
static volatile int g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK com_box_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION || c == 0xE0001438u) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct FakeDropTarget {
    IDropTargetVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = normal, 1 = AV in Release, 2 = RaiseException in Release */
    int release_calls;
} FakeDropTarget;

static HRESULT STDMETHODCALLTYPE fdt_qi(IDropTarget *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fdt_addref(IDropTarget *self)
{
    FakeDropTarget *o = (FakeDropTarget *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE fdt_release(IDropTarget *self)
{
    FakeDropTarget *o = (FakeDropTarget *)self;
    o->release_calls++;
    if (o->mode == 1) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 42;
    } else if (o->mode == 2) {
        RaiseException(0xE0001438u, 0, 0, NULL);
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT STDMETHODCALLTYPE fdt_enter(IDropTarget *self, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff)
{ (void)self; (void)d; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE fdt_over(IDropTarget *self, DWORD ks, POINTL pt, DWORD *eff)
{ (void)self; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE fdt_leave(IDropTarget *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE fdt_drop(IDropTarget *self, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff)
{ (void)self; (void)d; (void)ks; (void)pt; if (eff) *eff = 0; return S_OK; }

static IDropTargetVtbl g_fdt_vtbl = {
    fdt_qi, fdt_addref, fdt_release, fdt_enter, fdt_over, fdt_leave, fdt_drop
};

static void test_com_box_teardown(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize");

    HWND w = CreateWindowExW(0, L"STATIC", L"dnd", WS_OVERLAPPEDWINDOW,
                             0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL, "DnD test window created");

    /* 5a: Normal refcount cycle */
    FakeDropTarget dt0 = { &g_fdt_vtbl, 1, 0, 0 };
    CHECK(RegisterDragDrop(w, (IDropTarget *)&dt0) == S_OK, "RegisterDragDrop normal");
    CHECK(dt0.refs == 2, "RegisterDragDrop AddRef'd target");
    CHECK(RevokeDragDrop(w) == S_OK && dt0.refs == 1 && dt0.release_calls == 1,
          "RevokeDragDrop cleanly Released normal target");

    /* 5b: Corrupted vtable pointer (NULL) before RevokeDragDrop -> com_release_safe skips cleanly */
    FakeDropTarget dt_badv = { &g_fdt_vtbl, 1, 0, 0 };
    CHECK(RegisterDragDrop(w, (IDropTarget *)&dt_badv) == S_OK, "RegisterDragDrop bad-vtbl");
    dt_badv.lpVtbl = NULL;
    CHECK(RevokeDragDrop(w) == S_OK, "RevokeDragDrop survives NULL guest vtable via com_release_safe");

    /* 5c: Guest Release() faults (AV) -> caught by guest VEH (not tt_host_fault_fatal) & no lock held */
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, com_box_veh);
    FakeDropTarget dt_av = { &g_fdt_vtbl, 1, 1, 0 };
    CHECK(RegisterDragDrop(w, (IDropTarget *)&dt_av) == S_OK, "RegisterDragDrop AV target");
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        (void)RevokeDragDrop(w);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION && dt_av.release_calls == 1,
          "RevokeDragDrop faulting guest Release delivered guest AV (no host_fault_fatal)");

    /* 5d: Guest Release() raises SEH exception -> unwound cleanly, DropBox deleted first, lock released */
    FakeDropTarget dt_seh = { &g_fdt_vtbl, 1, 2, 0 };
    CHECK(RegisterDragDrop(w, (IDropTarget *)&dt_seh) == S_OK, "RegisterDragDrop SEH target after AV (lock free)");
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        (void)RevokeDragDrop(w);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0xE0001438u && dt_seh.release_calls == 1,
          "RevokeDragDrop SEH guest Release unwound cleanly");
    if (vh) RemoveVectoredExceptionHandler(vh);

    /* Verify drop_lock is completely healthy after both unwinds */
    FakeDropTarget dt_ok = { &g_fdt_vtbl, 1, 0, 0 };
    CHECK(RegisterDragDrop(w, (IDropTarget *)&dt_ok) == S_OK && RevokeDragDrop(w) == S_OK,
          "RegisterDragDrop/RevokeDragDrop healthy after SEH unwind");

    DestroyWindow(w);
    OleUninitialize();
}

/* ---- 6. Non-regular device rejection on O_NONBLOCK + fstat(S_ISREG) paths ---- */
static void test_nonregular_device_rejection(void)
{
    /* OpenEncryptedFileRawW on Z:\dev\null (character device) must fail instead of succeeding */
    typedef DWORD (WINAPI *pfn_OpenEncryptedFileRawW)(LPCWSTR, ULONG, PVOID *);
    typedef void (WINAPI *pfn_CloseEncryptedFileRaw)(PVOID);
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    pfn_OpenEncryptedFileRawW pOpenRaw = (pfn_OpenEncryptedFileRawW)GetProcAddress(adv, "OpenEncryptedFileRawW");
    pfn_CloseEncryptedFileRaw pCloseRaw = (pfn_CloseEncryptedFileRaw)GetProcAddress(adv, "CloseEncryptedFileRaw");
    if (pOpenRaw && pCloseRaw) {
        PVOID ctx = NULL;
        DWORD err = pOpenRaw(L"Z:\\dev\\null", 0, &ctx);
        CHECK(err != ERROR_SUCCESS && ctx == NULL, "OpenEncryptedFileRawW rejects Z:\\dev\\null (non-regular)");
        if (ctx) pCloseRaw(ctx);
    }

    /* bcp_exec on Z:\dev\zero must fail immediately (not hang/OOM in fgets!) */
    HMODULE bcp = LoadLibraryW(L"odbcbcp.dll");
    if (bcp) {
        typedef INT (WINAPI *pfn_bcp_initW)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, INT);
        typedef INT (WINAPI *pfn_bcp_exec)(HANDLE, LONG *);
        pfn_bcp_initW pInit = (pfn_bcp_initW)GetProcAddress(bcp, "bcp_initW");
        pfn_bcp_exec pExec = (pfn_bcp_exec)GetProcAddress(bcp, "bcp_exec");
        if (pInit && pExec) {
            HANDLE fake_dbc = (HANDLE)(uintptr_t)0x14380001u;
            if (pInit(fake_dbc, L"tbl", L"Z:\\dev\\zero", NULL, 1 /* DB_IN */) == 1) {
                LONG rows = -1;
                INT r = pExec(fake_dbc, &rows);
                CHECK(r == 0 /* FAIL */, "bcp_exec rejects Z:\\dev\\zero without OOM/hang");
            }
        }
        FreeLibrary(bcp);
    }
}

/* ---- 7. Review fixes #1-#3: ComBox::retain rejects bad vtables, D3DRM retain_com, swap-before-release ---- */
typedef struct FakeUnkObj {
    void **vtbl;
    LONG refs;
    int addref_mode;  /* 0 = normal, 1 = RaiseException in AddRef */
    int release_mode; /* 0 = normal, 1 = RaiseException in Release */
    int addref_calls;
    int release_calls;
} FakeUnkObj;

static HRESULT STDMETHODCALLTYPE fuo_qi(FakeUnkObj *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    self->refs++;
    *ppv = self;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE fuo_addref(FakeUnkObj *self)
{
    self->addref_calls++;
    if (self->addref_mode == 1) RaiseException(0xE0001438u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG STDMETHODCALLTYPE fuo_release(FakeUnkObj *self)
{
    self->release_calls++;
    if (self->release_mode == 1) RaiseException(0xE0001438u, 0, 0, NULL);
    return (ULONG)InterlockedDecrement(&self->refs);
}
static void *g_fuo_vtbl[3] = { (void *)fuo_qi, (void *)fuo_addref, (void *)fuo_release };

static void test_com_box_retain_and_assign(void)
{
    typedef HRESULT (STDMETHODCALLTYPE *set_site_t)(void *, void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *get_site_t)(void *, void **, DWORD *);
    typedef ULONG   (STDMETHODCALLTYPE *rel_t)(void *);
    typedef HRESULT (WINAPI *d3drm_create_t)(void **);
    typedef HRESULT (STDMETHODCALLTYPE *create_light_t)(void *, DWORD, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *set_frame_t)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *get_frame_t)(void *, void **);

    static const GUID kCLSID_StdHlink = { 0x79EAC9D0, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
    static const GUID kIID_IHlink     = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, com_box_veh);

    /* Finding #1: ComBox::retain (via StdHlink::SetHlinkSite) rejects NULL-vtable & NULL-slot COM pointers */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        void *hl = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_StdHlink, NULL, CLSCTX_INPROC_SERVER, &kIID_IHlink, &hl);
        CHECK(hr == S_OK && hl != NULL, "CoCreateInstance(CLSID_StdHlink)");
        if (hl) {
            void **v = *(void ***)hl;
            set_site_t pSetSite = (set_site_t)v[3];
            get_site_t pGetSite = (get_site_t)v[4];
            rel_t pRel = (rel_t)v[2];

            FakeUnkObj bad_null_vtbl = { NULL, 1, 0, 0, 0, 0 };
            CHECK(pSetSite(hl, &bad_null_vtbl, 42) == S_OK, "SetHlinkSite(NULL-vtbl) does not crash");
            void *got_site = (void *)(uintptr_t)0x1;
            DWORD got_data = 0;
            CHECK(pGetSite(hl, &got_site, &got_data) == S_OK && got_site == NULL,
                  "ComBox::retain rejected NULL-vtbl site (GetHlinkSite returns NULL)");

            void *null_addref_vtbl[3] = { (void *)fuo_qi, NULL, (void *)fuo_release };
            FakeUnkObj bad_null_ar = { null_addref_vtbl, 1, 0, 0, 0, 0 };
            CHECK(pSetSite(hl, &bad_null_ar, 43) == S_OK, "SetHlinkSite(NULL-AddRef slot) does not crash");
            got_site = (void *)(uintptr_t)0x1;
            CHECK(pGetSite(hl, &got_site, &got_data) == S_OK && got_site == NULL,
                  "ComBox::retain rejected NULL-AddRef-slot site");

            /* Finding #2: swap-before-release on SEH unwind in Release() preserves new site */
            FakeUnkObj throwing_rel = { g_fuo_vtbl, 1, 0, 1, 0, 0 };
            FakeUnkObj good_site    = { g_fuo_vtbl, 1, 0, 0, 0, 0 };
            CHECK(pSetSite(hl, &throwing_rel, 100) == S_OK && throwing_rel.refs == 2,
                  "SetHlinkSite(throwing_rel) retained");
            g_veh_code = 0;
            if (setjmp(g_veh_jb) == 0) {
                g_veh_armed = 1;
                (void)pSetSite(hl, &good_site, 200);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == 0xE0001438u && throwing_rel.release_calls == 1,
                  "SetHlinkSite replacing SEH-Release site unwound cleanly");
            got_site = NULL; got_data = 0;
            CHECK(pGetSite(hl, &got_site, &got_data) == S_OK && got_site == &good_site && got_data == 200,
                  "SetHlinkSite kept new site after old Release unwound");
            if (got_site) ((rel_t)(*(void ***)got_site)[2])(got_site);

            CHECK(pSetSite(hl, NULL, 0) == S_OK && good_site.refs == 1,
                  "SetHlinkSite(NULL) released good_site cleanly");
            pRel(hl);
        }
        CoUninitialize();
    }

    /* Finding #2 & #3: d3drm retain_com probes & AppCall-wraps AddRef, rejects bad vtable, swap-before-release */
    HMODULE d3drm_mod = LoadLibraryW(L"d3drm.dll");
    d3drm_create_t pCreateDrm = d3drm_mod ? (d3drm_create_t)GetProcAddress(d3drm_mod, "Direct3DRMCreate") : NULL;
    CHECK(pCreateDrm != NULL, "Direct3DRMCreate resolved");
    if (pCreateDrm) {
        void *drm = NULL;
        CHECK(pCreateDrm(&drm) == S_OK && drm != NULL, "Direct3DRMCreate succeeded");
        if (drm) {
            void **dv = *(void ***)drm;
            void *light = NULL;
            CHECK(((create_light_t)dv[11])(drm, 0 /* D3DRMLIGHT_AMBIENT */, 0xFFFFFFFFu, &light) == S_OK && light != NULL,
                  "IDirect3DRM::CreateLight succeeded");
            if (light) {
                void **lv = *(void ***)light;
                set_frame_t pSetFrame = (set_frame_t)lv[28];
                get_frame_t pGetFrame = (get_frame_t)lv[29];

                /* Corrupt NULL-vtable frame rejected without crash or wrapping */
                FakeUnkObj bad_frame = { NULL, 1, 0, 0, 0, 0 };
                CHECK(pSetFrame(light, &bad_frame) == E_OUTOFMEMORY,
                      "d3drm retain_com rejects NULL-vtable frame");
                void *got_f = (void *)(uintptr_t)0x1;
                CHECK(pGetFrame(light, &got_f) == S_OK && got_f == NULL,
                      "d3drm GetEnableFrame still NULL after rejected bad vtable");

                /* SEH-raising guest AddRef() in retain_com unwinds via guest VEH without host crash */
                FakeUnkObj seh_ar_frame = { g_fuo_vtbl, 1, 1, 0, 0, 0 };
                g_veh_code = 0;
                if (setjmp(g_veh_jb) == 0) {
                    g_veh_armed = 1;
                    (void)pSetFrame(light, &seh_ar_frame);
                    g_veh_armed = 0;
                }
                CHECK(g_veh_code == 0xE0001438u && seh_ar_frame.addref_calls == 1,
                      "d3drm retain_com SEH AddRef unwound cleanly via AppCall");
                got_f = (void *)(uintptr_t)0x1;
                CHECK(pGetFrame(light, &got_f) == S_OK && got_f == NULL,
                      "d3drm GetEnableFrame still NULL after SEH AddRef");

                /* SEH-raising Release() on replacement keeps new frame intact (swap-before-release) */
                FakeUnkObj seh_rel_frame = { g_fuo_vtbl, 1, 0, 1, 0, 0 };
                FakeUnkObj ok_frame      = { g_fuo_vtbl, 1, 0, 0, 0, 0 };
                CHECK(pSetFrame(light, &seh_rel_frame) == S_OK && seh_rel_frame.refs == 2,
                      "d3drm SetEnableFrame(seh_rel_frame) retained");
                g_veh_code = 0;
                if (setjmp(g_veh_jb) == 0) {
                    g_veh_armed = 1;
                    (void)pSetFrame(light, &ok_frame);
                    g_veh_armed = 0;
                }
                CHECK(g_veh_code == 0xE0001438u && seh_rel_frame.release_calls == 1,
                      "d3drm SetEnableFrame old Release SEH unwound cleanly");
                got_f = NULL;
                CHECK(pGetFrame(light, &got_f) == S_OK && got_f == &ok_frame,
                      "d3drm SetEnableFrame kept ok_frame after old Release unwound");
                if (got_f) ((rel_t)(*(void ***)got_f)[2])(got_f);
                CHECK(pSetFrame(light, NULL) == S_OK && ok_frame.refs == 1,
                      "d3drm SetEnableFrame(NULL) released ok_frame cleanly");

                ((rel_t)lv[2])(light);
            }
            ((rel_t)dv[2])(drm);
        }
    }
    if (d3drm_mod) FreeLibrary(d3drm_mod);
    if (vh) RemoveVectoredExceptionHandler(vh);
}

int main(void)
{
    test_bm_click_disabled();
    test_getaddrinfoex_timeval();
    test_ascii_case_folding();
    test_endupdateresource_and_ktm_noreplace();
    test_com_box_teardown();
    test_nonregular_device_rejection();
    test_com_box_retain_and_assign();

    if (g_fail == 0) {
        printf("TEST_HUNT6_SIBS_BATCH3_1438 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_HUNT6_SIBS_BATCH3_1438 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
